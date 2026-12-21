use crate::{dscp, model::*, policy};
use std::{cell::RefCell, collections::BTreeSet};
use windows::{
    Win32::{
        Foundation::*,
        System::Diagnostics::ToolHelp::*,
        UI::{Controls::Dialogs::*, HiDpi::*, WindowsAndMessaging::*},
    },
    core::{HSTRING, Interface, PCWSTR, PWSTR, Result, w},
};
use winui3::Microsoft::UI::Xaml::{Controls::*, Markup::XamlReader, *};
thread_local! {
 static PAGE:RefCell<Option<Page>>=const{RefCell::new(None)};
}
mod live;
struct Page {
    live: Option<live::Live>,
    qos: Option<dscp::State>,
    window: Window,
    root: FrameworkElement,
    hwnd: HWND,
    data: policy::Policies,
    selected: Option<Rule>,
    procs: Vec<String>,
    imported: Option<Vec<Rule>>,
}
fn event(f: impl FnOnce(&mut Page) -> Result<()>) -> Result<()> {
    PAGE.with(|p| {
        let Ok(mut slot) = p.try_borrow_mut() else {
            return Ok(());
        };
        if let Some(page) = slot.as_mut() {
            if let Err(e) = f(page) {
                crate::report(&tr_fmt!("Interface error. {e}", "Ошибка интерфейса. {e}"))
            }
        }
        Ok(())
    })
}
fn get<T: Interface>(parent: &FrameworkElement, name: &str) -> Result<T> {
    parent.FindName(&HSTRING::from(name))?.cast()
}
fn popup(hwnd: HWND, msg: &str) -> bool {
    unsafe {
        MessageBoxW(
            Some(hwnd),
            &HSTRING::from(msg),
            w!("FlowMark"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
        ) == IDYES
    }
}
fn browse(hwnd: HWND) -> Option<String> {
    let mut buf = [0u16; 4096];
    let filter: Vec<u16> = tr!(
        "Applications (*.exe)\0*.exe\0\0",
        "Приложения (*.exe)\0*.exe\0\0"
    )
    .encode_utf16()
    .collect();
    let mut dlg = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as _,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as _,
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    if !unsafe { GetOpenFileNameW(&mut dlg) }.as_bool() {
        return None;
    }
    let path = String::from_utf16_lossy(&buf[..buf.iter().position(|v| *v == 0)?]);
    Some(path.rsplit('\\').next()?.to_string())
}

fn json_dialog(hwnd: HWND, save: bool) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = [0u16; 4096];
    if save {
        for (i, c) in "FlowMark.json".encode_utf16().enumerate() {
            buf[i] = c
        }
    }
    let filter: Vec<u16> = tr!(
        "FlowMark rules (*.json)\0*.json\0\0",
        "Правила FlowMark (*.json)\0*.json\0\0"
    )
    .encode_utf16()
    .collect();
    let mut dlg = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as _,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as _,
        lpstrDefExt: w!("json"),
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_PATHMUSTEXIST
            | if save {
                OFN_OVERWRITEPROMPT
            } else {
                OFN_FILEMUSTEXIST
            },
        ..Default::default()
    };
    let ok = unsafe {
        if save {
            GetSaveFileNameW(&mut dlg)
        } else {
            GetOpenFileNameW(&mut dlg)
        }
    };
    if !ok.as_bool() {
        return None;
    }
    Some(std::ffi::OsString::from_wide(&buf[..buf.iter().position(|v| *v == 0)?]).into())
}
fn import_file(path: &std::path::Path) -> Check<Vec<Rule>> {
    use std::io::Read;
    let mut bytes = vec![];
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 1_048_576 {
        return Err(tr!("The JSON file exceeds 1 MB.", "Размер JSON превышает 1 МБ.").into());
    }
    let data: Vec<Rule> = serde_json::from_slice(&bytes).map_err(|_| {
        tr!(
            "Choose a JSON file exported from FlowMark.",
            "Ожидается файл JSON, экспортированный из FlowMark."
        )
        .to_owned()
    })?;
    if data.is_empty() || data.len() > 1000 {
        return Err(tr!(
            "The file must contain 1 to 1,000 rules.",
            "В файле должно быть от 1 до 1000 правил."
        )
        .into());
    }
    for r in &data {
        r.validate()?
    }
    Ok(data)
}

fn processes() -> Result<Vec<String>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as _,
            ..Default::default()
        };
        let mut names = BTreeSet::new();
        let mut iter = Process32FirstW(snapshot, &mut entry);
        while iter.is_ok() {
            let n = entry
                .szExeFile
                .iter()
                .position(|x| *x == 0)
                .unwrap_or(entry.szExeFile.len());
            let text = String::from_utf16_lossy(&entry.szExeFile[..n]);
            if text.to_lowercase().ends_with(".exe") {
                names.insert((text.to_lowercase(), text));
            }
            iter = Process32NextW(snapshot, &mut entry);
        }
        let _ = CloseHandle(snapshot);
        Ok(names.into_iter().map(|(_, name)| name).collect())
    }
}
fn label(v: &str) -> Result<TextBlock> {
    let b = TextBlock::new()?;
    b.SetText(&v.into())?;
    Ok(b)
}
impl Page {
    fn ctl<T: Interface>(&self, n: &str) -> Result<T> {
        get(&self.root, n)
    }
    fn text(&self, n: &str, s: &str) -> Result<()> {
        self.ctl::<TextBlock>(n)?.SetText(&s.into())
    }
    fn edit(&self, n: &str, s: &str) -> Result<()> {
        self.ctl::<TextBox>(n)?.SetText(&s.into())
    }
    fn value(&self, n: &str) -> Result<String> {
        Ok(self
            .ctl::<TextBox>(n)?
            .Text()?
            .to_string_lossy()
            .trim()
            .to_string())
    }
    fn index(&self, n: &str) -> Result<i32> {
        self.ctl::<ComboBox>(n)?.SelectedIndex()
    }
    fn choose(&self, n: &str, i: i32) -> Result<()> {
        self.ctl::<ComboBox>(n)?.SetSelectedIndex(i)
    }
    fn route(&self) -> Result<()> {
        let i = self.index("route")?;
        let (d, desc) = match i {
            0 => (
                "62",
                tr!(
                    "Bypass XKeen. A direct connection requires a real IP address instead of a fake IP.",
                    "В обход прокси XKeen. Для прямого подключения нужен реальный IP, а не Fake-IP."
                ),
            ),
            1 => (
                "63",
                tr!(
                    "Send traffic through XKeen. Mihomo rules determine the final route.",
                    "В обычную цепочку XKeen. Конечный маршрут определяют правила Mihomo."
                ),
            ),
            2 => (
                "61",
                tr!(
                    "Make sure the router has a separate force-proxy listener before applying this rule.",
                    "Нужен отдельный listener force-proxy на роутере. Проверьте его перед применением."
                ),
            ),
            _ => (
                "",
                tr!(
                    "Enter a value from 0 to 63. The router determines how to handle it.",
                    "Значение от 0 до 63. Действие зависит от настроек маршрутизатора."
                ),
            ),
        };
        self.ctl::<TextBox>("mark")?.SetIsReadOnly(i != 3)?;
        if i != 3 {
            self.edit("mark", d)?
        }
        self.text("hint", desc)
    }
    fn draft(&self) -> Result<Rule> {
        let port = self.value("port")?.replace('–', ":");
        Ok(Rule {
            paused: self.selected.as_ref().is_some_and(|r| r.paused),
            name: self.value("name")?,
            app: self.value("exe")?,
            port: if port.is_empty() { "*".into() } else { port },
            proto: match self.index("proto")? {
                1 => "UDP",
                2 => "*",
                _ => "TCP",
            }
            .into(),
            dscp: self.value("mark")?.parse().unwrap_or(255),
        })
    }
    fn discard(&self) -> Result<bool> {
        let base = self.selected.clone().unwrap_or_else(Rule::new);
        Ok(self.draft()? == base
            || popup(
                self.hwnd,
                tr!(
                    "Discard unsaved changes?",
                    "Отменить несохранённые изменения?"
                ),
            ))
    }
    fn fill(&mut self, selected: Option<Rule>, draft: Rule) -> Result<()> {
        let existing = selected.is_some();
        self.selected = selected;
        self.text(
            "heading",
            if draft.paused {
                tr!("Paused", "На паузе")
            } else if existing {
                tr!("Rule settings", "Параметры")
            } else {
                tr!("New rule", "Новое правило")
            },
        )?;
        self.text("error", "")?;
        self.edit("name", &draft.name)?;
        self.edit("exe", &draft.app)?;
        self.edit("port", &draft.port)?;
        self.choose(
            "proto",
            match draft.proto.as_str() {
                "UDP" => 1,
                "*" => 2,
                _ => 0,
            },
        )?;
        self.choose(
            "route",
            match draft.dscp {
                62 => 0,
                63 => 1,
                61 => 2,
                _ => 3,
            },
        )?;
        self.edit("mark", &draft.dscp.to_string())?;
        self.route()?;
        self.text(
            "toggleText",
            if draft.paused {
                tr!("Resume", "Включить")
            } else {
                tr!("Pause", "Пауза")
            },
        )?;
        for n in ["delete", "copy", "toggle"] {
            self.ctl::<Button>(n)?.SetIsEnabled(existing)?
        }
        self.render()
    }
    fn select(&mut self, r: Option<Rule>) -> Result<()> {
        self.fill(r.clone(), r.unwrap_or_else(Rule::new))
    }
    fn render(&self) -> Result<()> {
        let query = self.value("search")?.to_lowercase();
        let rows = self.ctl::<StackPanel>("rows")?.Children()?;
        rows.Clear()?;
        let mut n = 0;
        for rule in &self.data.rules {
            let desc = format!(
                "{}   ·   {}   ·   {}",
                rule.app,
                rule.protocol(),
                rule.port_label()
            );
            if !format!("{} {} {} {}", rule.name, desc, rule.target(), rule.dscp)
                .to_lowercase()
                .contains(&query)
            {
                continue;
            }
            let selected = self.selected.as_ref() == Some(rule);
            let xml = include_str!("row.xaml")
                .replace(
                    "BORDER_COLOR",
                    if selected {
                        "#19978C"
                    } else {
                        "{ThemeResource CardStrokeColorDefaultBrush}"
                    },
                )
                .replace(
                    "ROW_COLOR",
                    if selected {
                        "#181AAB9C"
                    } else {
                        "{ThemeResource CardBackgroundFillColorDefaultBrush}"
                    },
                )
                .replace(
                    "INDICATOR",
                    if selected { "#15978C" } else { "Transparent" },
                )
                .replace(
                    "BADGE_COLOR",
                    if rule.paused {
                        "#636774"
                    } else {
                        match rule.dscp {
                            62 => "#006D68",
                            63 => "#3658A5",
                            61 => "#7A4599",
                            _ => "#536679",
                        }
                    },
                );
            let item: FrameworkElement = XamlReader::Load(&HSTRING::from(xml))?.cast()?;
            get::<TextBlock>(&item, "title")?.SetText(&HSTRING::from(&rule.name))?;
            get::<TextBlock>(&item, "desc")?.SetText(&HSTRING::from(desc))?;
            get::<TextBlock>(&item, "badge")?.SetText(&HSTRING::from(format!(
                "{}  {}",
                if rule.paused {
                    tr!("PAUSED", "ПАУЗА")
                } else {
                    rule.target()
                },
                rule.dscp
            )))?;
            let b: Button = item.cast()?;
            let r = rule.clone();
            b.Click(&RoutedEventHandler::new(move |_, _| {
                event(|page| {
                    if page.selected.as_ref() != Some(&r) && page.discard()? {
                        page.select(Some(r.clone()))?
                    }
                    Ok(())
                })
            }))?;
            rows.Append(&b.cast::<UIElement>()?)?;
            n += 1;
        }
        if n == 0 {
            rows.Append(
                &label(if query.is_empty() {
                    tr!(
                        "Add your first application rule.",
                        "Добавьте первое правило для приложения."
                    )
                } else {
                    tr!(
                        "No results. Try another search.",
                        "Ничего не найдено. Измените запрос."
                    )
                })?
                .cast::<UIElement>()?,
            )?
        }
        self.text(
            "counter",
            &tr_fmt!("{} of {}", "{} из {}", n, self.data.rules.len()),
        )
    }
    fn status(&self) -> Result<()> {
        let status = if self.data.locked.is_empty() {
            tr!(
                "Local rules for this PC. Saving changes requires administrator access.",
                "Локальные правила компьютера. Для записи нужны права администратора."
            )
            .into()
        } else {
            tr_fmt!(
                "Hidden advanced policies — {}. FlowMark leaves them unchanged.",
                "Скрыто сложных политик — {}. Их настройки защищены от изменений.",
                self.data.locked.len()
            )
        };
        self.text("status", &status)
    }
    fn reload(&mut self, prefer: Option<String>) -> Result<()> {
        self.data = match policy::load() {
            Ok(d) => d,
            Err(e) => return self.text("error", &e),
        };
        self.qos_badge()?;
        self.status()?;
        self.edit("search", "")?;
        let r = self
            .data
            .rules
            .iter()
            .find(|r| Some(&r.name) == prefer.as_ref())
            .or_else(|| self.data.rules.first())
            .cloned();
        self.select(r)
    }
    fn submit(&mut self, key: &str) -> Result<()> {
        let delete = key == "delete";
        let mut r = self.draft()?;
        if key == "toggle" {
            if self.selected.as_ref() != Some(&r) {
                return self.text(
                    "error",
                    tr!(
                        "Save or discard your edits first.",
                        "Сначала сохраните или отмените изменения в редакторе."
                    ),
                );
            }
            if !r.paused
                && !popup(
                    self.hwnd,
                    tr!(
                        "Pause this rule? It will stay in FlowMark and stop applying to new connections.",
                        "Приостановить правило? Оно останется в FlowMark и перестанет действовать для новых соединений."
                    ),
                )
            {
                return Ok(());
            }
            r.paused = !r.paused;
        }
        let op = Change {
            before: self.selected.clone(),
            after: if delete { None } else { Some(r) },
        };
        if let Err(e) = op.validate(&self.data.rules, &self.data.locked) {
            return self.text("error", &e);
        }
        if delete
            && !popup(
                self.hwnd,
                &tr_fmt!(
                    "Delete the local rule “{}” from Windows?",
                    "Удалить локальное правило «{}» из Windows?",
                    op.before.as_ref().unwrap().name
                ),
            )
        {
            return Ok(());
        }
        if let Err(e) = policy::elevate(self.hwnd, &op) {
            return self.text("error", &e);
        }
        let mut updated = false;
        for _ in 0..12 {
            if let Ok(p) = policy::load() {
                let present = op.after.as_ref().is_none_or(|n| p.rules.contains(n));
                let removed = op.before.as_ref().is_none_or(|old| !p.rules.contains(old));
                if present && removed {
                    updated = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100))
        }
        if updated {
            self.reload(op.after.map(|r| r.name))?;
            self.text(
                "status",
                tr!(
                    "Policy updated. Restart the target app to open new connections.",
                    "Политика обновлена. Перезапустите целевое приложение для новых соединений."
                ),
            )
        } else {
            self.text("error",tr!("Windows saved the policy. Refresh in a few seconds to check whether it has taken effect.", "Windows сохранила политику, но ещё не подтвердила применение. Обновите список через несколько секунд."))
        }
    }
    fn pick(&self, show: bool) -> Result<()> {
        self.ctl::<Grid>("picker")?.SetVisibility(if show {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })
    }
    fn list_processes(&self) -> Result<()> {
        let list = self.ctl::<StackPanel>("processes")?.Children()?;
        list.Clear()?;
        let q = self.value("filter")?.to_lowercase();
        for (idx, n) in self
            .procs
            .iter()
            .enumerate()
            .filter(|(_, n)| n.to_lowercase().contains(&q))
        {
            let button = Button::new()?;
            button.SetHorizontalAlignment(HorizontalAlignment::Stretch)?;
            button.SetContent(&label(n)?.cast::<windows::core::IInspectable>()?)?;
            let exe = n.clone();
            let imported = self.imported.as_ref().map(|v| v[idx].clone());
            button.Click(&RoutedEventHandler::new(move |_, _| {
                event(|p| {
                    if let Some(mut r) = imported.clone() {
                        r.paused = false;
                        p.fill(None, r)?;
                        p.text(
                            "status",
                            tr!(
                                "Imported as a draft. Review the settings and save the rule.",
                                "Импортировано в черновик. Проверьте параметры и сохраните правило."
                            ),
                        )?
                    } else {
                        p.edit("exe", &exe)?
                    }
                    p.pick(false)
                })
            }))?;
            list.Append(&button.cast::<UIElement>()?)?;
        }
        Ok(())
    }

    fn visible(&self, id: &str, on: bool) -> Result<()> {
        self.ctl::<UIElement>(id)?.SetVisibility(if on {
            Visibility::Visible
        } else {
            Visibility::Collapsed
        })
    }
    fn qos_badge(&self) -> Result<()> {
        let s = dscp::inspect();
        let ok = s.as_ref().is_ok_and(|q| q.enabled() && !q.pending);
        self.visible("qosOk", ok)?;
        self.visible("qosWarn", !ok)?;
        self.text(
            "nla",
            s.map(|q| q.summary())
                .unwrap_or(tr!("Check DSCP settings", "Проверить настройки DSCP")),
        )
    }
    fn qos_error(&self, msg: &str) -> Result<()> {
        self.text("qosError", msg)?;
        self.visible("qosError", !msg.is_empty())
    }
    fn set_background(&self, enabled: bool) -> Result<()> {
        for key in [
            "language",
            "qosSettings",
            "import",
            "export",
            "refresh",
            "add",
        ] {
            self.ctl::<Button>(key)?.SetIsEnabled(enabled)?;
        }
        self.ctl::<ScrollViewer>("workspace")?.SetIsEnabled(enabled)
    }
    fn modal(&self, on: bool) -> Result<()> {
        self.set_background(!on)?;
        self.visible("qosPanel", on)
    }
    fn paint_qos(&mut self, s: dscp::State) -> Result<()> {
        self.qos = Some(s);
        self.qos_error("")?;
        self.visible("qosCheck", s.pending)?;
        self.visible("qosApply", true)?;
        self.text(
            "qosCancelText",
            if s.pending {
                tr!("Later", "Позже")
            } else {
                tr!("Close", "Закрыть")
            },
        )?;
        self.text(
            "qosHeading",
            if s.pending {
                tr!("Restart required", "Нужна перезагрузка")
            } else if s.enabled() {
                tr!(
                    "Marking enabled outside a domain",
                    "Маркировка вне домена разрешена"
                )
            } else {
                tr!(
                    "Default network settings in use",
                    "Используются обычные настройки сети"
                )
            },
        )?;
        self.text(
            "qosValue",
            &format!("Do not use NLA   ·   {}", s.value.label()),
        )?;
        let (help, note, action) = if s.pending {
            (
                tr!(
                    "Windows saved the setting. Restart your PC to apply it. Save open documents and finish any downloads first.",
                    "Windows сохранила настройку. Перезагрузите компьютер, чтобы применить её. Сначала сохраните открытые документы и завершите загрузки."
                ),
                tr!(
                    "You can close this window and restart later. FlowMark will remind you next time it opens.",
                    "Можно закрыть окно и перезагрузить ПК позже. FlowMark напомнит об этом при следующем запуске."
                ),
                tr!("Restart now", "Перезагрузить сейчас"),
            )
        } else if s.enabled() {
            (
                tr!(
                    "Windows can apply QoS rules on home networks. This setting affects the entire PC. The Network Location Awareness service stays running.",
                    "Windows может ставить метки DSCP по правилам QoS в домашней сети. Параметр действует для всего компьютера. Служба определения сети NLA продолжает работать."
                ),
                if s.next() == dscp::Value::Zero {
                    tr!(
                        "Restoring the original value will set the string back to 0. A restart is required.",
                        "Восстановление вернёт исходное строковое значение 0. Потребуется перезагрузка."
                    )
                } else {
                    tr!(
                        "This removes only the Do not use NLA value. Application rules are preserved. A restart is required.",
                        "Кнопка внизу удалит только параметр Do not use NLA. Правила приложений сохранятся. Потребуется перезагрузка."
                    )
                },
                s.button(),
            )
        } else {
            (
                tr!(
                    "Allow Windows to apply DSCP marks on networks outside a domain so XKeen can identify application traffic.",
                    "Разрешите Windows ставить метки DSCP по правилам QoS даже в сети без домена. Это помогает XKeen распознавать трафик приложений."
                ),
                tr!(
                    "FlowMark will save the current value and set Do not use NLA to 1 for this PC. This requires administrator access and a restart. The NLA service stays running.",
                    "FlowMark сохранит исходное значение и задаст Do not use NLA = 1 для компьютера. Нужны права администратора и перезагрузка. Служба NLA продолжит работать."
                ),
                s.button(),
            )
        };
        self.text("qosHelp", help)?;
        self.text("qosNote", note)?;
        self.text("qosAction", action)?;
        self.modal(true)
    }
    fn show_qos(&mut self) -> Result<()> {
        self.qos_badge()?;
        match dscp::inspect() {
            Ok(s) => self.paint_qos(s),
            Err(e) => self.text(
                "status",
                &tr_fmt!(
                    "Could not read DSCP settings. {e}",
                    "Не удалось прочитать параметры DSCP. {e}"
                ),
            ),
        }
    }
    fn hide_qos(&mut self) -> Result<()> {
        self.qos = None;
        self.modal(false)?;
        self.qos_badge()
    }
    fn qos_action(&mut self, key: &str) -> Result<()> {
        if key == "qosSettings" {
            return self.show_qos();
        }
        if key == "qosClose" {
            return self.hide_qos();
        }
        let Some(s) = self.qos else { return Ok(()) };
        if key == "qosLater" && !s.pending {
            return self.hide_qos();
        }
        if !matches!(dscp::inspect(),Ok(now) if now==s) {
            self.hide_qos()?;
            self.show_qos()?;
            return self.qos_error(tr!(
                "The setting changed. Check the new value.",
                "Настройка изменилась. Проверьте новое значение."
            ));
        }
        if s.pending {
            let check = self.ctl::<CheckBox>("qosCheck")?.IsChecked()?.Value()?;
            if key == "qosLater" {
                if let Err(e) = dscp::later(s, check) {
                    return self.qos_error(&e);
                }
                self.hide_qos()?;
                return self.text(
                    "status",
                    if check {
                        tr!(
                            "FlowMark will open the next time you sign in to Windows.",
                            "Открою FlowMark при следующем входе в Windows."
                        )
                    } else {
                        tr!(
                            "Setting saved. Restart your PC when convenient.",
                            "Настройка сохранена. Перезагрузите ПК в удобное время."
                        )
                    },
                );
            }
            if key != "qosApply" {
                return Ok(());
            }
            if self.draft()? != self.selected.clone().unwrap_or_else(Rule::new) {
                return self.qos_error(tr!("Close this window and save or discard your edits first.", "Сначала закройте это окно и сохраните или отмените изменения в редакторе правил."));
            }
            if !popup(
                self.hwnd,
                tr!(
                    "Restart your PC now?\n\nSave open documents first. Network connections and downloads will be interrupted. Choose No to keep your PC running.",
                    "Перезагрузить компьютер сейчас?\n\nСохраните документы. Сетевые подключения и загрузки будут прерваны. Кнопка «Нет» оставит компьютер включённым."
                ),
            ) {
                return Ok(());
            }
            if let Err(e) = dscp::restart(s, check) {
                return self.qos_error(&e);
            }
            self.hide_qos()?;
            return self.text(
                "status",
                tr!(
                    "Restart requested from Windows.",
                    "Запрос на перезагрузку передан Windows."
                ),
            );
        }
        if key != "qosApply" {
            return Ok(());
        }
        if s.enabled()
            && !popup(
                self.hwnd,
                &tr_fmt!(
                    "Change Do not use NLA for the entire PC?\n\nNew setting — {}. DSCP marking on home networks may stop working.",
                    "Изменить параметр Do not use NLA для всего компьютера?\n\nПосле изменения — {}. Маркировка DSCP в домашней сети может перестать работать.",
                    s.next().label()
                ),
            )
        {
            return Ok(());
        }
        match dscp::change(self.hwnd, s) {
            Ok(now) => {
                self.qos_badge()?;
                if now.pending {
                    self.paint_qos(now)
                } else {
                    self.hide_qos()?;
                    self.text(
                        "status",
                        tr!(
                            "Original value restored.",
                            "Исходное значение восстановлено."
                        ),
                    )
                }
            }
            Err(e) => self.qos_error(&e),
        }
    }
    fn switch_language(&mut self, persist: bool) -> Result<()> {
        use crate::lang;
        // Keep raw edits, including incomplete port and DSCP input.
        let edits = ["name", "exe", "port", "mark", "search"]
            .map(|key| self.ctl::<TextBox>(key)?.Text().map(|text| (key, text)))
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let route = self.index("route")?;
        let draft = self.draft()?;
        let old = lang::russian();
        lang::set(!old);
        let original = self.root.clone();
        let result = (|| -> Result<()> {
            self.root = crate::load_view()?;
            self.qos_badge()?;
            self.status()?;
            self.fill(self.selected.clone(), draft)?;
            self.choose("route", route)?;
            self.route()?;
            for (key, text) in edits {
                self.ctl::<TextBox>(key)?.SetText(&text)?;
            }
            self.render()?;
            bind(self)?;
            self.window.SetContent(&self.root)?;
            crate::title(&self.window)
        })();
        if let Err(err) = result {
            lang::set(old);
            self.root = original;
            self.window.SetContent(&self.root)?;
            return Err(err);
        }
        if persist {
            if let Err(e) = lang::save() {
                self.text(
                    "status",
                    &tr_fmt!(
                        "Could not save language. {e}",
                        "Не удалось сохранить язык. {e}"
                    ),
                )?;
            }
        }
        Ok(())
    }
    fn action(&mut self, key: &str) -> Result<()> {
        if key.starts_with("live") {
            return self.live_action(key);
        }
        if self.live.is_some() {
            return Ok(());
        }
        if key.starts_with("qos") {
            return self.qos_action(key);
        }
        if self.qos.is_some() {
            return Ok(());
        }
        match key {
            "language" if self.ctl::<Grid>("picker")?.Visibility()? == Visibility::Collapsed => {
                self.switch_language(true)?
            }
            "add" => {
                if self.discard()? {
                    self.select(None)?
                }
            }
            "refresh" => {
                if self.discard()? {
                    self.reload(self.selected.as_ref().map(|r| r.name.clone()))?
                }
            }
            "copy" => {
                let mut r = self.draft()?;
                r.paused = false;
                r.name.push_str(tr!(" — copy", " — копия"));
                self.fill(None, r)?
            }
            "reset" => self.select(
                self.selected
                    .clone()
                    .or_else(|| self.data.rules.first().cloned()),
            )?,
            "browse" => {
                if let Some(name) = browse(self.hwnd) {
                    self.edit("exe", &name)?
                }
            }
            "process" => {
                self.imported = None;
                self.text("pickTitle", tr!("Choose a process", "Выберите процесс"))?;
                self.procs = processes()?;
                self.edit("filter", "")?;
                self.list_processes()?;
                self.pick(true)?
            }
            "closePicker" => self.pick(false)?,
            "save" | "delete" | "toggle" => self.submit(key)?,
            "export" => {
                if let Some(path) = json_dialog(self.hwnd, true) {
                    if path
                        .extension()
                        .is_none_or(|e| !e.eq_ignore_ascii_case("json"))
                    {
                        return self.text(
                            "error",
                            tr!(
                                "Choose a file with a .json extension.",
                                "Выберите файл с расширением .json."
                            ),
                        );
                    }
                    let bytes = serde_json::to_vec_pretty(&self.data.rules).unwrap();
                    match std::fs::write(path, bytes) {
                        Ok(()) => self.text(
                            "status",
                            tr!(
                                "Rules saved to a JSON file.",
                                "Правила из списка сохранены в файл JSON."
                            ),
                        )?,
                        Err(e) => self.text("error", &e.to_string())?,
                    }
                }
            }
            "import" => {
                if self.discard()? {
                    if let Some(path) = json_dialog(self.hwnd, false) {
                        match import_file(&path) {
                            Ok(items) => {
                                self.procs = items
                                    .iter()
                                    .map(|r| {
                                        format!(
                                            "{} · {} · {} · {} · DSCP {}",
                                            r.name,
                                            r.app,
                                            r.protocol(),
                                            r.port_label(),
                                            r.dscp
                                        )
                                    })
                                    .collect();
                                self.imported = Some(items);
                                self.text(
                                    "pickTitle",
                                    tr!("Import as a new rule", "Импорт в новое правило"),
                                )?;
                                self.edit("filter", "")?;
                                self.list_processes()?;
                                self.pick(true)?
                            }
                            Err(e) => self.text("error", &e)?,
                        }
                    }
                }
            }
            _ => (),
        }
        Ok(())
    }
}
fn bind(page: &Page) -> Result<()> {
    for key in [
        "language",
        "add",
        "liveOpen",
        "liveClose",
        "liveToggle",
        "liveReset",
        "qosSettings",
        "qosApply",
        "qosLater",
        "qosClose",
        "refresh",
        "delete",
        "reset",
        "copy",
        "browse",
        "process",
        "closePicker",
        "save",
        "toggle",
        "import",
        "export",
    ] {
        page.ctl::<Button>(key)?
            .Click(&RoutedEventHandler::new(move |_, _| {
                event(|p| p.action(key))
            }))?;
    }
    page.ctl::<TextBox>("search")?
        .TextChanged(&TextChangedEventHandler::new(|_, _| event(|p| p.render())))?;
    page.ctl::<TextBox>("filter")?
        .TextChanged(&TextChangedEventHandler::new(|_, _| {
            event(|p| p.list_processes())
        }))?;
    page.ctl::<ComboBox>("route")?
        .SelectionChanged(&SelectionChangedEventHandler::new(|_, _| {
            event(|p| p.route())
        }))?;
    page.ctl::<ComboBox>("liveNic")?
        .SelectionChanged(&SelectionChangedEventHandler::new(|_, _| {
            event(|p| p.live_action("liveNic"))
        }))?;

    Ok(())
}
pub fn setup(root: FrameworkElement, window: &Window) -> Result<()> {
    let appwin = window.AppWindow()?;
    let hwnd = HWND(appwin.Id()?.Value as usize as _);
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(hwnd: HWND, attr: u32, data: *const i32, size: u32) -> i32;
    }
    let dark = i32::from(Application::Current()?.RequestedTheme()? == ApplicationTheme::Dark);
    unsafe {
        DwmSetWindowAttribute(hwnd, 20, &dark, 4);
    }
    unsafe {
        if let Ok(module) = windows::Win32::System::LibraryLoader::GetModuleHandleW(PCWSTR::null())
        {
            for (kind, px) in [(0, 16), (1, 32)] {
                if let Ok(icon) = LoadImageW(
                    Some(module.into()),
                    PCWSTR(1usize as *const u16),
                    IMAGE_ICON,
                    px,
                    px,
                    LR_SHARED,
                ) {
                    SendMessageW(
                        hwnd,
                        WM_SETICON,
                        Some(WPARAM(kind)),
                        Some(LPARAM(icon.0 as isize)),
                    );
                }
            }
        }
    }
    use winui3::Microsoft::UI::Windowing::{AppWindow, AppWindowClosingEventArgs};
    appwin.Closing(&windows::Foundation::TypedEventHandler::<
        AppWindow,
        AppWindowClosingEventArgs,
    >::new(|_, args| {
        event(|p| {
            if !p.discard()? {
                if let Some(a) = args.as_ref() {
                    a.SetCancel(true)?
                }
            }
            Ok(())
        })
    }))?;
    let scale = unsafe { GetDpiForWindow(hwnd) }.max(96) as f32 / 96.;
    let mut area = RECT::default();
    unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&mut area as *mut RECT).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )?;
    }
    let width = ((1020. * scale) as i32).min(area.right - area.left);
    let height = ((736. * scale) as i32).min(area.bottom - area.top);
    appwin.MoveAndResize(windows::Graphics::RectInt32 {
        X: (area.right + area.left - width) / 2,
        Y: (area.bottom + area.top - height) / 2,
        Width: width,
        Height: height,
    })?;
    let mut page = Page {
        window: window.clone(),
        qos: None,
        live: None,
        root,
        hwnd,
        data: Default::default(),
        selected: None,
        procs: vec![],
        imported: None,
    };
    page.reload(None)?;
    if std::env::args().nth(1).as_deref() == Some("--verify-qos") {
        page.text(
            "status",
            &dscp::verify_message(&std::env::args().nth(2).unwrap_or_default()),
        )?;
    }
    bind(&page)?;
    // Render alternative states too without invoking any system action.
    if std::env::args().nth(1).as_deref() == Some("--smoke") {
        let first = crate::lang::russian();
        for _ in 0..2 {
            page.switch_language(false)?;
            crate::info(if crate::lang::russian() {
                "Rendering ru"
            } else {
                "Rendering en"
            });
            for value in [dscp::Value::Missing, dscp::Value::Zero, dscp::Value::One] {
                for pending in [false, true] {
                    page.paint_qos(dscp::State {
                        value,
                        pending,
                        original: Some(dscp::Value::Zero),
                    })?;
                    if page.ctl::<CheckBox>("qosCheck")?.IsChecked()?.Value()? {
                        return Err(E_UNEXPECTED.into());
                    }
                    page.hide_qos()?;
                }
            }
            crate::info("DSCP panel: six states rendered, opt-in off");
        }
        assert_eq!(first, crate::lang::russian());
    }
    PAGE.with(|slot| *slot.borrow_mut() = Some(page));
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imported_rules_checked_before_display() {
        let path = std::env::temp_dir().join(format!(
            "flowmark-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut rule = Rule {
            name: "Игра".into(),
            app: "demo.exe".into(),
            ..Rule::new()
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&[rule.clone()]).unwrap()).unwrap();
        assert_eq!(import_file(&path).unwrap(), [rule.clone()]);
        rule.name = r"..\bad".into();
        std::fs::write(&path, serde_json::to_vec(&[rule]).unwrap()).unwrap();
        assert!(import_file(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
