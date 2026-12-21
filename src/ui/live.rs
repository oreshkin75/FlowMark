use super::*;
use crate::monitor::{self, Adapter, Stats, Watch};
use std::time::Instant;
use windows::Foundation::{TimeSpan, TypedEventHandler};
use winui3::Microsoft::UI::Dispatching::{DispatcherQueue, DispatcherQueueTimer};

pub(super) struct Live {
    rule: Rule,
    adapters: Vec<Adapter>,
    adapter: i32,
    timer: DispatcherQueueTimer,
    watch: Option<Watch>,
    stats: Stats,
    started: Instant,
    previous: Option<[u64; 64]>,
    draft: bool,
}
impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.timer.Stop();
    }
}
fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('\u{202f}')
        }
        out.push(c)
    }
    out
}
fn bars(page: &Page, stats: &Stats, expected: u8) -> Result<()> {
    let rows = page.ctl::<StackPanel>("liveBars")?.Children()?;
    rows.Clear()?;
    if stats.total() == 0 {
        rows.Append(&label(tr!("No data yet", "Пока нет данных"))?.cast::<UIElement>()?)?;
        return Ok(());
    }
    let mut order: Vec<_> = stats
        .bins
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, n)| *n != 0)
        .collect();
    order.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (mark, n) in order {
        let pct = 100. * (n as f64) / (stats.total() as f64);
        let width = (2.20 * pct).max(2.);
        let color = if mark == expected as usize {
            "#13AA8B"
        } else {
            "#E9893F"
        };
        // All substitutions come from integer packet counters and fixed colors.
        let pct_text = if n == stats.total() {
            "100 %".to_owned()
        } else if pct >= 99.95 {
            tr!("> 99.9 %", "> 99,9 %").into()
        } else if pct < 0.05 {
            tr!("&lt; 0.1 %", "&lt; 0,1 %").into()
        } else {
            format!("{pct:.1} %").replace('.', tr!(".", ","))
        };
        let row = format!(
            r#"<Grid xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" ColumnSpacing="9">
          <Grid.ColumnDefinitions><ColumnDefinition Width="65"/><ColumnDefinition Width="220"/><ColumnDefinition/><ColumnDefinition Width="75"/></Grid.ColumnDefinitions>
          <TextBlock Text="DSCP {mark}" FontWeight="SemiBold" FontSize="13"/>
          <Border Grid.Column="1" Background="{{ThemeResource ControlStrongFillColorDisabledBrush}}" CornerRadius="4" Height="8" VerticalAlignment="Center">
            <Border Width="{width:.2}" HorizontalAlignment="Left" CornerRadius="4" Background="{color}"/>
          </Border>
          <TextBlock Text="{}" Grid.Column="2" HorizontalAlignment="Right" FontSize="13"/>
          <TextBlock Text="{pct_text}" Grid.Column="3" HorizontalAlignment="Right" Opacity=".8" FontSize="13"/>
        </Grid>"#,
            count(n)
        );
        let item: UIElement = XamlReader::Load(&HSTRING::from(row))?.cast()?;
        rows.Append(&item)?
    }
    Ok(())
}
impl Page {
    fn show_stats(&mut self) -> Result<()> {
        let Some(data) = self.live.as_mut() else {
            return Ok(());
        };
        if let Some(w) = data.watch.as_ref() {
            data.stats = w.read()
        }
        let stats = data.stats.clone();
        if stats.error.is_some() {
            data.watch = None;
            data.timer.Stop()?
        }
        let running = data.watch.is_some();
        let elapsed = data.started.elapsed().as_secs();
        let expected = data.rule.dscp;
        let draft = data.draft;
        let paused = data.rule.paused;
        let total = stats.total();
        let good = stats.bins[expected as usize];
        let redraw = data.previous != Some(stats.bins);
        data.previous = Some(stats.bins);
        if redraw {
            bars(self, &stats, expected)?
        }
        let failed = stats.error.is_some();
        let verdict = if !running && !failed {
            tr!("Monitoring stopped", "Проверка остановлена")
        } else {
            stats.verdict(expected)
        };
        let recent = running
            && stats.pids != 0
            && total > 0
            && stats.last.is_some_and(|t| t.elapsed().as_secs() < 3);
        self.visible("liveGood", recent && good == total)?;
        self.visible("liveBad", failed || (recent && good != total))?;
        self.visible("liveWait", !failed && !recent)?;
        self.text("liveVerdict", verdict)?;
        self.text(
            "liveRate",
            &tr_fmt!(
                "{} pkt/s",
                "{} пак/с",
                count(if running { stats.rate } else { 0 })
            ),
        )?;
        self.text("liveTotal", &count(total))?;
        self.text("liveMatch", &count(good))?;
        self.text("liveMiss", &count(total - good))?;
        self.text(
            "liveBreakdown",
            &tr_fmt!(
                "TCP {}   ·   UDP {}   ·   Processes {}   ·   Sockets {}",
                "TCP {}   ·   UDP {}   ·   Процессов {}   ·   Сокетов {}",
                count(stats.tcp),
                count(stats.udp),
                stats.pids,
                stats.sockets
            ),
        )?;
        self.text(
            "liveTime",
            &tr_fmt!(
                "{:02}:{:02}   ·   No packets saved",
                "{:02}:{:02}   ·   Без записи пакетов",
                elapsed / 60,
                elapsed % 60
            ),
        )?;
        self.text(
            "liveToggleText",
            if running {
                tr!("Stop", "Остановить")
            } else {
                tr!("Start", "Запустить")
            },
        )?;
        let mut note = if failed {
            tr!(
                "Check your network adapter and capture driver.",
                "Проверьте сетевой адаптер и драйвер захвата."
            )
            .to_owned()
        } else if !running {
            tr!(
                "Showing the last session. Starting again resets the counters.",
                "Показаны результаты остановленной проверки. Новый запуск начнёт подсчёт заново."
            )
            .into()
        } else if !stats.ready {
            tr!(
                "Matching open connections to Windows processes.",
                "Сверяю открытые соединения с процессами Windows."
            )
            .into()
        } else if stats.pids == 0 {
            tr!(
                "Start the app. Monitoring begins when a matching connection opens.",
                "Запустите приложение. Проверка начнётся, когда появится подходящее соединение."
            )
            .into()
        } else if stats.sockets == 0 && stats.ambiguous > 0 {
            tr!(
                "Several processes share this port. These packets are excluded.",
                "У порта несколько владельцев. Такие пакеты исключены из подсчёта."
            )
            .into()
        } else if total == 0 {
            tr!("Generate traffic in the app. Check the adapter, protocol and destination port. No packets does not mean DSCP 0.", "Создайте трафик в приложении. Проверьте адаптер, протокол и порт назначения. Отсутствие пакетов не означает DSCP 0.").into()
        } else {
            let ago = stats.last.map(|t| t.elapsed().as_secs()).unwrap_or(0);
            tr_fmt!(
                "Last packet {} s ago. Totals cover traffic leaving this PC during the session. The router path is unknown.",
                "Последний пакет {} с назад. Итоги за весь сеанс на выходе с этого ПК. Проверка не подтверждает маршрут на роутере.",
                ago
            )
        };
        if paused {
            note.push_str(tr!(" Rule paused.", " Правило на паузе."))
        } else if draft {
            note.push_str(tr!(" Checking a draft.", " Проверяется черновик."))
        }
        if stats.ambiguous > 0 {
            note.push_str(&tr_fmt!(
                " Shared UDP bindings skipped — {}.",
                " Общих UDP-привязок пропущено — {}.",
                stats.ambiguous
            ))
        }
        if stats.drops > 0 {
            note.push_str(&tr_fmt!(
                " Npcap drops — {}.",
                " Потери Npcap — {}.",
                stats.drops
            ))
        }
        self.text("liveNote", &note)?;
        self.visible("liveError", failed)?;
        self.text("liveError", stats.error.as_deref().unwrap_or(""))
    }
    fn start_live(&mut self) -> Result<()> {
        let i = self.index("liveNic")?;
        let Some(l) = self.live.as_mut() else {
            return Ok(());
        };
        let Some(nic) = l.adapters.get(i as usize).cloned() else {
            return Ok(());
        };
        l.adapter = i;
        l.watch = None;
        l.stats = Stats::new();
        l.previous = None;
        l.started = Instant::now();
        match Watch::start(nic, l.rule.clone()) {
            Ok(w) => {
                l.watch = Some(w);
                l.timer.Start()?;
            }
            Err(e) => l.stats.error = Some(e),
        }
        self.show_stats()
    }
    fn open_live(&mut self) -> Result<()> {
        let mut r = self.draft()?;
        let draft = self.selected.as_ref() != Some(&r);
        // A monitor can check an app before its policy has even been created.
        r.name = tr!("Check", "Проверка").into();
        if let Err(e) = r.validate() {
            return self.text("error", &e);
        }
        let adapters = match monitor::adapters() {
            Ok(a) => a,
            Err(e) => return self.text("error", &e),
        };
        self.text("error", "")?;
        let names = self.ctl::<ComboBox>("liveNic")?.Items()?;
        names.Clear()?;
        for a in &adapters {
            let text = label(&a.name)?;
            names.Append(&text.cast::<windows::core::IInspectable>()?)?;
        }
        self.choose("liveNic", 0)?;
        let app = r.app.rsplit('\\').next().unwrap_or(&r.app);
        self.text(
            "liveTarget",
            &format!("{}   ·   {}   ·   {}", app, r.protocol(), r.port_label()),
        )?;
        self.text(
            "liveExpected",
            &tr_fmt!("Expected DSCP {}", "Ожидается DSCP {}", r.dscp),
        )?;
        let timer = DispatcherQueue::GetForCurrentThread()?.CreateTimer()?;
        timer.SetInterval(TimeSpan {
            Duration: 5_000_000,
        })?;
        timer.SetIsRepeating(true)?;
        timer.Tick(&TypedEventHandler::<
            DispatcherQueueTimer,
            windows::core::IInspectable,
        >::new(|_, _| event(|p| p.show_stats())))?;
        self.live = Some(Live {
            rule: r,
            adapters,
            adapter: 0,
            timer,
            watch: None,
            stats: Stats::new(),
            started: Instant::now(),
            previous: None,
            draft,
        });
        self.set_background(false)?;
        self.visible("livePanel", true)?;
        self.start_live()
    }
    pub(super) fn live_action(&mut self, id: &str) -> Result<()> {
        match id {
            "liveOpen" if self.live.is_none() && self.qos.is_none() => self.open_live(),
            "liveClose" => {
                self.live = None;
                self.visible("livePanel", false)?;
                self.set_background(true)
            }
            "liveToggle" if self.live.as_ref().is_some_and(|l| l.watch.is_some()) => {
                if let Some(l) = self.live.as_mut() {
                    l.timer.Stop()?;
                    if let Some(w) = l.watch.take() {
                        l.stats = w.read()
                    }
                }
                self.show_stats()
            }
            "liveReset" if self.live.as_ref().is_some_and(|l| l.watch.is_none()) => {
                if let Some(l) = self.live.as_mut() {
                    l.stats = Stats::new();
                    l.previous = None;
                    l.started = Instant::now();
                }
                self.show_stats()
            }
            "liveReset" | "liveToggle" => self.start_live(),
            "liveNic" => {
                let i = self.index("liveNic")?;
                if i >= 0 && self.live.as_ref().is_some_and(|l| l.adapter != i) {
                    if let Some(l) = self.live.as_mut() {
                        l.adapter = i;
                    }
                    self.live_action("liveReset")?
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
