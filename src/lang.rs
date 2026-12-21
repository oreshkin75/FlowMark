//! Only built-in strings are translated. Rule names and JSON stay verbatim.
use crate::{dscp, model::Check, policy};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::System::Registry::HKEY_CURRENT_USER;

static RUSSIAN: AtomicBool = AtomicBool::new(false);
const PREFS: &str = r"Software\FlowMark";

macro_rules! tr {
    ($en:literal, $ru:literal) => {
        if $crate::lang::russian() { $ru } else { $en }
    };
}
macro_rules! tr_fmt {
    ($en:literal, $ru:literal $(, $arg:expr)* $(,)?) => {
        if $crate::lang::russian() { format!($ru $(, $arg)*) } else { format!($en $(, $arg)*) }
    };
}

pub fn russian() -> bool {
    RUSSIAN.load(Ordering::Relaxed)
}
pub fn set(ru: bool) {
    RUSSIAN.store(ru, Ordering::Relaxed);
}
pub fn init() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    let pref = dscp::get(HKEY_CURRENT_USER, PREFS, "Language")
        .ok()
        .flatten();
    set(match pref.as_deref() {
        Some("ru") => true,
        Some("en") => false,
        _ => unsafe { GetUserDefaultUILanguage() & 0x3ff == 0x19 },
    });
}
pub fn save() -> Check<()> {
    let key = policy::create(HKEY_CURRENT_USER, PREFS)?;
    dscp::write(key.0, "Language", Some(if russian() { "ru" } else { "en" }))
}

// Expand only marked attributes in the embedded template, before any user input.
const LABELS: &[(&str, &str, &str)] = &[
    ("DSCPRules", "DSCP rules", "Правила DSCP"),
    ("Import", "Import", "Импорт"),
    (
        "OpenARuleFromJSON",
        "Open a rule from JSON in the editor",
        "Открыть правило из JSON в редакторе",
    ),
    ("Export", "Export", "Экспорт"),
    (
        "SaveAllRulesToJSON",
        "Save all rules to JSON",
        "Сохранить все правила в JSON",
    ),
    (
        "ReloadRulesFromWindows",
        "Reload rules from Windows",
        "Обновить список из Windows",
    ),
    ("Refresh", "Refresh", "Обновить"),
    ("NewRule", "New rule", "Новое правило"),
    ("MyRules", "My rules", "Мои правила"),
    (
        "SearchHint",
        "Search by name, .exe, port or DSCP",
        "Поиск по имени, .exe, порту или метке",
    ),
    ("SearchRules", "Search rules", "Поиск правил"),
    ("RuleSettings", "Rule settings", "Параметры"),
    (
        "PauseOrResumeThisRule",
        "Pause or resume this rule",
        "Приостановить или вернуть правило",
    ),
    ("Pause", "Pause", "Пауза"),
    (
        "DuplicateHint",
        "Copy settings to a new rule",
        "Скопировать параметры в новое правило",
    ),
    ("Duplicate", "Duplicate", "Копия"),
    ("Name", "Name", "Название"),
    (
        "ForExampleSteamDirectHTTPS",
        "For example, Steam Direct HTTPS",
        "Например, Steam Direct HTTPS",
    ),
    ("Application", "Application", "Приложение"),
    (
        "ChooseAnExeFile",
        "Choose an .exe file",
        "Выбрать файл .exe",
    ),
    ("ChooseFile", "Choose file", "Выбрать файл"),
    ("RunningApps", "Running apps", "Из процессов"),
    ("Protocol", "Protocol", "Протокол"),
    ("DestinationPort", "Destination port", "Порт назначения"),
    (
        "PortHint",
        "One port, a range like 27015:27050, or * for all ports",
        "Один порт, диапазон 27015:27050 или * для всех портов",
    ),
    (
        "PortExample",
        "443, 27015:27050 or *",
        "443, 27015:27050 или *",
    ),
    ("XKeenRoute", "XKeen route", "Маршрут XKeen"),
    (
        "DIRECTBypassXKeen",
        "DIRECT   ·   Bypass XKeen",
        "DIRECT   ·   В обход XKeen",
    ),
    (
        "PROXYViaXKeen",
        "PROXY   ·   Via XKeen",
        "PROXY   ·   Через XKeen",
    ),
    (
        "FORCEViaForceProxy",
        "FORCE   ·   Via force-proxy",
        "FORCE   ·   Через force-proxy",
    ),
    ("CustomDSCP", "Custom DSCP", "Своя метка"),
    (
        "CheckHint",
        "Compare outgoing packet marks with the DSCP value in the editor",
        "Сверить DSCP в исходящих пакетах с параметрами в редакторе",
    ),
    ("CheckDSCP", "Check DSCP", "Проверить DSCP"),
    ("DeleteRule", "Delete rule", "Удалить правило"),
    ("Delete", "Delete", "Удалить"),
    ("Revert", "Revert", "Отменить"),
    ("Save", "Save", "Сохранить"),
    (
        "WindowsDSCPMarkingSettings",
        "Windows DSCP marking settings",
        "Настройки маркировки DSCP в Windows",
    ),
    ("ChooseAProcess", "Choose a process", "Выберите процесс"),
    ("Close", "Close", "Закрыть"),
    ("Search", "Search", "Поиск"),
    ("DSCPMarking", "DSCP marking", "Маркировка DSCP"),
    (
        "CloseWithoutRestarting",
        "Close without restarting",
        "Закрыть без перезагрузки",
    ),
    (
        "ReopenAtSignIn",
        "Open FlowMark once at next sign-in",
        "Открыть FlowMark один раз при следующем входе",
    ),
    ("DSCPMonitor", "DSCP monitor", "Проверка DSCP"),
    ("StopAndClose", "Stop and close", "Остановить и закрыть"),
    ("CloseMonitor", "Close monitor", "Закрыть монитор"),
    ("NetworkAdapter", "Network adapter", "Сетевой адаптер"),
    ("SelectAnAdapter", "Select an adapter", "Выберите адаптер"),
    (
        "WaitingForPackets",
        "Waiting for packets",
        "Ожидание пакетов",
    ),
    ("Packets", "Packets", "Пакетов"),
    ("Matched", "Matched", "Совпало"),
    ("Mismatched", "Mismatched", "Не совпало"),
    (
        "OutgoingDSCPValues",
        "Outgoing DSCP values",
        "Метки в исходящих пакетах",
    ),
    (
        "HeadersOnlyNoRecording",
        "Headers only · no recording",
        "Только заголовки · без записи",
    ),
    ("Reset", "Reset", "Сбросить"),
    ("Stop", "Stop", "Остановить"),
    (
        "SwitchLanguage",
        "Switch to Russian",
        "Переключить на английский",
    ),
    ("OtherLanguage", "RU", "EN"),
];

pub fn markup(ru: bool) -> String {
    let mut xml = include_str!("main.xaml").to_owned();
    for (key, en, other) in LABELS {
        let value = if ru { other } else { en };
        xml = xml.replace(&format!("\"@{key}\""), &format!("\"{value}\""));
    }
    xml
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_templates_are_complete() {
        for ru in [false, true] {
            let xml = markup(ru);
            assert!(!xml.contains("\"@"));
            assert_eq!(xml.contains("Правила DSCP"), ru);
            assert_eq!(xml.contains("DSCP rules"), !ru);
            for (_, en, other) in LABELS {
                let text = if ru { other } else { en };
                assert!(
                    !text.is_empty() && xml.contains(&format!("\"{text}\"")),
                    "{text}"
                );
            }
        }
    }
}
