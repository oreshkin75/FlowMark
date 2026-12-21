//! The elevated process can only change this one machine setting. Restart is
//! requested separately, by the interactive UI, never by the elevated helper.
use crate::{
    model::Check,
    policy::{self, Key, create, open},
};
use std::{os::windows::process::CommandExt, process::Command};
use windows::{
    Win32::{Foundation::*, System::Registry::*},
    core::{HSTRING, PCWSTR},
};

const QOS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\QoS";
const NAME: &str = "Do not use NLA";
const BACKUP: &str = r"SOFTWARE\FlowMark\DSCP";
const NEXT_LOGON: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const TASK: &str = "FlowMark.VerifyDSCP";
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Value {
    Missing,
    Zero,
    One,
}
impl Value {
    fn parse(s: &str) -> Check<Self> {
        match s {
            "absent" => Ok(Self::Missing),
            "0" => Ok(Self::Zero),
            "1" => Ok(Self::One),
            _ => Err(tr!(
                "Unknown QoS value. Changes are blocked.",
                "Неизвестное значение QoS. Запись заблокирована."
            )
            .into()),
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::One => "1",
            Self::Zero => "0",
            Self::Missing => "absent",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::One => "REG_SZ = 1",
            Self::Zero => "REG_SZ = 0",
            Self::Missing => tr!("value absent", "параметр отсутствует"),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub value: Value,
    pub original: Option<Value>,
    pub pending: bool,
}
impl State {
    pub fn enabled(self) -> bool {
        self.value == Value::One
    }
    pub fn next(self) -> Value {
        if !self.enabled() {
            Value::One
        } else if self.original == Some(Value::Zero) {
            Value::Zero
        } else {
            Value::Missing
        }
    }
    pub fn button(self) -> &'static str {
        if !self.enabled() {
            tr!("Enable DSCP marking", "Включить маркировку DSCP")
        } else if self.original.is_some_and(|v| v != Value::One) {
            tr!("Restore original value", "Вернуть исходное значение")
        } else {
            tr!("Restore default", "Вернуть по умолчанию")
        }
    }
    pub fn summary(self) -> &'static str {
        if self.pending {
            tr!("DSCP · Restart required", "DSCP · Нужна перезагрузка")
        } else if self.enabled() {
            tr!("Do not use NLA is on", "Do not use NLA включён")
        } else {
            tr!("Set up DSCP marking", "Настроить маркировку DSCP")
        }
    }
}
// A missing value is distinct from an unreadable or non-string value.
fn string(key: HKEY, name: &str) -> Check<Option<String>> {
    let mut buf = [0u16; 512];
    let mut bytes = (buf.len() * 2) as u32;
    let mut ty = REG_VALUE_TYPE::default();
    let result = unsafe {
        RegQueryValueExW(
            key,
            &HSTRING::from(name),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    result.ok().map_err(|e| e.to_string())?;
    if ty != REG_SZ || bytes % 2 != 0 {
        return Err(tr!(
            "Expected a REG_SZ string. The value was left unchanged.",
            "Ожидалась строка REG_SZ. Значение сохранено без изменений."
        )
        .into());
    }
    let data = &buf[..bytes as usize / 2];
    let raw = data.strip_suffix(&[0]).unwrap_or(data);
    if raw.contains(&0) {
        return Err(tr!(
            "The value contains unexpected characters.",
            "В параметре есть неожиданные символы."
        )
        .into());
    }
    Ok(Some(String::from_utf16(raw).map_err(|e| e.to_string())?))
}
pub(crate) fn write(key: HKEY, name: &str, value: Option<&str>) -> Check<()> {
    let field = HSTRING::from(name);
    let status = if let Some(v) = value {
        let bytes: Vec<_> = v
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        unsafe { RegSetValueExW(key, &field, None, REG_SZ, Some(&bytes)) }
    } else {
        unsafe { RegDeleteValueW(key, &field) }
    };
    status.ok().map_err(|e| e.to_string())?;
    if string(key, name)?.as_deref() != value {
        return Err(tr!(
            "Windows could not confirm the change.",
            "Windows не подтвердила запись."
        )
        .into());
    }
    Ok(())
}
pub(crate) fn get(root: HKEY, path: &str, name: &str) -> Check<Option<String>> {
    match open(root, path, KEY_READ)? {
        Some(k) => string(k.0, name),
        None => Ok(None),
    }
}
fn state(root: HKEY, qos: &str, backup: &str) -> Check<State> {
    let value = match get(root, qos, NAME)?.as_deref() {
        None => Value::Missing,
        Some("0") => Value::Zero,
        Some("1") => Value::One,
        _ => {
            return Err(tr!(
                "Unexpected Do not use NLA value. Changes are blocked.",
                "Нестандартное значение Do not use NLA. Изменения заблокированы."
            )
            .into());
        }
    };
    let original = get(root, backup, "Original")?
        .as_deref()
        .map(Value::parse)
        .transpose()?;
    let boot = get(root, &format!(r"{backup}\Session"), "Before")?
        .as_deref()
        .map(Value::parse)
        .transpose()?;
    Ok(State {
        value,
        original,
        pending: boot.is_some_and(|previous| previous != value),
    })
}
pub fn inspect() -> Check<State> {
    state(HKEY_LOCAL_MACHINE, QOS, BACKUP)
}
fn session(parent: HKEY) -> Check<Key> {
    let mut k = HKEY::default();
    // Volatile keys survive app exits, but not a full Windows restart.
    unsafe {
        RegCreateKeyExW(
            parent,
            &HSTRING::from("Session"),
            None,
            PCWSTR::null(),
            REG_OPTION_VOLATILE,
            KEY_READ | KEY_WRITE,
            None,
            &mut k,
            None,
        )
        .ok()
    }
    .map_err(|e| e.to_string())?;
    Ok(Key(k))
}
fn apply(root: HKEY, qos: &str, backup: &str, expected: Value, target: Value) -> Check<State> {
    let old = state(root, qos, backup)?;
    if old.value != expected || old.next() != target {
        return Err(tr!(
            "The setting changed. Reopen settings.",
            "Параметр уже изменился. Откройте настройки заново."
        )
        .into());
    }
    let key = create(root, qos)?;
    let store = create(root, backup)?;
    if old.original.is_none() {
        write(store.0, "Original", Some(old.value.code()))?
    }
    let temporary = session(store.0)?;
    if string(temporary.0, "Before")?.is_none() {
        write(temporary.0, "Before", Some(old.value.code()))?
    }
    if state(root, qos, backup)?.value != expected {
        return Err(tr!(
            "The setting changed during verification.",
            "Параметр изменился во время проверки."
        )
        .into());
    }
    write(
        key.0,
        NAME,
        (target != Value::Missing).then_some(target.code()),
    )?;
    let changed = state(root, qos, backup)?;
    if changed.value != target {
        return Err(tr!(
            "Could not verify the new value.",
            "Проверка значения после изменения не прошла."
        )
        .into());
    }
    Ok(changed)
}
pub fn commit(before: &str, after: &str) -> Check<()> {
    apply(
        HKEY_LOCAL_MACHINE,
        QOS,
        BACKUP,
        Value::parse(before)?,
        Value::parse(after)?,
    )?;
    Ok(())
}
pub fn change(hwnd: HWND, s: State) -> Check<State> {
    policy::run_helper(
        hwnd,
        &format!("--qos-nla {} {}", s.value.code(), s.next().code()),
    )?;
    let fresh = inspect()?;
    if fresh.value != s.next() {
        return Err(tr!(
            "Check the Do not use NLA value again.",
            "Проверьте значение Do not use NLA ещё раз."
        )
        .into());
    }
    Ok(fresh)
}
fn logon_command(expected: Value) -> Check<String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?;
    let cmd = format!(
        "\"{}\" --verify-qos {}",
        path.to_str().ok_or(tr!(
            "The path to FlowMark is unsupported.",
            "Путь к FlowMark не поддерживается."
        ))?,
        expected.code()
    );
    if cmd.encode_utf16().count() >= 260 {
        return Err(tr!(
            "The path is too long for one-time startup. Open FlowMark manually.",
            "Путь слишком длинный для однократного запуска. Откройте FlowMark вручную."
        )
        .into());
    }
    Ok(cmd)
}
fn arm_once(expected: Value) -> Check<String> {
    let cmd = logon_command(expected)?;
    let k = create(HKEY_CURRENT_USER, NEXT_LOGON)?;
    if let Some(existing) = string(k.0, TASK)? {
        if existing != cmd {
            return Err(
                tr!("A check is already scheduled for the next sign-in. Clear the checkbox and try again.", "Уже назначена проверка при следующем входе. Снимите флажок и повторите.").into(),
            );
        }
    } else {
        write(k.0, TASK, Some(&cmd))?
    }
    Ok(cmd)
}
pub fn verify_message(expected: &str) -> String {
    match (Value::parse(expected), inspect()) {
        (_, Err(e)) => e,
        (_, Ok(s)) if s.pending => tr!(
            "Setting saved. Windows still needs a restart.",
            "Изменение сохранено. Windows ещё ожидает перезагрузки."
        )
        .into(),
        (Ok(v), Ok(s)) if v == s.value => tr_fmt!(
            "Checked Do not use NLA after sign-in. Current value — {}.",
            "Значение Do not use NLA проверено после входа в Windows. Сейчас {}.",
            v.label()
        ),
        _ => tr!(
            "The value differs from the expected setting. Open DSCP settings.",
            "Параметр отличается от ожидаемого. Откройте настройки DSCP."
        )
        .into(),
    }
}
pub fn later(s: State, recheck: bool) -> Check<()> {
    if recheck && s.pending {
        arm_once(s.value)?;
    }
    Ok(())
}
const RESTART_ARGS: [&str; 3] = ["/r", "/t", "0"];
pub fn restart(s: State, recheck: bool) -> Check<()> {
    if !s.pending || inspect()? != s {
        return Err(tr!(
            "The setting changed. Restart canceled.",
            "Состояние изменилось. Перезагрузка отменена."
        )
        .into());
    }
    let cmd = if recheck {
        Some(arm_once(s.value)?)
    } else {
        None
    };
    // /t 0 avoids the implied force-close of a positive shutdown timeout.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, n: u32) -> u32;
    }
    let mut path = [0u16; 512];
    let n = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if n == 0 || n >= path.len() {
        return Err(tr!(
            "Could not locate the Windows system directory.",
            "Не удалось определить системный каталог Windows."
        )
        .into());
    }
    let dir = String::from_utf16(&path[..n]).map_err(|e| e.to_string())?;
    let result = Command::new(std::path::Path::new(&dir).join("shutdown.exe"))
        .args(RESTART_ARGS)
        .creation_flags(0x08000000)
        .status();
    if result.as_ref().is_ok_and(|s| s.success()) {
        return Ok(());
    }
    if let Some(cmd) = cmd {
        if let Ok(Some(k)) = open(HKEY_CURRENT_USER, NEXT_LOGON, KEY_READ | KEY_SET_VALUE) {
            if string(k.0, TASK).ok().flatten() == Some(cmd) {
                let _ = write(k.0, TASK, None);
            }
        }
    }
    Err(tr_fmt!(
        "Could not restart the PC. {}",
        "Не удалось перезагрузить ПК. {}",
        match result {
            Ok(s) => s.to_string(),
            Err(e) => e.to_string(),
        }
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn isolated(start: Value) {
        let name = format!(
            r"Software\FlowMark-NlaTest-{}-{}",
            std::process::id(),
            start.code()
        );
        assert!(open(HKEY_CURRENT_USER, &name, KEY_READ).unwrap().is_none());
        let root = create(HKEY_CURRENT_USER, &name).unwrap();
        let q = "TestQoS";
        let b = "TestState";
        let key = create(root.0, q).unwrap();
        write(key.0, "Other", Some("keep")).unwrap();
        if start != Value::Missing {
            write(key.0, NAME, Some(start.code())).unwrap()
        }
        let old = state(root.0, q, b).unwrap();
        assert_eq!(old.value, start);
        assert!(!old.pending);
        let after = apply(root.0, q, b, start, old.next()).unwrap();
        assert_eq!(after.original, Some(start));
        assert!(after.pending);
        assert!(apply(root.0, q, b, start, old.next()).is_err());
        let undone = apply(root.0, q, b, after.value, after.next()).unwrap();
        assert_eq!(undone.value, start);
        assert!(!undone.pending);
        apply(root.0, q, b, start, old.next()).unwrap();
        // Simulate a reboot by dropping only the volatile part of this test fixture.
        unsafe {
            RegDeleteKeyW(root.0, &HSTRING::from(r"TestState\Session"))
                .ok()
                .unwrap()
        };
        let booted = state(root.0, q, b).unwrap();
        assert_eq!(booted.value, old.next());
        assert!(!booted.pending);
        let restored = apply(root.0, q, b, booted.value, booted.next()).unwrap();
        assert_eq!(restored.value, start);
        assert!(restored.pending);
        assert_eq!(string(key.0, "Other").unwrap().as_deref(), Some("keep"));
        write(key.0, NAME, Some("unknown")).unwrap();
        assert!(apply(root.0, q, b, start, old.next()).is_err());
        assert_eq!(string(key.0, NAME).unwrap().as_deref(), Some("unknown"));
        drop(key);
        drop(root);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(name))
                .ok()
                .unwrap()
        }
    }
    #[test]
    fn missing() {
        isolated(Value::Missing)
    }
    #[test]
    fn zero() {
        isolated(Value::Zero)
    }
    #[test]
    fn one() {
        isolated(Value::One)
    }
    #[test]
    fn verification_never_restarts() {
        assert_eq!(RESTART_ARGS, ["/r", "/t", "0"]);
        assert!(
            logon_command(Value::One)
                .unwrap()
                .ends_with("\" --verify-qos 1")
        );
        assert!(Value::parse("bad").is_err());
    }
}
