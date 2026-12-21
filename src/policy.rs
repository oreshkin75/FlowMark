//! Read applied machine policies without elevation. Mutations run against the
//! local GPO via IGroupPolicyObject, never by patching Registry.pol or HKLM directly.
use crate::model::*;
use windows::Win32::{
    Foundation::*,
    System::{Com::*, GroupPolicy::*, Registry::*, Threading::*},
    UI::{Shell::*, WindowsAndMessaging::*},
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};
const PATH: &str = r"Software\Policies\Microsoft\Windows\QoS";
const PAUSED: &str = r"Software\Policies\FlowMark\Paused";
const FIELDS: [&str; 11] = [
    "Version",
    "Application Name",
    "Protocol",
    "Local Port",
    "Local IP",
    "Local IP Prefix Length",
    "Remote Port",
    "Remote IP",
    "Remote IP Prefix Length",
    "DSCP Value",
    "Throttle Rate",
];
#[derive(Default)]
pub struct Policies {
    pub rules: Vec<Rule>,
    pub locked: Vec<String>,
}
pub(crate) struct Key(pub(crate) HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}
pub(crate) fn open(base: HKEY, path: &str, access: REG_SAM_FLAGS) -> Check<Option<Key>> {
    let mut key = HKEY::default();
    let e = unsafe { RegOpenKeyExW(base, &HSTRING::from(path), None, access, &mut key) };
    if e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    e.ok().map_err(|e| e.to_string())?;
    Ok(Some(Key(key)))
}
pub(crate) fn create(base: HKEY, path: &str) -> Check<Key> {
    let mut key = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            base,
            &HSTRING::from(path),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            None,
            &mut key,
            None,
        )
        .ok()
    }
    .map_err(|e| e.to_string())?;
    Ok(Key(key))
}
fn read(key: HKEY, name: &str) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut n = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(
            key,
            PCWSTR::null(),
            &HSTRING::from(name),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut n),
        )
        .ok()
        .ok()?;
    }
    let s = String::from_utf16(&buf[..n as usize / 2]).ok()?;
    Some(s.trim_end_matches('\0').into())
}
fn values(rule: &Rule) -> [String; 11] {
    [
        "1.0",
        &rule.app,
        &rule.proto,
        "*",
        "*",
        "*",
        &rule.port,
        "*",
        "*",
        &rule.dscp.to_string(),
        "-1",
    ]
    .map(str::to_string)
}
fn read_rule(base: HKEY, name: &str) -> Option<Rule> {
    let k = open(base, name, KEY_READ).ok()??;
    let (mut keys, mut count) = (0, 0);
    unsafe {
        RegQueryInfoKeyW(
            k.0,
            None,
            None,
            None,
            Some(&mut keys),
            None,
            None,
            Some(&mut count),
            None,
            None,
            None,
            None,
        )
        .ok()
        .ok()?;
    }
    if count != 11 || keys != 0 {
        return None;
    }
    let data = FIELDS
        .iter()
        .map(|f| read(k.0, f))
        .collect::<Option<Vec<_>>>()?;
    let r = Rule {
        paused: false,
        name: name.into(),
        app: data[1].clone(),
        proto: data[2].clone(),
        port: data[6].clone(),
        dscp: data[9].parse().ok()?,
    };
    if data != values(&r) || r.validate().is_err() {
        return None;
    }
    Some(r)
}
fn scan_one(root: HKEY, path: &str) -> Check<Policies> {
    let mut res = Policies::default();
    let Some(parent) = open(root, path, KEY_READ)? else {
        return Ok(res);
    };
    for index in 0.. {
        let mut buf = [0u16; 256];
        let mut n = 256;
        let e = unsafe {
            RegEnumKeyExW(
                parent.0,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut n,
                None,
                None,
                None,
                None,
            )
        };
        if e == ERROR_NO_MORE_ITEMS {
            break;
        }
        e.ok().map_err(|e| e.to_string())?;
        let name = String::from_utf16_lossy(&buf[..n as usize]);
        if let Some(r) = read_rule(parent.0, &name) {
            res.rules.push(r)
        } else {
            res.locked.push(name)
        }
    }
    res.rules.sort_by_key(|r| r.name.to_lowercase());
    Ok(res)
}
fn storage(path: &str, paused: bool) -> String {
    if !paused {
        return path.to_owned();
    }
    if path == PATH {
        PAUSED.to_owned()
    } else {
        format!("{path}_paused")
    }
}
fn scan(root: HKEY, path: &str) -> Check<Policies> {
    let mut data = scan_one(root, path)?;
    let other = scan_one(root, &storage(path, true))?;
    for mut r in other.rules {
        r.paused = true;
        data.rules.push(r)
    }
    data.locked.extend(other.locked);
    Ok(data)
}
pub fn load() -> Check<Policies> {
    scan(HKEY_LOCAL_MACHINE, PATH)
}
fn stage(root: HKEY, path: &str, c: &Change) -> Check<()> {
    let snapshot = scan(root, path)?;
    c.validate(&snapshot.rules, &snapshot.locked)?;
    if let Some(new) = &c.after {
        let parent = create(root, &storage(path, new.paused))?;
        if open(parent.0, &new.name, KEY_READ)?.is_some()
            && c.before.as_ref().map(|r| r.name.to_lowercase()) != Some(new.name.to_lowercase())
        {
            return Err(tr!("This name is already in use.", "Название уже используется.").into());
        }
    }
    if let Some(old) = &c.before {
        let parent = create(root, &storage(path, old.paused))?;
        if read_rule(parent.0, &old.name)
            .map(|mut r| {
                r.paused = old.paused;
                r
            })
            .as_ref()
            != Some(old)
        {
            return Err(tr!("The original rule changed.", "Исходное правило изменилось.").into());
        }
        unsafe { RegDeleteKeyW(parent.0, &HSTRING::from(&old.name)).ok() }
            .map_err(|e| e.to_string())?;
    }
    if let Some(new) = &c.after {
        let parent = create(root, &storage(path, new.paused))?;
        if open(parent.0, &new.name, KEY_READ)?.is_some() {
            return Err(tr!(
                "Another policy uses this name.",
                "Имя занято другой политикой."
            )
            .into());
        }
        let k = create(parent.0, &new.name)?;
        for (field, val) in FIELDS.iter().zip(values(new)) {
            let bytes: Vec<u8> = val
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            unsafe { RegSetValueExW(k.0, &HSTRING::from(*field), None, REG_SZ, Some(&bytes)).ok() }
                .map_err(|e| e.to_string())?;
        }
        if read_rule(parent.0, &new.name)
            .map(|mut r| {
                r.paused = new.paused;
                r
            })
            .as_ref()
            != Some(new)
        {
            return Err(tr!(
                "Could not verify the saved policy.",
                "Проверка записи не прошла."
            )
            .into());
        }
    }
    Ok(())
}
pub fn commit(change: Change) -> Check<()> {
    let live = load()?;
    change.validate(&live.rules, &live.locked)?;
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
        let gpo: IGroupPolicyObject =
            CoCreateInstance(&CLSID_GroupPolicyObject, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
        gpo.OpenLocalMachineGPO(GPO_OPEN_LOAD_REGISTRY)
            .map_err(|e| e.to_string())?;
        let mut handle = HKEY::default();
        gpo.GetRegistryKey(GPO_SECTION_MACHINE, &mut handle)
            .map_err(|e| e.to_string())?;
        let root = Key(handle);
        stage(root.0, PATH, &change)?;
        drop(root);
        let mut ext = REGISTRY_EXTENSION_GUID;
        let mut snap = CLSID_GPESnapIn;
        gpo.Save(true, true, &mut ext, &mut snap)
            .map_err(|e| e.to_string())?;
        drop(gpo);
        CoUninitialize();
    }
    Ok(())
}
pub fn elevate(hwnd: HWND, c: &Change) -> Check<()> {
    run_helper(hwnd, &format!("--commit {}", c.encode()))
}
pub(crate) fn run_helper(hwnd: HWND, parameters: &str) -> Check<()> {
    let exe = HSTRING::from(
        std::env::current_exe()
            .map_err(|e| e.to_string())?
            .as_os_str(),
    );
    let args = HSTRING::from(parameters);
    let mut op = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as _,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut op).map_err(|e| {
            if e.code().0 as u32 == 0x800704c7 {
                tr!(
                    "Administrator access was canceled. No changes were made.",
                    "Запрос прав отменён. Изменения не внесены."
                )
                .into()
            } else {
                e.to_string()
            }
        })?;
        let result = WaitForSingleObject(op.hProcess, 20000);
        let mut code = 1;
        let _ = GetExitCodeProcess(op.hProcess, &mut code);
        let _ = CloseHandle(op.hProcess);
        if result != WAIT_OBJECT_0 {
            return Err(tr!(
                "Windows is still processing the request. Refresh before trying again.",
                "Windows ещё обрабатывает запрос. Обновите состояние перед повтором."
            )
            .into());
        }
        if code != 0 {
            return Err(tr!(
                "Could not confirm the change. Check the current state.",
                "Изменение не подтверждено. Проверьте состояние."
            )
            .into());
        }
    }
    Ok(())
}
#[cfg(test)]
fn inspect_local() -> Check<Policies> {
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
        let gpo: IGroupPolicyObject =
            CoCreateInstance(&CLSID_GroupPolicyObject, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
        gpo.OpenLocalMachineGPO(GPO_OPEN_FLAGS(
            GPO_OPEN_LOAD_REGISTRY.0 | GPO_OPEN_READ_ONLY.0,
        ))
        .map_err(|e| e.to_string())?;
        let mut handle = HKEY::default();
        gpo.GetRegistryKey(GPO_SECTION_MACHINE, &mut handle)
            .map_err(|e| e.to_string())?;
        let root = Key(handle);
        let data = scan(root.0, PATH);
        drop(root);
        drop(gpo);
        CoUninitialize();
        data
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Requires read access to the local GPO. No writes."]
    fn local_gpo_read() {
        let p = inspect_local().unwrap();
        let current = load().unwrap();
        println!(
            "Local GPO {} / applied {}, protected {}",
            p.rules.len(),
            current.rules.len(),
            p.locked.len()
        );
        assert_eq!(p.rules, current.rules);
    }
    #[test]
    fn isolated_round_trip() {
        let root = HKEY_CURRENT_USER;
        let path = format!(
            r"Software\FlowMarkTest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        assert!(open(root, &path, KEY_READ).unwrap().is_none());
        let a = Rule {
            name: "Пример".into(),
            app: "demo.exe".into(),
            port: "443".into(),
            ..Rule::new()
        };
        let b = Rule {
            name: "Изменено".into(),
            dscp: 63,
            proto: "UDP".into(),
            ..a.clone()
        };
        stage(
            root,
            &path,
            &Change {
                before: None,
                after: Some(a.clone()),
            },
        )
        .unwrap();
        assert_eq!(scan(root, &path).unwrap().rules, vec![a.clone()]);
        stage(
            root,
            &path,
            &Change {
                before: Some(a.clone()),
                after: Some(b.clone()),
            },
        )
        .unwrap();
        assert!(
            stage(
                root,
                &path,
                &Change {
                    before: Some(a),
                    after: None
                }
            )
            .is_err()
        );
        assert_eq!(scan(root, &path).unwrap().rules, vec![b.clone()]);
        let mut paused = b.clone();
        paused.paused = true;
        stage(
            root,
            &path,
            &Change {
                before: Some(b.clone()),
                after: Some(paused.clone()),
            },
        )
        .unwrap();
        assert_eq!(scan(root, &path).unwrap().rules, vec![paused.clone()]);
        assert!(scan_one(root, &path).unwrap().rules.is_empty());
        stage(
            root,
            &path,
            &Change {
                before: Some(paused),
                after: Some(b.clone()),
            },
        )
        .unwrap();
        assert_eq!(scan_one(root, &path).unwrap().rules, vec![b.clone()]);
        stage(
            root,
            &path,
            &Change {
                before: Some(b),
                after: None,
            },
        )
        .unwrap();
        unsafe {
            RegDeleteKeyW(root, &HSTRING::from(storage(&path, true)))
                .ok()
                .unwrap()
        }
        assert!(scan(root, &path).unwrap().rules.is_empty());
        unsafe { RegDeleteKeyW(root, &HSTRING::from(path)).ok().unwrap() }
    }
}
