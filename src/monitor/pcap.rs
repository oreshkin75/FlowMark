//! Minimal runtime binding to the user's installed Npcap. No transmit API,
//! no promiscuous mode, no dumps. Handles live on the capture thread only.
use super::*;
use std::ffi::{CStr, CString, c_char, c_void};
use windows::{
    Win32::{
        Foundation::{FreeLibrary, HMODULE},
        System::LibraryLoader::*,
    },
    core::{HSTRING, PCSTR},
};
type Handle = *mut c_void;
#[repr(C)]
struct Program {
    len: u32,
    insns: *mut c_void,
}
#[repr(C)]
struct Header {
    sec: i32,
    usec: i32,
    caplen: u32,
    len: u32,
}
struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}
pub(super) struct Api {
    open: unsafe extern "C" fn(*const c_char, i32, i32, i32, *mut c_char) -> Handle,
    close: unsafe extern "C" fn(Handle),
    datalink: unsafe extern "C" fn(Handle) -> i32,
    compile: unsafe extern "C" fn(Handle, *mut Program, *const c_char, i32, u32) -> i32,
    setfilter: unsafe extern "C" fn(Handle, *mut Program) -> i32,
    free: unsafe extern "C" fn(*mut Program),
    nonblock: unsafe extern "C" fn(Handle, i32, *mut c_char) -> i32,
    err: unsafe extern "C" fn(Handle) -> *const c_char,
    next: unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> i32,
    stats: unsafe extern "C" fn(Handle, *mut u32) -> i32,
    _lib: Library,
}
impl Api {
    pub fn load() -> Check<Self> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(buf: *mut u16, n: u32) -> u32;
        }
        let mut buf = [0; 512];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(tr!(
                "Windows system directory not found.",
                "Не найден системный каталог Windows."
            )
            .into());
        }
        let path = format!(r"{}\Npcap\wpcap.dll", String::from_utf16_lossy(&buf[..n]));
        let lib = Library(
            unsafe {
                LoadLibraryExW(
                    &HSTRING::from(path),
                    None,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            }
            .map_err(|e| {
                tr_fmt!(
                    "Could not load Npcap x64. Check your installation or visit npcap.com. {e}",
                    "Не удалось загрузить Npcap x64. Проверьте установку Npcap с npcap.com. {e}"
                )
            })?,
        );
        macro_rules! sym {
            ($name:literal) => {{
                let addr = unsafe { GetProcAddress(lib.0, PCSTR(concat!($name, "\0").as_ptr())) }
                    .ok_or_else(|| {
                    tr_fmt!(
                        "Npcap does not support {}.",
                        "Npcap не поддерживает {}.",
                        $name
                    )
                })?;
                // The symbol and its ABI correspond to pcap.h on Windows x64.
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(addr) }
            }};
        }
        Ok(Self {
            open: sym!("pcap_open_live"),
            close: sym!("pcap_close"),
            datalink: sym!("pcap_datalink"),
            compile: sym!("pcap_compile"),
            setfilter: sym!("pcap_setfilter"),
            free: sym!("pcap_freecode"),
            nonblock: sym!("pcap_setnonblock"),
            err: sym!("pcap_geterr"),
            next: sym!("pcap_next_ex"),
            stats: sym!("pcap_stats"),
            _lib: lib,
        })
    }
}
pub(super) struct Tap<'a> {
    api: &'a Api,
    raw: Handle,
    filter: String,
}
impl Drop for Tap<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.close)(self.raw) }
    }
}
impl<'a> Tap<'a> {
    pub fn open(api: &'a Api, a: &Adapter, v6: bool, filter: &str) -> Check<Self> {
        let dev = CString::new(a.device.as_str()).map_err(|e| e.to_string())?;
        let mut err = [0i8; 256];
        // Ethernet + fixed IP header + two ports. Never ask for payload bytes.
        let size = if v6 { 58 } else { 38 };
        let raw = unsafe { (api.open)(dev.as_ptr(), size, 0, 40, err.as_mut_ptr()) };
        if raw.is_null() {
            err[255] = 0;
            let msg = unsafe { CStr::from_ptr(err.as_ptr()) }.to_string_lossy();
            return Err(tr_fmt!(
                "Could not open {}. Check Npcap permissions or select another adapter. {msg}",
                "Не удалось открыть {}. Проверьте доступ к Npcap или выберите другой адаптер. {msg}",
                a.name
            ));
        }
        let mut tap = Self {
            api,
            raw,
            filter: String::new(),
        };
        if unsafe { (api.datalink)(raw) } != 1 {
            return Err(tr!(
                "Choose an Ethernet or Wi-Fi adapter that supports Ethernet frames.",
                "Нужен адаптер Ethernet или Wi-Fi с Ethernet-кадрами."
            )
            .into());
        }
        tap.set(filter)?;
        if unsafe { (api.nonblock)(raw, 1, err.as_mut_ptr()) } != 0 {
            return Err(tap.error());
        }
        Ok(tap)
    }
    fn error(&self) -> String {
        let s = unsafe { (self.api.err)(self.raw) };
        if s.is_null() {
            return tr!("Npcap error.", "Ошибка Npcap.").into();
        }
        format!("Npcap · {}", unsafe { CStr::from_ptr(s) }.to_string_lossy())
    }
    pub fn set(&mut self, filter: &str) -> Check<()> {
        if self.filter == filter {
            return Ok(());
        }
        let input = CString::new(filter).map_err(|e| e.to_string())?;
        let mut program = Program {
            len: 0,
            insns: std::ptr::null_mut(),
        };
        if unsafe { (self.api.compile)(self.raw, &mut program, input.as_ptr(), 1, u32::MAX) } != 0 {
            return Err(self.error());
        }
        let rc = unsafe { (self.api.setfilter)(self.raw, &mut program) };
        unsafe { (self.api.free)(&mut program) }
        if rc != 0 {
            return Err(self.error());
        }
        self.filter = filter.into();
        Ok(())
    }
    pub fn dropped(&self) -> u64 {
        let mut stats = [0u32; 32];
        if unsafe { (self.api.stats)(self.raw, stats.as_mut_ptr()) } == 0 {
            stats[1] as u64
        } else {
            0
        }
    }
    pub fn drain(
        &mut self,
        sockets: &Sockets,
        range: (u16, u16),
        stats: &mut Stats,
    ) -> Check<usize> {
        let mut n = 0;
        for _ in 0..4096 {
            let mut header = std::ptr::null();
            let mut data = std::ptr::null();
            let rc = unsafe { (self.api.next)(self.raw, &mut header, &mut data) };
            if rc == 0 {
                break;
            }
            if rc != 1 || header.is_null() || data.is_null() {
                return Err(self.error());
            }
            let len = unsafe { (*header).caplen } as usize;
            if len > 58 {
                continue;
            }
            let frame = unsafe { std::slice::from_raw_parts(data, len) };
            if let Some((mark, proto)) = inspect(frame, sockets, range) {
                stats.add(mark, proto);
                n += 1
            }
        }
        Ok(n)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Needs installed Npcap x64. Uses synthetic packets, no network."]
    fn offline_bpf() {
        let api = Api::load().unwrap();
        unsafe {
            let dead: unsafe extern "C" fn(i32, i32) -> Handle = std::mem::transmute(
                GetProcAddress(api._lib.0, PCSTR(c"pcap_open_dead".as_ptr().cast())).unwrap(),
            );
            let evaluate: unsafe extern "C" fn(*const Program, *const Header, *const u8) -> i32 =
                std::mem::transmute(
                    GetProcAddress(api._lib.0, PCSTR(c"pcap_offline_filter".as_ptr().cast()))
                        .unwrap(),
                );
            let a = Adapter {
                name: "test".into(),
                device: String::new(),
                ips: vec![
                    "192.0.2.12".parse().unwrap(),
                    "2001:db8::4".parse().unwrap(),
                ],
            };
            for v6 in [false, true] {
                let src = a.ips[usize::from(v6)];
                let dst = if v6 { "2001:db8::7" } else { "192.0.2.14" }
                    .parse()
                    .unwrap();
                let mut socks = Sockets::default();
                socks.tcp.insert(Flow {
                    src,
                    sp: 15001,
                    dst,
                    dp: 443,
                });
                socks.udp.insert((src, 15555));
                let expr =
                    CString::new(filter(&a, &socks, (440, 450), v6).unwrap().unwrap()).unwrap();
                let length = if v6 { 58 } else { 38 };
                let handle = dead(1, length);
                assert!(!handle.is_null());
                let mut program = Program {
                    len: 0,
                    insns: std::ptr::null_mut(),
                };
                assert_eq!(
                    (api.compile)(handle, &mut program, expr.as_ptr(), 1, u32::MAX),
                    0,
                    "{expr:?}"
                );
                let hdr = Header {
                    sec: 0,
                    usec: 0,
                    caplen: 80,
                    len: 80,
                };
                for (proto, p) in [(6, 15001u16), (17, 15555u16)] {
                    let mut b = [0u8; 80];
                    let port = if let (IpAddr::V6(local), IpAddr::V6(peer)) = (src, dst) {
                        b[12..14].copy_from_slice(&[0x86, 0xdd]);
                        b[14] = 0x6f;
                        b[15] = 0xb0;
                        b[20] = proto;
                        b[22..38].copy_from_slice(&local.octets());
                        b[38..54].copy_from_slice(&peer.octets());
                        54
                    } else if let (IpAddr::V4(local), IpAddr::V4(peer)) = (src, dst) {
                        b[12] = 8;
                        b[14] = 0x45;
                        b[15] = 0xfb;
                        b[23] = proto;
                        b[26..30].copy_from_slice(&local.octets());
                        b[30..34].copy_from_slice(&peer.octets());
                        34
                    } else {
                        unreachable!()
                    };
                    b[port..port + 2].copy_from_slice(&p.to_be_bytes());
                    b[port + 2..port + 4].copy_from_slice(&443u16.to_be_bytes());
                    assert_eq!(evaluate(&program, &hdr, b.as_ptr()), length);
                    assert_eq!(
                        inspect(&b[..length as usize], &socks, (440, 450)),
                        Some((62, proto))
                    );
                    b[port + 1] ^= 1;
                    assert_eq!(evaluate(&program, &hdr, b.as_ptr()), 0);
                    b[port + 1] ^= 1;
                    b[port + 2] = 0;
                    assert_eq!(evaluate(&program, &hdr, b.as_ptr()), 0);
                }
                (api.free)(&mut program);
                (api.close)(handle);
            }
        }
    }
}
