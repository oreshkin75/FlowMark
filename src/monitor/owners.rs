//! Resolve local socket owners with IP Helper. No command-line tools or elevation.
use super::*;
use windows::Win32::{
    Foundation::*,
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6},
    System::{Diagnostics::ToolHelp::*, Threading::*},
};
use windows::core::PWSTR;

pub fn adapters() -> Check<Vec<Adapter>> {
    let mut size = 16 * 1024u32;
    // The linked list and its strings belong to this aligned buffer.
    let mut buf: Vec<u64> = vec![];
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(8), 0);
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let err = unsafe {
            GetAdaptersAddresses(
                0,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                None,
                Some(ptr),
                &mut size,
            )
        };
        if err == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if err != 0 {
            return Err(tr_fmt!(
                "Could not enumerate adapters. Error {err}",
                "Не удалось перечислить адаптеры. Код {err}"
            ));
        }
        let mut best = 0;
        unsafe { GetBestInterface(0x01010101, &mut best) };
        let mut choices = vec![];
        let mut p = ptr;
        while !p.is_null() {
            let a = unsafe { &*p };
            p = a.Next;
            if a.OperStatus != IfOperStatusUp || a.IfType == 24 || a.AdapterName.is_null() {
                continue;
            }
            let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
            if !guid.starts_with('{') || !guid.ends_with('}') {
                continue;
            }
            let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_else(|_| guid.clone());
            let mut ips = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let unicast = unsafe { &*u };
                u = unicast.Next;
                let addr = unicast.Address.lpSockaddr;
                if addr.is_null() {
                    continue;
                }
                let ip: IpAddr = unsafe {
                    match (*addr).sa_family {
                        AF_INET => v4((*addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr),
                        AF_INET6 => IpAddr::from((*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte),
                        _ => continue,
                    }
                };
                if !ip.is_loopback() && !ip.is_unspecified() {
                    ips.push(ip)
                }
            }
            if ips.is_empty() {
                continue;
            }
            let idx = unsafe { a.Anonymous1.Anonymous.IfIndex };
            choices.push((
                idx != best,
                Adapter {
                    name,
                    device: format!(r"\Device\NPF_{guid}"),
                    ips,
                },
            ));
        }
        choices.sort_by_key(|(other, a)| (*other, a.name.to_lowercase()));
        if choices.is_empty() {
            return Err(tr!(
                "No active network adapter.",
                "Нет активного сетевого интерфейса."
            )
            .into());
        }
        return Ok(choices.into_iter().map(|(_, a)| a).collect());
    }
    Err(tr!(
        "The adapter list changed. Reopen the monitor.",
        "Список адаптеров изменился. Откройте проверку повторно."
    )
    .into())
}
fn view_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut raw = [0u16; 32768];
        let mut n = raw.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(raw.as_mut_ptr()), &mut n);
        let _ = CloseHandle(h);
        ok.ok()?;
        Some(String::from_utf16_lossy(&raw[..n as usize]))
    }
}
fn pids(app: &str) -> Check<HashSet<u32>> {
    let name = app.rsplit('\\').next().unwrap_or(app).to_lowercase();
    let mut ids = HashSet::new();
    let mut inaccessible = false;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|e| e.to_string())?;
        let mut item = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as _,
            ..Default::default()
        };
        let mut result = Process32FirstW(snap, &mut item);
        while result.is_ok() {
            let n = item
                .szExeFile
                .iter()
                .position(|&x| x == 0)
                .unwrap_or(item.szExeFile.len());
            if String::from_utf16_lossy(&item.szExeFile[..n]).to_lowercase() == name {
                let pid = item.th32ProcessID;
                if !app.contains('\\') {
                    ids.insert(pid);
                } else if let Some(path) = view_path(pid) {
                    if path.to_lowercase() == app.to_lowercase() {
                        ids.insert(pid);
                    }
                } else {
                    inaccessible = true;
                }
            }
            result = Process32NextW(snap, &mut item);
        }
        let _ = CloseHandle(snap);
    }
    if ids.is_empty() && inaccessible {
        return Err(tr!(
            "Windows denied access to the process path. Try using the .exe name.",
            "Windows не разрешила прочитать полный путь процесса. Проверьте по имени .exe."
        )
        .into());
    }
    Ok(ids)
}
fn v4(ip: u32) -> IpAddr {
    IpAddr::from(ip.to_ne_bytes())
}
fn port(n: u32) -> u16 {
    u16::from_be(n as u16)
}
// MIB_*TABLE_OWNER_PID is a DWORD count followed by DWORD-aligned rows.
fn table<T: Copy>(tcp: bool, family: u32) -> Check<Vec<T>> {
    let mut n = 32768u32;
    for _ in 0..5 {
        let mut buf = vec![0u32; (n as usize).div_ceil(4)];
        let p = Some(buf.as_mut_ptr().cast());
        let ret = unsafe {
            if tcp {
                GetExtendedTcpTable(p, &mut n, false, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            } else {
                GetExtendedUdpTable(p, &mut n, false, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if ret == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if ret != 0 {
            return Err(tr_fmt!(
                "Windows could not identify port owners. Error {ret}",
                "Windows не вернула владельцев портов. Код {ret}"
            ));
        }
        let count = buf[0] as usize;
        if count > (buf.len() - 1) * 4 / size_of::<T>() || align_of::<T>() > 4 {
            return Err(tr!(
                "Invalid connection table.",
                "Некорректная таблица соединений."
            )
            .into());
        }
        return Ok(
            unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<T>(), count) }.to_vec(),
        );
    }
    Err(tr!(
        "The connection table is changing too quickly.",
        "Слишком быстро меняется таблица соединений."
    )
    .into())
}
fn add_tcp<F: FnMut(IpAddr, u16, IpAddr, u16, u32)>(mut push: F, v6: bool) -> Check<()> {
    if v6 {
        for t in table::<MIB_TCP6ROW_OWNER_PID>(true, 23)? {
            push(
                t.ucLocalAddr.into(),
                port(t.dwLocalPort),
                t.ucRemoteAddr.into(),
                port(t.dwRemotePort),
                t.dwOwningPid,
            )
        }
    } else {
        for t in table::<MIB_TCPROW_OWNER_PID>(true, 2)? {
            push(
                v4(t.dwLocalAddr),
                port(t.dwLocalPort),
                v4(t.dwRemoteAddr),
                port(t.dwRemotePort),
                t.dwOwningPid,
            )
        }
    }
    Ok(())
}
fn unique_ports(
    rows: &[(IpAddr, u16, u32)],
    ips: &[IpAddr],
    ids: &HashSet<u32>,
    out: &mut Sockets,
) {
    // A wildcard binding and a specific binding can cover the same address.
    let mut map = HashMap::<(IpAddr, u16), (bool, bool)>::new();
    for &(addr, p, pid) in rows {
        for &ip in ips {
            if addr == ip || (addr.is_unspecified() && addr.is_ipv4() == ip.is_ipv4()) {
                let flags = map.entry((ip, p)).or_default();
                if ids.contains(&pid) {
                    flags.0 = true
                } else {
                    flags.1 = true
                }
            }
        }
    }
    for (socket, (mine, other)) in map {
        if mine && other {
            out.ambiguous += 1
        } else if mine {
            out.udp.insert(socket);
        }
    }
}
pub(super) fn sockets(a: &Adapter, r: &Rule) -> Check<Sockets> {
    let ids = pids(&r.app)?;
    let mut out = Sockets {
        pids: ids.len(),
        ..Default::default()
    };
    if ids.is_empty() {
        return Ok(out);
    }
    let (lo, hi) = r.range()?;
    let mut udp = Vec::new();
    for v6 in [false, true] {
        if !a.ips.iter().any(|ip| ip.is_ipv6() == v6) {
            continue;
        }
        if r.proto != "UDP" {
            add_tcp(
                |src, sp, dst, dp, pid| {
                    if ids.contains(&pid) && (lo..=hi).contains(&dp) && a.ips.contains(&src) {
                        out.tcp.insert(Flow { src, sp, dst, dp });
                    }
                },
                v6,
            )?;
        }
        if r.proto != "TCP" {
            if v6 {
                for t in table::<MIB_UDP6ROW_OWNER_PID>(false, 23)? {
                    udp.push((
                        IpAddr::from(t.ucLocalAddr),
                        port(t.dwLocalPort),
                        t.dwOwningPid,
                    ))
                }
            } else {
                for t in table::<MIB_UDPROW_OWNER_PID>(false, 2)? {
                    udp.push((v4(t.dwLocalAddr), port(t.dwLocalPort), t.dwOwningPid))
                }
            }
        }
    }
    unique_ports(&udp, &a.ips, &ids, &mut out);
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_shared_and_wildcard() {
        let me: IpAddr = "10.0.0.2".parse().unwrap();
        let any: IpAddr = "0.0.0.0".parse().unwrap();
        let mut out = Sockets::default();
        unique_ports(
            &[(any, 101, 5), (me, 101, 6), (me, 102, 5), (any, 103, 9)],
            &[me],
            &HashSet::from([5]),
            &mut out,
        );
        assert_eq!(out.ambiguous, 1);
        assert_eq!(out.udp, HashSet::from([(me, 102)]));
    }
}
