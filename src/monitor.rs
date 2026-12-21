//! Passive packet marking checks. Socket snapshots and captures are both local.
mod owners;
mod pcap;
use crate::model::{Check, Rule};
pub use owners::adapters;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Adapter {
    pub name: String,
    device: String,
    ips: Vec<IpAddr>,
}
#[derive(PartialEq, Eq, Hash, Copy, Clone, Debug)]
struct Flow {
    src: IpAddr,
    sp: u16,
    dst: IpAddr,
    dp: u16,
}
#[derive(Default)]
struct Sockets {
    tcp: HashSet<Flow>,
    udp: HashSet<(IpAddr, u16)>,
    pids: usize,
    ambiguous: usize,
}

fn filter(a: &Adapter, s: &Sockets, range: (u16, u16), v6: bool) -> Check<Option<String>> {
    let net = if v6 { "ip6" } else { "ip" };
    let hdr = if v6 { 40 } else { 20 };
    let proto = if v6 { "ip6[6]" } else { "ip[9]" };
    let ips = a
        .ips
        .iter()
        .filter(|ip| ip.is_ipv6() == v6)
        .map(|ip| format!("src host {ip}"))
        .collect::<Vec<_>>();
    if ips.is_empty() {
        return Ok(None);
    }
    let mut parts = vec![];
    for typ in [6, 17] {
        let ports: BTreeSet<u16> = if typ == 6 {
            s.tcp
                .iter()
                .filter(|f| f.src.is_ipv6() == v6)
                .map(|f| f.sp)
                .collect()
        } else {
            s.udp
                .iter()
                .filter(|(ip, _)| ip.is_ipv6() == v6)
                .map(|(_, p)| *p)
                .collect()
        };
        if ports.is_empty() {
            continue;
        }
        // Bound filter compilation even for clients opening thousands of sockets.
        // Adjacent ports are compressed; all tuples are rechecked before counting.
        let mut spans: Vec<(u16, u16)> = vec![];
        for p in ports {
            if let Some((_, last)) = spans.last_mut() {
                if last.checked_add(1) == Some(p) {
                    *last = p;
                    continue;
                }
            }
            spans.push((p, p))
        }
        if spans.len() > 384 {
            return Err(tr!(
                "Too many active ports. Narrow the port range.",
                "Слишком много одновременных портов. Сузьте диапазон проверки."
            )
            .into());
        }
        let src = spans
            .into_iter()
            .map(|(l, h)| {
                if l == h {
                    format!("{net}[{hdr}:2] = {l}")
                } else {
                    format!("({net}[{hdr}:2] >= {l} and {net}[{hdr}:2] <= {h})")
                }
            })
            .collect::<Vec<_>>()
            .join(" or ");
        parts.push(format!("({proto} = {typ} and ({src}))"));
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let extra = if v6 {
        ""
    } else {
        " and ip[0] = 69 and (ip[6:2] & 8191 = 0)"
    };
    let (l, h) = range;
    Ok(Some(format!(
        "{net}{extra} and ({}) and {net}[{}:2] >= {l} and {net}[{}:2] <= {h} and ({})",
        ips.join(" or "),
        hdr + 2,
        hdr + 2,
        parts.join(" or ")
    )))
}
fn be(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn inspect(b: &[u8], s: &Sockets, range: (u16, u16)) -> Option<(u8, u8)> {
    if b.len() < 38 {
        return None;
    }
    let (src, dst, offset, proto, mark) = match be(b, 12) {
        0x0800 if b[14] == 0x45 && be(b, 20) & 0x1fff == 0 => (
            IpAddr::from(<[u8; 4]>::try_from(&b[26..30]).ok()?),
            IpAddr::from(<[u8; 4]>::try_from(&b[30..34]).ok()?),
            34,
            b[23],
            b[15] >> 2,
        ),
        0x86dd if b.len() >= 58 && b[14] >> 4 == 6 => (
            IpAddr::from(<[u8; 16]>::try_from(&b[22..38]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&b[38..54]).ok()?),
            54,
            b[20],
            ((b[14] & 15) << 2) | (b[15] >> 6),
        ),
        _ => return None,
    };
    let sp = be(b, offset);
    let dp = be(b, offset + 2);
    if dp < range.0 || dp > range.1 {
        return None;
    }
    match proto {
        6 if s.tcp.contains(&Flow { src, sp, dst, dp }) => Some((mark, proto)),
        17 if s.udp.contains(&(src, sp)) => Some((mark, proto)),
        _ => None,
    }
}

#[derive(Clone)]
pub struct Stats {
    pub bins: [u64; 64],
    pub tcp: u64,
    pub udp: u64,
    pub pids: usize,
    pub sockets: usize,
    pub ambiguous: usize,
    pub drops: u64,
    pub last: Option<Instant>,
    pub rate: u64,
    pub error: Option<String>,
    pub ready: bool,
}
impl Stats {
    pub fn new() -> Self {
        Self {
            bins: [0; 64],
            tcp: 0,
            udp: 0,
            pids: 0,
            sockets: 0,
            ambiguous: 0,
            drops: 0,
            last: None,
            rate: 0,
            error: None,
            ready: false,
        }
    }
    fn add(&mut self, mark: u8, proto: u8) {
        self.bins[mark as usize] += 1;
        if proto == 6 {
            self.tcp += 1
        } else {
            self.udp += 1
        }
    }
    pub fn total(&self) -> u64 {
        self.tcp + self.udp
    }
    pub fn verdict(&self, expected: u8) -> &'static str {
        if self.error.is_some() {
            return tr!("Monitoring unavailable", "Проверка недоступна");
        }
        if !self.ready {
            return tr!("Starting monitor…", "Запускаю проверку…");
        }
        if self.pids == 0 {
            return tr!("App is not running", "Приложение не запущено");
        }
        if self.sockets == 0 && self.ambiguous != 0 {
            return tr!("Shared UDP port", "Общий UDP-порт");
        }
        if self.total() == 0 {
            return tr!("Waiting for packets", "Ожидание пакетов");
        }
        if self
            .last
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(3))
        {
            return tr!("No recent packets", "Нет новых пакетов");
        }
        if self.bins[expected as usize] == self.total() {
            tr!("DSCP matches", "Метка совпадает")
        } else if self.bins[expected as usize] == 0 {
            tr!("DSCP mismatch", "Метка не совпадает")
        } else {
            tr!("Mixed DSCP values", "Обнаружены разные метки")
        }
    }
}
pub struct Watch {
    stop: Arc<AtomicBool>,
    result: Arc<Mutex<Stats>>,
}
impl Watch {
    pub fn start(adapter: Adapter, rule: Rule) -> Check<Self> {
        rule.validate()?;
        let stop = Arc::new(AtomicBool::new(false));
        let result = Arc::new(Mutex::new(Stats::new()));
        let worker_stop = stop.clone();
        let out = result.clone();
        thread::Builder::new()
            .name("DSCP".into())
            .spawn(move || {
                let r = std::panic::catch_unwind(|| observe(&adapter, &rule, &worker_stop, &out));
                if let Err(e) = r.unwrap_or_else(|_| {
                    Err(tr!(
                        "Monitoring failed. Start the check again.",
                        "Сбой мониторинга. Запустите проверку снова."
                    )
                    .into())
                }) {
                    out.lock().unwrap_or_else(|p| p.into_inner()).error = Some(e);
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { stop, result })
    }
    pub fn read(&self) -> Stats {
        self.result
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release)
    }
}

fn observe(a: &Adapter, r: &Rule, stop: &AtomicBool, out: &Mutex<Stats>) -> Check<()> {
    let api = pcap::Api::load()?;
    let range = r.range()?;
    let mut taps: [Option<pcap::Tap<'_>>; 2] = [None, None];
    let mut stats = Stats::new();
    let mut prev = 0;
    let mut previous = Instant::now();
    let mut old_drops = 0;
    while !stop.load(Ordering::Acquire) {
        let sockets = owners::sockets(a, r)?;
        stats.pids = sockets.pids;
        stats.sockets = sockets.tcp.len() + sockets.udp.len();
        stats.ambiguous = sockets.ambiguous;
        for (i, slot) in taps.iter_mut().enumerate() {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let v6 = i == 1;
            match filter(a, &sockets, range, v6)? {
                None => {
                    if let Some(tap) = slot.take() {
                        old_drops += tap.dropped()
                    }
                }
                Some(f) => {
                    if let Some(tap) = slot {
                        tap.set(&f)?
                    } else {
                        *slot = Some(pcap::Tap::open(&api, a, v6, &f)?)
                    }
                }
            }
        }
        stats.ready = true;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(360) {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut n = 0;
            for t in taps.iter_mut().flatten() {
                n += t.drain(&sockets, range, &mut stats)?
            }
            if n > 0 {
                stats.last = Some(Instant::now())
            }
            if n < 2048 {
                thread::sleep(Duration::from_millis(8))
            }
        }
        stats.drops = old_drops + taps.iter().flatten().map(|t| t.dropped()).sum::<u64>();
        stats.rate =
            ((stats.total() - prev) as f64 / previous.elapsed().as_secs_f64()).round() as u64;
        prev = stats.total();
        previous = Instant::now();
        *out.lock().unwrap_or_else(|p| p.into_inner()) = stats.clone();
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_marks_ignore_ecn_and_match_only_expected_flow() {
        let f = Flow {
            src: "10.0.0.6".parse().unwrap(),
            dst: "192.0.2.4".parse().unwrap(),
            sp: 52120,
            dp: 443,
        };
        let mut s = Sockets::default();
        s.tcp.insert(f);
        let mut b = [0u8; 38];
        b[12] = 8;
        b[14] = 0x45;
        b[23] = 6;
        b[26..30].copy_from_slice(&[10, 0, 0, 6]);
        b[30..34].copy_from_slice(&[192, 0, 2, 4]);
        b[34..36].copy_from_slice(&f.sp.to_be_bytes());
        b[36..38].copy_from_slice(&f.dp.to_be_bytes());
        for octet in 0..=255 {
            b[15] = octet;
            assert_eq!(inspect(&b, &s, (443, 443)), Some((octet >> 2, 6)));
        }
        assert_eq!(inspect(&b, &s, (80, 80)), None);
        b[30] = 1;
        assert_eq!(inspect(&b, &s, (1, 65535)), None);
        b[30] = 192;
        b[21] = 1;
        assert!(inspect(&b, &s, (443, 443)).is_none());
        assert!(inspect(&b[..37], &s, (443, 443)).is_none())
    }
    #[test]
    fn udp_v6_traffic_class() {
        let mut b = [0u8; 58];
        b[12] = 0x86;
        b[13] = 0xdd;
        b[20] = 17;
        b[22..38].copy_from_slice(&[1; 16]);
        b[54..56].copy_from_slice(&5000u16.to_be_bytes());
        b[56..58].copy_from_slice(&53u16.to_be_bytes());
        let mut s = Sockets::default();
        s.udp.insert((IpAddr::from([1; 16]), 5000));
        for octet in 0u8..=255 {
            b[14] = 0x60 | (octet >> 4);
            b[15] = (octet << 4) | 15;
            assert_eq!(inspect(&b, &s, (53, 53)), Some((octet >> 2, 17)));
        }
        b[20] = 44;
        assert_eq!(inspect(&b, &s, (53, 53)), None)
    }
    #[test]
    fn empty_wrong_mixed() {
        let mut s = Stats::new();
        s.ready = true;
        s.pids = 1;
        s.sockets = 1;
        assert_eq!(
            s.verdict(62),
            tr!("Waiting for packets", "Ожидание пакетов")
        );
        s.add(0, 6);
        assert_eq!(s.verdict(62), tr!("DSCP mismatch", "Метка не совпадает"));
        s.add(62, 17);
        assert_eq!(
            s.verdict(62),
            tr!("Mixed DSCP values", "Обнаружены разные метки")
        );
        s.last = Some(Instant::now() - Duration::from_secs(5));
        assert_eq!(s.verdict(62), tr!("No recent packets", "Нет новых пакетов"))
    }
    #[test]
    #[ignore = "Uses an explicitly supplied local HTTP and DNS endpoint to test the current process only"]
    fn live_local() {
        use std::{
            io::Write,
            net::{Ipv4Addr, TcpStream, UdpSocket},
        };
        let target: Ipv4Addr = std::env::var("FLOWMARK_TEST_LAN").unwrap().parse().unwrap();
        assert!(target.is_private());
        let mut tcp =
            TcpStream::connect_timeout(&(target, 9090).into(), Duration::from_secs(3)).unwrap();
        let adapter = adapters()
            .unwrap()
            .into_iter()
            .find(|a| a.ips.contains(&tcp.local_addr().unwrap().ip()))
            .unwrap();
        println!("Interface: {}", adapter.name);
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        udp.connect((target, 53)).unwrap();
        let rule = Rule {
            name: "local test".into(),
            app: std::env::current_exe()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
            proto: "*".into(),
            dscp: 0,
            ..Rule::new()
        };
        let w = Watch::start(adapter, rule).unwrap();
        for _ in 0..30 {
            thread::sleep(Duration::from_millis(100));
            let s = w.read();
            assert!(s.error.is_none(), "{:?}", s.error);
            if s.ready {
                break;
            }
        }
        let s = w.read();
        println!("owners {} sockets {}", s.pids, s.sockets);
        assert!(s.ready && s.sockets >= 2);
        tcp.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        for _ in 0..3 {
            udp.send(b"\x21\xaf\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09localhost\x00\x00\x01\x00\x01").unwrap();
            thread::sleep(Duration::from_millis(75))
        }
        thread::sleep(Duration::from_millis(1000));
        let s = w.read();
        println!(
            "TCP {} UDP {} DSCP 0 {} drops {} error {:?}",
            s.tcp, s.udp, s.bins[0], s.drops, s.error
        );
        assert!(s.tcp > 0 && s.udp >= 3 && s.error.is_none());
    }
    #[test]
    #[ignore = "Observe only a user-specified running application on TCP 443"]
    fn live_selected() {
        let name = std::env::var("FLOWMARK_TEST_APP").unwrap();
        let a = adapters().unwrap().remove(0);
        println!("Interface: {}", a.name);
        let rule = Rule {
            name: "live".into(),
            app: name,
            port: "443".into(),
            ..Rule::new()
        };
        let w = Watch::start(a, rule).unwrap();
        for i in 0..40 {
            thread::sleep(Duration::from_secs(1));
            let s = w.read();
            assert!(s.error.is_none(), "{:?}", s.error);
            if i % 10 == 0 || s.total() > 0 {
                println!(
                    "processes {} sockets {} total {} mark62 {} other {}",
                    s.pids,
                    s.sockets,
                    s.total(),
                    s.bins[62],
                    s.total() - s.bins[62]
                );
            }
            if s.total() > 0 {
                break;
            }
        }
        assert!(w.read().total() > 0, "No packets observed");
    }
}
