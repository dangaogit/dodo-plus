//! Leased, peer-scoped ICMP capture. Raw packets never leave this module or touch disk.
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    process::{Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

struct Capture {
    id: String,
    peer: SocketAddr,
    interface: String,
    lease: Instant,
    started: Instant,
    status: String,
    events: VecDeque<Value>,
    sequence: u64,
    error: Option<String>,
}
static CAPTURE: OnceLock<Mutex<Option<Arc<Mutex<Capture>>>>> = OnceLock::new();
// The pipe is the lease owner. Even SIGKILL of the helper closes it, so the small
// supervisor reaps tcpdump instead of leaving a privileged capture orphaned.
const SUPERVISOR: &str = r#""$@" </dev/null & capture=$!
trap 'kill -KILL "$capture" 2>/dev/null; wait "$capture" 2>/dev/null' EXIT
IFS= read -r lease || :
"#;

pub fn observe(peer: SocketAddr, interface: String, mock: bool) -> Value {
    if mock {
        return json!({"available":false,"reason":"mock helper"});
    }
    if !peer.is_ipv4()
        || peer.port() == 0
        || interface.is_empty()
        || interface.len() > 32
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return json!({"available":false,"reason":"invalid IPv4 peer or interface"});
    }
    let mut slot = CAPTURE.get_or_init(|| Mutex::new(None)).lock().unwrap();
    let replace = slot.as_ref().is_none_or(|c| {
        let c = c.lock().unwrap();
        c.peer != peer
            || c.interface != interface
            || c.lease.elapsed() >= Duration::from_secs(65)
            || (matches!(c.status.as_str(), "stopped" | "unavailable")
                && c.started.elapsed() >= Duration::from_secs(65))
    });
    let mut previous = Value::Null;
    if replace {
        if let Some(old) = slot.take() {
            let mut old = old.lock().unwrap();
            previous = json!({"capture_id":old.id,"peer":old.peer,"interface":old.interface,"status":old.status,"events":old.events,"total_events":old.sequence,"error":old.error});
            old.lease = Instant::now() - Duration::from_secs(70);
        }
        let capture = Arc::new(Mutex::new(Capture {
            id: format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ),
            peer,
            interface,
            lease: Instant::now(),
            started: Instant::now(),
            status: "starting".into(),
            events: VecDeque::new(),
            sequence: 0,
            error: None,
        }));
        let worker = capture.clone();
        std::thread::spawn(move || run(worker));
        *slot = Some(capture);
    }
    let mut c = slot.as_ref().unwrap().lock().unwrap();
    c.lease = Instant::now();
    json!({"capture_id":c.id,"available": c.status == "capturing", "status":c.status,"peer":c.peer,"interface":c.interface,
        "events":c.events,"total_events":c.sequence,"error":c.error,"lease_seconds":65,"previous_capture":previous,
        "scope":"IPv4 ICMP errors quoting this server UDP endpoint; headers only; upstream-filtered ICMP is invisible"})
}

fn run(capture: Arc<Mutex<Capture>>) {
    let (peer, interface) = {
        let c = capture.lock().unwrap();
        (c.peer, c.interface.clone())
    };
    let std::net::IpAddr::V4(ip) = peer.ip() else {
        return;
    };
    // Both directions: local->server or server->local quoted UDP. Exact port check in parser.
    let ip = u32::from(ip);
    let filter = format!(
        "icmp and (icmp[0] = 3 or icmp[0] = 11 or icmp[0] = 12) and (icmp[20:4] = {ip} or icmp[24:4] = {ip})"
    );
    #[cfg(target_os = "macos")]
    let program = "/usr/sbin/tcpdump";
    #[cfg(not(target_os = "macos"))]
    let program = "/usr/bin/tcpdump";
    let mut child = match Command::new("/bin/sh")
        .args(["-c", SUPERVISOR, "dodo-icmp-observer", program])
        .args([
            "-n", "-p", "-U", "-s", "160", "-i", &interface, "-w", "-", &filter,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let mut c = capture.lock().unwrap();
            c.status = "unavailable".into();
            c.error = Some(e.to_string());
            return;
        }
    };
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let reader_capture = capture.clone();
    let reader = std::thread::spawn(move || {
        let result = read_pcap(stdout, peer, &reader_capture);
        let mut c = reader_capture.lock().unwrap();
        c.status = "stopped".into();
        if let Err(e) = result {
            c.status = "unavailable".into();
            c.error = Some(e.to_string());
        }
    });
    let errors = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.take(4096).read_to_string(&mut text);
        text
    });
    loop {
        let finished = {
            let c = capture.lock().unwrap();
            c.lease.elapsed() >= Duration::from_secs(65)
                || matches!(c.status.as_str(), "stopped" | "unavailable")
        };
        if finished {
            drop(child.stdin.take());
            break;
        }
        match child.try_wait() {
            Ok(None) => {}
            _ => break,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = child.wait();
    let _ = reader.join();
    let error = errors.join().unwrap_or_default();
    let mut c = capture.lock().unwrap();
    c.status = "stopped".into();
    if !error.is_empty() {
        c.error = Some(error);
    }
    if let Ok(s) = status {
        if !s.success() && c.error.is_none() {
            c.error = Some(format!("tcpdump exited: {s}"));
        }
    }
}

fn read_pcap(
    mut input: impl Read,
    peer: SocketAddr,
    capture: &Arc<Mutex<Capture>>,
) -> std::io::Result<()> {
    let mut header = [0u8; 24];
    input.read_exact(&mut header)?;
    let little = match &header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] => false,
        _ => return Err(std::io::Error::other("unsupported pcap format")),
    };
    let u32_at = |b: &[u8]| {
        let a: [u8; 4] = b[..4].try_into().unwrap();
        if little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    let link = u32_at(&header[20..]);
    if ![0, 1, 12, 101, 108, 113, 276].contains(&link) {
        return Err(std::io::Error::other(format!(
            "unsupported capture link type {link}"
        )));
    }
    capture.lock().unwrap().status = "capturing".into();
    loop {
        let mut record = [0u8; 16];
        match input.read_exact(&mut record) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let size = u32_at(&record[8..]) as usize;
        if size > 65536 {
            return Err(std::io::Error::other("invalid capture length"));
        }
        let mut packet = vec![0; size];
        input.read_exact(&mut packet)?;
        if let Some(mut event) = decode(&packet, link, peer) {
            let mut c = capture.lock().unwrap();
            c.sequence += 1;
            event["sequence"] = json!(c.sequence);
            event["time_unix_ms"] =
                json!(u64::from(u32_at(&record)) * 1000 + u64::from(u32_at(&record[4..])) / 1000);
            if c.events.len() == 128 {
                c.events.pop_front();
            }
            c.events.push_back(event);
        }
    }
}

fn ipv4(packet: &[u8]) -> Option<(usize, Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let h = usize::from(packet[0] & 15) * 4;
    if h < 20 || packet.len() < h {
        return None;
    }
    Some((
        h,
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    ))
}

fn decode(packet: &[u8], link: u32, peer: SocketAddr) -> Option<Value> {
    let offset = match link {
        1 => {
            if packet.len() < 14 {
                return None;
            }
            let mut h = 14;
            let mut typ = u16::from_be_bytes([packet[12], packet[13]]);
            while typ == 0x8100 || typ == 0x88a8 {
                if packet.len() < h + 4 {
                    return None;
                }
                typ = u16::from_be_bytes([packet[h + 2], packet[h + 3]]);
                h += 4;
            }
            if typ != 0x0800 {
                return None;
            }
            h
        }
        0 | 108 => 4,
        113 => 16,
        276 => 20,
        12 | 101 => 0,
        _ => return None,
    };
    let p = packet.get(offset..)?;
    let (h, source, dest) = ipv4(p)?;
    if p[9] != 1 || p.len() < h + 8 || u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 {
        return None;
    }
    let icmp = &p[h..];
    if ![3, 11, 12].contains(&icmp[0]) {
        return None;
    }
    let inner = &icmp[8..];
    let (ih, src, dst) = ipv4(inner)?;
    if inner[9] != 17
        || inner.len() < ih + 8
        || u16::from_be_bytes([inner[6], inner[7]]) & 0x1fff != 0
    {
        return None;
    }
    let sport = u16::from_be_bytes([inner[ih], inner[ih + 1]]);
    let dport = u16::from_be_bytes([inner[ih + 2], inner[ih + 3]]);
    if !((std::net::IpAddr::V4(dst) == peer.ip() && dport == peer.port())
        || (std::net::IpAddr::V4(src) == peer.ip() && sport == peer.port()))
    {
        return None;
    }
    Some(
        json!({"source":source,"destination":dest,"type":icmp[0],"code":icmp[1],
        "next_hop_mtu":if icmp[0]==3 && icmp[1]==4 {Some(u16::from_be_bytes([icmp[6],icmp[7]]))}else{None},
        "quoted_source":SocketAddr::new(src.into(),sport),"quoted_destination":SocketAddr::new(dst.into(),dport),
        "quoted_ip_length":u16::from_be_bytes([inner[2],inner[3]]),"quoted_df":inner[6]&0x40!=0}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_supervisor_exits_when_owner_pipe_closes() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", SUPERVISOR, "test-observer", "/bin/sleep", "60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("capture supervisor did not exit");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    fn decodes_mtu_and_quoted_tuple_without_payload() {
        let mut p = vec![0u8; 56];
        p[0] = 0x45;
        p[9] = 1;
        p[12..16].copy_from_slice(&[192, 168, 1, 1]);
        p[16..20].copy_from_slice(&[192, 168, 1, 2]);
        p[20] = 3;
        p[21] = 4;
        p[26..28].copy_from_slice(&1280u16.to_be_bytes());
        p[28] = 0x45;
        p[30..32].copy_from_slice(&1500u16.to_be_bytes());
        p[34] = 0x40;
        p[37] = 17;
        p[40..44].copy_from_slice(&[192, 168, 1, 2]);
        p[44..48].copy_from_slice(&[203, 0, 113, 1]);
        p[48..50].copy_from_slice(&50000u16.to_be_bytes());
        p[50..52].copy_from_slice(&4433u16.to_be_bytes());
        let peer = "203.0.113.1:4433".parse().unwrap();
        let e = decode(&p, 101, peer).unwrap();
        assert_eq!(e["code"], 4);
        assert_eq!(e["next_hop_mtu"], 1280);
        assert_eq!(e["quoted_source"], "192.168.1.2:50000");
        assert!(decode(&p, 101, "203.0.113.1:4434".parse().unwrap()).is_none());
        for len in 0..p.len() {
            assert!(decode(&p[..len], 101, peer).is_none());
        }
    }
}
