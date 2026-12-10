//! AF-framed socketpair load generator. No TUN, helper, system routes or DNS changes.
use anyhow::{Context, Result, ensure};
use clap::Parser;
use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4, parse_udp_v4};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp,
    time::Instant as StackInstant,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    os::{
        fd::AsRawFd,
        unix::net::{UnixDatagram, UnixListener, UnixStream},
    },
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    tun_sock: PathBuf,
    #[arg(long)]
    control_sock: PathBuf,
    #[arg(long, default_value = "198.18.0.1")]
    target: Ipv4Addr,
    #[arg(long, default_value_t = 5201)]
    tcp_port: u16,
    #[arg(long, default_value_t = 5202)]
    udp_port: u16,
    #[arg(long, default_value_t = 1)]
    tcp_flows: usize,
    #[arg(long, default_value_t = 0)]
    udp_flows: usize,
    /// Total rate across all UDP flows.
    #[arg(long, default_value_t = 400)]
    pps: u64,
    #[arg(long, default_value_t = 1200)]
    payload: usize,
    /// Split UDP IP packets into reversed 1360-byte IPv4 fragments.
    #[arg(long)]
    fragment_udp: bool,
    #[arg(long, default_value_t = 30)]
    seconds: u64,
    #[arg(long)]
    short_connections: bool,
    #[arg(long)]
    output: PathBuf,
}

fn rpc(path: &PathBuf, op: &str) -> Result<serde_json::Value> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(45)))?;
    writeln!(stream, "{}", serde_json::json!({"op": op}))?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}

struct PairDevice {
    socket: UnixDatagram,
    inbound: VecDeque<Vec<u8>>,
    send_errors: u64,
    outbound: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut PairDevice);
impl PairDevice {
    fn flush(&mut self) {
        while let Some(frame) = self.outbound.front() {
            match self.socket.send(frame) {
                Ok(_) => {
                    self.outbound.pop_front();
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    break;
                }
                Err(_) => {
                    self.send_errors += 1;
                    self.outbound.pop_front();
                }
            }
        }
    }
    fn writable(&mut self) -> bool {
        self.flush();
        self.outbound.len() < 64
    }
}
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len + 4];
        frame[..4].copy_from_slice(&(libc::AF_INET as u32).to_be_bytes());
        let result = f(&mut frame[4..]);
        self.0.outbound.push_back(frame);
        self.0.flush();
        result
    }
}
impl Device for PairDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
    fn receive(&mut self, _: StackInstant) -> Option<(Rx, Tx<'_>)> {
        if !self.writable() {
            return None;
        }
        let packet = self.inbound.pop_front()?;
        Some((Rx(packet), Tx(self)))
    }
    fn transmit(&mut self, _: StackInstant) -> Option<Tx<'_>> {
        self.writable().then_some(Tx(self))
    }
}

fn percentile(samples: &mut [f64], p: f64) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(f64::total_cmp);
    Some(samples[((samples.len() as f64 * p).ceil() as usize).saturating_sub(1)])
}

const TCP_DOWNLOAD_SILENCE_LIMIT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct TcpDownloadTiming {
    first_payload: Option<Duration>,
    last_payload: Duration,
    max_silence: Duration,
}

impl TcpDownloadTiming {
    fn record_payload(&mut self, elapsed: Duration, measurement: Duration) {
        if elapsed < measurement {
            self.first_payload.get_or_insert(elapsed);
            self.max_silence = self.max_silence.max(elapsed - self.last_payload);
            self.last_payload = elapsed;
        }
    }

    fn max_silence(&self, measurement: Duration) -> Duration {
        self.max_silence.max(measurement - self.last_payload)
    }
}

fn tcp_download_silence_within_limit(silence: Duration) -> bool {
    silence <= TCP_DOWNLOAD_SILENCE_LIMIT
}

fn run(args: Args) -> Result<()> {
    ensure!(
        args.seconds > 0 && args.seconds <= 3600,
        "seconds must be 1..3600"
    );
    ensure!(
        args.tcp_flows <= 1008 && args.udp_flows <= 4096,
        "too many flows"
    );
    ensure!(
        (16..=if args.fragment_udp { 65507 } else { 1400 }).contains(&args.payload),
        "payload must be 16..1400 (or 65507 with --fragment-udp)"
    );
    ensure!(
        args.udp_flows == 0 || (args.pps > 0 && args.pps <= 1_000_000),
        "pps must be 1..1000000"
    );
    ensure!(
        args.udp_flows == 0 || args.pps * args.seconds <= 10_000_000,
        "UDP run exceeds sample memory budget"
    );
    let listener = UnixListener::bind(&args.tun_sock).context("bind fd handoff")?;
    listener.set_nonblocking(true)?;
    let (tun, peer) = UnixDatagram::pair()?;
    let control = args.control_sock.clone();
    let connect = std::thread::spawn(move || rpc(&control, "connect"));
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                dodo_helper::send_fd(&stream, tun.as_raw_fd())?;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                ensure!(Instant::now() < deadline, "client did not request mock fd");
                if connect.is_finished() {
                    let response = connect
                        .join()
                        .map_err(|_| anyhow::anyhow!("connect thread panicked"))??;
                    anyhow::bail!("client did not request mock fd: {response}");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
    drop(tun);
    let connected = connect
        .join()
        .map_err(|_| anyhow::anyhow!("connect thread panicked"))??;
    ensure!(
        connected["connected"] == true,
        "connect failed: {connected}"
    );
    peer.set_nonblocking(true)?;
    let mut device = PairDevice {
        socket: peer,
        inbound: VecDeque::new(),
        send_errors: 0,
        outbound: VecDeque::new(),
    };
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 0xd0d0;
    let mut iface = Interface::new(cfg, &mut device, StackInstant::ZERO);
    let local = Ipv4Addr::new(10, 8, 0, 2);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(local.into(), 32)).unwrap());
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(10, 8, 0, 1))
        .unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let mut handles = Vec::new();
    for i in 0..args.tcp_flows {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024 * 1024]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        );
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        socket.connect(
            iface.context(),
            (args.target, args.tcp_port),
            (local, 10000 + i as u16),
        )?;
        handles.push(sockets.add(socket));
    }
    let start = Instant::now();
    let mut buffer = [0; 65540];
    let mut bytes = 0u64;
    let mut udp_sent = 0u64;
    let mut udp_received = 0u64;
    let mut udp_duplicate_replies = 0u64;
    let mut udp_replies_per_flow = vec![0u64; args.udp_flows];
    let mut rtts = Vec::new();
    let mut established = vec![false; handles.len()];
    let mut connects = Vec::new();
    let mut samples = Vec::new();
    let mut previous_bytes = 0;
    let mut next_second = 1;
    let mut next_udp = Duration::ZERO;
    let mut seen = std::collections::HashSet::new();
    let measurement = Duration::from_secs(args.seconds);
    let mut tcp_download =
        (!handles.is_empty() && !args.short_connections).then(TcpDownloadTiming::default);
    let drain = if args.udp_flows > 0 {
        Duration::from_secs(2)
    } else {
        Duration::ZERO
    };
    while start.elapsed() < measurement + drain {
        let elapsed = start.elapsed();
        device.flush();
        for _ in 0..512 {
            match device.socket.recv(&mut buffer) {
                Ok(n) if n >= 4 => {
                    let packet = &buffer[4..n];
                    if let Ok(udp) = parse_udp_v4(packet) {
                        if udp.src == args.target
                            && udp.src_port == args.udp_port
                            && udp.payload.len() == args.payload
                            && udp.payload[16..].iter().all(|b| *b == 0)
                        {
                            let seq = u64::from_be_bytes(udp.payload[..8].try_into().unwrap());
                            let sent = u64::from_be_bytes(udp.payload[8..16].try_into().unwrap());
                            if seq < udp_sent && seen.insert(seq) {
                                udp_received += 1;
                                udp_replies_per_flow[seq as usize % args.udp_flows] += 1;
                                rtts.push(
                                    start.elapsed().as_secs_f64() * 1000. - sent as f64 / 1e6,
                                );
                            } else if seq < udp_sent {
                                udp_duplicate_replies += 1;
                            }
                        }
                    } else {
                        device.inbound.push_back(packet.to_vec());
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let now = StackInstant::from_micros(elapsed.as_micros() as i64);
        iface.poll(now, &mut device, &mut sockets);
        for (i, handle) in handles.iter().enumerate() {
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            if socket.may_send() && !established[i] {
                established[i] = true;
                connects.push(elapsed.as_secs_f64() * 1000.);
                if args.short_connections {
                    socket.close();
                }
            }
            if socket.can_recv() {
                let count = socket.recv(|data| (data.len(), data.len()))? as u64;
                if elapsed < measurement {
                    if count > 0
                        && let Some(timing) = &mut tcp_download
                    {
                        // Polling can span the deadline, so timestamp the socket read itself.
                        timing.record_payload(start.elapsed(), measurement);
                    }
                    bytes += count;
                }
            }
        }
        if args.udp_flows > 0 && elapsed < measurement && elapsed >= next_udp {
            // Cap catch-up work so overload remains measurable instead of starving RX.
            for _ in 0..64 {
                if start.elapsed() < next_udp {
                    break;
                }
                let mut payload = vec![0; args.payload];
                payload[..8].copy_from_slice(&udp_sent.to_be_bytes());
                payload[8..16].copy_from_slice(&(start.elapsed().as_nanos() as u64).to_be_bytes());
                let packet = build_udp_v4(&UdpV4Packet {
                    src: local,
                    dst: args.target,
                    src_port: 30000 + (udp_sent % args.udp_flows as u64) as u16,
                    dst_port: args.udp_port,
                    payload,
                })?;
                let mut send = |packet: Vec<u8>| {
                    let mut frame = (libc::AF_INET as u32).to_be_bytes().to_vec();
                    frame.extend(packet);
                    if device.socket.send(&frame).is_err() {
                        device.send_errors += 1;
                    }
                };
                if args.fragment_udp {
                    for part in udp_fragments(&packet, udp_sent as u16) {
                        send(part);
                    }
                } else {
                    send(packet);
                }
                udp_sent += 1;
                next_udp = Duration::from_secs_f64(udp_sent as f64 / args.pps as f64);
            }
        }
        if elapsed < measurement && elapsed.as_secs() >= next_second {
            samples.push(serde_json::json!({"second": next_second, "goodput_mbps": (bytes - previous_bytes) as f64 * 8. / 1e6}));
            previous_bytes = bytes;
            next_second += 1;
        }
        let mut pollfd = libc::pollfd {
            fd: device.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // At most one millisecond idle; incoming packets wake immediately.
        unsafe {
            libc::poll(&mut pollfd, 1, 1);
        }
    }
    let elapsed = measurement.as_secs_f64();
    let closed = handles
        .iter()
        .enumerate()
        .filter(|(i, handle)| {
            established[*i]
                && matches!(
                    sockets.get::<tcp::Socket>(**handle).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                )
        })
        .count();
    let status = rpc(&args.control_sock, "get_status")?;
    rpc(&args.control_sock, "disconnect")?;
    let first_payload = tcp_download
        .as_ref()
        .and_then(|timing| timing.first_payload);
    let max_silence = tcp_download.map(|timing| timing.max_silence(measurement));
    let output = serde_json::json!({
        "schema_version": 1, "duration_s": elapsed,
        "goodput_mbps": bytes as f64 * 8. / elapsed / 1e6,
        "pps": udp_received as f64 / elapsed,
        "udp_sent": udp_sent, "udp_received": udp_received, "udp_duplicate_replies": udp_duplicate_replies,
        "udp_replies_per_flow": udp_replies_per_flow,
        "udp_offered_pps": udp_sent as f64 / elapsed,
        "udp_requested_pps": if args.udp_flows > 0 { args.pps } else { 0 },
        "udp_loss_fraction": if udp_sent == 0 { 0. } else { (udp_sent - udp_received) as f64 / udp_sent as f64 },
        "udp_rtt_ms": {"p50": percentile(&mut rtts, 0.5), "p99": percentile(&mut rtts, 0.99)},
        "connect_ms": {"p50": percentile(&mut connects, 0.5), "p99": percentile(&mut connects, 0.99)},
        "tcp_established": connects.len(), "tcp_requested": args.tcp_flows,
        "tcp_closed": closed,
        "tcp_download_first_payload_ms": first_payload.map(|d| d.as_secs_f64() * 1000.),
        "tcp_download_max_silence_ms": max_silence.map(|d| d.as_secs_f64() * 1000.),
        "tcp_download_max_silence_le_2s": max_silence.map(tcp_download_silence_within_limit),
        "driver_send_errors": device.send_errors, "status": status,
        "samples": samples,
    });
    std::fs::write(&args.output, serde_json::to_vec_pretty(&output)?)?;
    std::fs::remove_file(args.tun_sock)?;
    Ok(())
}
fn main() -> Result<()> {
    run(Args::parse())
}

fn udp_fragments(packet: &[u8], id: u16) -> Vec<Vec<u8>> {
    let payload = &packet[20..];
    let mut parts = Vec::new();
    for (i, part) in payload.chunks(1360).enumerate() {
        let mut ip = packet[..20].to_vec();
        ip.extend_from_slice(part);
        let len = ip.len() as u16;
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        let more = (i + 1) * 1360 < payload.len();
        let flags = (i * 1360 / 8) as u16 | if more { 0x2000 } else { 0 };
        ip[6..8].copy_from_slice(&flags.to_be_bytes());
        ip[10..12].fill(0);
        let sum = dodo_core::ipv4_udp::internet_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        parts.push(ip);
    }
    parts.reverse();
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_download_silence_includes_leading_interior_and_trailing_intervals() {
        let measurement = Duration::from_secs(90);
        for (deliveries, longest) in [([45, 65, 80], 45), ([10, 50, 70], 40), ([10, 20, 35], 55)] {
            let mut timing = TcpDownloadTiming::default();
            for delivery in deliveries {
                timing.record_payload(Duration::from_secs(delivery), measurement);
            }
            assert_eq!(
                timing.first_payload,
                Some(Duration::from_secs(deliveries[0]))
            );
            assert_eq!(
                timing.max_silence(measurement),
                Duration::from_secs(longest)
            );
        }
    }

    #[test]
    fn tcp_download_silence_limit_includes_exactly_two_seconds() {
        let two_seconds = Duration::from_secs(2);
        let tick = Duration::from_nanos(1);
        for (measurement, delivery, within_limit) in [
            (2 * (two_seconds - tick), two_seconds - tick, true),
            (2 * two_seconds, two_seconds, true),
            (2 * two_seconds, two_seconds - tick, false),
            (2 * two_seconds, two_seconds + tick, false),
        ] {
            let mut timing = TcpDownloadTiming::default();
            timing.record_payload(delivery, measurement);
            assert_eq!(
                tcp_download_silence_within_limit(timing.max_silence(measurement)),
                within_limit
            );
        }
    }

    #[test]
    fn tcp_download_without_payload_is_silent_for_the_full_measurement() {
        let measurement = Duration::from_secs(90);
        let mut timing = TcpDownloadTiming::default();
        assert_eq!(timing.max_silence(Duration::ZERO), Duration::ZERO);
        timing.record_payload(measurement, measurement);
        timing.record_payload(measurement + Duration::from_nanos(1), measurement);
        assert_eq!(timing.first_payload, None);
        assert_eq!(timing.max_silence(measurement), measurement);
    }

    #[test]
    fn reversed_3000_byte_udp_fragments_reassemble_exactly() {
        let packet = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(198, 18, 0, 1),
            src_port: 30000,
            dst_port: 5202,
            payload: vec![7; 3000],
        })
        .unwrap();
        let parts = udp_fragments(&packet, 42);
        assert_eq!(parts.len(), 3);
        let mut assembler = dodo_core::ipv4_frag::Reassembler::new();
        let mut result = None;
        for part in parts {
            assert!(part.len() <= 1380);
            assert_eq!(dodo_core::ipv4_udp::internet_checksum(&part[..20]), 0);
            result = assembler.push(&part, Instant::now());
        }
        assert_eq!(
            parse_udp_v4(&result.unwrap()).unwrap().payload,
            vec![7; 3000]
        );
    }

    #[test]
    fn mock_tun_backpressure_does_not_promise_a_transmit_token() {
        let (socket, peer) = UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut device = PairDevice {
            socket,
            inbound: VecDeque::new(),
            send_errors: 0,
            outbound: VecDeque::new(),
        };
        while device.socket.send(&[0; 1504]).is_ok() {}
        for _ in 0..64 {
            phy::TxToken::consume(device.transmit(StackInstant::ZERO).unwrap(), 1500, |data| {
                data.fill(7)
            });
        }
        assert!(device.transmit(StackInstant::ZERO).is_none());
        device.inbound.push_back(vec![1, 2, 3]);
        assert!(device.receive(StackInstant::ZERO).is_none());
        assert_eq!(device.inbound.len(), 1);
        while peer.recv(&mut [0; 1504]).is_ok() {}
        device.flush();
        assert!(device.transmit(StackInstant::ZERO).is_some());
        assert!(device.receive(StackInstant::ZERO).is_some());
        assert_eq!(device.send_errors, 0);
    }
    #[test]
    fn percentiles_report_missing_samples_and_nearest_rank() {
        assert_eq!(percentile(&mut [], 0.99), None);
        assert_eq!(percentile(&mut [40., 10., 30., 20.], 0.5), Some(20.));
        assert_eq!(percentile(&mut [40., 10., 30., 20.], 0.99), Some(40.));
    }
}
