//! Intercept only the virtual peer, before reserved-address classification.
use super::*;
use dodo_core::{TcpEgress, TcpRelay, UdpV4Packet, build_udp_v4, tcp_relay};
use dodo_dns_stub::{
    LocalAnswer, Zone, build_a_response, build_nodata_response, nxdomain_or_empty,
};
use std::{net::Ipv4Addr, sync::Weak};
use tokio::{sync::mpsc, task::JoinSet};

#[derive(Clone)]
pub struct VirtualDns {
    pub(super) state: Weak<Mutex<AppState>>,
    pub(super) zone: Arc<Zone>,
    pub(super) peer: Ipv4Addr,
    pub(super) local: Ipv4Addr,
}

impl VirtualDns {
    pub(crate) fn interceptor(self, replies: mpsc::Sender<Vec<u8>>) -> Interceptor {
        let tcp = TcpRelay::with_egress_and_limit(
            replies.clone(),
            TcpEgress::Tunnel(Arc::new(self.clone())),
            64,
        );
        Interceptor {
            handler: self,
            replies,
            tcp,
            queries: JoinSet::new(),
        }
    }
    async fn answer(&self, q: &[u8]) -> Vec<u8> {
        let error = |code| nxdomain_or_empty(q, code);
        let Some(state) = self.state.upgrade() else {
            return error(2);
        };
        let Ok((name, kind, class, _)) = dodo_dns_stub::parse_question(q, 12) else {
            return error(1);
        };
        if q[2] & 0x80 != 0 || q[4..6] != [0, 1] || class != 1 {
            return error(1);
        }
        {
            let st = state.lock().await;
            if !st.connected {
                return error(2);
            }
            if st.ipv6.filter_aaaa && matches!(kind, 28 | 64 | 65) {
                return build_nodata_response(q);
            }
        }
        if kind != 1 {
            return match dodo_dns_stub::handle_query(q, &self.zone) {
                Ok(LocalAnswer::Packet(p)) => p,
                _ => forward_other(&state, q, &name)
                    .await
                    .unwrap_or_else(|_| error(2)),
            };
        }
        match do_dns_query(&state, &name).await {
            Ok(ControlResponse::DnsQueryResult { ips, .. }) => {
                let ips = ips
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect::<Vec<_>>();
                build_a_response(q, &ips)
            }
            Err(e) if dns_stub::is_finished_dns_err(&e) => error(3),
            _ => error(2),
        }
    }
}

// Reuse the relay's TCP state machine (reassembly, retransmission, FIN).
impl tcp_relay::TunnelOpener for VirtualDns {
    fn connect(&self, _: std::net::SocketAddrV4) -> tcp_relay::ConnectFuture<'_> {
        let handler = self.clone();
        Box::pin(async move {
            let (socket, mut server) = tokio::io::duplex(8192);
            let (r, w) = tokio::io::split(socket);
            let task = tokio::spawn(async move {
                loop {
                    let n = server.read_u16().await? as usize;
                    if !(12..=4096).contains(&n) {
                        break;
                    }
                    let mut query = vec![0; n];
                    server.read_exact(&mut query).await?;
                    let answer = handler.answer(&query).await;
                    server.write_u16(answer.len() as u16).await?;
                    server.write_all(&answer).await?;
                }
                Ok::<_, io::Error>(())
            });
            Ok(tcp_relay::EgressStream::new(
                Box::new(r),
                Box::new(w),
                Some(Box::new(move || task.abort())),
            ))
        })
    }
}
pub(crate) struct Interceptor {
    handler: VirtualDns,
    replies: mpsc::Sender<Vec<u8>>,
    tcp: TcpRelay,
    queries: JoinSet<()>,
}
impl Interceptor {
    pub fn local_ip(&self) -> Ipv4Addr {
        self.handler.local
    }
    pub fn intercept(&mut self, packet: &[u8]) -> bool {
        let peer = self.handler.peer;
        if packet.get(16..20) != Some(peer.octets().as_slice()) || packet[0] >> 4 != 4 {
            return false;
        }
        if let Ok(tcp) = dodo_core::view_tcp_v4(packet) {
            match tcp.dst_port {
                853 => {
                    if let Some(rst) = crate::flow_mux::reset_for(packet) {
                        let _ = self.replies.try_send(rst);
                    }
                }
                53 => {
                    let _ = self.tcp.try_handle(packet);
                }
                _ => return false,
            }
            return true;
        }
        let Ok(udp) = dodo_core::view_udp_v4(packet) else {
            return false;
        };
        if udp.dst_port != 53 {
            return false;
        }
        while self.queries.try_join_next().is_some() {}
        let mut reply = UdpV4Packet {
            src: peer,
            src_port: 53,
            dst: udp.src,
            dst_port: udp.src_port,
            payload: Vec::new(),
        };
        if udp.payload.len() > 4096 || self.queries.len() >= 128 {
            reply.payload = nxdomain_or_empty(udp.payload, 2);
            if let Ok(p) = build_udp_v4(&reply) {
                let _ = self.replies.try_send(p);
            }
            return true;
        }
        let q = udp.payload.to_vec();
        let handler = self.handler.clone();
        let tx = self.replies.clone();
        self.queries.spawn(async move {
            reply.payload = handler.answer(&q).await;
            if let Ok(packet) = build_udp_v4(&reply) {
                let _ = tx.send(packet).await;
            }
        });
        true
    }
}

// Socket-free UDP forwarding on an independent reliable IP stream. A slow
// resolver must not monopolize the shared toolbox stream or the TUN reader.
async fn via_tunnel(
    conn: &Connection,
    local: Ipv4Addr,
    server: SocketAddr,
    q: &[u8],
) -> Result<Vec<u8>> {
    let SocketAddr::V4(server) = server else {
        anyhow::bail!("IPv4 DNS required")
    };
    let sport = next_dns_sport();
    let packet = build_udp_v4(&UdpV4Packet {
        src: local,
        dst: *server.ip(),
        src_port: sport,
        dst_port: server.port(),
        payload: q.to_vec(),
    })?;
    let mut stream = tunnel::open_tunnel(conn).await?;
    tunnel::send_ip_frame(&mut stream.send, &packet).await?;
    loop {
        let (kind, frame) = tunnel::read_one_frame(&mut stream.recv, &mut stream.recv_buf).await?;
        if kind == dodo_core::FRAME_TYPE_IP
            && let Ok(p) = dodo_core::view_udp_v4(&frame)
            && p.src == *server.ip()
            && p.src_port == server.port()
            && p.dst_port == sport
            && matches_query(q, p.payload)
        {
            return Ok(p.payload.to_vec());
        }
    }
}
fn matches_query(query: &[u8], response: &[u8]) -> bool {
    response.len() >= 12
        && response[2] & 0x80 != 0
        && response[..2] == query[..2]
        && matches!((dodo_dns_stub::parse_question(query,12),dodo_dns_stub::parse_question(response,12)),
         (Ok((name,ty,class,_)),Ok((other,t,c,_))) if name.eq_ignore_ascii_case(&other) && ty==t && class==c)
}
pub(super) async fn lookup_a(
    state: &SharedState,
    name: &str,
    primary: SocketAddr,
) -> Result<(Ipv4Addr, String)> {
    let (conn, local) = {
        let st = state.lock().await;
        (
            st.connection.clone().context("no DNS tunnel")?,
            st.platform.as_ref().context("no platform")?.local_ip(),
        )
    };
    let conn = &conn;
    let ask = |server| async move {
        let id = dns_stub::fresh_dns_id();
        let q = dns_stub::build_a_query_with_id(name, id)?;
        let answer =
            tokio::time::timeout(TUNNEL_DNS_WAIT, via_tunnel(conn, local, server, &q)).await??;
        Ok::<_, anyhow::Error>((
            dns_stub::parse_a_answer_for(&answer, id, name)?,
            format!("tunnel:{server}"),
        ))
    };
    let Some(other) = dns_stub::public_dns_hedge(primary).into_iter().next() else {
        return ask(primary).await;
    };
    let primary = ask(primary);
    tokio::pin!(primary);
    tokio::select! {
        result = &mut primary => return result,
        _ = tokio::time::sleep(TUNNEL_DNS_HEDGE) => {}
    }
    let hedge = ask(other);
    tokio::pin!(hedge);
    tokio::select! {
        result = &mut primary => match result {
            Err(e) if !dns_stub::is_finished_dns_err(&e) => hedge.await,
            result => result,
        },
        result = &mut hedge => match result {
            Ok(answer) => Ok(answer),
            Err(_) => primary.await,
        },
    }
}

async fn forward_other(state: &SharedState, q: &[u8], name: &str) -> Result<Vec<u8>> {
    let (route, conn, local, protector, mut epoch) = {
        let st = state.lock().await;
        (
            dodo_core::resolve_dns_route_with(
                &st.config_doc,
                &st.rules,
                name,
                st.system_dns.as_deref(),
            ),
            st.connection.clone().context("DNS paused")?,
            st.platform.as_ref().context("no platform")?.local_ip(),
            st.socket_protector.clone().context("no protector")?,
            st.dns_epoch.subscribe(),
        )
    };
    anyhow::ensure!(!route.reject, "DNS rejected");
    let server = route.server.parse()?;
    let forward = async {
        if route.via_tunnel {
            return via_tunnel(&conn, local, server, q).await;
        }
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        protector.protect(socket.as_raw_fd())?;
        socket.connect(server).await?;
        socket.send(q).await?;
        let mut buf = [0; 4096];
        loop {
            let n = socket.recv(&mut buf).await?;
            if matches_query(q, &buf[..n]) {
                return Ok(buf[..n].to_vec());
            }
        }
    };
    tokio::select! {
        biased;
        _ = epoch.changed() => Err(anyhow::Error::new(DnsPaused)),
        result = tokio::time::timeout(TUNNEL_DNS_WAIT, forward) => result?,
    }
}
