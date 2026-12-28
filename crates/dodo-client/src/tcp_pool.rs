use anyhow::{Context, Result, ensure};
use dodo_core::capacity::{ClientCapacity, ClientLimits, Resources, ServerCapabilities};
use dodo_transport::{Connection, Limits, StreamKind};
use std::{net::SocketAddr, sync::Arc, time::Duration};

pub(crate) fn resolve_limits(
    capacity: &ClientCapacity,
    resources: &Resources,
    peer: Option<&ServerCapabilities>,
    protocol: &str,
    capsules: bool,
    ping_elapsed: Duration,
) -> ClientLimits {
    // Elastic owners establish only the stable prefix before login completes.
    // The authenticated SHARE response, not pre-auth PING latency, widens it.
    if protocol == "h2"
        && capacity.tcp_channels.is_none()
        && peer.is_some_and(|p| {
            p.features
                .iter()
                .any(|f| f == dodo_transport::POOL_FAIR_FEATURE)
        })
    {
        return capacity.resolve(resources, peer);
    }
    // The control PING waits for H2 response headers before sending its body,
    // so it takes about two RTTs on an idle connection. Keep the ordinary
    // four-channel automatic setting below roughly 100 ms RTT.
    if capacity.tcp_channels.is_none()
        && protocol == "h2"
        && capsules
        && ping_elapsed >= Duration::from_millis(200)
    {
        let mut widened = capacity.clone();
        widened.tcp_channels = Some(8);
        return widened.resolve(resources, peer);
    }
    capacity.resolve(resources, peer)
}

/// If construction is cancelled, close all sockets already opened.
struct Building(Vec<Connection>);
impl Drop for Building {
    fn drop(&mut self) {
        for c in &self.0 {
            c.close(0u32.into(), b"pool build cancelled");
        }
    }
}

const DEFAULT_ROTATE_SECS: u64 = 1800;
const SHARE_POLL: Duration = Duration::from_secs(5);

pub(crate) struct FairShare {
    max_total: usize,
    physical_slots: usize,
}

pub(crate) fn fair_share(
    capacity: &ClientCapacity,
    resources: &Resources,
    peer: Option<&ServerCapabilities>,
    tcp_connect: bool,
    base: u32,
) -> Option<FairShare> {
    let peer = peer?;
    if !tcp_connect
        || base != 4
        || capacity.tcp_channels.is_some()
        || !peer
            .features
            .iter()
            .any(|f| f == dodo_transport::POOL_FAIR_FEATURE)
    {
        return None;
    }
    // PONG only grants the fixed pool. Reapply all local bounds to the
    // largest possible SHARE grant before attempting any optional dials.
    let mut expanded = peer.clone();
    expanded.max_tcp_channels = 8;
    let mut desired = capacity.clone();
    desired.tcp_channels = Some(8);
    let limits = desired.resolve(resources, Some(&expanded));
    (limits.tcp_channels > base).then_some(FairShare {
        max_total: limits.tcp_channels as usize,
        physical_slots: limits.transport_connections.saturating_sub(1) as usize,
    })
}

async fn query_share(control: &Connection, current: usize) -> Result<(usize, Option<String>)> {
    let (mut send, mut recv) = control.open_stream(StreamKind::Pool).await?;
    send.write_all(format!("SHARE {current}\n").as_bytes())
        .await?;
    send.finish()?;
    let reply = recv.read_to_end(1024).await?;
    let mut fields = std::str::from_utf8(&reply)?.split_ascii_whitespace();
    ensure!(fields.next() == Some("SHARE"), "unexpected pool reply");
    let target = fields.next().context("missing pool target")?.parse()?;
    let ticket = fields.next().map(str::to_owned);
    ensure!(fields.next().is_none(), "unexpected pool ticket count");
    Ok((target, ticket))
}

fn rotate_interval_secs() -> u64 {
    std::env::var("DODO_H2_ROTATE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_ROTATE_SECS)
}

pub async fn connect(
    control: Connection,
    peer: SocketAddr,
    name: &str,
    tls: Arc<rustls::ClientConfig>,
    limits: Limits,
    count: u32,
    protector: Option<Arc<dyn dodo_core::SocketProtector>>,
) -> Result<Connection> {
    connect_with_rotation(control, peer, name, tls, limits, count, protector, false).await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_with_rotation(
    control: Connection,
    peer: SocketAddr,
    name: &str,
    tls: Arc<rustls::ClientConfig>,
    limits: Limits,
    count: u32,
    protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    pool_rotate: bool,
) -> Result<Connection> {
    connect_with_policy(
        control,
        peer,
        name,
        tls,
        limits,
        count,
        protector,
        pool_rotate,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_with_policy(
    control: Connection,
    peer: SocketAddr,
    name: &str,
    tls: Arc<rustls::ClientConfig>,
    limits: Limits,
    count: u32,
    protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    pool_rotate: bool,
    share: Option<FairShare>,
) -> Result<Connection> {
    let mut building = Building(vec![control.clone()]);
    let (mut send, mut recv) = control.open_stream(StreamKind::Pool).await?;
    send.write_all(format!("CREATE {count}\n").as_bytes())
        .await?;
    send.finish()?;
    let bytes = recv.read_to_end(8192).await?;
    let tickets: Vec<_> = std::str::from_utf8(&bytes)?
        .trim()
        .strip_prefix("POOL ")
        .context("server rejected TCP pool")?
        .split_whitespace()
        .collect();
    ensure!(tickets.len() == count as usize, "server pool size mismatch");
    control.set_receive_window(limits.connection_window.min(256 * 1024));
    let name = name.to_owned();
    // A retiring member may still own live streams. Its physical slot stays
    // charged until the H2 driver exits, including during growth and rotation.
    let physical = share
        .as_ref()
        .map(|s| Arc::new(tokio::sync::Semaphore::new(s.physical_slots)));
    let dial = async move |ticket: &str| -> Result<Connection> {
        let permit = physical
            .as_ref()
            .map(|slots| slots.clone().try_acquire_owned())
            .transpose()?;
        let c = dodo_transport::dial_h2_with_protector(
            peer,
            &name,
            tls.clone(),
            limits,
            protector.as_deref(),
        )
        .await?;
        let mut guard = Building(vec![c.clone()]);
        if let Some(permit) = permit {
            c.retain_resource_permit(permit)?;
        }
        let (mut send, mut recv) = c.open_stream(StreamKind::Ping).await?;
        send.write_all(format!("ATTACH {ticket}\n").as_bytes())
            .await?;
        send.finish()?;
        ensure!(
            recv.read_to_end(1024).await? == b"ATTACHED\n",
            "TCP member attach rejected"
        );
        guard.0.clear();
        Ok(c)
    };
    // Bounded, concurrent handshake waves; no per-packet or unbounded tasks.
    for wave in tickets.chunks(2) {
        let (a, b) = tokio::join!(dial(wave[0]), async {
            if wave.len() == 2 {
                dial(wave[1]).await.map(Some)
            } else {
                Ok(None)
            }
        });
        // Retain successful siblings even when another failed so cleanup closes them.
        if let Ok(ref c) = a {
            building.0.push(c.clone());
        }
        if let Ok(Some(ref c)) = b {
            building.0.push(c.clone());
        }
        a?;
        b?;
    }
    let result = Connection::pooled(control.clone(), building.0[1..].to_vec())?;
    building.0.clear();
    if let Connection::Pool(pool) = &result {
        let handshake_slots = Arc::new(tokio::sync::Semaphore::new(2));
        let rotate_secs = if pool_rotate {
            rotate_interval_secs()
        } else {
            0
        };
        for (slot, mut current) in pool.members().into_iter().enumerate() {
            let weak = Arc::downgrade(pool);
            let control = control.clone();
            let dial = dial.clone();
            let handshake_slots = handshake_slots.clone();
            tokio::spawn(async move {
                let stagger = Duration::from_secs(rotate_secs.saturating_add((slot as u64) * 37));
                loop {
                    let rotate = tokio::select! {
                        _ = control.closed() => break,
                        _ = current.closed() => false,
                        _ = tokio::time::sleep(stagger), if rotate_secs > 0 => true,
                    };
                    let command = if rotate { "ROTATE" } else { "REPLACE" };
                    let mut delay = if rotate { 0 } else { 1 };
                    loop {
                        let attach = async {
                            if delay != 0 {
                                tokio::time::sleep(Duration::from_millis(
                                    delay * 1000 + (slot as u64 * 137) % 500,
                                ))
                                .await;
                            }
                            let _slot = handshake_slots.acquire().await?;
                            let (mut send, mut recv) =
                                control.open_stream(StreamKind::Pool).await?;
                            send.write_all(format!("{command} {slot}\n").as_bytes())
                                .await?;
                            send.finish()?;
                            let reply = recv.read_to_end(1024).await?;
                            let ticket = std::str::from_utf8(&reply)?
                                .trim()
                                .strip_prefix("POOL ")
                                .context("pool ticket rejected")?;
                            dial(ticket).await
                        };
                        let deadline = Duration::from_secs(if rotate { 20 } else { delay + 15 });
                        let result = tokio::select! {
                            _ = control.closed() => return,
                            r = tokio::time::timeout(deadline, attach) => r,
                        };
                        if let Ok(Ok(c)) = result {
                            let Some(pool) = weak.upgrade() else {
                                c.close(0u32.into(), b"pool dropped");
                                return;
                            };
                            if rotate {
                                pool.rotate_member(slot, c.clone());
                            } else {
                                pool.replace(slot, c.clone());
                            }
                            current = c;
                            break;
                        }
                        // Rotation is optional. On failure keep the old member
                        // and its active streams until the next scheduled try.
                        if rotate {
                            break;
                        }
                        delay = (delay * 2).min(30);
                    }
                }
            });
        }
        if let Some(share) = share {
            // Extras carry CONNECT only. Keep the fixed members, UDP lanes,
            // and their repair loops independent of optional capacity.
            let weak = Arc::downgrade(pool);
            let base = count as usize;
            tokio::spawn(async move {
                let mut last_rotation = tokio::time::Instant::now();
                let mut rotation_interval = Duration::from_secs(rotate_secs);
                loop {
                    let current = {
                        let Some(pool) = weak.upgrade() else { return };
                        pool.prune_extras();
                        base + pool.extra_count()
                    };
                    let adjust = async {
                        let (target, ticket) = query_share(&control, current).await?;
                        let target = target.min(share.max_total);
                        if target < current {
                            if let Some(pool) = weak.upgrade() {
                                pool.trim_extras(target.saturating_sub(base));
                            }
                        } else if target > current {
                            if let Some(ticket) = ticket {
                                let _slot = handshake_slots.acquire().await?;
                                let c = dial(&ticket).await?;
                                if let Some(pool) = weak.upgrade() {
                                    pool.push_extra(c);
                                    return Ok(true);
                                }
                                c.close(0u32.into(), b"pool dropped");
                            }
                        } else if rotate_secs > 0
                            && current > base
                            && last_rotation.elapsed() >= rotation_interval
                        {
                            if let Some(pool) = weak.upgrade() {
                                pool.retire_oldest_extra();
                                last_rotation = tokio::time::Instant::now();
                                rotation_interval =
                                    Duration::from_secs(rotate_secs) / (current - base) as u32;
                                return Ok(true);
                            }
                        }
                        Ok::<_, anyhow::Error>(false)
                    };
                    tokio::select! {
                        _ = control.closed() => return,
                        result = tokio::time::timeout(Duration::from_secs(20), adjust) => {
                            if matches!(result, Ok(Ok(true))) { continue; }
                        }
                    }
                    tokio::select! {
                        _ = control.closed() => return,
                        _ = tokio::time::sleep(SHARE_POLL) => {}
                    }
                }
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fair_share_requires_auto_connect_and_local_room() {
        let resources = Resources {
            memory_bytes: 8 << 30,
            fd_soft: 8192,
            fd_open: 32,
        };
        let mut peer = dodo_core::capacity::ServerCapacity::default()
            .resolve(&resources)
            .capabilities;
        peer.max_tcp_channels = 4;
        let mut capacity = ClientCapacity::default();
        assert!(fair_share(&capacity, &resources, Some(&peer), true, 4).is_none());
        peer.features.push(dodo_transport::POOL_FAIR_FEATURE.into());
        assert!(fair_share(&capacity, &resources, Some(&peer), false, 4).is_none());
        let grant = fair_share(&capacity, &resources, Some(&peer), true, 4).unwrap();
        assert_eq!(grant.max_total, 8);
        assert!(grant.max_total <= grant.physical_slots);
        for limited in [
            Resources {
                memory_bytes: 1 << 30,
                ..resources
            },
            Resources {
                fd_soft: 126,
                ..resources
            },
        ] {
            assert!(fair_share(&capacity, &limited, Some(&peer), true, 4).is_none());
        }
        capacity.tcp_channels = Some(4);
        assert!(fair_share(&capacity, &resources, Some(&peer), true, 4).is_none());
    }

    #[tokio::test]
    async fn elastic_members_grow_and_drain_without_replacing_base() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let tls = dodo_transport::server_tls(&spec)?;
        let server = async {
            let accept = async || {
                dodo_transport::accept_h2(
                    listener.accept().await?.0,
                    tls.clone(),
                    Limits::default(),
                )
                .await
            };
            let owner = accept().await?;
            let reply = async |request: &str, response: &str| -> Result<()> {
                let (mut send, mut recv) = owner.accept_stream(StreamKind::Pool).await?;
                assert_eq!(recv.read_to_end(1024).await?, request.as_bytes());
                send.write_all(response.as_bytes()).await?;
                send.finish()
            };
            let attach = async |ticket: &str| -> Result<Connection> {
                let member = accept().await?;
                let (mut send, mut recv) = member.accept_stream(StreamKind::Ping).await?;
                assert_eq!(
                    recv.read_to_end(1024).await?,
                    format!("ATTACH {ticket}\n").as_bytes()
                );
                send.write_all(b"ATTACHED\n").await?;
                send.finish()?;
                Ok(member)
            };
            reply("CREATE 1\n", "POOL base\n").await?;
            let base = attach("base").await?;
            reply("SHARE 1\n", "SHARE 3 first\n").await?;
            let first = attach("first").await?;
            reply("SHARE 2\n", "SHARE 3 second\n").await?;
            let second = attach("second").await?;
            reply("SHARE 3\n", "SHARE 1\n").await?;
            tokio::join!(first.closed(), second.closed());
            Ok::<_, anyhow::Error>((owner, base))
        };
        let client = async {
            let tls = dodo_transport::client_tls(&spec)?;
            let control =
                dodo_transport::dial_h2(addr, "localhost", tls.clone(), Limits::default()).await?;
            connect_with_policy(
                control,
                addr,
                "localhost",
                tls,
                Limits::default(),
                1,
                None,
                false,
                Some(FairShare {
                    max_total: 3,
                    physical_slots: 3,
                }),
            )
            .await
        };
        let ((owner, base), pooled) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await??;
        assert_eq!(pooled.data_channels(), 1);
        assert!(owner.close_reason().is_none() && base.close_reason().is_none());
        pooled.close(0u32.into(), b"done");
        Ok(())
    }

    #[test]
    fn slow_h2_capsule_pool_only_widens_automatic_capacity_within_limits() {
        let mut resources = Resources {
            memory_bytes: 8 * 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let capacity = ClientCapacity::default();
        let mut peer = dodo_core::capacity::ServerCapacity::default()
            .resolve(&resources)
            .capabilities;
        let resolve = |capacity: &ClientCapacity,
                       resources: &Resources,
                       peer: Option<&ServerCapabilities>,
                       protocol,
                       capsules,
                       ms| {
            resolve_limits(
                capacity,
                resources,
                peer,
                protocol,
                capsules,
                Duration::from_millis(ms),
            )
            .tcp_channels
        };
        assert_eq!(
            resolve(&capacity, &resources, Some(&peer), "h2", true, 199),
            4
        );
        assert_eq!(
            resolve(&capacity, &resources, Some(&peer), "h2", true, 200),
            8
        );
        assert_eq!(
            resolve(&capacity, &resources, Some(&peer), "h2", false, 300),
            4
        );
        assert_eq!(
            resolve(&capacity, &resources, Some(&peer), "h3", true, 300),
            4
        );
        assert_eq!(resolve(&capacity, &resources, None, "h2", true, 300), 0);
        assert_eq!(capacity.tcp_channels, None);

        for channels in [1, 4, 9] {
            let explicit = ClientCapacity {
                tcp_channels: Some(channels),
                ..ClientCapacity::default()
            };
            assert_eq!(
                resolve(&explicit, &resources, Some(&peer), "h2", true, 300),
                channels
            );
        }
        peer.max_tcp_channels = 6;
        assert_eq!(
            resolve(&capacity, &resources, Some(&peer), "h2", true, 300),
            6
        );
        peer.max_tcp_channels = 16;
        let widened = ClientCapacity {
            tcp_channels: Some(8),
            ..ClientCapacity::default()
        };
        let mut memory_limited = resources;
        memory_limited.memory_bytes = 128 * 1024 * 1024;
        resources.fd_soft = resources.fd_open + 32 + 3;
        for (local, limit) in [(&memory_limited, 7), (&resources, 3)] {
            let expected = widened.resolve(local, Some(&peer)).tcp_channels;
            assert!(expected <= limit);
            assert_eq!(
                resolve(&capacity, local, Some(&peer), "h2", true, 300),
                expected
            );
        }
    }

    #[tokio::test]
    async fn data_members_repair_without_closing_control_or_replaying_streams() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = dodo_transport::server_tls(&spec).unwrap();
        let (events, mut received) = tokio::sync::mpsc::channel(8);
        let server = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            let mut first = true;
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let tls = tls.clone();
                let events = events.clone();
                let expected = if first {
                    StreamKind::Pool
                } else {
                    StreamKind::Ping
                };
                first = false;
                sessions.spawn(async move {
                    let c = dodo_transport::accept_h2(socket, tls, Limits::default())
                        .await
                        .unwrap();
                    let (kind, mut send, mut recv) = c.accept_any(expected).await.unwrap();
                    let request = recv.read_to_end(1024).await.unwrap();
                    if kind == StreamKind::Pool {
                        assert_eq!(request, b"CREATE 2\n");
                        send.write_all(b"POOL ticket-0 ticket-1\n").await.unwrap();
                        send.finish().unwrap();
                        while let Ok((mut send, mut recv)) = c.accept_stream(StreamKind::Pool).await
                        {
                            let request = recv.read_to_end(1024).await.unwrap();
                            assert_eq!(request, b"REPLACE 0\n");
                            send.write_all(b"POOL repair-0\n").await.unwrap();
                            send.finish().unwrap();
                        }
                    } else {
                        assert_eq!(kind, StreamKind::Ping);
                        let ticket = String::from_utf8(request).unwrap();
                        send.write_all(b"ATTACHED\n").await.unwrap();
                        send.finish().unwrap();
                        events.send((ticket, c.clone())).await.unwrap();
                        while let Ok((mut send, mut recv)) = c.accept_bi().await {
                            let body = recv.read_to_end(1024).await.unwrap();
                            send.write_all(&body).await.unwrap();
                            send.finish().unwrap();
                        }
                    }
                });
            }
        });
        let client_tls = dodo_transport::client_tls(&spec).unwrap();
        let control =
            dodo_transport::dial_h2(addr, "localhost", client_tls.clone(), Limits::default())
                .await
                .unwrap();
        let pool = connect(
            control.clone(),
            addr,
            "localhost",
            client_tls,
            Limits::default(),
            2,
            None,
        )
        .await
        .unwrap();
        let first = received.recv().await.unwrap();
        let second = received.recv().await.unwrap();
        let broken = if first.0.contains("ticket-0") {
            first.1
        } else {
            second.1
        };
        for _ in 0..2 {
            let (mut send, mut recv) = pool.open_bi().await.unwrap();
            send.write_all(b"before").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1024).await.unwrap(), b"before");
        }
        broken.close(0u32.into(), b"test member fault");
        let (ticket, repaired) =
            tokio::time::timeout(std::time::Duration::from_secs(5), received.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(ticket, "ATTACH repair-0\n");
        assert!(control.close_reason().is_none());
        // The attach response and pool publication are separate scheduling steps.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while pool.data_channels() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        for _ in 0..2 {
            let (mut send, mut recv) = pool.open_bi().await.unwrap();
            send.write_all(b"after").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1024).await.unwrap(), b"after");
        }
        pool.close(0u32.into(), b"done");
        tokio::time::timeout(std::time::Duration::from_secs(2), repaired.closed())
            .await
            .unwrap();
        server.abort();
        let _ = server.await;
    }
}
