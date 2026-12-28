//! Authenticated members share their owner's lifetime and admission budget.
use anyhow::{Context, Result, ensure};
use dodo_transport::{Connection, H2Session};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak, atomic::AtomicUsize},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

use crate::{capacity::ServerRuntime, udp_pool::GroupUdp};

// Each session task owns its physical connection. Pool bookkeeping must not
// retain the socket permit once that task and its H2 driver have gone away.
#[derive(Clone, Default)]
struct Member {
    current: Weak<H2Session>,
    draining: Weak<H2Session>,
}

impl Member {
    fn live(reference: &Weak<H2Session>) -> Option<Connection> {
        reference
            .upgrade()
            .map(Connection::H2)
            .filter(|c| c.close_reason().is_none())
    }

    fn attach(&mut self, connection: &Connection) -> Result<()> {
        let Connection::H2(next) = connection else {
            anyhow::bail!("pool member requires H2");
        };
        if Self::live(&self.current).is_some() {
            // Bound parallel drains without cutting off a long download. A
            // rejected new ATTACH leaves both existing connections intact.
            ensure!(
                Self::live(&self.draining).is_none(),
                "member still draining"
            );
            self.draining = self.current.clone();
        }
        self.current = Arc::downgrade(next);
        Ok(())
    }

    fn close(&self) {
        for reference in [&self.current, &self.draining] {
            if let Some(conn) = Self::live(reference) {
                conn.close(0u32.into(), b"owner session closed");
            }
        }
    }
}

pub struct Group {
    pub owner: Connection,
    pub streams: Arc<Semaphore>,
    pub connects: Arc<AtomicUsize>,
    members: Mutex<Vec<Member>>,
    extras: Mutex<Vec<Weak<H2Session>>>,
    udp_enabled: bool,
    udp: Mutex<Option<Arc<GroupUdp>>>,
}
impl Group {
    pub fn member_count(&self) -> u32 {
        self.members.lock().unwrap().len() as u32
    }
    pub fn is_extra(&self, conn: &Connection) -> bool {
        self.extras
            .lock()
            .unwrap()
            .iter()
            .filter_map(Member::live)
            .any(|c| c.stable_id() == conn.stable_id())
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    pub fn udp(&self, runtime: &ServerRuntime) -> Result<Arc<GroupUdp>> {
        let mut shared = self.udp.lock().unwrap();
        ensure!(
            self.udp_enabled && !self.streams.is_closed(),
            "UDP pool unavailable"
        );
        if let Some(udp) = &*shared {
            return Ok(udp.clone());
        }
        let udp = Arc::new(GroupUdp::new(runtime)?);
        *shared = Some(udp.clone());
        Ok(udp)
    }

    pub fn close(&self) {
        self.streams.close();
        if let Some(udp) = self.udp.lock().unwrap().take() {
            udp.close();
        }
        for conn in self.extras.lock().unwrap().iter().filter_map(Member::live) {
            conn.close(0u32.into(), b"owner session closed");
        }
        for member in self.members.lock().unwrap().iter() {
            member.close();
        }
    }
}
struct Ticket {
    group: Arc<Group>,
    slot: Option<usize>,
    expires: Instant,
}
#[derive(Default)]
pub struct Pools {
    groups: HashMap<usize, Arc<Group>>,
    tickets: HashMap<String, Ticket>,
}
impl Pools {
    pub fn create(
        &mut self,
        owner: Connection,
        count: usize,
        max: usize,
        streams: usize,
    ) -> Result<Vec<String>> {
        self.create_with_udp(
            owner,
            count,
            max,
            streams,
            false,
            Arc::new(AtomicUsize::new(0)),
        )
    }

    pub fn create_with_udp(
        &mut self,
        owner: Connection,
        count: usize,
        max: usize,
        streams: usize,
        udp_enabled: bool,
        connects: Arc<AtomicUsize>,
    ) -> Result<Vec<String>> {
        ensure!(
            count > 0 && count <= max,
            "data channel count exceeds server capacity ({max})"
        );
        ensure!(
            !self.groups.contains_key(&owner.stable_id()),
            "pool already created"
        );
        let group = Arc::new(Group {
            owner: owner.clone(),
            streams: Arc::new(Semaphore::new(streams)),
            connects,
            extras: Mutex::new(Vec::new()),
            members: Mutex::new(vec![Member::default(); count]),
            udp_enabled,
            udp: Mutex::new(None),
        });
        let tickets = (0..count)
            .map(|slot| {
                let token = uuid::Uuid::new_v4().to_string();
                self.tickets.insert(
                    token.clone(),
                    Ticket {
                        group: group.clone(),
                        slot: Some(slot),
                        expires: Instant::now() + Duration::from_secs(300),
                    },
                );
                token
            })
            .collect();
        self.groups.insert(owner.stable_id(), group);
        Ok(tickets)
    }
    /// One short-lived offer per owner. Issuing an offer never changes
    /// membership, and the target is checked again after the TLS handshake.
    pub fn share(
        &mut self,
        id: usize,
        reported: usize,
        runtime: &ServerRuntime,
        online: usize,
    ) -> Result<String> {
        let group = self.groups.get(&id).context("unknown pool")?.clone();
        let base = group.member_count() as usize;
        ensure!(
            runtime.elastic_enabled() && base == crate::capacity::BASE_CHANNELS,
            "ineligible pool"
        );
        let target = runtime.channel_target(online);
        self.tickets
            .retain(|_, t| t.slot.is_some() || t.group.owner.stable_id() != id);
        let mut extras = group.extras.lock().unwrap();
        extras.retain(|weak| Member::live(weak).is_some());
        let live = base + extras.len();
        drop(extras);
        // Draining streams still hold their reservation. Do not issue more
        // tickets for the same capacity until the old driver has gone away.
        if reported >= target || live >= target || reported != live {
            return Ok(format!("SHARE {target}\n"));
        }
        let token = uuid::Uuid::new_v4().to_string();
        self.tickets.insert(
            token.clone(),
            Ticket {
                group,
                slot: None,
                expires: Instant::now() + Duration::from_secs(30),
            },
        );
        Ok(format!("SHARE {target} {token}\n"))
    }

    #[cfg(test)]
    pub fn attach(&mut self, token: &str, conn: Connection) -> Result<Arc<Group>> {
        self.attach_with_budget(token, conn, None, 0)
    }

    pub fn attach_with_budget(
        &mut self,
        token: &str,
        conn: Connection,
        runtime: Option<&ServerRuntime>,
        online: usize,
    ) -> Result<Arc<Group>> {
        let ticket = self
            .tickets
            .remove(token)
            .context("invalid or consumed attach ticket")?;
        ensure!(
            ticket.expires > Instant::now() && ticket.group.owner.close_reason().is_none(),
            "expired pool ticket"
        );
        ensure!(
            self.groups.contains_key(&ticket.group.owner.stable_id()),
            "pool ended"
        );
        if let Some(slot) = ticket.slot {
            let mut members = ticket.group.members.lock().unwrap();
            let member = &mut members[slot];
            // Limit simultaneous outstanding rotations to the two reserved
            // handshakes, even when every old member has a long download.
            if let Some(runtime) = runtime.filter(|r| r.elastic_enabled())
                && let Some(old) = Member::live(&member.current)
            {
                let permit = runtime.rotation_drains.clone().try_acquire_owned()?;
                member.attach(&conn)?;
                old.retain_resource_permit(permit)?;
            } else {
                member.attach(&conn)?;
            }
        } else {
            let runtime = runtime.context("missing pool budget")?;
            let Connection::H2(session) = &conn else {
                anyhow::bail!("elastic member requires H2")
            };
            let base = ticket.group.member_count() as usize;
            let mut extra = ticket.group.extras.lock().unwrap();
            extra.retain(|weak| Member::live(weak).is_some());
            ensure!(
                base + extra.len() < runtime.channel_target(online),
                "share reduced"
            );
            if base + extra.len() >= runtime.limits.capabilities.max_tcp_channels as usize {
                conn.reassign_h2_budget(
                    runtime.extra_budget().context("elastic pool at capacity")?,
                )?;
            }
            extra.push(Arc::downgrade(session));
        }
        Ok(ticket.group)
    }
    pub fn group(&self, id: usize) -> Option<Arc<Group>> {
        self.groups.get(&id).cloned()
    }
    pub fn replace_ticket(&mut self, id: usize, slot: usize) -> Result<String> {
        self.issue_ticket(id, slot, true)
    }

    /// A ticket alone must not change live membership. The client keeps
    /// using its old connection until the new ATTACH response arrives.
    pub fn rotate_ticket(&mut self, id: usize, slot: usize) -> Result<String> {
        self.issue_ticket(id, slot, false)
    }

    fn issue_ticket(&mut self, id: usize, slot: usize, replace: bool) -> Result<String> {
        let group = self.groups.get(&id).context("unknown pool")?.clone();
        ensure!(group.owner.close_reason().is_none(), "pool ended");
        {
            let members = group.members.lock().unwrap();
            let member = members.get(slot).context("invalid member slot")?;
            if replace && let Some(old) = Member::live(&member.current) {
                old.close(0u32.into(), b"member replaced");
            }
        }
        self.tickets
            .retain(|_, t| !(t.group.owner.stable_id() == id && t.slot == Some(slot)));
        let token = uuid::Uuid::new_v4().to_string();
        self.tickets.insert(
            token.clone(),
            Ticket {
                group,
                slot: Some(slot),
                expires: Instant::now() + Duration::from_secs(30),
            },
        );
        Ok(token)
    }
    pub fn remove(&mut self, id: usize) {
        if let Some(group) = self.groups.remove(&id) {
            group.close();
        }
        self.tickets
            .retain(|_, t| t.group.owner.stable_id() != id && t.expires > Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn pair() -> (Connection, Connection) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                listener.local_addr().unwrap(),
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                dodo_transport::Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    dodo_transport::Limits::default(),
                )
                .await
            }
        );
        (client.unwrap(), server.unwrap())
    }

    #[tokio::test]
    async fn tickets_are_single_use_bounded_and_share_admission() {
        let (_client, owner) = pair().await;
        let mut pools = Pools::default();
        assert!(pools.create(owner.clone(), 0, 2, 3).is_err());
        assert!(pools.create(owner.clone(), 3, 2, 3).is_err());
        let tickets = pools.create(owner.clone(), 2, 2, 3).unwrap();
        assert!(pools.create(owner.clone(), 1, 2, 3).is_err());
        let (_a, a) = pair().await;
        let (_b, b) = pair().await;
        let ga = pools.attach(&tickets[0], a.clone()).unwrap();
        assert!(pools.attach(&tickets[0], a.clone()).is_err());
        let gb = pools.attach(&tickets[1], b.clone()).unwrap();
        assert!(Arc::ptr_eq(&ga.streams, &gb.streams));
        let permit = ga.streams.clone().try_acquire_many_owned(3).unwrap();
        assert!(gb.streams.try_acquire().is_err());
        drop(permit);
        assert_eq!(gb.streams.available_permits(), 3);
        pools.remove(owner.stable_id());
        assert!(a.close_reason().is_some() && b.close_reason().is_some());
        assert!(pools.groups.is_empty() && pools.tickets.is_empty());
    }

    #[tokio::test]
    async fn expiry_replacement_and_owner_close_revoke_tickets() {
        let (_client, owner) = pair().await;
        let (_member_client, member) = pair().await;
        let mut pools = Pools::default();
        let tickets = pools.create(owner.clone(), 1, 1, 3).unwrap();
        pools.tickets.get_mut(&tickets[0]).unwrap().expires =
            Instant::now() - Duration::from_secs(1);
        assert!(pools.attach(&tickets[0], member.clone()).is_err());
        let old = pools.replace_ticket(owner.stable_id(), 0).unwrap();
        let new = pools.replace_ticket(owner.stable_id(), 0).unwrap();
        assert!(pools.attach(&old, member.clone()).is_err());
        pools.attach(&new, member.clone()).unwrap();
        let replacement = pools.replace_ticket(owner.stable_id(), 0).unwrap();
        assert!(member.close_reason().is_some());
        assert!(pools.replace_ticket(owner.stable_id(), 1).is_err());
        owner.close(2u32.into(), b"kicked");
        assert!(pools.attach(&replacement, member).is_err());
        pools.remove(owner.stable_id());
        assert!(pools.tickets.is_empty());
    }

    #[tokio::test]
    async fn expired_rotation_does_not_close_or_displace_the_old_member() {
        let (_client, owner) = pair().await;
        let (_peer, old) = pair().await;
        let (_other_peer, candidate) = pair().await;
        let mut pools = Pools::default();
        let tickets = pools.create(owner.clone(), 1, 1, 4).unwrap();
        let group = pools.attach(&tickets[0], old.clone()).unwrap();

        tokio::time::pause();
        let ticket = pools.rotate_ticket(owner.stable_id(), 0).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(121)).await;
        tokio::task::yield_now().await;
        pools.tickets.get_mut(&ticket).unwrap().expires = Instant::now();
        assert!(pools.attach(&ticket, candidate).is_err());
        assert!(old.close_reason().is_none());
        let current = Member::live(&group.members.lock().unwrap()[0].current).unwrap();
        assert_eq!(current.stable_id(), old.stable_id());
    }

    #[tokio::test]
    async fn draining_releases_the_transport_slot_before_owner_shutdown() {
        let (client, owner) = pair().await;
        let (old_client, old) = pair().await;
        let (new_client, new) = pair().await;
        let permits = Arc::new(Semaphore::new(1));
        old.retain_resource_permit(permits.clone().try_acquire_owned().unwrap())
            .unwrap();
        let mut pools = Pools::default();
        let tickets = pools.create(owner.clone(), 1, 1, 4).unwrap();
        pools.attach(&tickets[0], old.clone()).unwrap();
        let pooled = Connection::pooled(client, vec![old_client]).unwrap();
        let Connection::Pool(pool) = &pooled else {
            unreachable!()
        };
        let ((mut cs, mut cr), (mut ss, mut sr)) =
            tokio::try_join!(pooled.open_bi(), old.accept_bi()).unwrap();

        let rotate = pools.rotate_ticket(owner.stable_id(), 0).unwrap();
        pools.attach(&rotate, new.clone()).unwrap();
        pool.rotate_member(0, new_client);
        tokio::time::pause();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(121)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        assert!(old.close_reason().is_none());
        assert_eq!(permits.available_permits(), 0);
        cs.write_all(b"still-alive").await.unwrap();
        cs.finish().unwrap();
        assert_eq!(sr.read_to_end(64).await.unwrap(), b"still-alive");
        ss.write_all(b"done").await.unwrap();
        ss.finish().unwrap();
        assert_eq!(cr.read_to_end(64).await.unwrap(), b"done");
        drop((cs, cr, ss, sr));
        tokio::time::timeout(Duration::from_secs(2), old.closed())
            .await
            .unwrap();
        drop(old);
        let _released = tokio::time::timeout(Duration::from_secs(2), permits.acquire())
            .await
            .unwrap()
            .unwrap();
        assert!(owner.close_reason().is_none() && new.close_reason().is_none());
    }

    #[tokio::test]
    async fn rotate_ticket_keeps_inflight_stream_alive_across_member_swap() {
        let (_client, owner) = pair().await;
        let (old_client, old_server) = pair().await;
        let (new_client, new_server) = pair().await;
        let mut pools = Pools::default();
        let tickets = pools.create(owner.clone(), 1, 1, 4).unwrap();
        pools.attach(&tickets[0], old_server.clone()).unwrap();

        // Open an active stream on the old member before rotating.
        let ((mut cs, mut cr), (mut ss, mut sr)) = tokio::try_join!(
            old_client.open_stream(dodo_transport::StreamKind::Ip),
            old_server.accept_stream(dodo_transport::StreamKind::Ip),
        )
        .unwrap();

        // Rotate slot 0: old_server must remain open while new_server attaches.
        let rotate_ticket = pools.rotate_ticket(owner.stable_id(), 0).unwrap();
        assert!(old_server.close_reason().is_none());
        pools.attach(&rotate_ticket, new_server.clone()).unwrap();
        assert!(old_server.close_reason().is_none());
        // A second rotation must not evict an active drain.
        let (_other_client, other) = pair().await;
        let again = pools.rotate_ticket(owner.stable_id(), 0).unwrap();
        assert!(pools.attach(&again, other).is_err());
        assert!(old_server.close_reason().is_none() && new_server.close_reason().is_none());

        // In-flight stream on old member completes cleanly.
        cs.write_all(b"still-alive").await.unwrap();
        cs.finish().unwrap();
        assert_eq!(sr.read_to_end(64).await.unwrap(), b"still-alive");
        ss.write_all(b"ok").await.unwrap();
        ss.finish().unwrap();
        assert_eq!(cr.read_to_end(64).await.unwrap(), b"ok");

        // New member accepts new streams immediately.
        let ((mut ncs, _), (_, mut nsr)) = tokio::try_join!(
            new_client.open_stream(dodo_transport::StreamKind::Ip),
            new_server.accept_stream(dodo_transport::StreamKind::Ip),
        )
        .unwrap();
        ncs.write_all(b"fresh").await.unwrap();
        ncs.finish().unwrap();
        assert_eq!(nsr.read_to_end(64).await.unwrap(), b"fresh");

        // Closing pool owner closes both active and draining members.
        pools.remove(owner.stable_id());
        assert!(old_server.close_reason().is_some());
        assert!(new_server.close_reason().is_some());
    }
}
