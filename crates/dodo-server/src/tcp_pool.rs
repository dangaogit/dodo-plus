//! Authenticated members share their owner's lifetime and admission budget.
use anyhow::{Context, Result, ensure};
use dodo_transport::Connection;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

use crate::{capacity::ServerRuntime, udp_pool::GroupUdp};

pub struct Group {
    pub owner: Connection,
    pub streams: Arc<Semaphore>,
    members: Mutex<Vec<Option<Connection>>>,
    udp_enabled: bool,
    udp: Mutex<Option<Arc<GroupUdp>>>,
}
impl Group {
    pub fn member_count(&self) -> u32 {
        self.members.lock().unwrap().len() as u32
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
        for member in self.members.lock().unwrap().iter().flatten() {
            member.close(0u32.into(), b"owner session closed");
        }
    }
}
struct Ticket {
    group: Arc<Group>,
    slot: usize,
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
        self.create_with_udp(owner, count, max, streams, false)
    }

    pub fn create_with_udp(
        &mut self,
        owner: Connection,
        count: usize,
        max: usize,
        streams: usize,
        udp_enabled: bool,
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
            members: Mutex::new(vec![None; count]),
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
                        slot,
                        expires: Instant::now() + Duration::from_secs(300),
                    },
                );
                token
            })
            .collect();
        self.groups.insert(owner.stable_id(), group);
        Ok(tickets)
    }
    pub fn attach(&mut self, token: &str, conn: Connection) -> Result<Arc<Group>> {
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
        ticket.group.members.lock().unwrap()[ticket.slot] = Some(conn);
        Ok(ticket.group)
    }
    pub fn group(&self, id: usize) -> Option<Arc<Group>> {
        self.groups.get(&id).cloned()
    }
    pub fn replace_ticket(&mut self, id: usize, slot: usize) -> Result<String> {
        let group = self.groups.get(&id).context("unknown pool")?.clone();
        ensure!(group.owner.close_reason().is_none(), "pool ended");
        let members = group.members.lock().unwrap();
        ensure!(slot < members.len(), "invalid member slot");
        if let Some(old) = &members[slot] {
            old.close(0u32.into(), b"member replaced");
        }
        drop(members);
        self.tickets
            .retain(|_, t| !(t.group.owner.stable_id() == id && t.slot == slot));
        let token = uuid::Uuid::new_v4().to_string();
        self.tickets.insert(
            token.clone(),
            Ticket {
                group,
                slot,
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
}
