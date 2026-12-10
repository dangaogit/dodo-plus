//! A UDP datapath shared by the authenticated members of one H2 pool.

use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use bytes::BytesMut;
use dodo_core::{UdpNat, capsule, sweep::SessionSweeper, view_udp_v4};
use dodo_transport::{RecvStream, SendStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tracing::warn;

use crate::capacity::ServerRuntime;

pub struct GroupUdp {
    nat: Arc<UdpNat>,
    replies: Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: watch::Sender<bool>,
    included_lane: Arc<Semaphore>,
    _sweeper: Arc<SessionSweeper>,
    // Keep the group queue charged even while every physical lane is down.
    _reservation: OwnedSemaphorePermit,
}

impl GroupUdp {
    pub(crate) fn new(runtime: &ServerRuntime) -> Result<Self> {
        let reservation = runtime
            .tunnel_streams
            .clone()
            .try_acquire_owned()
            .context("process tunnel memory budget exhausted")?;
        let (tx, replies) = mpsc::channel(runtime.limits.reply_queue_packets as usize);
        let sweeper = SessionSweeper::new();
        let nat = UdpNat::with_session_sweeper(
            tx,
            runtime.outbound_sockets.clone(),
            runtime.dns_pending.clone(),
            &sweeper,
            Some(runtime.outbound_memory.clone()),
        );
        Ok(Self {
            nat,
            replies: Mutex::new(replies),
            closed: watch::channel(false).0,
            included_lane: Arc::new(Semaphore::new(1)),
            _sweeper: sweeper,
            _reservation: reservation,
        })
    }

    pub(crate) fn close(&self) {
        self.nat.shutdown();
        self.closed.send_replace(true);
    }

    pub fn reserve_lane(&self, runtime: &ServerRuntime) -> Result<OwnedSemaphorePermit> {
        // The group's reservation covers one decoder/writer alongside its
        // reply queue. Further live lanes each need their own reservation.
        self.included_lane
            .clone()
            .try_acquire_owned()
            .or_else(|_| runtime.tunnel_streams.clone().try_acquire_owned())
            .context("process tunnel memory budget exhausted")
    }

    pub async fn handle_lane(&self, mut send: SendStream, recv: RecvStream) -> Result<()> {
        let mut closed = self.closed.subscribe();
        let mut writing = false;
        let exchange = async {
            let writer = self.write_lane(&mut send, &mut writing);
            tokio::pin!(writer);
            tokio::select! {
                result = &mut writer => result,
                result = self.read_lane(recv) => {
                    result?;
                    // Match ordinary UDP's bounded reply drain while preserving
                    // the group's NAT and the other lanes' ability to send.
                    tokio::time::timeout(dodo_core::udp_nat::REPLY_DRAIN_TIMEOUT, writer)
                        .await
                        .unwrap_or(Ok(()))
                }
            }
        };
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => return Ok(()),
            result = exchange => result?,
        }
        if writing {
            send.reset(0u32.into())
        } else {
            send.finish()
        }
    }

    async fn read_lane(&self, mut recv: RecvStream) -> Result<()> {
        let mut chunk = [0; 8 * 1024];
        let mut buf = BytesMut::new();
        while let Some(n) = recv.read(&mut chunk).await.context("UDP lane read")? {
            ensure!(
                buf.len() + n <= dodo_core::MAX_FRAME_BODY + 16 + chunk.len(),
                "UDP lane decoder buffer budget exhausted"
            );
            buf.extend_from_slice(&chunk[..n]);
            loop {
                let body = match capsule::decode_ip(&mut buf) {
                    Ok(Some((true, body))) => body,
                    Ok(_) => continue,
                    Err(capsule::CapsuleError::Truncated) => break,
                    Err(error) => return Err(error).context("UDP lane capsule"),
                };
                if view_udp_v4(&body).is_ok_and(|udp| udp.dst_port != 53) {
                    if let Err(error) = self.nat.handle_ip(&body).await {
                        warn!(%error, "UDP lane forward failed");
                    }
                }
            }
        }
        ensure!(buf.is_empty(), "EOF in UDP lane capsule");
        Ok(())
    }

    async fn write_lane(&self, send: &mut SendStream, writing: &mut bool) -> Result<()> {
        loop {
            // Holding this lock for one dequeue gives other ready lanes a turn.
            // Sending may wait for flow control on this physical connection.
            let reply = self.replies.lock().await.recv().await;
            let Some(reply) = reply else { return Ok(()) };
            *writing = true;
            send.write_ip_packet(reply.into(), true, true)
                .await
                .context("UDP lane reply write")?;
            *writing = false;
        }
    }
}
