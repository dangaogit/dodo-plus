//! Bounded adapters from HTTP stream halves to the local TCP relay's byte IO.
//! No forwarding task or queue: each pending operation owns its transport half.
use dodo_transport::{RecvStream, SendStream};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

struct Cancel {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    done: bool,
}
fn cancellation(mut rx: watch::Receiver<bool>) -> Cancel {
    Cancel {
        done: false,
        future: Box::pin(async move {
            loop {
                if *rx.borrow_and_update() {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        }),
    }
}
fn cancelled(cancel: &mut Cancel, cx: &mut Context<'_>) -> io::Result<()> {
    if cancel.done || cancel.future.as_mut().poll(cx).is_ready() {
        cancel.done = true;
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "tunnel session retired",
        ))
    } else {
        Ok(())
    }
}
fn io_error(e: anyhow::Error) -> io::Error {
    io::Error::other(e.to_string())
}

struct Sender {
    stream: SendStream,
    closed: Arc<AtomicU8>,
}
impl Drop for Sender {
    fn drop(&mut self) {
        if self.closed.load(Ordering::Acquire) != 3 {
            let _ = self.stream.reset(0u32.into());
        }
    }
}
struct Receiver {
    stream: RecvStream,
    closed: Arc<AtomicU8>,
}
impl Drop for Receiver {
    fn drop(&mut self) {
        if self.closed.load(Ordering::Acquire) != 3 {
            self.stream.stop();
        }
    }
}
type ReadOp = Pin<Box<dyn Future<Output = (Receiver, Vec<u8>, io::Result<usize>)> + Send>>;
struct Reader {
    recv: Option<Receiver>,
    pending: Option<ReadOp>,
    buffer: Vec<u8>,
    start: usize,
    end: usize,
    eof: bool,
    cancel: Cancel,
    counter: Arc<std::sync::atomic::AtomicU64>,
}
impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        cancelled(&mut this.cancel, cx)?;
        if this.start == this.end && !this.eof {
            if this.pending.is_none() {
                if let Some(recv) = this.recv.as_mut() {
                    let dst = out.initialize_unfilled();
                    if let Some(poll) = recv.stream.poll_read_h2(cx, dst) {
                        return match poll {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Ok(Some(n))) => {
                                out.advance(n);
                                this.counter.fetch_add(n as u64, Ordering::Relaxed);
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Ok(None)) => {
                                recv.closed.fetch_or(1, Ordering::AcqRel);
                                this.eof = true;
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Err(e)) => Poll::Ready(Err(io_error(e))),
                        };
                    }
                }
                let mut recv = this.recv.take().expect("receive half");
                let mut buffer = std::mem::take(&mut this.buffer);
                buffer.resize(64 * 1024, 0);
                this.pending = Some(Box::pin(async move {
                    let result = recv
                        .stream
                        .read(&mut buffer)
                        .await
                        .map(|n| n.unwrap_or(0))
                        .map_err(io_error);
                    if matches!(result, Ok(0)) {
                        recv.closed.fetch_or(1, Ordering::AcqRel);
                    }
                    (recv, buffer, result)
                }));
            }
            let (recv, buffer, result) =
                std::task::ready!(this.pending.as_mut().unwrap().as_mut().poll(cx));
            this.pending = None;
            this.recv = Some(recv);
            this.buffer = buffer;
            this.start = 0;
            this.end = result?;
            this.eof = this.end == 0;
        }
        let n = out.remaining().min(this.end - this.start);
        out.put_slice(&this.buffer[this.start..this.start + n]);
        this.start += n;
        this.counter.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

type WriteOp = Pin<Box<dyn Future<Output = (Sender, io::Result<usize>)> + Send>>;
struct Writer {
    send: Option<Sender>,
    pending: Option<WriteOp>,
    finished: bool,
    cancel: Cancel,
    counter: Arc<std::sync::atomic::AtomicU64>,
}
impl Writer {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let (send, result) = std::task::ready!(
            self.pending
                .as_mut()
                .expect("pending write")
                .as_mut()
                .poll(cx)
        );
        self.pending = None;
        self.send = Some(send);
        Poll::Ready(result)
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        cancelled(&mut this.cancel, cx)?;
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Complete the previously accepted bounded chunk before accepting more.
        // Returning its length only on a later poll would misattribute bytes if
        // the caller cancelled that write and then supplied a different buffer.
        if this.pending.is_some() {
            std::task::ready!(this.poll_pending(cx))?;
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(send) = this.send.as_mut() {
            if let Some(poll) = send.stream.poll_write_h2(cx, data) {
                return match poll {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(len)) => {
                        this.counter.fetch_add(len as u64, Ordering::Relaxed);
                        Poll::Ready(Ok(len))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(io_error(e))),
                };
            }
        }
        let len = data.len().min(64 * 1024);
        let bytes = bytes::Bytes::copy_from_slice(&data[..len]);
        let mut send = this.send.take().expect("send half");
        this.pending = Some(Box::pin(async move {
            let result = send
                .stream
                .write_bytes(bytes)
                .await
                .map(|()| len)
                .map_err(io_error);
            (send, result)
        }));
        // Start making progress now; retain at most one chunk if blocked.
        if let Poll::Ready(result) = this.poll_pending(cx) {
            result?;
        }
        this.counter.fetch_add(len as u64, Ordering::Relaxed);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        cancelled(&mut this.cancel, cx)?;
        if this.pending.is_some() {
            std::task::ready!(this.poll_pending(cx))?;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        if !self.finished {
            let send = self.send.as_mut().expect("send half");
            send.stream.finish().map_err(io_error)?;
            send.closed.fetch_or(2, Ordering::AcqRel);
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn halves_counted(
    send: SendStream,
    recv: RecvStream,
    cancelled: watch::Receiver<bool>,
    traffic: crate::tun_pump::TrafficCounters,
) -> (
    Box<dyn AsyncRead + Send + Unpin>,
    Box<dyn AsyncWrite + Send + Unpin>,
) {
    let closed = Arc::new(AtomicU8::new(0));
    (
        Box::new(Reader {
            recv: Some(Receiver {
                stream: recv,
                closed: closed.clone(),
            }),
            pending: None,
            buffer: Vec::new(),
            start: 0,
            end: 0,
            eof: false,
            cancel: cancellation(cancelled.clone()),
            counter: traffic.down,
        }),
        Box::new(Writer {
            send: Some(Sender {
                stream: send,
                closed,
            }),
            pending: None,
            finished: false,
            cancel: cancellation(cancelled),
            counter: traffic.up,
        }),
    )
}

#[cfg(test)]
fn halves(
    send: SendStream,
    recv: RecvStream,
    cancelled: watch::Receiver<bool>,
) -> (
    Box<dyn AsyncRead + Send + Unpin>,
    Box<dyn AsyncWrite + Send + Unpin>,
) {
    halves_counted(send, recv, cancelled, Default::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bounded_io_flush_half_close_and_session_cancel() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_ce, _se, client, server) = crate::proxy_test_support::quic_pair(8).await;
            let (cs, cr) = client.open_bi().await.unwrap();
            let (cancel, rx) = watch::channel(false);
            let (mut reader, mut writer) = halves(cs, cr, rx);
            let server_task = tokio::spawn(async move {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                assert_eq!(
                    recv.read_to_end(128 * 1024).await.unwrap(),
                    vec![0xa5; 128 * 1024]
                );
                send.write_all(b"response after EOF").await.unwrap();
                send.finish().unwrap();
                server
            });
            writer.write_all(&vec![0xa5; 128 * 1024]).await.unwrap();
            writer.shutdown().await.unwrap();
            let mut response = Vec::new();
            reader.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response after EOF");
            let server = server_task.await.unwrap();
            drop((reader, writer));
            let (cs, cr) = client.open_bi().await.unwrap();
            let (mut reader, mut writer) = halves(cs, cr, cancel.subscribe());
            writer.write_all(b"pending").await.unwrap();
            writer.flush().await.unwrap();
            let (_ss, mut sr) = server.accept_bi().await.unwrap();
            let mut bytes = [0; 7];
            sr.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"pending");
            cancel.send_replace(true);
            for _ in 0..2 {
                assert_eq!(
                    reader.read(&mut [0; 1]).await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionReset
                );
                assert_eq!(
                    writer.write(b"cancelled").await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionReset
                );
            }
            drop((reader, writer));
            assert!(sr.read(&mut [0; 1]).await.is_err());
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn relay_flushes_request_without_fin_and_resets_on_retirement() {
        use dodo_core::{TCP_ACK, TCP_RST, TcpEgress, TcpRelay};
        struct Opener(dodo_transport::Connection, watch::Receiver<bool>);
        impl dodo_core::tcp_relay::TunnelOpener for Opener {
            fn connect(
                &self,
                _: std::net::SocketAddrV4,
            ) -> dodo_core::tcp_relay::ConnectFuture<'_> {
                Box::pin(async move {
                    let (send, recv) = self.0.open_bi().await.map_err(io_error)?;
                    let (reader, writer) = halves(send, recv, self.1.clone());
                    Ok(dodo_core::tcp_relay::EgressStream::new(
                        reader, writer, None,
                    ))
                })
            }
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_ce, _se, client, server) = crate::proxy_test_support::quic_pair(8).await;
            let (cancel, rx) = watch::channel(false);
            let (replies, mut packets) = tokio::sync::mpsc::channel(32);
            let relay =
                TcpRelay::with_egress(replies, TcpEgress::Tunnel(Arc::new(Opener(client, rx))));
            let syn = crate::proxy_test_support::syn(41000);
            relay.try_handle(&syn).unwrap();
            let reply = dodo_core::parse_tcp_v4(&packets.recv().await.unwrap()).unwrap();
            let mut request = dodo_core::parse_tcp_v4(&syn).unwrap();
            request.seq += 1;
            request.ack = reply.seq.wrapping_add(1);
            request.flags = TCP_ACK;
            request.payload = b"hello".to_vec();
            relay
                .try_handle(&dodo_core::build_tcp_v4(&request).unwrap())
                .unwrap();
            let (mut send, mut recv) = server.accept_bi().await.unwrap();
            let mut data = [0; 5];
            recv.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
            send.write_all(b"world").await.unwrap();
            loop {
                let packet = dodo_core::parse_tcp_v4(&packets.recv().await.unwrap()).unwrap();
                if !packet.payload.is_empty() {
                    assert_eq!(packet.payload, b"world");
                    break;
                }
            }
            cancel.send_replace(true);
            loop {
                let packet = dodo_core::parse_tcp_v4(&packets.recv().await.unwrap()).unwrap();
                if packet.flags & TCP_RST != 0 {
                    break;
                }
            }
            assert!(recv.read(&mut [0; 1]).await.is_err());
        })
        .await
        .unwrap();
    }
}
