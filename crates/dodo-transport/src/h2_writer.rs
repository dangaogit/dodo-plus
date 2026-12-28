//! The h2 driver may retain DATA after send_data returns. Lease one of two
//! buffers to it instead of allocating a new Bytes for each borrowed TCP write.
use anyhow::{Context as _, Result};
use bytes::{Buf, Bytes};
use std::{
    io::Cursor,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
};

const CHUNK: usize = dodo_core::capacity::H2_SEND_BUFFER_BYTES / 2;

#[derive(Debug)]
struct Pool {
    available: Vec<Vec<u8>>,
    waiting: Option<Waker>,
}

impl Pool {
    fn new() -> Self {
        Self {
            available: vec![Vec::with_capacity(CHUNK), Vec::with_capacity(CHUNK)],
            waiting: None,
        }
    }

    fn take(&mut self, cx: &Context<'_>) -> Poll<Vec<u8>> {
        if let Some(buf) = self.available.pop() {
            Poll::Ready(buf)
        } else {
            self.waiting = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[derive(Debug)]
pub(crate) enum Data {
    Owned(Bytes),
    Leased(Lease),
}

#[derive(Debug)]
pub(crate) struct Lease {
    data: Cursor<Vec<u8>>,
    pool: Arc<Mutex<Pool>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut buf = std::mem::take(self.data.get_mut());
        buf.clear();
        let waiting = {
            let mut pool = self.pool.lock().unwrap();
            pool.available.push(buf);
            pool.waiting.take()
        };
        if let Some(waker) = waiting {
            waker.wake();
        }
    }
}

impl Buf for Data {
    fn remaining(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.remaining(),
            Self::Leased(lease) => lease.data.remaining(),
        }
    }
    fn chunk(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes.chunk(),
            Self::Leased(lease) => lease.data.chunk(),
        }
    }
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Owned(bytes) => bytes.advance(cnt),
            Self::Leased(lease) => lease.data.advance(cnt),
        }
    }
}

#[derive(Debug)]
pub struct H2Writer {
    pub(crate) stream: h2::SendStream<Data>,
    pool: Option<Arc<Mutex<Pool>>>,
}

impl H2Writer {
    pub(crate) fn new(stream: h2::SendStream<Data>, connect: bool) -> Self {
        Self {
            stream,
            pool: connect.then(|| Arc::new(Mutex::new(Pool::new()))),
        }
    }

    pub(crate) fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let target = data.len().min(if self.pool.is_some() {
            CHUNK
        } else {
            super::H2_STREAM_WRITE_CHUNK
        });
        // poll_capacity reports changes, not existing credit. A cancelled
        // write can leave usable credit behind for the next caller.
        let mut cap = self.stream.capacity();
        if cap == 0 {
            self.stream.reserve_capacity(target);
            cap = ready!(self.stream.poll_capacity(cx)).context("H2 send closed")??;
        }
        let len = cap.min(target);
        let frame = match &self.pool {
            Some(pool) => {
                let mut buf = ready!(pool.lock().unwrap().take(cx));
                buf.extend_from_slice(&data[..len]);
                Data::Leased(Lease {
                    data: Cursor::new(buf),
                    pool: pool.clone(),
                })
            }
            None => Data::Owned(Bytes::copy_from_slice(&data[..len])),
        };
        self.stream.send_data(frame, false)?;
        Poll::Ready(Ok(len))
    }
}
