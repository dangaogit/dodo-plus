//! Pass file descriptors over a Unix stream via `SCM_RIGHTS`.

use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FdPassError {
    #[error("nix: {0}")]
    Nix(#[from] nix::Error),
    #[error("no SCM_RIGHTS fd in control message")]
    NoFd,
}

/// Send one file descriptor on `sock` with a 1-byte payload (legacy-compatible).
pub fn send_fd(sock: impl AsFd, fd: RawFd) -> Result<(), FdPassError> {
    let iov = [IoSlice::new(&[0u8])];
    let fds = [fd];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(
        sock.as_fd().as_raw_fd(),
        &iov,
        &cmsgs,
        MsgFlags::empty(),
        None,
    )?;
    Ok(())
}

/// Receive one file descriptor previously sent with [`send_fd`].
pub fn recv_fd(sock: impl AsFd) -> Result<OwnedFd, FdPassError> {
    let mut buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg_space = nix::cmsg_space!([RawFd; 1]);
    let msg = recvmsg::<()>(
        sock.as_fd().as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_space),
        MsgFlags::empty(),
    )?;
    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg {
            if let Some(fd) = fds.into_iter().next() {
                // SAFETY: fd came from SCM_RIGHTS; we own it now.
                return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    Err(FdPassError::NoFd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::unistd::pipe;
    use std::os::unix::net::UnixStream;

    #[test]
    fn pass_pipe_fd_across_unix_stream_pair() {
        let (tx, rx) = UnixStream::pair().expect("pair");
        let (r, w) = pipe().expect("pipe");

        send_fd(&tx, w.as_raw_fd()).expect("send_fd");
        // Drop our copy of w after sending; peer still has a valid copy.
        drop(w);

        let got = recv_fd(&rx).expect("recv_fd");
        fcntl(got.as_raw_fd(), FcntlArg::F_GETFD).expect("F_GETFD on received fd");
        drop(got);
        drop(r);
    }
}
