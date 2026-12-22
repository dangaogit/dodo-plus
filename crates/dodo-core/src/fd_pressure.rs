//! Process fd snapshot + counters for tunnel socket exhaustion.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

/// Warn when open fds reach this fraction of the soft limit.
pub const FD_PRESSURE_RATIO: f64 = 0.80;

pub static UDP_NAT_EMFILE: AtomicU64 = AtomicU64::new(0);
pub static UDP_NAT_MAX_FLOW_DROPS: AtomicU64 = AtomicU64::new(0);
pub static TCP_CONNECT_EMFILE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdSnapshot {
    pub open: Option<u64>,
    pub soft_limit: u64,
    pub hard_limit: u64,
}

impl FdSnapshot {
    pub fn ratio(&self) -> Option<f64> {
        let open = self.open?;
        if self.soft_limit == 0 {
            return None;
        }
        Some(open as f64 / self.soft_limit as f64)
    }

    pub fn under_pressure(&self) -> bool {
        self.ratio().is_some_and(|r| r >= FD_PRESSURE_RATIO)
    }
}

pub fn is_emfile(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

pub fn process_fd_snapshot() -> FdSnapshot {
    let (soft_limit, hard_limit) = rlimit_nofile()
        .map(|lim| (lim.rlim_cur as u64, lim.rlim_max as u64))
        .unwrap_or_default();
    FdSnapshot {
        open: open_fd_count(),
        soft_limit,
        hard_limit,
    }
}

pub fn prometheus_fd_metrics() -> String {
    let snap = process_fd_snapshot();
    let mut out = String::new();
    if let Some(open) = snap.open {
        out.push_str(&format!(
            "# TYPE dodo_open_fds gauge\ndodo_open_fds {open}\n"
        ));
    }
    out.push_str(&format!(
        "# TYPE dodo_fd_soft_limit gauge\ndodo_fd_soft_limit {}\n",
        snap.soft_limit
    ));
    out.push_str(&format!(
        "# TYPE dodo_fd_hard_limit gauge\ndodo_fd_hard_limit {}\n",
        snap.hard_limit
    ));
    out.push_str(&format!(
        "# TYPE dodo_udp_nat_emfile_total counter\ndodo_udp_nat_emfile_total {}\n",
        UDP_NAT_EMFILE.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE dodo_udp_nat_max_flow_drops_total counter\ndodo_udp_nat_max_flow_drops_total {}\n",
        UDP_NAT_MAX_FLOW_DROPS.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE dodo_tcp_connect_emfile_total counter\ndodo_tcp_connect_emfile_total {}\n",
        TCP_CONNECT_EMFILE.load(Ordering::Relaxed)
    ));
    out
}

pub(crate) fn rlimit_nofile() -> io::Result<libc::rlimit> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lim)
}

fn open_fd_count() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        count_dir_fds("/proc/self/fd")
    }
    #[cfg(target_os = "macos")]
    {
        count_dir_fds("/dev/fd")
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        None
    }
}

fn count_dir_fds(path: &str) -> Option<u64> {
    let n = std::fs::read_dir(path).ok()?.count() as u64;
    Some(n.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reports_nonzero_soft_limit() {
        let snap = process_fd_snapshot();
        assert!(snap.soft_limit > 0, "soft_limit={}", snap.soft_limit);
        assert!(snap.hard_limit >= snap.soft_limit);
        if let Some(open) = snap.open {
            assert!(open > 0);
            assert!(open < snap.soft_limit * 2);
        }
    }

    #[test]
    fn pressure_uses_ratio() {
        let ok = FdSnapshot {
            open: Some(100),
            soft_limit: 65536,
            hard_limit: 65536,
        };
        assert!(!ok.under_pressure());
        let hot = FdSnapshot {
            open: Some(900),
            soft_limit: 1024,
            hard_limit: 524288,
        };
        assert!(hot.under_pressure());
        assert!((hot.ratio().unwrap() - 900.0 / 1024.0).abs() < 1e-9);
    }

    #[test]
    fn emfile_detects_raw_os_code() {
        let err = io::Error::from_raw_os_error(libc::EMFILE);
        assert!(is_emfile(&err));
        let enfile = io::Error::from_raw_os_error(libc::ENFILE);
        assert!(is_emfile(&enfile));
        assert!(!is_emfile(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
    }
}
