//! Exercise the process-wide limit in its own integration-test process.
use dodo_core::{process_fd_snapshot, raise_nofile_soft_limit};

#[cfg(unix)]
#[test]
fn raises_soft_limit_without_changing_hard_limit() {
    let before = process_fd_snapshot();
    // Ensure we exercise the raising path even on hosts with soft == hard.
    let low = libc::rlimit {
        rlim_cur: before.soft_limit.min(512) as libc::rlim_t,
        rlim_max: before.hard_limit as libc::rlim_t,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);

    let limits = raise_nofile_soft_limit().unwrap();
    let after = process_fd_snapshot();
    assert_eq!(limits, (after.soft_limit, after.hard_limit));
    assert_eq!(after.hard_limit, before.hard_limit);
    #[cfg(target_os = "macos")]
    assert_eq!(after.soft_limit, before.hard_limit.min(10_240));
    #[cfg(not(target_os = "macos"))]
    assert_eq!(after.soft_limit, before.hard_limit);
    assert_eq!(raise_nofile_soft_limit().unwrap(), limits);
}

#[cfg(windows)]
#[test]
fn handle_budget_matches_snapshot() {
    let snap = process_fd_snapshot();
    assert!(snap.open.is_some_and(|n| n > 0));
    assert_eq!(
        raise_nofile_soft_limit().unwrap(),
        (snap.soft_limit, snap.hard_limit)
    );
    assert_eq!(snap.soft_limit, 16_777_216);
}
