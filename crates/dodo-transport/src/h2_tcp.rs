//! Linux preferences for accepted H2 tunnel sockets.
use socket2::SockRef;
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    sync::Once,
};

const AVAILABLE: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";
const ALLOWED: &str = "/proc/sys/net/ipv4/tcp_allowed_congestion_control";
const BBR: &str = "bbr";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Preference {
    System(&'static str),
    Use(&'static str),
}

fn preference(
    setting: Option<&OsStr>,
    available: Option<&str>,
    allowed: Option<&str>,
    preferred: &'static str,
) -> Preference {
    match setting {
        Some(value) if value == "system" => return Preference::System("opted out"),
        Some(value) if !value.is_empty() && value != preferred => {
            return Preference::System("unrecognized DODO_H2_TCP_CONGESTION setting");
        }
        _ => {}
    }
    let (Some(available), Some(allowed)) = (available, allowed) else {
        return Preference::System("kernel controller policy unavailable");
    };
    if !available
        .split_ascii_whitespace()
        .any(|name| name == preferred)
    {
        return Preference::System("preferred controller is unregistered");
    }
    if !allowed
        .split_ascii_whitespace()
        .any(|name| name == preferred)
    {
        return Preference::System("preferred controller is not permitted");
    }
    Preference::Use(preferred)
}

fn read_policy(path: &str) -> Option<String> {
    // The kernel's name list is small. Bound reads and ignore truncated lists.
    const LIMIT: usize = 4096;
    let mut names = String::new();
    File::open(path)
        .ok()?
        .take((LIMIT + 1) as u64)
        .read_to_string(&mut names)
        .ok()?;
    (names.len() <= LIMIT).then_some(names)
}

fn server_preference() -> Preference {
    let setting = std::env::var_os("DODO_H2_TCP_CONGESTION");
    if setting
        .as_deref()
        .is_some_and(|value| !value.is_empty() && value != BBR)
    {
        // Any explicit opt-out or invalid setting can be decided without procfs.
        return preference(setting.as_deref(), None, None, BBR);
    }
    let available = read_policy(AVAILABLE);
    let allowed = read_policy(ALLOWED);
    preference(
        setting.as_deref(),
        available.as_deref(),
        allowed.as_deref(),
        BBR,
    )
}

fn controller(socket: &SockRef<'_>) -> io::Result<Vec<u8>> {
    let mut name = socket.tcp_congestion()?;
    name.truncate(
        name.iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name.len()),
    );
    Ok(name)
}

fn apply(socket: &SockRef<'_>, preferred: &str) -> io::Result<()> {
    let original = controller(socket)?;
    if original == preferred.as_bytes() {
        return Ok(());
    }
    socket.set_tcp_congestion(preferred.as_bytes())?;
    match controller(socket) {
        Ok(actual) if actual == preferred.as_bytes() => Ok(()),
        result => {
            // Restore the host selection if the successful set cannot be
            // confirmed. Report failure either way so this isn't called BBR.
            let _ = socket.set_tcp_congestion(&original);
            Err(result.err().unwrap_or_else(|| {
                io::Error::other("preferred TCP controller did not become effective")
            }))
        }
    }
}

pub(crate) fn prefer_bbr(stream: &tokio::net::TcpStream) {
    static REPORTED_SYSTEM: Once = Once::new();
    static REPORTED_BBR: Once = Once::new();
    static REPORTED_ERROR: Once = Once::new();
    let socket = SockRef::from(stream);
    // Check on new physical connections so a kernel policy change takes
    // effect without replacing existing streams or restarting the service.
    match server_preference() {
        Preference::System(reason) => REPORTED_SYSTEM.call_once(|| {
            let name = controller(&socket).unwrap_or_default();
            tracing::info!(target: "dodo_server::h2_tcp",
                reason, effective = %display_name(&name), "H2 server TCP congestion controller");
        }),
        Preference::Use(preferred) => match apply(&socket, preferred) {
            Ok(()) => REPORTED_BBR.call_once(|| {
                tracing::info!(target: "dodo_server::h2_tcp",
                    effective = preferred, "H2 server TCP congestion controller");
            }),
            Err(error) => REPORTED_ERROR.call_once(|| {
                let name = controller(&socket).unwrap_or_default();
                tracing::warn!(target: "dodo_server::h2_tcp",
                    preferred, effective = %display_name(&name), %error,
                    "could not apply preferred H2 server TCP congestion controller");
            }),
        },
    }
}

fn display_name(name: &[u8]) -> &str {
    if name.is_empty() {
        "unknown"
    } else {
        std::str::from_utf8(name).unwrap_or("unknown")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn policy_requires_both_registration_and_permission_and_honors_opt_out() {
        let list = Some("reno cubic bbr\n");
        assert_eq!(preference(None, list, list, BBR), Preference::Use(BBR));
        assert_eq!(
            preference(Some(OsStr::new("bbr")), list, list, BBR),
            Preference::Use(BBR)
        );
        assert!(matches!(
            preference(Some(OsStr::new("system")), list, list, BBR),
            Preference::System("opted out")
        ));
        assert!(matches!(
            preference(Some(OsStr::new("typo")), list, list, BBR),
            Preference::System("unrecognized DODO_H2_TCP_CONGESTION setting")
        ));
        assert!(matches!(
            preference(None, Some("cubic bbr2"), list, BBR),
            Preference::System("preferred controller is unregistered")
        ));
        assert!(matches!(
            preference(None, list, Some("reno cubic"), BBR),
            Preference::System("preferred controller is not permitted")
        ));
        assert!(matches!(
            preference(None, None, list, BBR),
            Preference::System("kernel controller policy unavailable")
        ));
    }

    #[test]
    fn linux_can_select_an_allowed_controller_without_changing_other_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let client_socket = SockRef::from(&client);
        let socket = SockRef::from(&accepted);
        let baseline = controller(&socket).unwrap();
        let client_before = controller(&client_socket).unwrap();

        let available = read_policy(AVAILABLE);
        let allowed = read_policy(ALLOWED);
        let alternative = ["reno", "cubic"]
            .into_iter()
            .filter(|name| {
                preference(None, available.as_deref(), allowed.as_deref(), name)
                    == Preference::Use(name)
            })
            .find(|name| name.as_bytes() != baseline);
        if let Some(algorithm) = alternative {
            apply(&socket, algorithm).unwrap();
            assert_eq!(controller(&socket).unwrap(), algorithm.as_bytes());
        }
        assert_eq!(controller(&client_socket).unwrap(), client_before);
        let _next_client = TcpStream::connect(addr).unwrap();
        let (next, _) = listener.accept().unwrap();
        assert_eq!(controller(&SockRef::from(&next)).unwrap(), baseline);
    }
}
