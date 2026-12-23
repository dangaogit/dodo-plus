//! OpenVPN-like server/client profile YAML (validation + runtime material).

use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{Config, ConfigError, Mode, Outbound, OutboundKind};
use crate::quic_tls::ALPN_DODO_0;
use crate::rule::{RuleEngine, RuleError};

/// Default ALPN string for profiles (`dodo/0`).
pub fn default_alpn() -> String {
    String::from_utf8_lossy(ALPN_DODO_0).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Datapath {
    Echo,
    #[default]
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Ephemeral self-signed / skip-verify (dev stub).
    #[default]
    Dev,
    /// PEM paths on disk (validated when `strict_files`).
    Files,
    /// Inline PEM in the YAML (ovpn-like portable profile).
    Inline,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(from = "RawTlsSpec")]
pub struct TlsSpec {
    #[serde(default)]
    pub mode: TlsMode,
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Client-only: path to CA.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Inline PEMs (preferred over paths when non-empty).
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(default)]
    pub key_pem: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
}

#[derive(Deserialize)]
struct RawTlsSpec {
    #[serde(default)]
    mode: Option<TlsMode>,
    #[serde(default)]
    cert: Option<PathBuf>,
    #[serde(default)]
    key: Option<PathBuf>,
    #[serde(default)]
    ca: Option<PathBuf>,
    #[serde(default)]
    cert_pem: Option<String>,
    #[serde(default)]
    key_pem: Option<String>,
    #[serde(default)]
    ca_pem: Option<String>,
}

fn non_empty_pem(opt: Option<&str>) -> bool {
    opt.is_some_and(|s| !s.trim().is_empty())
}

impl From<RawTlsSpec> for TlsSpec {
    fn from(raw: RawTlsSpec) -> Self {
        let mode = match raw.mode {
            Some(m) => m,
            None => {
                if non_empty_pem(raw.cert_pem.as_deref())
                    || non_empty_pem(raw.key_pem.as_deref())
                    || non_empty_pem(raw.ca_pem.as_deref())
                {
                    TlsMode::Inline
                } else if raw.cert.is_some() || raw.key.is_some() || raw.ca.is_some() {
                    TlsMode::Files
                } else {
                    TlsMode::Dev
                }
            }
        };
        Self {
            mode,
            cert: raw.cert,
            key: raw.key,
            ca: raw.ca,
            cert_pem: raw.cert_pem,
            key_pem: raw.key_pem,
            ca_pem: raw.ca_pem,
        }
    }
}

impl TlsSpec {
    pub fn has_any_material(&self) -> bool {
        self.cert.is_some()
            || self.key.is_some()
            || self.ca.is_some()
            || non_empty_pem(self.cert_pem.as_deref())
            || non_empty_pem(self.key_pem.as_deref())
            || non_empty_pem(self.ca_pem.as_deref())
    }

    pub fn effective_mode(&self) -> Result<TlsMode, String> {
        if self.mode == TlsMode::Dev && self.has_any_material() {
            return Err("tls.mode=dev cannot be combined with cert/key/ca material".into());
        }
        Ok(self.mode)
    }
}

fn default_user_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub name: String,
    /// argon2id PHC string.
    pub password_hash: String,
    /// `false` keeps the account on disk but rejects new logins.
    #[serde(default = "default_user_enabled")]
    pub enabled: bool,
}

impl Default for AuthUser {
    fn default() -> Self {
        Self {
            name: String::new(),
            password_hash: String::new(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServerAuthSpec {
    #[serde(default)]
    pub require_session: bool,
    /// Credentials live in this file. Relative paths resolve against the server profile directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users_file: Option<PathBuf>,
    /// Legacy inline accounts. Rejected when `users_file` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<String>,
}

/// Account document pointed at by `auth.users_file`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<AuthUser>,
    #[serde(default)]
    pub tokens: Vec<String>,
}

/// Accounts the server should enforce, after resolving `users_file`.
#[derive(Debug, Clone)]
pub struct ResolvedAuth {
    pub users: Vec<AuthUser>,
    pub tokens: Vec<String>,
    pub users_path: Option<PathBuf>,
}

impl UsersFile {
    pub fn parse(bytes: &[u8]) -> Result<Self, ProfileError> {
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(ProfileError::msg("users file is empty"));
        }
        let file: Self = serde_yaml::from_slice(bytes)?;
        file.validate()?;
        Ok(file)
    }

    pub fn load(path: &Path) -> Result<Self, ProfileError> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes).map_err(|e| ProfileError::msg(format!("{}: {e}", path.display())))
    }

    pub fn to_yaml(&self) -> Result<Vec<u8>, ProfileError> {
        self.validate()?;
        Ok(serde_yaml::to_string(self)?.into_bytes())
    }

    /// Atomically replace `path`. On Unix copy uid/gid from `owner_from` when available.
    pub fn save(&self, path: &Path, owner_from: Option<&Path>) -> Result<Vec<u8>, ProfileError> {
        let bytes = self.to_yaml()?;
        atomic_write(path, &bytes, 0o640)?;
        #[cfg(windows)]
        let _ = owner_from;
        #[cfg(unix)]
        if let Some(src) = owner_from.filter(|p| p.is_file()) {
            if copy_owner(src, path).is_err() && is_root() {
                set_mode(path, 0o644)?;
            }
        }
        Ok(bytes)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        let mut names = std::collections::BTreeSet::new();
        for user in &self.users {
            if !valid_username(&user.name) {
                return Err(ProfileError::msg(format!(
                    "invalid username {:?}",
                    user.name
                )));
            }
            if user.password_hash.trim().is_empty() {
                return Err(ProfileError::msg(format!(
                    "user {:?} is missing password_hash",
                    user.name
                )));
            }
            if !names.insert(user.name.as_str()) {
                return Err(ProfileError::msg(format!(
                    "duplicate username {:?}",
                    user.name
                )));
            }
        }
        Ok(())
    }

    pub fn upsert(&mut self, name: &str, password_hash: String) -> Result<(), ProfileError> {
        if !valid_username(name) {
            return Err(ProfileError::msg(format!("invalid username {name:?}")));
        }
        if let Some(user) = self.users.iter_mut().find(|u| u.name == name) {
            user.password_hash = password_hash;
            user.enabled = true;
        } else {
            self.users.push(AuthUser {
                name: name.to_string(),
                password_hash,
                enabled: true,
            });
        }
        self.validate()
    }

    pub fn remove(&mut self, name: &str) -> Result<(), ProfileError> {
        let before = self.users.len();
        self.users.retain(|u| u.name != name);
        if self.users.len() == before {
            return Err(ProfileError::msg(format!("unknown user {name:?}")));
        }
        Ok(())
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> Result<(), ProfileError> {
        let Some(user) = self.users.iter_mut().find(|u| u.name == name) else {
            return Err(ProfileError::msg(format!("unknown user {name:?}")));
        };
        user.enabled = enabled;
        Ok(())
    }
}

pub fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.chars().any(char::is_whitespace)
        && !name.starts_with('-')
}

#[cfg(unix)]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), ProfileError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(unix)]
fn copy_owner(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, chown};
    let meta = fs::metadata(from)?;
    chown(to, Some(meta.uid()), Some(meta.gid()))
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

/// Apply the private DACL at creation, before writing any authentication data.
#[cfg(windows)]
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL},
    };
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    name.push(0);
    // Protected DACL: owner and LocalSystem only.
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows_sys::w!("D:P(A;;FA;;;OW)(A;;FA;;;SY)"),
            SDDL_REVISION_1,
            &mut attrs.lpSecurityDescriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let result = if handle == INVALID_HANDLE_VALUE {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(fs::File::from_raw_handle(handle))
        };
        LocalFree(attrs.lpSecurityDescriptor);
        result
    }
}

fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> Result<(), ProfileError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ProfileError::msg(format!(
                "refusing to replace symlink {}",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("users.yaml");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid_nonce()
    ));
    let mut file = create_private_file(&tmp_path)?;
    let write_res = (|| -> Result<(), ProfileError> {
        #[cfg(windows)]
        let _ = mode;
        use std::io::Write;
        file.write_all(contents)?;
        file.sync_all()?;
        #[cfg(unix)]
        set_mode(&tmp_path, mode)?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn uuid_nonce() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientAuthSpec {
    #[serde(default)]
    pub username: Option<String>,
    /// Prefer UI / env; optional inline for CI only.
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub session_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EchSpec {
    #[serde(default)]
    pub enabled: bool,
    /// Base64 ECHConfigList (Enable mode). Empty + enabled → GREASE.
    #[serde(default)]
    pub config_list_b64: Option<String>,
}

/// Manual transport selection. Automatic fallback is a separate M2 feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Quic,
    TlsTcp,
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Quic => "quic",
            Self::TlsTcp => "tls_tcp",
        })
    }
}

impl std::str::FromStr for TransportMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "quic" => Ok(Self::Quic),
            "tls_tcp" => Ok(Self::TlsTcp),
            _ => Err("transport must be quic or tls_tcp (auto requires M2)".into()),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuicProtocol {
    #[default]
    Auto,
    H3,
    Dodo0,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TcpMode {
    #[default]
    Auto,
    Connect,
    Packet,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UdpDatagramMode {
    #[default]
    Auto,
    Off,
}
impl UdpDatagramMode {
    pub fn enabled(self, protocol: &str, features: &[String]) -> bool {
        self == Self::Auto
            && matches!(protocol, "h3" | "h2")
            && features.iter().any(|f| f == "udp_datagram")
    }
}

#[cfg(test)]
#[test]
fn udp_datagram_negotiation_defaults_and_rollback() {
    let default: ClientTransport = serde_json::from_str("{}").unwrap();
    let off: ClientTransport = serde_json::from_str(r#"{"udp_datagram":"off"}"#).unwrap();
    let supported = vec!["udp_datagram".to_string()];
    assert!(default.udp_datagram.enabled("h3", &supported));
    assert!(default.udp_datagram.enabled("h2", &supported));
    assert!(!default.udp_datagram.enabled("dodo/0", &supported));
    assert!(!default.udp_datagram.enabled("h3", &[]));
    assert!(!off.udp_datagram.enabled("h3", &supported));
}
impl TcpMode {
    pub fn use_connect(self, protocol: &str, features: &[String]) -> anyhow::Result<bool> {
        let supported =
            matches!(protocol, "h3" | "h2") && features.iter().any(|f| f == "tcp_connect");
        match self {
            Self::Packet => Ok(false),
            Self::Auto => Ok(supported),
            Self::Connect => {
                anyhow::ensure!(supported, "peer does not support tcp_connect");
                Ok(true)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerQuic {
    pub legacy_dodo0: bool,
}
impl Default for ServerQuic {
    fn default() -> Self {
        Self { legacy_dodo0: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientTransport {
    #[serde(default)]
    pub udp_datagram: UdpDatagramMode,
    #[serde(default)]
    pub tcp_mode: TcpMode,
    #[serde(default)]
    pub quic_protocol: QuicProtocol,
    #[serde(default)]
    pub mode: TransportMode,
    #[serde(default)]
    pub tls_tcp_remote: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsTcpListener {
    pub listen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_rules_file: Option<PathBuf>,
    #[serde(default)]
    pub quic: ServerQuic,
    #[serde(default = "kind_server")]
    pub kind: String,
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_tcp: Option<TlsTcpListener>,
    #[serde(default)]
    pub capacity: crate::capacity::ServerCapacity,
    #[serde(default)]
    pub datapath: Datapath,
    #[serde(default)]
    pub tls: TlsSpec,
    #[serde(default = "default_alpn")]
    pub alpn: String,
    #[serde(default)]
    pub auth: ServerAuthSpec,
    #[serde(default)]
    pub egress: crate::egress::ServerEgressSpec,
    #[serde(default)]
    pub ech: EchSpec,
    /// Expected public hostname / SAN (documentation + pair checks).
    #[serde(default)]
    pub sni: Option<String>,
}

fn kind_server() -> String {
    "server".into()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Ipv6Policy {
    pub capture: bool,
    pub lan_bypass: bool,
    pub filter_aaaa: bool,
}

impl Default for Ipv6Policy {
    fn default() -> Self {
        Self {
            capture: true,
            lan_bypass: true,
            filter_aaaa: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeliverySpec {
    pub sni_peek: bool,
}
impl Default for DeliverySpec {
    fn default() -> Self {
        Self { sni_peek: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientProfile {
    #[serde(default)]
    pub delivery: DeliverySpec,
    #[serde(default = "kind_client")]
    pub kind: String,
    pub remote: String,
    #[serde(default)]
    pub ipv6: Ipv6Policy,
    #[serde(default = "default_kill_switch")]
    pub kill_switch: bool,
    #[serde(default)]
    pub transport: ClientTransport,
    #[serde(default)]
    pub tls: TlsSpec,
    #[serde(default = "default_alpn")]
    pub alpn: String,
    #[serde(default)]
    pub rules: Option<Config>,
    #[serde(default)]
    pub rules_file: Option<PathBuf>,
    #[serde(default = "default_helper_sock")]
    pub helper_sock: PathBuf,
    #[serde(default)]
    pub apply_netcfg: bool,
    #[serde(default)]
    pub dns_stub: Option<String>,
    #[serde(default)]
    pub no_helper: bool,
    #[serde(default)]
    pub no_tun_pump: bool,
    #[serde(default)]
    pub auth: ClientAuthSpec,
    /// e.g. `chrome_quic_v1:www.example-cdn.com`
    #[serde(default)]
    pub camouflage: Option<String>,
    #[serde(default)]
    pub ech: EchSpec,
    #[serde(default)]
    pub sni: Option<String>,
}

fn kind_client() -> String {
    "client".into()
}

fn default_kill_switch() -> bool {
    true
}

fn default_helper_sock() -> PathBuf {
    PathBuf::from("/tmp/dodo-plus-helper.sock")
}

#[derive(Debug, Clone)]
pub enum Profile {
    Server(ServerProfile),
    Client(ClientProfile),
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("yaml: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("config: {0}")]
    Config(#[from] ConfigError),
    #[error("rules: {0}")]
    Rules(#[from] RuleError),
    #[error("{0}")]
    Message(String),
}

impl ProfileError {
    fn msg(s: impl Into<String>) -> Self {
        Self::Message(s.into())
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub strict_files: bool,
    /// Directory used to resolve a relative `auth.users_file` and `cloud_rules_file`.
    pub base_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub kind: &'static str,
    pub summary: String,
    pub notes: Vec<String>,
}

fn tls_has_inline_pair(tls: &TlsSpec) -> bool {
    tls.cert_pem
        .as_ref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        && tls
            .key_pem
            .as_ref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
}

fn tls_has_inline_ca(tls: &TlsSpec) -> bool {
    tls.ca_pem
        .as_ref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

impl ServerProfile {
    pub fn example() -> Self {
        Self {
            kind: kind_server(),
            cloud_rules_file: None,
            quic: ServerQuic::default(),
            listen: "127.0.0.1:4433".into(),
            tls_tcp: None,
            capacity: Default::default(),
            datapath: Datapath::Udp,
            tls: TlsSpec {
                mode: TlsMode::Dev,
                ..Default::default()
            },
            alpn: default_alpn(),
            auth: ServerAuthSpec::default(),
            egress: Default::default(),
            ech: EchSpec::default(),
            sni: None,
        }
    }

    pub fn from_yaml_str(s: &str) -> Result<Self, ProfileError> {
        Ok(serde_yaml::from_str(s)?)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        Self::from_yaml_str(&fs::read_to_string(path)?)
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, ProfileError> {
        self.listen
            .parse()
            .map_err(|e| ProfileError::msg(format!("invalid listen {:?}: {e}", self.listen)))
    }

    pub fn resolve_auth(&self, base_dir: &Path) -> Result<ResolvedAuth, ProfileError> {
        if let Some(ref users_file) = self.auth.users_file {
            if !self.auth.users.is_empty() || !self.auth.tokens.is_empty() {
                return Err(ProfileError::msg(
                    "auth.users_file is set; remove inline auth.users and auth.tokens from the server profile",
                ));
            }
            let path = if users_file.is_absolute() {
                users_file.clone()
            } else {
                base_dir.join(users_file)
            };
            let file = UsersFile::load(&path)?;
            return Ok(ResolvedAuth {
                users: file.users,
                tokens: file.tokens,
                users_path: Some(path),
            });
        }
        Ok(ResolvedAuth {
            users: self.auth.users.clone(),
            tokens: self.auth.tokens.clone(),
            users_path: None,
        })
    }

    pub fn verify(&self, opts: &VerifyOptions) -> Result<VerifyReport, ProfileError> {
        self.verify_with_insecure_dev(opts, false)
    }

    /// Strict production verification: forbids `tls.mode=dev` even on loopback,
    /// requires session auth, and rejects short (<16 chars) or placeholder tokens.
    pub fn verify_production(&self, opts: &VerifyOptions) -> Result<VerifyReport, ProfileError> {
        let report = self.verify_with_insecure_dev(opts, false)?;
        let tls_mode = self.tls.effective_mode().map_err(ProfileError::msg)?;
        if tls_mode == TlsMode::Dev {
            return Err(ProfileError::msg(
                "tls.mode=dev is not permitted in production profiles",
            ));
        }
        if !self.auth.require_session {
            return Err(ProfileError::msg(
                "auth.require_session must be true in production profiles",
            ));
        }
        let resolved = self.resolve_auth(opts.base_dir.as_deref().unwrap_or(Path::new(".")))?;
        if resolved
            .tokens
            .iter()
            .any(|t| crate::auth::is_weak_production_token(t))
        {
            return Err(ProfileError::msg(
                "auth.tokens contains weak (<16 chars) or placeholder token",
            ));
        }
        Ok(report)
    }

    pub fn verify_with_insecure_dev(
        &self,
        opts: &VerifyOptions,
        allow_insecure_dev: bool,
    ) -> Result<VerifyReport, ProfileError> {
        if self.kind != "server" {
            return Err(ProfileError::msg(format!(
                "expected kind: server, got {:?}",
                self.kind
            )));
        }
        let addr = self.listen_addr()?;
        let tcp_addr = if let Some(tcp) = &self.tls_tcp {
            let parsed: SocketAddr = tcp
                .listen
                .parse()
                .map_err(|e| ProfileError::msg(format!("invalid tls_tcp.listen: {e}")))?;
            if !parsed.is_ipv4() || parsed.port() == 0 {
                return Err(ProfileError::msg(
                    "tls_tcp.listen requires IPv4 and a nonzero port",
                ));
            }
            Some(parsed)
        } else {
            None
        };
        self.capacity
            .validate()
            .map_err(|e| ProfileError::msg(e.to_string()))?;
        if self.alpn.is_empty() {
            return Err(ProfileError::msg("alpn must not be empty"));
        }
        let tls_mode = self.tls.effective_mode().map_err(ProfileError::msg)?;
        let mut notes = Vec::new();
        match tls_mode {
            TlsMode::Dev => {
                let tcp_non_loopback = tcp_addr.is_some_and(|a| !a.ip().is_loopback());
                if !allow_insecure_dev && (!addr.ip().is_loopback() || tcp_non_loopback) {
                    return Err(ProfileError::msg(
                        "tls.mode=dev is only allowed on loopback listen addresses; configure tls.mode=files or tls.mode=inline",
                    ));
                }
                notes.push("tls.mode=dev (ephemeral cert at runtime)".into());
            }
            TlsMode::Files => {
                let cert = self
                    .tls
                    .cert
                    .as_ref()
                    .ok_or_else(|| ProfileError::msg("tls.mode=files requires tls.cert"))?;
                let key = self
                    .tls
                    .key
                    .as_ref()
                    .ok_or_else(|| ProfileError::msg("tls.mode=files requires tls.key"))?;
                if opts.strict_files {
                    if !cert.is_file() {
                        return Err(ProfileError::msg(format!(
                            "tls.cert not found: {}",
                            cert.display()
                        )));
                    }
                    if !key.is_file() {
                        return Err(ProfileError::msg(format!(
                            "tls.key not found: {}",
                            key.display()
                        )));
                    }
                } else {
                    notes.push(format!(
                        "tls.files paths not checked (pass strict_files): {} / {}",
                        cert.display(),
                        key.display()
                    ));
                }
            }
            TlsMode::Inline => {
                if !tls_has_inline_pair(&self.tls) {
                    return Err(ProfileError::msg(
                        "tls.mode=inline requires tls.cert_pem and tls.key_pem",
                    ));
                }
                notes.push("tls.mode=inline (PEM embedded)".into());
            }
        }
        let base_dir = opts.base_dir.as_deref().unwrap_or(Path::new("."));
        if let Some(file) = &self.cloud_rules_file {
            let path = base_dir.join(file);
            if opts.strict_files || path.try_exists()? {
                let cloud = crate::CloudRulesFile::from_path(&path).map_err(|e| {
                    ProfileError::msg(format!("cloud_rules_file {}: {e}", path.display()))
                })?;
                notes.push(format!("cloud_rules={}", cloud.rules.len()));
            } else {
                notes.push(format!("cloud_rules_file missing: {}", path.display()));
            }
        }
        let resolved = self.resolve_auth(base_dir)?;
        if !self.auth.require_session && (!resolved.users.is_empty() || !resolved.tokens.is_empty())
        {
            return Err(ProfileError::msg(
                "auth.users or auth.tokens configured while auth.require_session is false",
            ));
        }
        if resolved
            .tokens
            .iter()
            .any(|t| crate::auth::is_placeholder_token(t))
        {
            return Err(ProfileError::msg(
                "auth.tokens contains insecure placeholder token; remove or replace with a strong random secret",
            ));
        }
        if !addr.ip().is_loopback()
            && resolved
                .tokens
                .iter()
                .any(|t| crate::auth::is_weak_production_token(t))
        {
            return Err(ProfileError::msg(
                "auth.tokens contains weak (<16 chars) or placeholder token for non-loopback server",
            ));
        }
        let enabled = resolved.users.iter().filter(|u| u.enabled).count();
        if self.auth.require_session && enabled == 0 && resolved.tokens.is_empty() {
            return Err(ProfileError::msg(
                "auth.require_session needs auth.users and/or auth.tokens",
            ));
        }
        if self.auth.require_session {
            let mut note = format!("auth: users={enabled} tokens={}", resolved.tokens.len());
            if let Some(path) = &resolved.users_path {
                note.push_str(&format!(" file={}", path.display()));
            }
            notes.push(note);
        }
        if self.ech.enabled {
            notes.push("ech.enabled (client GREASE/Enable; server notes only)".into());
        }
        if addr.port() == 0 {
            return Err(ProfileError::msg("listen port must be non-zero"));
        }
        Ok(VerifyReport {
            kind: "server",
            summary: format!(
                "ok listen={addr} datapath={:?} alpn={}",
                self.datapath, self.alpn
            ),
            notes,
        })
    }
}

impl ClientProfile {
    pub fn example() -> Self {
        Self {
            delivery: DeliverySpec::default(),
            kind: kind_client(),
            ipv6: Ipv6Policy::default(),
            kill_switch: true,
            remote: "127.0.0.1:4433".into(),
            transport: ClientTransport::default(),
            tls: TlsSpec {
                mode: TlsMode::Dev,
                ..Default::default()
            },
            alpn: default_alpn(),
            rules: Some(Config::example()),
            rules_file: None,
            helper_sock: default_helper_sock(),
            apply_netcfg: false,
            dns_stub: Some("127.0.0.1:15353".into()),
            no_helper: false,
            no_tun_pump: false,
            auth: ClientAuthSpec::default(),
            camouflage: None,
            ech: EchSpec::default(),
            sni: None,
        }
    }

    pub fn from_yaml_str(s: &str) -> Result<Self, ProfileError> {
        let cleaned = preprocess_profile_yaml(s);
        match serde_yaml::from_str::<Self>(&cleaned) {
            Ok(p) => Ok(p),
            Err(e) => Err(ProfileError::msg(format_yaml_parse_error(&cleaned, &e))),
        }
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        Self::from_yaml_str(&fs::read_to_string(path)?)
    }

    pub fn remote_addr(&self) -> Result<SocketAddr, ProfileError> {
        // Accept IP:port or hostname:port (DNS via ToSocketAddrs).
        let _ = parse_host_port(&self.remote)?;
        self.remote
            .to_socket_addrs()
            .map_err(|e| ProfileError::msg(format!("resolve remote {:?}: {e}", self.remote)))?
            .next()
            .ok_or_else(|| ProfileError::msg(format!("no addresses for remote {:?}", self.remote)))
    }

    /// Identity for local preferences only; excludes credentials and routing rules.
    pub fn transport_key(&self) -> String {
        serde_json::to_string(&(
            &self.remote,
            &self.transport.tls_tcp_remote,
            &self.sni,
            &self.tls.mode,
            &self.tls.ca,
            &self.tls.ca_pem,
        ))
        .expect("profile identity serialization")
    }

    /// Resolve once before Capture. TCP uses the same server IPv4 as QUIC.
    pub fn tls_tcp_addr(&self, quic: SocketAddr) -> Result<SocketAddr, ProfileError> {
        let remote = self
            .transport
            .tls_tcp_remote
            .as_deref()
            .ok_or_else(|| ProfileError::msg("tls_tcp requires transport.tls_tcp_remote"))?;
        let (_, port) = parse_host_port(remote)?;
        if !quic.is_ipv4() || !remote.to_socket_addrs()?.any(|a| a.ip() == quic.ip()) {
            return Err(ProfileError::msg(
                "M1 TCP and QUIC endpoints must resolve to the same IPv4",
            ));
        }
        Ok(SocketAddr::new(quic.ip(), port))
    }

    /// Syntax-only check (no DNS) for verify / issue.
    pub fn remote_host_port(&self) -> Result<(String, u16), ProfileError> {
        parse_host_port(&self.remote)
    }

    pub fn load_rules(&self) -> Result<Config, ProfileError> {
        if let Some(ref inline) = self.rules {
            return Ok(inline.clone());
        }
        if let Some(ref path) = self.rules_file {
            return Ok(Config::from_path(path)?);
        }
        Err(ProfileError::msg(
            "client profile needs rules: (inline) or rules_file:",
        ))
    }

    /// Effective camouflage spec (profile field, else SNI-derived chrome, else env).
    pub fn camouflage_spec(&self) -> String {
        if let Some(ref c) = self.camouflage {
            if !c.trim().is_empty() {
                return c.clone();
            }
        }
        if let Some(ref sni) = self.sni {
            if !sni.is_empty() {
                return format!("chrome_quic_v1:{sni}");
            }
        }
        std::env::var("DODO_CAMOUFLAGE").unwrap_or_else(|_| "noop".into())
    }

    pub fn verify(&self, opts: &VerifyOptions) -> Result<VerifyReport, ProfileError> {
        if self.kind != "client" {
            return Err(ProfileError::msg(format!(
                "expected kind: client, got {:?}",
                self.kind
            )));
        }
        let addr = self.remote_host_port()?;
        if let Some(remote) = &self.transport.tls_tcp_remote {
            let (_, port) = parse_host_port(remote)?;
            if port == 0 {
                return Err(ProfileError::msg("TCP remote port must be nonzero"));
            }
        } else if self.transport.mode == TransportMode::TlsTcp {
            return Err(ProfileError::msg(
                "tls_tcp requires transport.tls_tcp_remote",
            ));
        }
        if self.alpn.is_empty() {
            return Err(ProfileError::msg("alpn must not be empty"));
        }
        let tls_mode = self.tls.effective_mode().map_err(ProfileError::msg)?;
        let mut notes = Vec::new();
        notes.push(format!("remote={}:{}", addr.0, addr.1));
        match tls_mode {
            TlsMode::Dev => notes.push("tls.mode=dev (insecure skip-verify at runtime)".into()),
            TlsMode::Files => {
                if opts.strict_files {
                    if let Some(ca) = &self.tls.ca {
                        if !ca.is_file() {
                            return Err(ProfileError::msg(format!(
                                "tls.ca not found: {}",
                                ca.display()
                            )));
                        }
                    } else {
                        return Err(ProfileError::msg(
                            "tls.mode=files requires tls.ca for production verify",
                        ));
                    }
                } else if self.tls.ca.is_none() {
                    notes.push("tls.mode=files without tls.ca".into());
                }
            }
            TlsMode::Inline => {
                if !tls_has_inline_ca(&self.tls) {
                    return Err(ProfileError::msg("tls.mode=inline requires tls.ca_pem"));
                }
                notes.push("tls.mode=inline (CA embedded)".into());
            }
        }
        if let Some(ref stub) = self.dns_stub {
            let _: SocketAddr = stub
                .parse()
                .map_err(|e| ProfileError::msg(format!("invalid dns_stub {stub:?}: {e}")))?;
        }
        let rules = self.load_rules()?;
        let _engine = RuleEngine::from_config(&rules)?;
        notes.push(format!(
            "rules ok mode={:?} rule_count={}",
            rules.mode,
            rules.rules.len()
        ));
        notes.push(format!("camouflage={}", self.camouflage_spec()));
        if self.ech.enabled {
            if self
                .ech
                .config_list_b64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                return Err(ProfileError::msg(
                    "ech.config_list_b64 is not supported by current QUIC transport (cleartext SNI would be sent)",
                ));
            }
            notes.push(
                "warning: ech.enabled is ignored by QUIC transport (cleartext SNI sent)".into(),
            );
        }
        if self.apply_netcfg {
            notes.push(
                "apply_netcfg=true → real-machine DNS/route hijack (stub verify only; do not auto-enable in CI)"
                    .into(),
            );
        }
        if !self.no_helper {
            notes.push(format!(
                "helper_sock={} (create_tun needs helper / LaunchDaemon — out of stub verify)",
                self.helper_sock.display()
            ));
        }
        Ok(VerifyReport {
            kind: "client",
            summary: format!("ok remote={}:{} alpn={}", addr.0, addr.1, self.alpn),
            notes,
        })
    }
}

pub fn load_profile_yaml(s: &str) -> Result<Profile, ProfileError> {
    #[derive(Deserialize)]
    struct Peek {
        kind: String,
    }
    let peek: Peek = serde_yaml::from_str(s)?;
    match peek.kind.as_str() {
        "server" => Ok(Profile::Server(ServerProfile::from_yaml_str(s)?)),
        "client" => Ok(Profile::Client(ClientProfile::from_yaml_str(s)?)),
        other => Err(ProfileError::msg(format!(
            "unknown profile kind {other:?} (want server|client)"
        ))),
    }
}

pub fn load_profile_path(path: impl AsRef<Path>) -> Result<Profile, ProfileError> {
    load_profile_yaml(&fs::read_to_string(path)?)
}

pub fn verify_profile(
    profile: &Profile,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ProfileError> {
    match profile {
        Profile::Server(s) => s.verify(opts),
        Profile::Client(c) => c.verify(opts),
    }
}

pub fn verify_pair(
    server: &ServerProfile,
    client: &ClientProfile,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ProfileError> {
    let srep = server.verify(opts)?;
    let crep = client.verify(opts)?;
    let saddr = server.listen_addr()?;
    let (chost, cport) = client.remote_host_port()?;
    let mut notes = srep.notes;
    notes.extend(crep.notes);

    if saddr.port() != cport {
        return Err(ProfileError::msg(format!(
            "port mismatch: server listen {} vs client remote {}:{}",
            saddr, chost, cport
        )));
    }
    if server.alpn != client.alpn {
        return Err(ProfileError::msg(format!(
            "alpn mismatch: server {:?} vs client {:?}",
            server.alpn, client.alpn
        )));
    }
    if let Some(remote) = &client.transport.tls_tcp_remote {
        let listener = server.tls_tcp.as_ref().ok_or_else(|| {
            ProfileError::msg("client declares TCP but server has no tls_tcp listener")
        })?;
        let listen: SocketAddr = listener
            .listen
            .parse()
            .map_err(|_| ProfileError::msg("invalid TCP listener"))?;
        let (_, port) = parse_host_port(remote)?;
        if listen.port() != port {
            return Err(ProfileError::msg("TCP listen/remote port mismatch"));
        }
        notes.push("pair: TCP listen/remote ports match (direct deployment)".into());
    }
    notes.push("pair: listen/remote ports + alpn match".into());
    if matches!(server.tls.mode, TlsMode::Dev) && matches!(client.tls.mode, TlsMode::Dev) {
        notes.push("pair: both tls.dev — suitable for local stub QUIC".into());
    }
    Ok(VerifyReport {
        kind: "pair",
        summary: format!(
            "ok pair server={} client={}:{} datapath={:?}",
            saddr, chost, cport, server.datapath
        ),
        notes,
    })
}

/// Options for issuing a portable client profile (ovpn-like export).
#[derive(Debug, Clone)]
pub struct IssueClientOpts {
    /// Public `host:port` the client will dial (not the server listen bind).
    pub remote: String,
    pub username: Option<String>,
    pub session_token: Option<String>,
    /// Override SNI; default `server.sni` or hostname from `remote`.
    pub sni: Option<String>,
    /// Override camouflage spec; default `chrome_quic_v1:<sni>`.
    pub camouflage: Option<String>,
    /// Explicit CA PEM (wins over server profile ca/ca_pem).
    pub ca_pem: Option<String>,
    pub helper_sock: PathBuf,
    pub apply_netcfg: bool,
    pub no_helper: bool,
    pub no_tun_pump: bool,
    pub dns_stub: Option<String>,
    pub rules: Option<Config>,
}

impl Default for IssueClientOpts {
    fn default() -> Self {
        Self {
            remote: "127.0.0.1:443".into(),
            username: None,
            session_token: None,
            sni: None,
            camouflage: None,
            ca_pem: None,
            helper_sock: PathBuf::from("/var/run/dodo-plus/helper.sock"),
            apply_netcfg: false,
            no_helper: false,
            no_tun_pump: false,
            dns_stub: None,
            rules: None,
        }
    }
}

impl ServerProfile {
    /// Resolve the CA PEM clients should trust (for issue-client).
    pub fn resolve_ca_pem(&self, override_pem: Option<&str>) -> Result<String, ProfileError> {
        if let Some(s) = override_pem {
            if !s.trim().is_empty() {
                return Ok(s.to_string());
            }
        }
        if let Some(ref pem) = self.tls.ca_pem {
            if !pem.trim().is_empty() {
                return Ok(pem.clone());
            }
        }
        if let Some(ref path) = self.tls.ca {
            return Ok(fs::read_to_string(path)?);
        }
        Err(ProfileError::msg(
            "no CA for client issue: set server tls.ca / tls.ca_pem or pass --ca",
        ))
    }
}

/// Parse `host:port` or `[ipv6]:port` without DNS. Host may be a name or IP.
pub fn parse_host_port(remote: &str) -> Result<(String, u16), ProfileError> {
    let remote = remote.trim();
    if remote.is_empty() {
        return Err(ProfileError::msg("remote must not be empty"));
    }
    if let Some(rest) = remote.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:").ok_or_else(|| {
            ProfileError::msg(format!("invalid remote {remote:?} (want [ipv6]:port)"))
        })?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| ProfileError::msg(format!("invalid port in remote {remote:?}")))?;
        if host.is_empty() {
            return Err(ProfileError::msg("empty host in remote"));
        }
        return Ok((host.to_string(), port));
    }
    let (host, port_s) = remote
        .rsplit_once(':')
        .ok_or_else(|| ProfileError::msg(format!("invalid remote {remote:?} (want host:port)")))?;
    if host.is_empty() || host.contains(':') {
        return Err(ProfileError::msg(format!(
            "invalid remote {remote:?} (use [ipv6]:port for IPv6)"
        )));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| ProfileError::msg(format!("invalid port in remote {remote:?}")))?;
    Ok((host.to_string(), port))
}

fn hostname_from_remote(remote: &str) -> Option<String> {
    let (host, _) = parse_host_port(remote).ok()?;
    if host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::Ipv6Addr>().is_ok() {
        None
    } else if host.is_empty() || host == "0.0.0.0" || host == "::" {
        None
    } else {
        Some(host)
    }
}

/// Build a portable client profile from a server profile (like generating `.ovpn`).
pub fn issue_client_profile(
    server: &ServerProfile,
    opts: IssueClientOpts,
) -> Result<ClientProfile, ProfileError> {
    let _ = server.remote_check_listen_port(&opts.remote)?;
    let ca_pem = server.resolve_ca_pem(opts.ca_pem.as_deref())?;
    let sni = opts
        .sni
        .or_else(|| server.sni.clone())
        .or_else(|| hostname_from_remote(&opts.remote))
        .ok_or_else(|| {
            ProfileError::msg("sni required when remote is an IP: pass --sni or set server.sni")
        })?;
    let camouflage = opts
        .camouflage
        .unwrap_or_else(|| format!("chrome_quic_v1:{sni}"));
    let rules = opts.rules.unwrap_or_else(|| Config {
        sync_cloud: true,
        mode: Mode::Rule,
        default_outbound: Some("DIRECT".into()),
        outbounds: vec![
            Outbound {
                name: "DIRECT".into(),
                kind: OutboundKind::Direct,
                interface: None,
                dns_server: None,
                use_system_dns: false,
            },
            Outbound {
                name: "PROXY".into(),
                kind: OutboundKind::Tunnel,
                interface: None,
                dns_server: None,
                use_system_dns: false,
            },
        ],
        rules: vec![],
        dns: Default::default(),
    });

    let tls_tcp_remote = server
        .tls_tcp
        .as_ref()
        .map(|tcp| {
            let listen: SocketAddr = tcp
                .listen
                .parse()
                .map_err(|e| ProfileError::msg(format!("invalid tls_tcp.listen: {e}")))?;
            let (host, _) = parse_host_port(&opts.remote)?;
            Ok::<_, ProfileError>(format!("{host}:{}", listen.port()))
        })
        .transpose()?;
    let client = ClientProfile {
        delivery: DeliverySpec::default(),
        kind: kind_client(),
        ipv6: Ipv6Policy::default(),
        kill_switch: true,
        remote: opts.remote,
        transport: ClientTransport {
            udp_datagram: UdpDatagramMode::Auto,
            tcp_mode: TcpMode::Auto,
            quic_protocol: QuicProtocol::Auto,
            mode: TransportMode::Quic,
            tls_tcp_remote,
        },
        tls: TlsSpec {
            mode: TlsMode::Inline,
            ca_pem: Some(ca_pem),
            ..Default::default()
        },
        alpn: server.alpn.clone(),
        rules: Some(rules),
        rules_file: None,
        helper_sock: opts.helper_sock,
        apply_netcfg: opts.apply_netcfg,
        dns_stub: opts.dns_stub,
        no_helper: opts.no_helper,
        no_tun_pump: opts.no_tun_pump,
        auth: ClientAuthSpec {
            username: opts.username,
            password: None,
            session_token: opts.session_token,
        },
        camouflage: Some(camouflage),
        ech: EchSpec {
            enabled: server.ech.enabled,
            config_list_b64: server.ech.config_list_b64.clone(),
        },
        sni: Some(sni),
    };
    client.verify(&VerifyOptions::default())?;
    Ok(client)
}

impl ServerProfile {
    fn remote_check_listen_port(&self, remote: &str) -> Result<(), ProfileError> {
        let listen = self.listen_addr()?;
        let (_host, port) = parse_host_port(remote)?;
        if listen.port() != port {
            // Soft: public port may differ via DNAT; still allow.
        }
        let _ = listen;
        Ok(())
    }
}

/// Serialize client profile for distribution (stable-ish YAML).
pub fn client_profile_to_yaml(client: &ClientProfile) -> Result<String, ProfileError> {
    let mut yaml = serde_yaml::to_string(client)?;
    // Plain scalars with `:` confuse some paste paths; keep camouflage quoted.
    if let Some(ref c) = client.camouflage {
        let plain = format!("camouflage: {c}");
        let escaped = serde_json::to_string(c)
            .map_err(|e| ProfileError::msg(format!("quote camouflage: {e}")))?;
        let quoted = format!("camouflage: {escaped}");
        if yaml.contains(&plain) {
            yaml = yaml.replace(&plain, &quoted);
        }
    }
    Ok(yaml)
}

/// Strip BOM / markdown fences and re-indent PEM literals mangled by paste.
pub fn preprocess_profile_yaml(s: &str) -> String {
    let mut t = s.trim_start_matches('\u{feff}').trim().to_string();
    if t.starts_with("```") {
        if let Some(rest) = t.strip_prefix("```yaml") {
            t = rest.to_string();
        } else if let Some(rest) = t.strip_prefix("```yml") {
            t = rest.to_string();
        } else if let Some(rest) = t.strip_prefix("```") {
            t = rest.to_string();
        }
        t = t.trim().to_string();
        if let Some(rest) = t.strip_suffix("```") {
            t = rest.trim_end().to_string();
        }
    }
    reindent_pem_blocks(&t)
}

fn reindent_pem_blocks(s: &str) -> String {
    const KEYS: &[&str] = &["ca_pem:", "cert_pem:", "key_pem:"];
    let lines: Vec<&str> = s.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        let key = KEYS.iter().find(|k| trimmed.starts_with(*k));
        if let Some(key) = key {
            let key_indent = line.len() - trimmed.len();
            let block_indent = key_indent + 2;
            let indent = " ".repeat(block_indent);
            out.push(line.to_string());
            i += 1;
            // Only rewrite when this is a literal block (`|` / `|-` / `|+`).
            let after = trimmed[key.len()..].trim_start();
            if !(after.starts_with('|') || after.is_empty()) {
                continue;
            }
            if after.is_empty() {
                // `ca_pem:` on its own line — leave alone.
                continue;
            }
            while i < lines.len() {
                let body = lines[i];
                let body_trim = body.trim_start();
                // Next mapping key at same or shallower indent ends the block.
                if !body_trim.is_empty()
                    && !body_trim.starts_with('#')
                    && body_indent(body) <= key_indent
                    && looks_like_yaml_key(body_trim)
                {
                    break;
                }
                if body_trim.is_empty() {
                    out.push(String::new());
                } else {
                    out.push(format!("{indent}{body_trim}"));
                }
                i += 1;
            }
            continue;
        }
        out.push(line.to_string());
        i += 1;
    }
    let mut text = out.join("\n");
    if s.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn body_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn looks_like_yaml_key(trimmed: &str) -> bool {
    let Some((key, _rest)) = trimmed.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn format_yaml_parse_error(yaml: &str, err: &serde_yaml::Error) -> String {
    let mut msg = format!("parse profile: {err}");
    // serde_yaml errors often embed "at line N column M".
    let line_no = err
        .to_string()
        .split("at line ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<usize>().ok());
    if let Some(n) = line_no {
        let lines: Vec<&str> = yaml.lines().collect();
        let start = n.saturating_sub(2).max(1);
        let end = (n + 2).min(lines.len());
        msg.push_str("\n--- near ---");
        for i in start..=end {
            let mark = if i == n { ">>" } else { "  " };
            let content = lines.get(i - 1).copied().unwrap_or("");
            msg.push_str(&format!("\n{mark} {i:>4}| {content}"));
        }
        msg.push_str(
            "\n提示: 确认从文件整份导入；勿带 ``` 代码围栏；ca_pem 证书行须相对 ca_pem 多缩进 2 空格。",
        );
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_transport_profile_requires_endpoint_and_survives_export() {
        let mut yaml = serde_yaml::to_value(ClientProfile::example()).unwrap();
        yaml["transport"] = serde_yaml::from_str("mode: tls_tcp").unwrap();
        let missing = ClientProfile::from_yaml_str(&serde_yaml::to_string(&yaml).unwrap()).unwrap();
        assert!(missing.verify(&VerifyOptions::default()).is_err());
        yaml["transport"]["tls_tcp_remote"] = "127.0.0.1:8443".into();
        let profile = ClientProfile::from_yaml_str(&serde_yaml::to_string(&yaml).unwrap()).unwrap();
        profile.verify(&VerifyOptions::default()).unwrap();
        let exported = serde_yaml::to_value(profile).unwrap();
        assert_eq!(exported["transport"]["mode"].as_str(), Some("tls_tcp"));
    }

    #[test]
    fn transport_compatibility_and_endpoint_validation() {
        let mut value = serde_yaml::to_value(ClientProfile::example()).unwrap();
        value.as_mapping_mut().unwrap().remove("transport");
        let old = ClientProfile::from_yaml_str(&serde_yaml::to_string(&value).unwrap()).unwrap();
        assert_eq!(old.transport.mode, TransportMode::Quic);
        value["transport"] = serde_yaml::from_str("mode: auto").unwrap();
        assert!(ClientProfile::from_yaml_str(&serde_yaml::to_string(&value).unwrap()).is_err());
        let mut client = ClientProfile::example();
        client.transport.tls_tcp_remote = Some("127.0.0.2:8443".into());
        assert!(
            client
                .tls_tcp_addr("127.0.0.1:4433".parse().unwrap())
                .is_err()
        );
        client.transport.tls_tcp_remote = Some("127.0.0.1:8443".into());
        assert_eq!(
            client
                .tls_tcp_addr("127.0.0.1:4433".parse().unwrap())
                .unwrap()
                .port(),
            8443
        );
        let mut server = ServerProfile::example();
        assert!(verify_pair(&server, &client, &VerifyOptions::default()).is_err());
        server.tls_tcp = Some(TlsTcpListener {
            listen: "127.0.0.1:8443".into(),
        });
        verify_pair(&server, &client, &VerifyOptions::default()).unwrap();
        server.tls_tcp.as_mut().unwrap().listen = "127.0.0.1:9443".into();
        assert!(verify_pair(&server, &client, &VerifyOptions::default()).is_err());
    }

    #[test]
    fn server_example_verifies() {
        let p = ServerProfile::example();
        let r = p.verify(&VerifyOptions::default()).unwrap();
        assert_eq!(r.kind, "server");
        assert!(r.summary.contains("4433"));
    }

    #[test]
    fn client_example_verifies() {
        let p = ClientProfile::example();
        let r = p.verify(&VerifyOptions::default()).unwrap();
        assert_eq!(r.kind, "client");
    }

    #[test]
    fn pair_ok() {
        let s = ServerProfile::example();
        let c = ClientProfile::example();
        let r = verify_pair(&s, &c, &VerifyOptions::default()).unwrap();
        assert_eq!(r.kind, "pair");
    }

    #[test]
    fn pair_port_mismatch() {
        let s = ServerProfile::example();
        let mut c = ClientProfile::example();
        c.remote = "127.0.0.1:9999".into();
        assert!(verify_pair(&s, &c, &VerifyOptions::default()).is_err());
    }

    #[test]
    fn bad_rules_outbound_fails() {
        let yaml = r#"
kind: client
remote: 127.0.0.1:4433
rules:
  mode: rule
  default_outbound: DIRECT
  outbounds:
    - name: DIRECT
      type: direct
  rules:
    - domain: x.test
      outbound: MISSING
"#;
        let c = ClientProfile::from_yaml_str(yaml).unwrap();
        assert!(c.verify(&VerifyOptions::default()).is_err());
    }

    #[test]
    fn load_tagged_profile() {
        let yaml = serde_yaml::to_string(&ServerProfile::example()).unwrap();
        let s = ServerProfile::from_yaml_str(&yaml).unwrap();
        assert_eq!(s.listen, "127.0.0.1:4433");
    }

    #[test]
    fn inline_requires_ca_pem() {
        let yaml = r#"
kind: client
remote: 127.0.0.1:4433
tls:
  mode: inline
rules:
  mode: rule
  default_outbound: DIRECT
  outbounds:
    - name: DIRECT
      type: direct
  rules: []
"#;
        let c = ClientProfile::from_yaml_str(yaml).unwrap();
        assert!(c.verify(&VerifyOptions::default()).is_err());
    }

    #[test]
    fn require_session_needs_users_or_tokens() {
        let mut s = ServerProfile::example();
        s.auth.require_session = true;
        assert!(s.verify(&VerifyOptions::default()).is_err());
        s.auth.tokens.push("t".into());
        assert!(s.verify(&VerifyOptions::default()).is_ok());
    }

    #[test]
    fn issue_client_embeds_ca_and_sni() {
        let mut s = ServerProfile::example();
        s.sni = Some("www.example-cdn.com".into());
        s.tls.ca_pem =
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into());
        let c = issue_client_profile(
            &s,
            IssueClientOpts {
                remote: "203.0.113.10:4433".into(),
                username: Some("alice".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(c.remote, "203.0.113.10:4433");
        assert_eq!(c.sni.as_deref(), Some("www.example-cdn.com"));
        assert!(c.tls.ca_pem.unwrap().contains("BEGIN CERTIFICATE"));
        assert_eq!(c.auth.username.as_deref(), Some("alice"));
        assert!(c.camouflage.unwrap().starts_with("chrome_quic_v1:"));
    }

    #[test]
    fn issue_client_accepts_hostname_remote() {
        let mut s = ServerProfile::example();
        s.listen = "0.0.0.0:443".into();
        s.tls.ca_pem =
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into());
        let c = issue_client_profile(
            &s,
            IssueClientOpts {
                remote: "dodo.example.com:443".into(),
                sni: Some("dodo.example.com".into()),
                username: Some("testdg".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(c.remote, "dodo.example.com:443");
        assert_eq!(parse_host_port(&c.remote).unwrap().0, "dodo.example.com");
    }

    #[test]
    fn tls_spec_infers_effective_mode_and_rejects_dev_with_material() {
        let omitted_inline: ClientProfile = ClientProfile::from_yaml_str(
            "kind: client\nremote: 127.0.0.1:4433\ntls:\n  ca_pem: |\n    -----BEGIN CERTIFICATE-----\n    MIIB\n    -----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert_eq!(omitted_inline.tls.mode, TlsMode::Inline);
        assert_eq!(
            omitted_inline.tls.effective_mode().unwrap(),
            TlsMode::Inline
        );

        let omitted_files: ClientProfile = ClientProfile::from_yaml_str(
            "kind: client\nremote: 127.0.0.1:4433\ntls:\n  ca: /etc/dodo-plus/ca.crt\n",
        )
        .unwrap();
        assert_eq!(omitted_files.tls.mode, TlsMode::Files);
        assert_eq!(omitted_files.tls.effective_mode().unwrap(), TlsMode::Files);

        let omitted_dev: ClientProfile =
            ClientProfile::from_yaml_str("kind: client\nremote: 127.0.0.1:4433\n").unwrap();
        assert_eq!(omitted_dev.tls.mode, TlsMode::Dev);
        assert_eq!(omitted_dev.tls.effective_mode().unwrap(), TlsMode::Dev);

        let explicit_dev_with_ca = ClientProfile::from_yaml_str(
            "kind: client\nremote: 127.0.0.1:4433\ntls:\n  mode: dev\n  ca: /etc/dodo-plus/ca.crt\n",
        )
        .unwrap();
        let err = explicit_dev_with_ca
            .verify(&VerifyOptions::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tls.mode=dev cannot be combined with cert/key/ca material"),
            "{err}"
        );
    }

    #[test]
    fn server_verify_rejects_non_loopback_dev_placeholder_tokens_and_unauth_creds() {
        let mut s = ServerProfile::example();
        s.listen = "0.0.0.0:443".into();
        assert!(s.verify(&VerifyOptions::default()).is_err());

        let mut s = ServerProfile::example();
        s.auth.require_session = false;
        s.auth.tokens.push("alpha-token-0123456789".into());
        assert!(
            s.verify(&VerifyOptions::default())
                .unwrap_err()
                .to_string()
                .contains("auth.require_session is false")
        );

        let mut s = ServerProfile::example();
        s.auth.require_session = true;
        s.auth.tokens.push("replace-me-with-a-long-secret".into());
        assert!(
            s.verify(&VerifyOptions::default())
                .unwrap_err()
                .to_string()
                .contains("placeholder token")
        );

        // Fixture tokens used by verify-h3.py / verify-prod-tls.sh remain accepted on loopback.
        let mut s = ServerProfile::example();
        s.auth.require_session = true;
        s.auth.tokens.push("m1-test-token".into());
        assert!(s.verify(&VerifyOptions::default()).is_ok());
    }

    #[test]
    fn users_file_round_trip_leaves_server_profile_untouched() {
        let dir = std::env::temp_dir().join(format!("dodo-users-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let server_path = dir.join("server.yaml");
        let users_path = dir.join("users.yaml");
        let server_yaml = "kind: server\nlisten: 127.0.0.1:4433\nauth:\n  require_session: true\n  users_file: users.yaml\n";
        fs::write(&server_path, server_yaml).unwrap();

        let mut users = UsersFile::default();
        users
            .upsert("alice", "$argon2id$v=19$m=19,t=2,p=1$c2FsdA$aGFzaA".into())
            .unwrap();
        users.tokens.push("machine-token-1".into());
        users.set_enabled("alice", false).unwrap();
        users.save(&users_path, Some(&server_path)).unwrap();
        users.set_enabled("alice", true).unwrap();
        users.save(&users_path, Some(&server_path)).unwrap();

        assert_eq!(fs::read(&server_path).unwrap(), server_yaml.as_bytes());
        let loaded = UsersFile::load(&users_path).unwrap();
        assert_eq!(loaded.users.len(), 1);
        assert!(loaded.users[0].enabled);
        assert_eq!(loaded.tokens, vec!["machine-token-1".to_string()]);

        let server = ServerProfile::from_path(&server_path).unwrap();
        let resolved = server.resolve_auth(&dir).unwrap();
        assert_eq!(resolved.users[0].name, "alice");
        assert_eq!(resolved.users_path.unwrap(), users_path);

        let mut both = server.clone();
        both.auth.users.push(AuthUser {
            name: "bob".into(),
            password_hash: "hash".into(),
            enabled: true,
        });
        let err = both.resolve_auth(&dir).unwrap_err().to_string();
        assert!(err.contains("remove inline"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_verify_ech_and_yaml_camouflage_escaping() {
        let mut c = ClientProfile::example();
        c.ech.enabled = true;
        let report = c.verify(&VerifyOptions::default()).unwrap();
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("warning: ech.enabled is ignored by QUIC transport")),
            "{:?}",
            report.notes
        );
        c.ech.config_list_b64 = Some("AAAA".into());
        assert!(c.verify(&VerifyOptions::default()).is_err());

        let mut c = ClientProfile::example();
        c.camouflage = Some(r#"chrome_quic_v1:a"b\c.example.com"#.into());
        let yaml = client_profile_to_yaml(&c).unwrap();
        let parsed = ClientProfile::from_yaml_str(&yaml).unwrap();
        assert_eq!(parsed.camouflage, c.camouflage);
    }
}

#[cfg(test)]
mod parse_yaml_edge {
    use super::*;

    #[test]
    fn camouflage_unquoted_ok() {
        let yaml = "kind: client\nremote: 1.2.3.4:443\ntls:\n  mode: dev\ncamouflage: chrome_quic_v1:example.com\n";
        let p = ClientProfile::from_yaml_str(yaml).unwrap();
        assert_eq!(p.camouflage.as_deref(), Some("chrome_quic_v1:example.com"));
    }

    #[test]
    fn strips_markdown_fence() {
        let yaml = "```yaml\nkind: client\nremote: 1.2.3.4:443\ntls:\n  mode: dev\n```\n";
        let p = ClientProfile::from_yaml_str(yaml).unwrap();
        assert_eq!(p.remote, "1.2.3.4:443");
    }

    #[test]
    fn reindents_mangled_ca_pem() {
        let yaml = r#"kind: client
remote: 1.2.3.4:443
tls:
  mode: inline
  ca_pem: |
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
alpn: dodo/0
"#;
        let p = ClientProfile::from_yaml_str(yaml).unwrap();
        let pem = p.tls.ca_pem.unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.contains("END CERTIFICATE"));
    }

    #[test]
    fn trailing_garbage_context() {
        let yaml = "kind: client\nremote: 1.2.3.4:443\ntls:\n  mode: dev\nbogus\n";
        let err = ClientProfile::from_yaml_str(yaml).unwrap_err().to_string();
        assert!(err.contains("near"), "{err}");
        assert!(err.contains("bogus"), "{err}");
    }
}

#[cfg(test)]
mod tcp_mode_tests {
    use super::TcpMode;
    #[test]
    fn connect_requires_peer_feature_and_preserves_packet_rollback() {
        let advertised = vec!["tcp_connect".to_string()];
        for protocol in ["h3", "h2"] {
            assert!(TcpMode::Auto.use_connect(protocol, &advertised).unwrap());
            assert!(TcpMode::Connect.use_connect(protocol, &advertised).unwrap());
            assert!(!TcpMode::Packet.use_connect(protocol, &advertised).unwrap());
            assert!(!TcpMode::Auto.use_connect(protocol, &[]).unwrap());
            assert!(TcpMode::Connect.use_connect(protocol, &[]).is_err());
        }
        assert!(!TcpMode::Auto.use_connect("dodo/0", &advertised).unwrap());
        assert!(TcpMode::Connect.use_connect("dodo/0", &advertised).is_err());
        assert_eq!(
            serde_json::from_str::<super::ClientTransport>("{}")
                .unwrap()
                .tcp_mode,
            TcpMode::Auto
        );
    }
}
