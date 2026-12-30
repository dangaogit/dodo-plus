//! Persistent client state under `~/.config/dodo-plus/` (override with `DODO_STATE_DIR`).

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[path = "profiles.rs"]
pub(crate) mod profiles;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredCredentials {
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_target: Option<String>,
}

// Scope every embedded dispatch and the reconnect loop without changing
// process environment or pointing desktop persistence at the VPN sandbox.
tokio::task_local! {pub(crate) static EMBEDDED_DIR:PathBuf;}
pub fn state_dir() -> PathBuf {
    if let Ok(dir) = EMBEDDED_DIR.try_with(Clone::clone) {
        return dir;
    }
    if let Ok(p) = std::env::var("DODO_STATE_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(windows)]
    {
        let machine = crate::win::program_data();
        if fs::read_dir(&machine).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            && let Some(home) = std::env::var_os("LOCALAPPDATA")
        {
            return PathBuf::from(home).join(dodo_bridge::control::WINDOWS_PROGRAM_DATA_SUBDIR);
        }
        machine
    }
    #[cfg(unix)]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config").join("dodo-plus")
    }
}

/// Keep v1 endpoint-only preferences for the legacy profile.
pub fn desktop_transport_key(profile: &dodo_core::ClientProfile) -> String {
    let key = profile.transport_key();
    match profiles::active_id() {
        Some(id) if id != "legacy" => format!("{id}/{key}"),
        _ => key,
    }
}

pub fn default_profile_path() -> PathBuf {
    profiles::active_dir().join("client.profile.yaml")
}

pub fn default_rules_path() -> PathBuf {
    profiles::active_dir().join("rules.yaml")
}

pub fn credentials_path() -> PathBuf {
    profiles::active_dir().join("credentials.json")
}

pub fn prefs_path() -> PathBuf {
    state_dir().join("prefs.json")
}

/// UI / client prefs that are not part of the connection profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPrefs {
    /// Epoch deadline for retrying H3 after a confirmed ALPN rejection, keyed by peer.
    #[serde(default)]
    pub quic_legacy_until: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub transport_by_profile: std::collections::BTreeMap<String, dodo_core::profile::TransportMode>,
    /// Flush macOS resolver cache when the client starts or connects.
    #[serde(default = "default_true")]
    pub flush_dns_on_start: bool,
    #[serde(default)]
    pub capacity: dodo_core::capacity::ClientCapacity,
}

impl Default for ClientPrefs {
    fn default() -> Self {
        Self {
            transport_by_profile: Default::default(),
            quic_legacy_until: Default::default(),
            flush_dns_on_start: true,
            capacity: Default::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

pub fn load_prefs() -> ClientPrefs {
    let path = prefs_path();
    if !path.exists() {
        return ClientPrefs::default();
    }
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => ClientPrefs::default(),
    }
}

pub fn write_prefs(prefs: &ClientPrefs) -> Result<()> {
    prefs.capacity.validate()?;
    ensure_state_dir()?;
    let body = serde_json::to_vec_pretty(prefs)?;
    atomic_write(&prefs_path(), &body, 0o600)?;
    Ok(())
}

pub fn ensure_state_dir() -> Result<()> {
    let dir = state_dir();
    fs::create_dir_all(&dir).context("create DODO state dir")?;
    #[cfg(unix)]
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .context("chmod 0700 DODO state dir")?;
    Ok(())
}

// Machine-wide profile files and GetProfile must not expose interactive credentials.
#[cfg(any(windows, test))]
pub(crate) fn public_profile(yaml: &str) -> Result<String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(&dodo_core::profile::preprocess_profile_yaml(yaml))?;
    if let Some(auth) = doc.get_mut("auth") {
        *auth = serde_yaml::Value::Mapping(Default::default());
    }
    if let Some(tls) = doc
        .get_mut("tls")
        .and_then(serde_yaml::Value::as_mapping_mut)
    {
        tls.remove("key_pem");
    }
    Ok(serde_yaml::to_string(&doc)?)
}

pub fn write_profile_yaml(yaml: &str) -> Result<PathBuf> {
    ensure_state_dir()?;
    let path = default_profile_path();
    #[cfg(windows)]
    let yaml = public_profile(yaml)?;
    atomic_write(&path, yaml.as_bytes(), 0o600)?;
    Ok(path)
}

pub fn write_rules_yaml(yaml: &str) -> Result<PathBuf> {
    ensure_state_dir()?;
    let path = default_rules_path();
    atomic_write(&path, yaml.as_bytes(), 0o600)?;
    Ok(path)
}

/// Choose effective rules: non-empty disk/`rules.yaml` wins over empty profile inline rules.
pub fn prefer_rules(
    profile_rules: Option<dodo_core::Config>,
    disk_rules: Option<dodo_core::Config>,
) -> dodo_core::Config {
    match (profile_rules, disk_rules) {
        (Some(p), Some(d)) if p.rules.is_empty() && !d.rules.is_empty() => d,
        (Some(p), _) if !p.rules.is_empty() => p,
        (_, Some(d)) => d,
        (Some(p), _) => p,
        (None, None) => dodo_core::Config::default(),
    }
}

pub fn load_disk_rules() -> Result<Option<dodo_core::Config>> {
    read_rules(&default_rules_path())
}

pub(crate) fn read_rules(path: &Path) -> Result<Option<dodo_core::Config>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(Some(dodo_core::parse_config_yaml(&text)?))
}

/// Rewrite `rules:` in the on-disk client profile so get_profile / re-import stay consistent.
pub fn sync_rules_into_profile(cfg: &dodo_core::Config) -> Result<()> {
    let path = default_profile_path();
    if !path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let mut profile = dodo_core::ClientProfile::from_yaml_str(&raw)
        .with_context(|| format!("parse profile {}", path.display()))?;
    profile.rules = Some(cfg.clone());
    let out = dodo_core::client_profile_to_yaml(&profile).context("serialize profile")?;
    write_profile_yaml(&out)?;
    Ok(())
}

#[cfg(windows)]
pub fn write_credentials(_: &StoredCredentials) -> Result<()> {
    Ok(())
}
#[cfg(windows)]
pub fn load_credentials() -> Result<Option<StoredCredentials>> {
    Ok(None)
}

#[cfg(unix)]
pub fn write_credentials(creds: &StoredCredentials) -> Result<()> {
    ensure_state_dir()?;
    let path = credentials_path();
    let mut bound = creds.clone();
    let profile = default_profile_path();
    if profile.exists() {
        let yaml = fs::read_to_string(profile)?;
        bound.profile_target = dodo_bridge::control::profile_credential_target(&yaml);
    }
    let body = serde_json::to_vec_pretty(&bound)?;
    atomic_write(&path, &body, 0o600)?;
    Ok(())
}

#[cfg(unix)]
pub fn load_credentials() -> Result<Option<StoredCredentials>> {
    read_credentials(&credentials_path())
}

#[cfg(unix)]
pub(crate) fn read_credentials(path: &Path) -> Result<Option<StoredCredentials>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let creds: StoredCredentials = serde_json::from_str(&raw)?;
    if let Some(expected) = &creds.profile_target {
        let yaml = fs::read_to_string(path.with_file_name("client.profile.yaml"))?;
        if dodo_bridge::control::profile_credential_target(&yaml).as_ref() != Some(expected) {
            return Ok(None);
        }
    }
    Ok(Some(creds))
}

#[allow(dead_code)]
pub fn load_profile_if_present() -> Result<Option<(PathBuf, String)>> {
    let path = default_profile_path();
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(Some((path, raw)))
}

#[cfg(windows)]
pub(crate) fn atomic_write(path: &Path, bytes: &[u8], _: u32) -> Result<()> {
    let tmp = path.with_extension(uuid::Uuid::new_v4().to_string());
    let mut file = fs::File::create_new(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    Ok(result?)
}
#[cfg(unix)]
fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    if let Ok(meta) = fs::symlink_metadata(&tmp) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            anyhow::bail!(
                "refusing symlink or non-regular temp file {}",
                tmp.display()
            );
        }
    }
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("open {}", tmp.display()))?;
        let meta = f.metadata()?;
        let euid = unsafe { libc::geteuid() } as u32;
        if !meta.is_file() || meta.uid() != euid {
            anyhow::bail!("unexpected owner on temp file {}", tmp.display());
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename onto {}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn machine_profile_round_trip_keeps_target_and_rule_edits_only() {
        let yaml = "remote: vpn.example:443\nauth: {username: alice, password: private, session_token: ticket}\nrules: {mode: rule}";
        let public = public_profile(yaml).unwrap();
        assert!(
            !["alice", "private", "ticket"]
                .iter()
                .any(|s| public.contains(s))
        );
        let dir = tempfile::tempdir().unwrap();
        EMBEDDED_DIR.sync_scope(dir.path().to_path_buf(), || {
            write_profile_yaml(&public).unwrap();
            let mut cfg = dodo_core::Config::example();
            cfg.sync_cloud = false;
            sync_rules_into_profile(&cfg).unwrap();
            let (_, saved) = load_profile_if_present().unwrap().unwrap();
            let profile = dodo_core::ClientProfile::from_yaml_str(&saved).unwrap();
            let loaded = prefer_rules(profile.rules, None);
            assert_eq!(loaded.rules.len(), cfg.rules.len());
            assert!(!loaded.sync_cloud);
            let target = dodo_bridge::control::profile_credential_target;
            assert_eq!(target(yaml), target(&saved));
        });
    }

    #[test]
    fn profile_and_credentials_roundtrip() {
        let _g = LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: test-only, serialized by LOCK.
        unsafe {
            std::env::set_var("DODO_STATE_DIR", dir.path());
        }
        write_profile_yaml("kind: client\nremote: 1.2.3.4:443\n").unwrap();
        let loaded = load_profile_if_present().unwrap().unwrap();
        assert!(loaded.1.contains("1.2.3.4"));
        write_credentials(&StoredCredentials {
            username: "alice".into(),
            password: "s3cret".into(),
            ..Default::default()
        })
        .unwrap();
        #[cfg(windows)]
        {
            assert!(!credentials_path().exists());
            write_profile_yaml("auth: {password: s3cret}").unwrap();
            assert!(
                !fs::read_to_string(default_profile_path())
                    .unwrap()
                    .contains("s3cret")
            );
        }
        #[cfg(unix)]
        {
            let c = load_credentials().unwrap().unwrap();
            assert_eq!(c.username, "alice");
            assert_eq!(c.password, "s3cret");
            write_profile_yaml("kind: client\nremote: 1.2.3.5:443\n").unwrap();
            assert!(load_credentials().unwrap().is_none());
        }
        unsafe {
            std::env::remove_var("DODO_STATE_DIR");
        }
    }

    #[test]
    fn empty_profile_rules_do_not_override_persisted_rules_yaml() {
        let _g = LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("DODO_STATE_DIR", dir.path());
        }
        write_rules_yaml(
            r#"
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: PROXY
    type: tunnel
rules:
  - domain: google.com
    outbound: PROXY
"#,
        )
        .unwrap();
        // Profile carries empty rules (common after import without syncing).
        let empty_profile = dodo_core::Config {
            mode: dodo_core::Mode::Rule,
            default_outbound: Some("DIRECT".into()),
            outbounds: vec![],
            rules: vec![],
            ..Default::default()
        };
        let disk =
            dodo_core::parse_config_yaml(&std::fs::read_to_string(default_rules_path()).unwrap())
                .unwrap();
        let chosen = prefer_rules(Some(empty_profile), Some(disk));
        assert_eq!(chosen.rules.len(), 1);
        assert!(matches!(
            &chosen.rules[0],
            dodo_core::RuleSpec::Domain { domain, outbound }
                if domain == "google.com" && outbound == "PROXY"
        ));
        unsafe {
            std::env::remove_var("DODO_STATE_DIR");
        }
    }

    #[test]
    fn prefs_default_flush_dns_on_start() {
        let _g = LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("DODO_STATE_DIR", dir.path());
        }
        let missing = load_prefs();
        assert!(missing.flush_dns_on_start);
        std::fs::write(prefs_path(), "{}").unwrap();
        let empty = load_prefs();
        assert!(empty.flush_dns_on_start);
        write_prefs(&ClientPrefs {
            flush_dns_on_start: false,
            ..Default::default()
        })
        .unwrap();
        let off = load_prefs();
        assert!(!off.flush_dns_on_start);
        unsafe {
            std::env::remove_var("DODO_STATE_DIR");
        }
    }
}
