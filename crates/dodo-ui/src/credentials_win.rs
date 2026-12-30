//! Credential identity is derived from the profile alone, never UI edits,
//! routing preferences, DNS lookups or the interactive user's environment.

use dodo_bridge::control::{ControlRequest, ControlResponse, ERR_NO_PROFILE};
use dodo_bridge::control::{profile_credential_target, saved_credential_target};
use dodo_core::ClientProfile;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Credential {
    username: String,
    password: String,
    session_token: Option<String>,
}

impl Drop for Credential {
    fn drop(&mut self) {
        wipe(&mut std::mem::take(&mut self.password).into_bytes());
        if let Some(token) = self.session_token.take() {
            wipe(&mut token.into_bytes());
        }
    }
}

// The old blob is always UTF-8, including passwords which look like JSON.
const FORMAT: &[u8] = b"\xffDodoPlus1";
impl Credential {
    fn encode(&self) -> Vec<u8> {
        let mut blob = Vec::with_capacity(
            128 + 6
                * (self.username.len()
                    + self.password.len()
                    + self.session_token.as_ref().map_or(0, String::len)),
        );
        blob.extend_from_slice(FORMAT);
        serde_json::to_writer(&mut blob, self).expect("serialize credential strings");
        blob
    }
    fn decode(user: String, blob: &[u8]) -> Option<Self> {
        if let Some(json) = blob.strip_prefix(FORMAT) {
            serde_json::from_slice(json).ok()
        } else {
            Some(Self {
                username: user,
                password: std::str::from_utf8(blob).ok()?.to_owned(),
                session_token: None,
            })
        }
    }
    fn request(&self, _target: &str) -> ControlRequest {
        ControlRequest::SetCredentials {
            username: self.username.clone(),
            password: self.password.clone(),
            #[cfg(windows)]
            session_token: self.session_token.clone(),
            #[cfg(windows)]
            expected_profile_target: Some(_target.to_owned()),
        }
    }
}

#[cfg(windows)]
pub(crate) use vault::{delete_user_credential, load_user_credential, save_user_credential};

/// Keep the overwrite observable even when the allocation is immediately freed.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

#[cfg(windows)]
mod vault {
    use super::{Credential, wipe};
    use std::io;
    use windows_sys::Win32::{
        Foundation::ERROR_NOT_FOUND,
        Security::Credentials::{
            CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
            CREDENTIALW, CredDeleteW, CredFree, CredReadW, CredWriteW,
        },
    };

    fn wide(value: &str) -> io::Result<Vec<u16>> {
        if value.is_empty() || value.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(value.encode_utf16().chain([0]).collect())
    }

    pub(crate) fn save_user_credential(target: &str, value: &Credential) -> io::Result<()> {
        let mut name = wide(target)?;
        let mut user = wide(if value.username.is_empty() {
            "DodoPlus"
        } else {
            &value.username
        })?;
        let mut blob = value.encode();
        if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
            wipe(&mut blob);
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: name.as_mut_ptr(),
            UserName: user.as_mut_ptr(),
            CredentialBlob: blob.as_mut_ptr(),
            CredentialBlobSize: blob.len() as u32,
            // Current user on this machine, without domain roaming.
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        let result = if unsafe { CredWriteW(&cred, 0) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        wipe(&mut blob);
        result
    }

    pub(crate) fn load_user_credential(target: &str) -> Option<Credential> {
        let name = wide(target).ok()?;
        let mut raw = std::ptr::null_mut();
        if unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) } == 0 {
            return None;
        }
        // CredReadW returns one allocation containing a NUL-terminated UTF-16
        // username and the byte-counted blob. Clear it even on decoding errors.
        unsafe {
            let cred = &*raw;
            let result = if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
                let blob = std::slice::from_raw_parts_mut(
                    cred.CredentialBlob,
                    cred.CredentialBlobSize as usize,
                );
                let username = (!cred.UserName.is_null())
                    .then(|| {
                        let mut len = 0;
                        while *cred.UserName.add(len) != 0 {
                            len += 1;
                        }
                        String::from_utf16(std::slice::from_raw_parts(cred.UserName, len)).ok()
                    })
                    .flatten()
                    .filter(|s| !s.is_empty());
                let decoded = username.and_then(|user| Credential::decode(user, blob));
                wipe(blob);
                decoded
            } else {
                None
            };
            CredFree(raw.cast());
            result
        }
    }

    pub(crate) fn delete_user_credential(target: &str) -> io::Result<()> {
        let name = wide(target)?;
        if unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                return Err(err);
            }
        }
        Ok(())
    }
}

pub(crate) trait Vault {
    fn load(&self, target: &str) -> Option<Credential>;
    fn save(&self, target: &str, value: &Credential) -> std::io::Result<()>;
    fn delete(&self, target: &str) -> std::io::Result<()>;
}

#[cfg(windows)]
pub(crate) struct UserVault;

#[cfg(windows)]
impl Vault for UserVault {
    fn load(&self, target: &str) -> Option<Credential> {
        load_user_credential(target)
    }

    fn save(&self, target: &str, value: &Credential) -> std::io::Result<()> {
        save_user_credential(target, value)
    }

    fn delete(&self, target: &str) -> std::io::Result<()> {
        delete_user_credential(target)
    }
}

pub(crate) fn clear_request(request: ControlRequest) {
    match request {
        ControlRequest::SetCredentials {
            password,
            #[cfg(windows)]
            session_token,
            ..
        } => {
            wipe(&mut password.into_bytes());
            #[cfg(windows)]
            if let Some(token) = session_token {
                wipe(&mut token.into_bytes());
            }
        }
        ControlRequest::ImportProfile { yaml } | ControlRequest::SaveProfile { yaml, .. } => {
            wipe(&mut yaml.into_bytes())
        }
        _ => {}
    }
}

/// Lives on the control worker. Only the identity and injected username survive an RPC.
#[derive(Default)]
pub(crate) struct Session {
    target: Option<String>,
    injected_user: Option<String>,
}

type Reply = Result<ControlResponse, String>;

impl Session {
    fn observe(&mut self, reply: &ControlResponse) -> Result<(), String> {
        let target = match reply {
            ControlResponse::ProfileYaml { yaml, profile_id } => {
                saved_credential_target(yaml, profile_id.as_deref())
            }
            ControlResponse::Error { code, .. } if code == ERR_NO_PROFILE => None,
            _ => return Err("Cannot verify the active profile".into()),
        };
        if self.target != target {
            self.injected_user = None;
            self.target = target;
        }
        Ok(())
    }

    fn inject(
        &mut self,
        vault: &impl Vault,
        send: &mut impl FnMut(&ControlRequest) -> Reply,
    ) -> Result<(), String> {
        self.injected_user = None;
        if let Some(key) = self.target.as_deref()
            && let Some(value) = vault.load(key)
        {
            let request = value.request(key);
            let result = send(&request);
            clear_request(request);
            if !matches!(result?, ControlResponse::Ok) {
                return Err("dodo-client rejected saved credentials".into());
            }
            self.injected_user = Some(value.username.clone());
        }
        Ok(())
    }

    pub(crate) fn dispatch(
        &mut self,
        request: &ControlRequest,
        vault: &impl Vault,
        mut send: impl FnMut(&ControlRequest) -> Reply,
    ) -> Reply {
        use ControlRequest::*;
        // Session 0 can restart or another UI can import a different profile
        // while this window is open. Never replay the last cached target blindly.
        if matches!(request, Connect | Reconnect | SetCredentials { .. }) {
            let current = send(&GetProfile)?;
            let previous = self.target.clone();
            self.observe(&current)?;
            if self.target.is_none() {
                return match current {
                    ControlResponse::Error { .. } => Ok(current),
                    _ => Err("Invalid credential target".into()),
                };
            }
            if matches!(request, SetCredentials { .. }) {
                if previous.is_some() && previous != self.target {
                    return Err("Profile changed. Reload it before saving credentials.".into());
                }
            } else {
                self.inject(vault, &mut send)?;
                // A shared service may still hold another login's password.
                if self.injected_user.is_none() {
                    match send(&GetStatus)? {
                        ControlResponse::Status {
                            has_password: false,
                            ..
                        } => {}
                        _ => {
                            return Err(
                                "Save credentials for this Windows user before connecting".into()
                            );
                        }
                    }
                }
            }
        }

        if let SetCredentials {
            username,
            password,
            #[cfg(windows)]
            session_token,
            ..
        } = request
        {
            let key = self.target.as_deref().ok_or("Missing credential target")?;
            let value = Credential {
                username: username.clone(),
                password: password.clone(),
                #[cfg(windows)]
                session_token: session_token.clone(),
                #[cfg(not(windows))]
                session_token: None,
            };
            let bound = value.request(key);
            let reply = send(&bound);
            clear_request(bound);
            let reply = reply?;
            if matches!(reply, ControlResponse::Ok) {
                vault
                    .save(key, &value)
                    .map_err(|e| format!("Windows Credential Manager save failed: {e}"))?;
                self.injected_user = Some(value.username.clone());
            }
            return Ok(reply);
        }
        let mut imported = None;
        if let ImportProfile { yaml } | SaveProfile { yaml, .. } = request {
            if let Ok(profile) = ClientProfile::from_yaml_str(yaml) {
                let auth = profile.auth;
                let value = Credential {
                    username: auth.username.unwrap_or_default(),
                    password: auth.password.unwrap_or_default(),
                    session_token: auth.session_token.filter(|v| !v.is_empty()),
                };
                if !value.password.is_empty() && value.username.is_empty() {
                    return Err("Profile password requires a username".into());
                }
                if !value.password.is_empty() || value.session_token.is_some() {
                    let key = profile_credential_target(yaml).ok_or("Invalid credential target")?;
                    imported = Some((key, value));
                }
            }
            if matches!(request, ImportProfile { .. }) && self.target.is_none() {
                self.observe(&send(&GetProfile)?)?;
            }
        }

        let mut reply = send(request)?;
        match (request, &mut reply) {
            (GetProfile, ControlResponse::ProfileYaml { .. } | ControlResponse::Error { .. }) => {
                self.observe(&reply)?;
                self.inject(vault, &mut send)?;
            }
            (
                SaveProfile { .. } | SelectProfile { .. } | DeleteProfile { .. },
                ControlResponse::Profiles {
                    profiles,
                    retired_target,
                },
            ) => {
                self.target = None;
                self.injected_user = None;
                let cleanup = retired_target
                    .as_deref()
                    .filter(|old| old.starts_with("DodoPlus/v1/"))
                    .map(|old| vault.delete(old))
                    .transpose();
                if let SaveProfile { yaml, .. } = request {
                    let active = profiles
                        .iter()
                        .find(|p| p.active)
                        .ok_or("Missing saved profile")?;
                    self.target = saved_credential_target(yaml, Some(&active.id));
                    if let Some((_, value)) = imported {
                        let key = self.target.as_deref().ok_or("Invalid credential target")?;
                        vault.save(key, &value).map_err(|e| {
                            format!("Profile imported, Windows Credential Manager save failed: {e}")
                        })?;
                        self.injected_user = Some(value.username.clone());
                    }
                }
                cleanup.map_err(|e| format!("Windows credential removal failed: {e}"))?;
            }
            (ImportProfile { yaml }, ControlResponse::Ok) => {
                let next = profile_credential_target(yaml);
                let old = std::mem::replace(&mut self.target, next);
                self.injected_user = None;
                if let Some((key, value)) = imported {
                    vault.save(&key, &value).map_err(|e| {
                        format!("Profile imported, Windows Credential Manager save failed: {e}")
                    })?;
                    self.injected_user = Some(value.username.clone());
                }
                if old != self.target
                    && let Some(key) = old
                {
                    vault.delete(&key).map_err(|e| {
                        format!("Profile imported, old credential deletion failed: {e}")
                    })?;
                }
            }
            (
                GetStatus,
                ControlResponse::Status {
                    username,
                    has_password,
                    ..
                },
            ) if self.injected_user.is_none()
                || username.as_deref().unwrap_or_default()
                    != self.injected_user.as_deref().unwrap_or_default() =>
            {
                *username = None;
                *has_password = false;
            }
            _ => {}
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::{profile_credential_target as target, *};
    use std::cell::RefCell;
    use std::collections::HashMap;

    const PROFILE: &str = "kind: client\nremote: vpn.example:443\nsni: peer.example\ntls: { mode: inline, ca_pem: CA1 }\n";

    #[test]
    fn target_changes_with_each_trust_or_endpoint_field() {
        let key = target(PROFILE).unwrap();
        assert!(key.starts_with("DodoPlus/v1/vpn.example:443/"));
        for changed in [
            PROFILE.replace(":443", ":444"),
            PROFILE.replace("peer.example", "other.example"),
            PROFILE.replace("CA1", "CA2"),
            PROFILE.replace("inline", "files"),
            format!("{PROFILE}transport: {{ tls_tcp_remote: vpn.example:8443 }}"),
        ] {
            assert_ne!(target(&changed).unwrap(), key);
        }
        assert_ne!(
            target("remote: host:443\ntls: {ca: a.pem}").unwrap(),
            target("remote: host:443\ntls: {ca: b.pem}").unwrap()
        );
    }

    #[test]
    fn target_uses_effective_sni_and_ignores_unrelated_edits() {
        let key = target(PROFILE).unwrap();
        let hinted = PROFILE.replace("sni: peer.example", "camouflage: sni_hint:peer.example");
        assert_eq!(target(&hinted).unwrap(), key);
        assert_ne!(
            target(&hinted.replace("peer.example", "other.example")).unwrap(),
            key
        );
        assert_eq!(
            target(&format!(
                "{PROFILE}auth: {{username: alice}}\nkill_switch: false"
            ))
            .unwrap(),
            key
        );
        assert_eq!(target(&PROFILE.replace("mode: inline, ", "")).unwrap(), key);
    }

    #[test]
    fn invalid_profiles_have_no_credential_key() {
        for bad in [
            "",
            "remote: [",
            "remote: no-port",
            "kind: server\nremote: host:443",
            "remote: host:443\ntls: {mode: dev, ca_pem: CA}",
        ] {
            assert_eq!(target(bad), None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn user_vault_round_trip() {
        let key = format!(
            "DodoPlus/test/{}/{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        save_user_credential(&key, &login("用户", "密碼\0🔐")).unwrap();
        let read = load_user_credential(&key);
        delete_user_credential(&key).unwrap();
        assert_eq!(read.unwrap().password, "密碼\0🔐");
        assert!(load_user_credential(&key).is_none());
    }

    #[derive(Default)]
    struct MemoryVault(RefCell<HashMap<String, Credential>>);

    impl Vault for MemoryVault {
        fn load(&self, key: &str) -> Option<Credential> {
            self.0.borrow().get(key).cloned()
        }

        fn save(&self, key: &str, value: &Credential) -> std::io::Result<()> {
            self.0.borrow_mut().insert(key.into(), value.clone());
            Ok(())
        }

        fn delete(&self, key: &str) -> std::io::Result<()> {
            self.0.borrow_mut().remove(key);
            Ok(())
        }
    }

    fn login(user: &str, pass: &str) -> Credential {
        Credential {
            username: user.into(),
            password: pass.into(),
            session_token: None,
        }
    }

    fn profile() -> ControlResponse {
        ControlResponse::ProfileYaml {
            yaml: PROFILE.into(),
            profile_id: None,
        }
    }

    #[test]
    fn restore_on_profile_read_and_before_every_connect() {
        use ControlRequest::*;
        let vault = MemoryVault::default();
        vault
            .save(&target(PROFILE).unwrap(), &login("user", "secret"))
            .unwrap();
        let mut session = Session::default();
        for action in [GetProfile, Connect, Reconnect] {
            let mut calls = Vec::new();
            session
                .dispatch(&action, &vault, |req| {
                    match req {
                        GetProfile => {
                            calls.push("profile");
                            return Ok(profile());
                        }
                        SetCredentials {
                            username, password, ..
                        } if username == "user" && password == "secret" => calls.push("inject"),
                        Connect => calls.push("connect"),
                        Reconnect => calls.push("reconnect"),
                        _ => panic!("unexpected request"),
                    }
                    Ok(ControlResponse::Ok)
                })
                .unwrap();
            match action {
                GetProfile => assert_eq!(calls, ["profile", "inject"]),
                Connect => assert_eq!(calls, ["profile", "inject", "connect"]),
                Reconnect => assert_eq!(calls, ["profile", "inject", "reconnect"]),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn save_and_delete_only_after_successful_replies() {
        use ControlRequest::*;
        let vault = MemoryVault::default();
        let key = target(PROFILE).unwrap();
        let mut session = Session::default();
        let save = login("user", "pass").request(&key);
        let import = ImportProfile {
            yaml: PROFILE.replace("CA1", "CA2"),
        };
        let reject = |req: &ControlRequest| {
            Ok(match req {
                GetProfile => profile(),
                _ => ControlResponse::Error {
                    code: "rejected".into(),
                    message: String::new(),
                },
            })
        };
        session.dispatch(&save, &vault, reject).unwrap();
        assert!(vault.load(&key).is_none());
        session
            .dispatch(&save, &vault, |req| {
                Ok(if matches!(req, GetProfile) {
                    profile()
                } else {
                    ControlResponse::Ok
                })
            })
            .unwrap();
        session.dispatch(&import, &vault, reject).unwrap();
        assert_eq!(vault.load(&key).unwrap().password, "pass");
        session
            .dispatch(&import, &vault, |_| Ok(ControlResponse::Ok))
            .unwrap();
        assert!(vault.load(&key).is_none());
        assert_eq!(session.target, target(&PROFILE.replace("CA1", "CA2")));
    }

    #[test]
    fn never_replay_after_external_change_or_connect_after_rejection() {
        use ControlRequest::*;
        let vault = MemoryVault::default();
        let mut session = Session::default();
        vault
            .save(&target(PROFILE).unwrap(), &login("user", "pass"))
            .unwrap();
        assert!(
            session
                .dispatch(&Connect, &vault, |req| match req {
                    GetProfile => Ok(profile()),
                    SetCredentials { .. } => Ok(ControlResponse::Error {
                        code: "failed".into(),
                        message: String::new()
                    }),
                    _ => panic!("must stop after failed injection"),
                })
                .is_err()
        );
        let result = session.dispatch(&Reconnect, &vault, |req| match req {
            GetProfile => Ok(ControlResponse::ProfileYaml {
                yaml: PROFILE.replace("CA1", "CA2"),
                profile_id: None,
            }),
            GetStatus => Ok(status("other")),
            _ => panic!("must not use previous user or target"),
        });
        assert!(result.is_err());
    }

    fn status(user: &str) -> ControlResponse {
        serde_json::from_value(serde_json::json!({
            "op":"status", "mode":"rule", "connected":false,
            "username": user, "has_password":true
        }))
        .unwrap()
    }

    #[test]
    fn status_only_reports_credentials_injected_for_this_login() {
        use ControlRequest::*;
        let vault = MemoryVault::default();
        let mut session = Session::default();
        vault
            .save(&target(PROFILE).unwrap(), &login("alice", "pass"))
            .unwrap();
        session
            .dispatch(&GetProfile, &vault, |req| match req {
                GetProfile => Ok(profile()),
                SetCredentials { .. } => Ok(ControlResponse::Ok),
                _ => panic!("unexpected request"),
            })
            .unwrap();
        for user in ["alice", "bob"] {
            let reply = session
                .dispatch(&GetStatus, &vault, |_| Ok(status(user)))
                .unwrap();
            let ControlResponse::Status {
                username,
                has_password,
                ..
            } = reply
            else {
                panic!("expected status")
            };
            assert_eq!(username.as_deref(), (user == "alice").then_some("alice"));
            assert_eq!(has_password, user == "alice");
        }
    }

    #[test]
    fn inline_credentials_and_legacy_blob_round_trip() {
        for auth in ["session_token: ticket", "username: bob, password: secret"] {
            let vault = MemoryVault::default();
            let mut session = Session::default();
            let request = ControlRequest::ImportProfile {
                yaml: format!("{PROFILE}auth: {{{auth}}}"),
            };
            session
                .dispatch(&request, &vault, |r| {
                    Ok(if matches!(r, ControlRequest::GetProfile) {
                        profile()
                    } else {
                        ControlResponse::Ok
                    })
                })
                .unwrap();
            let key = target(PROFILE).unwrap();
            let value = vault.load(&key).unwrap();
            let mut blob = value.encode();
            let decoded = Credential::decode("unused".into(), &blob).unwrap();
            wipe(&mut blob);
            assert!(blob.iter().all(|&b| b == 0));
            if auth.starts_with("session") {
                assert_eq!(decoded.session_token.as_deref(), Some("ticket"));
            } else {
                assert_eq!(decoded.password, "secret");
            }
            #[cfg(windows)]
            Session::default()
                .dispatch(&ControlRequest::Connect, &vault, |r| match r {
                    ControlRequest::GetProfile => Ok(profile()),
                    ControlRequest::SetCredentials {
                        expected_profile_target,
                        session_token,
                        ..
                    } => {
                        assert_eq!(expected_profile_target.as_ref(), Some(&key));
                        assert_eq!(session_token, &decoded.session_token);
                        Ok(ControlResponse::Ok)
                    }
                    ControlRequest::Connect => Ok(ControlResponse::Ok),
                    _ => panic!(),
                })
                .unwrap();
        }
        assert_eq!(
            Credential::decode("bob".into(), b"{}").unwrap().password,
            "{}"
        );
    }

    #[test]
    fn reject_password_without_username() {
        let request = ControlRequest::ImportProfile {
            yaml: format!("{PROFILE}auth: {{password: secret}}"),
        };
        let result = Session::default().dispatch(&request, &MemoryVault::default(), |_| {
            panic!("unexpected request")
        });
        assert!(result.is_err());
    }

    #[test]
    fn same_server_profiles_use_separate_windows_vault_keys_and_keep_the_legacy_login() {
        use ControlRequest::*;
        let vault = MemoryVault::default();
        let mut session = Session::default();
        let previous = target(PROFILE).unwrap();
        assert_eq!(
            saved_credential_target(PROFILE, Some("legacy")).unwrap(),
            previous
        );
        vault.save(&previous, &login("old", "first")).unwrap();
        for id in ["a", "b"] {
            let add = SaveProfile {
                id: None,
                name: id.into(),
                yaml: format!("{PROFILE}auth: {{username: {id}, password: {id}-pass}}"),
            };
            session
                .dispatch(&add, &vault, |_| {
                    Ok(ControlResponse::Profiles {
                        profiles: vec![dodo_bridge::control::ProfileSummary {
                            id: id.into(),
                            name: id.into(),
                            remote: "vpn.example:443".into(),
                            active: true,
                        }],
                        retired_target: None,
                    })
                })
                .unwrap();
        }
        for id in ["a", "b", "legacy"] {
            session
                .dispatch(&GetProfile, &vault, |request| match request {
                    GetProfile => Ok(ControlResponse::ProfileYaml {
                        yaml: PROFILE.into(),
                        profile_id: Some(id.into()),
                    }),
                    SetCredentials {
                        username, password, ..
                    } => {
                        if id == "legacy" {
                            assert_eq!((username.as_str(), password.as_str()), ("old", "first"));
                        } else {
                            assert_eq!(username, id);
                            assert_eq!(password, &format!("{id}-pass"));
                        }
                        Ok(ControlResponse::Ok)
                    }
                    _ => panic!("unexpected request"),
                })
                .unwrap();
        }
        let a = saved_credential_target(PROFILE, Some("a")).unwrap();
        let b = saved_credential_target(PROFILE, Some("b")).unwrap();
        session
            .dispatch(&DeleteProfile { id: "a".into() }, &vault, |_| {
                Ok(ControlResponse::Profiles {
                    profiles: vec![],
                    retired_target: Some(a.clone()),
                })
            })
            .unwrap();
        assert!(vault.load(&a).is_none());
        assert!(vault.load(&b).is_some() && vault.load(&previous).is_some());
    }
}
