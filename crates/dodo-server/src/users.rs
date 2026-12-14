//! Live account file. Mutations write `users.yaml` and swap the auth gate.
//! Listeners, TLS, and capacity stay on the process that loaded `server.yaml`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use dodo_core::hash_password;
use dodo_core::profile::{ServerProfile, UsersFile, valid_username};

use crate::session::{AuthGate, SharedAuth, revoked_session_keys};
use crate::session_registry::SessionRegistry;

pub struct LiveUsers {
    path: PathBuf,
    owner_from: PathBuf,
    raw: Vec<u8>,
    file: UsersFile,
    shared: SharedAuth,
    registry: SessionRegistry,
    bad: Option<Vec<u8>>,
    missing_logged: bool,
}

pub enum UserOp {
    Add,
    Remove,
    Enable,
    Disable,
}

impl LiveUsers {
    pub fn open(
        path: PathBuf,
        owner_from: PathBuf,
        shared: SharedAuth,
        registry: SessionRegistry,
    ) -> Result<Self> {
        let raw = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let file = UsersFile::parse(&raw)?;
        shared.replace(AuthGate::from_accounts(&file.users, &file.tokens));
        Ok(Self {
            path,
            owner_from,
            raw,
            file,
            shared,
            registry,
            bad: None,
            missing_logged: false,
        })
    }

    /// Re-read the file when its bytes change. A rejected edit keeps the previous accounts.
    pub fn poll(&mut self) {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) => {
                if !self.missing_logged {
                    tracing::warn!(path = %self.path.display(), error = %e, "users file unreadable; keeping previous accounts");
                    self.missing_logged = true;
                }
                return;
            }
        };
        self.missing_logged = false;
        if bytes == self.raw {
            return;
        }
        match UsersFile::parse(&bytes) {
            Ok(file) => self.install(file, bytes),
            Err(e) => self.note_bad(&bytes, &e),
        }
    }

    pub fn apply_command(&mut self, line: &str) -> String {
        let cmd = line.split_whitespace().next().unwrap_or("");
        match cmd {
            "users" => self.list_reply(),
            "reload-users" => self.reload_reply(),
            "user-del" => self.delete_reply(line.strip_prefix("user-del").map(str::trim)),
            "user-off" => self.enabled_reply(line.strip_prefix("user-off").map(str::trim), false),
            "user-on" => self.enabled_reply(line.strip_prefix("user-on").map(str::trim), true),
            "user-add" => self.add_reply(line),
            _ => "err unknown user command\n".into(),
        }
    }

    fn list_reply(&self) -> String {
        let mut lines: Vec<String> = self
            .file
            .users
            .iter()
            .map(|u| format!("{} {}", u.name, if u.enabled { "on" } else { "off" }))
            .collect();
        lines.push(format!("tokens {}", self.file.tokens.len()));
        lines.push(String::new());
        lines.join("\n")
    }

    fn reload_reply(&mut self) -> String {
        match self.reload_from_disk() {
            Ok(()) => format!(
                "ok reloaded users={} tokens={}\n",
                self.file.users.len(),
                self.file.tokens.len()
            ),
            Err(e) => format!("err {e}\n"),
        }
    }

    fn reload_from_disk(&mut self) -> Result<()> {
        let bytes =
            std::fs::read(&self.path).with_context(|| format!("read {}", self.path.display()))?;
        let file = UsersFile::parse(&bytes)?;
        self.install(file, bytes);
        Ok(())
    }

    fn delete_reply(&mut self, name: Option<&str>) -> String {
        let Some(name) = name.filter(|n| valid_username(n)) else {
            return "err usage: user-del <name>\n".into();
        };
        match self.mutate(|file| file.remove(name)) {
            Ok(()) => format!("ok deleted {name}\n"),
            Err(e) => format!("err {e}\n"),
        }
    }

    fn enabled_reply(&mut self, name: Option<&str>, enabled: bool) -> String {
        let verb = if enabled { "user-on" } else { "user-off" };
        let Some(name) = name.filter(|n| valid_username(n)) else {
            return format!("err usage: {verb} <name>\n");
        };
        match self.mutate(|file| file.set_enabled(name, enabled)) {
            Ok(()) => format!("ok {} {name}\n", if enabled { "on" } else { "off" }),
            Err(e) => format!("err {e}\n"),
        }
    }

    fn add_reply(&mut self, line: &str) -> String {
        let Some(rest) = line.strip_prefix("user-add") else {
            return "err usage: user-add <name> <password>\n".into();
        };
        let rest = rest.trim_start();
        let Some((name, password)) = rest.split_once(char::is_whitespace) else {
            return "err usage: user-add <name> <password>\n".into();
        };
        let password = password.trim();
        if !valid_username(name) || password.is_empty() {
            return "err usage: user-add <name> <password>\n".into();
        }
        let hash = match hash_password(password) {
            Ok(hash) => hash,
            Err(e) => return format!("err {e}\n"),
        };
        match self.mutate(|file| file.upsert(name, hash)) {
            Ok(()) => format!("ok added {name}\n"),
            Err(e) => format!("err {e}\n"),
        }
    }

    fn mutate(
        &mut self,
        op: impl FnOnce(&mut UsersFile) -> Result<(), dodo_core::ProfileError>,
    ) -> Result<()> {
        let mut next = self.file.clone();
        op(&mut next)?;
        let raw = next.save(&self.path, Some(&self.owner_from))?;
        self.install(next, raw);
        Ok(())
    }

    fn install(&mut self, file: UsersFile, raw: Vec<u8>) {
        let new_gate = AuthGate::from_accounts(&file.users, &file.tokens);
        let old = self.shared.snapshot();
        self.shared.replace(new_gate.clone());
        for key in revoked_session_keys(&old, &new_gate) {
            let _ = self.registry.kick(&key);
        }
        let enabled = file.users.iter().filter(|u| u.enabled).count();
        tracing::info!(
            path = %self.path.display(),
            users = file.users.len(),
            enabled,
            tokens = file.tokens.len(),
            "users loaded"
        );
        self.file = file;
        self.raw = raw;
        self.bad = None;
        self.missing_logged = false;
    }

    fn note_bad(&mut self, bytes: &[u8], err: &dyn std::fmt::Display) {
        if self.bad.as_deref() != Some(bytes) {
            tracing::warn!(
                path = %self.path.display(),
                error = %err,
                "users file rejected; keeping previous accounts"
            );
            self.bad = Some(bytes.to_vec());
        }
    }
}

pub fn mutate_users_file(
    profile_path: &Path,
    username: &str,
    op: UserOp,
    password: Option<&str>,
) -> Result<PathBuf> {
    let profile = ServerProfile::from_path(profile_path)
        .with_context(|| format!("load {}", profile_path.display()))?;
    let users_file = profile.auth.users_file.clone().context(
        "auth.users_file is not set; point server.yaml at a users.yaml and keep accounts out of the server profile",
    )?;
    let base = profile_path.parent().unwrap_or(Path::new("."));
    let path = if users_file.is_absolute() {
        users_file
    } else {
        base.join(users_file)
    };
    let mut file = if path.is_file() {
        UsersFile::load(&path)?
    } else if matches!(op, UserOp::Add) {
        UsersFile::default()
    } else {
        anyhow::bail!("users file not found: {}", path.display());
    };
    match op {
        UserOp::Add => {
            let password = password.context("--add-user requires --password or DODO_PASSWORD")?;
            let hash = hash_password(password)?;
            file.upsert(username, hash)?;
        }
        UserOp::Remove => file.remove(username)?,
        UserOp::Enable => file.set_enabled(username, true)?,
        UserOp::Disable => file.set_enabled(username, false)?,
    }
    file.save(&path, Some(profile_path))?;
    Ok(path)
}

pub fn notify_reload(admin_sock: &Path) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let Ok(mut stream) = UnixStream::connect(admin_sock) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    if stream.write_all(b"reload-users\n").is_err() {
        return;
    }
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf);
}

pub async fn watch(live: Arc<std::sync::Mutex<LiveUsers>>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Ok(mut users) = live.lock() {
            users.poll();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::revoked_session_keys;

    #[test]
    fn user_off_drops_the_account_from_the_live_gate() {
        let dir = std::env::temp_dir().join(format!("dodo-live-users-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let server = dir.join("server.yaml");
        let users_path = dir.join("users.yaml");
        std::fs::write(&server, "kind: server\nlisten: 127.0.0.1:1\n").unwrap();
        let mut file = UsersFile::default();
        file.upsert("alice", "hash-alice".into()).unwrap();
        file.upsert("bob", "hash-bob".into()).unwrap();
        file.save(&users_path, Some(&server)).unwrap();

        let shared = SharedAuth::new(AuthGate::from_accounts(&file.users, &file.tokens));
        let registry = SessionRegistry::new(4);
        let mut live = LiveUsers::open(users_path, server, shared.clone(), registry).unwrap();
        assert!(live.apply_command("user-off bob").starts_with("ok off bob"));
        let gate = shared.snapshot();
        assert_eq!(
            gate.users
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>(),
            vec!["alice"]
        );
        assert!(live.apply_command("users").contains("bob off"));
        assert!(live.apply_command("user-on bob").starts_with("ok on bob"));
        assert_eq!(shared.snapshot().users.len(), 2);
        assert!(
            live.apply_command("user-del bob")
                .starts_with("ok deleted bob")
        );
        assert_eq!(shared.snapshot().users.len(), 1);

        let bad = b"users: [\n";
        std::fs::write(&live.path, bad).unwrap();
        live.poll();
        assert_eq!(
            shared.snapshot().users.len(),
            1,
            "bad file keeps the previous gate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_and_rotated_accounts_are_revoked() {
        let old = AuthGate::from_accounts(
            &[
                dodo_core::AuthUser {
                    name: "alice".into(),
                    password_hash: "a".into(),
                    enabled: true,
                },
                dodo_core::AuthUser {
                    name: "bob".into(),
                    password_hash: "b".into(),
                    enabled: true,
                },
            ],
            &["tok".into()],
        );
        let new = AuthGate::from_accounts(
            &[
                dodo_core::AuthUser {
                    name: "alice".into(),
                    password_hash: "a2".into(),
                    enabled: true,
                },
                dodo_core::AuthUser {
                    name: "bob".into(),
                    password_hash: "b".into(),
                    enabled: false,
                },
            ],
            &[],
        );
        let keys = revoked_session_keys(&old, &new);
        assert!(keys.contains(&"alice".to_string()));
        assert!(keys.contains(&"bob".to_string()));
        assert!(keys.contains(&"tok".to_string()));
    }
}
