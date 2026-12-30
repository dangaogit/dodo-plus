//! Desktop profiles. The previous single profile keeps its original paths,
//! including its Windows vault identity. New revisions are fully staged
//! before atomically replacing the index that selects the active directory.
use super::*;
use anyhow::ensure;
use dodo_bridge::control::ProfileSummary;
use dodo_core::ClientProfile;
use uuid::Uuid;

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Entry {
    #[serde(flatten)]
    pub summary: ProfileSummary,
    // Never interpret an id or name received over IPC as a file path.
    directory: Option<Uuid>,
}

impl Entry {
    pub fn path(&self) -> PathBuf {
        match self.directory {
            Some(id) => state_dir().join("profiles").join(id.to_string()),
            None => state_dir(),
        }
    }

    pub fn read_yaml(&self) -> Result<String> {
        Ok(fs::read_to_string(self.path().join("client.profile.yaml"))?)
    }

    pub fn remove_files(&self) {
        // The root can also contain shared settings, logs and GeoIP databases.
        let dir = self.path();
        for file in ["client.profile.yaml", "credentials.json", "rules.yaml"] {
            if let Err(e) = fs::remove_file(dir.join(file))
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(%e, "could not remove retired profile file");
            }
        }
        if self.directory.is_some() {
            let _ = fs::remove_dir(dir);
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
pub(crate) struct Catalog {
    pub entries: Vec<Entry>,
}

fn index_path() -> PathBuf {
    state_dir().join("profiles.json")
}

fn read_index() -> Result<Option<Catalog>> {
    match fs::read(index_path()) {
        Ok(bytes) => {
            let catalog: Catalog = serde_json::from_slice(&bytes).context("read profiles.json")?;
            let mut ids = std::collections::HashSet::new();
            let mut dirs = std::collections::HashSet::new();
            ensure!(
                catalog.entries.iter().all(|e| {
                    (e.summary.id == "legacy" || Uuid::parse_str(&e.summary.id).is_ok())
                        && (e.directory.is_some() || e.summary.id == "legacy")
                        && ids.insert(&e.summary.id)
                        && dirs.insert(e.directory)
                }) && catalog.entries.iter().filter(|e| e.summary.active).count()
                    == usize::from(!catalog.entries.is_empty()),
                "invalid desktop profile index"
            );
            Ok(Some(catalog))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn active_dir() -> PathBuf {
    match read_index() {
        Ok(Some(catalog)) => catalog.active().map_or_else(
            || state_dir().join("profiles").join("unconfigured"),
            Entry::path,
        ),
        Ok(None) => state_dir(),
        // Never silently load root credentials if the active identity is unknown.
        Err(_) => state_dir().join("profiles.json").join("invalid"),
    }
}

pub(crate) fn is_managed() -> bool {
    index_path().exists()
}

pub(crate) fn active_id() -> Option<String> {
    read_index().ok()??.active().map(|e| e.summary.id.clone())
}

impl Catalog {
    pub fn load() -> Result<Self> {
        if let Some(index) = read_index()? {
            return Ok(index);
        }
        let mut entries = vec![];
        if let Some((_, raw)) = load_profile_if_present()? {
            let remote = ClientProfile::from_yaml_str(&raw)
                .map(|profile| profile.remote)
                .unwrap_or_default();
            entries.push(Entry {
                summary: ProfileSummary {
                    id: "legacy".into(),
                    name: remote.clone(),
                    remote,
                    active: true,
                },
                directory: None,
            });
        }
        Ok(Self { entries })
    }

    pub fn active(&self) -> Option<&Entry> {
        self.entries.iter().find(|e| e.summary.active)
    }

    pub fn select(&mut self, id: &str) -> Result<()> {
        ensure!(
            self.entries.iter().any(|e| e.summary.id == id),
            "unknown profile"
        );
        for e in &mut self.entries {
            e.summary.active = e.summary.id == id;
        }
        Ok(())
    }

    pub fn commit(&self) -> Result<()> {
        ensure_state_dir()?;
        if self.entries.is_empty() {
            fs::create_dir_all(state_dir().join("profiles").join("unconfigured"))?;
        }
        atomic_write(&index_path(), &serde_json::to_vec_pretty(self)?, 0o600)
    }
}

pub(crate) fn stage(
    id: Option<String>,
    name: String,
    profile: &ClientProfile,
    credentials: &StoredCredentials,
    rules: &dodo_core::Config,
) -> Result<Entry> {
    let name = name.trim();
    ensure!(
        name.chars().count() <= 80 && !name.chars().any(char::is_control),
        "invalid profile name"
    );
    let entry = Entry {
        summary: ProfileSummary {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: if name.is_empty() {
                profile.remote.clone()
            } else {
                name.into()
            },
            remote: profile.remote.clone(),
            active: true,
        },
        directory: Some(Uuid::new_v4()),
    };
    ensure_state_dir()?;
    fs::create_dir_all(state_dir().join("profiles"))?;
    fs::create_dir(entry.path())?;
    let result = EMBEDDED_DIR.sync_scope(entry.path(), || -> Result<()> {
        let mut saved = profile.clone();
        saved.auth = Default::default();
        write_profile_yaml(&dodo_core::client_profile_to_yaml(&saved)?)?;
        write_rules_yaml(&serde_yaml::to_string(rules)?)?;
        write_credentials(credentials)?;
        Ok(())
    });
    if let Err(error) = result {
        entry.remove_files();
        return Err(error);
    }
    Ok(entry)
}
