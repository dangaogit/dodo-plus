//! A validated snapshot is shared by all authenticated session owners.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use dodo_core::{CloudRulesFile, CloudRulesWireSnapshot};
use tokio::sync::watch;

pub struct LiveCloudRules {
    path: Option<PathBuf>,
    current: watch::Sender<Arc<CloudRulesWireSnapshot>>,
    reload: Mutex<()>,
}

impl Default for LiveCloudRules {
    fn default() -> Self {
        Self {
            path: None,
            current: watch::channel(Arc::new(CloudRulesWireSnapshot::empty())).0,
            reload: Mutex::new(()),
        }
    }
}

impl LiveCloudRules {
    pub fn open(path: PathBuf) -> Result<Self> {
        let snapshot = Self::validate(&path, 1)?;
        let live = Self {
            path: Some(path),
            ..Self::default()
        };
        live.current.send_replace(snapshot);
        Ok(live)
    }

    pub fn validate(path: &Path, revision: u64) -> Result<Arc<CloudRulesWireSnapshot>> {
        // from_path uses from_yaml_str. Reject oversized wire frames before publication too.
        let file = CloudRulesFile::from_path(path)
            .with_context(|| format!("cloud_rules_file {}", path.display()))?;
        let snapshot = CloudRulesWireSnapshot::from_file(revision, &file);
        snapshot.encode_frame()?;
        Ok(Arc::new(snapshot))
    }

    pub fn is_configured(&self) -> bool {
        self.path.is_some()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<CloudRulesWireSnapshot>> {
        self.current.subscribe()
    }

    pub fn snapshot(&self) -> Arc<CloudRulesWireSnapshot> {
        self.current.borrow().clone()
    }

    pub fn reload_from_disk(&self) -> Result<Arc<CloudRulesWireSnapshot>> {
        let path = self
            .path
            .as_ref()
            .context("cloud_rules_file not configured")?;
        // Serialize the read as well as publication so an older read cannot win a race.
        let _guard = self.reload.lock().expect("cloud rules reload");
        let old = self.snapshot();
        let next = Self::validate(path, old.revision + 1)?;
        if old.sha256 == next.sha256 {
            return Ok(old);
        }
        self.current.send_replace(next.clone());
        Ok(next)
    }
}
