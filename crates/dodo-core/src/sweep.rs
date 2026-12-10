//! One maintenance task for a session's weakly owned relay/NAT targets.
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
};
use tokio::task::AbortHandle;

pub type SweepFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
pub static ACTIVE_SESSION_SWEEPERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub trait Sweep: Send + Sync {
    fn sweep(&self) -> SweepFuture<'_>;
}

pub struct SessionSweeper {
    targets: Mutex<Vec<Weak<dyn Sweep>>>,
    task: std::sync::OnceLock<AbortHandle>,
}
impl SessionSweeper {
    pub fn new() -> Arc<Self> {
        ACTIVE_SESSION_SWEEPERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let sweeper = Arc::new(Self {
            targets: Mutex::new(Vec::new()),
            task: Default::default(),
        });
        let weak = Arc::downgrade(&sweeper);
        let task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(8));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(sweeper) = weak.upgrade() else {
                    break;
                };
                sweeper.sweep_now().await;
            }
        });
        let _ = sweeper.task.set(task.abort_handle());
        sweeper
    }
    pub fn register<T: Sweep + 'static>(&self, target: &Arc<T>) {
        let target: Arc<dyn Sweep> = target.clone();
        let mut targets = self.targets.lock().unwrap();
        targets.retain(|target| target.strong_count() > 0);
        targets.push(Arc::downgrade(&target));
    }
    pub fn target_count(&self) -> usize {
        self.targets
            .lock()
            .unwrap()
            .iter()
            .filter(|target| target.strong_count() > 0)
            .count()
    }
    pub async fn sweep_now(&self) {
        let targets: Vec<_> = {
            let mut targets = self.targets.lock().unwrap();
            targets.retain(|target| target.strong_count() > 0);
            targets.iter().filter_map(Weak::upgrade).collect()
        };
        for target in targets {
            target.sweep().await;
        }
    }
}
impl Drop for SessionSweeper {
    fn drop(&mut self) {
        ACTIVE_SESSION_SWEEPERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }
}
