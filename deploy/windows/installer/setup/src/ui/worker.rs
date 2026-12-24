//! Progress crosses the worker boundary as owned values. At most one progress
//! sample is pending. Completion displaces it and always wakes the window.

use super::Choices;
use oxiview::desktop::WindowWaker;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) const CANCELLED: &str = "cancelled";

pub(super) enum Report {
    Sample {
        stage: String,
        fraction: Option<f64>,
        cancellable: bool,
    },
    Done(Result<PathBuf, String>),
}

#[derive(Default)]
struct Slot {
    pending: Option<Report>,
    previous: Option<Sample>,
}

struct Sample {
    at: Instant,
    stage: String,
    percent: Option<u8>,
    cancellable: bool,
}

impl Sample {
    fn due(&self, now: Instant, stage: &str, percent: Option<u8>, cancellable: bool) -> bool {
        if self.stage != stage
            || self.cancellable != cancellable
            || self.percent.is_some() != percent.is_some()
        {
            return true;
        }
        let elapsed = now.saturating_duration_since(self.at);
        (self.percent != percent && elapsed >= Duration::from_millis(32))
            || elapsed >= Duration::from_millis(250)
    }
}

pub(crate) struct Progress(Arc<Bridge>);

struct Bridge {
    cancel: AtomicBool,
    slot: Mutex<Slot>,
    waker: WindowWaker,
}

impl Progress {
    pub(crate) fn cancelled(&self) -> bool {
        self.0.cancel.load(Ordering::Acquire)
    }

    pub(crate) fn update(&self, stage: &str, fraction: Option<f64>, cancellable: bool) {
        let fraction = fraction.filter(|n| n.is_finite()).map(|n| n.clamp(0., 1.));
        let percent = fraction.map(|n| (n * 100.).floor() as u8);
        let mut slot = self.0.slot.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(slot.pending, Some(Report::Done(_))) {
            return;
        }
        let now = Instant::now();
        if slot
            .previous
            .as_ref()
            .is_some_and(|p| !p.due(now, stage, percent, cancellable))
        {
            return;
        }
        slot.previous = Some(Sample {
            at: now,
            stage: stage.to_owned(),
            percent,
            cancellable,
        });
        slot.pending = Some(Report::Sample {
            stage: stage.to_owned(),
            fraction,
            cancellable,
        });
        drop(slot);
        let _ = self.0.waker.wake();
    }
}

pub(super) struct Job {
    bridge: Arc<Bridge>,
    handle: Option<JoinHandle<()>>,
}

impl Job {
    pub(super) fn spawn<F>(
        install: Arc<F>,
        choices: Choices,
        waker: WindowWaker,
    ) -> Result<Self, String>
    where
        F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
    {
        let bridge = Arc::new(Bridge {
            cancel: AtomicBool::new(false),
            slot: Mutex::default(),
            waker,
        });
        let worker = bridge.clone();
        let handle = thread::Builder::new()
            .name("dodo-setup-worker".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    install(choices, Progress(worker.clone()))
                }))
                .unwrap_or_else(|_| Err("Installation stopped unexpectedly.".into()));
                worker
                    .slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending = Some(Report::Done(result));
                let _ = worker.waker.wake();
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            bridge,
            handle: Some(handle),
        })
    }

    pub(super) fn take(&self) -> Option<Report> {
        self.bridge
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .take()
    }

    pub(super) fn cancel(&self) {
        self.bridge.cancel.store(true, Ordering::Release);
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
