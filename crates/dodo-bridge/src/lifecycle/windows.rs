use crate::control::{DEFAULT_CONTROL_ENDPOINT, windows_pipe_path};
use crate::windows::{name_hash, owned, wait_ms, wide};
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null;
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::SYNCHRONIZE,
    System::Threading::{
        CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, OpenEventW, OpenMutexW, SetEvent,
        WaitForSingleObject,
    },
};

const SERVICE_LOCK: &str = r"Global\DodoPlusServiceLock";
const CLIENT_LOCK: &str = r"Local\DodoPlusClientLock";
const CAPTURE_LOCK: &str = r"Global\DodoPlusCaptureLock";
const LOCAL_CAPTURE_LOCK: &str = r"Local\DodoPlusClientCaptureLock";

fn lock_name(sock: &Path) -> io::Result<String> {
    let pipe = windows_pipe_path(sock)?;
    if pipe.eq_ignore_ascii_case(DEFAULT_CONTROL_ENDPOINT) {
        Ok(SERVICE_LOCK.to_owned())
    } else {
        Ok(format!(r"Local\DodoPlusLock-{:016x}", name_hash(&pipe)))
    }
}

fn event_name(name: &str) -> Vec<u16> {
    wide(&format!("{name}-ReplaceEvent"))
}

fn lock_exists(name: &str) -> io::Result<bool> {
    // Do not retain this handle: the mutex exists until the last handle closes.
    match unsafe { owned(OpenMutexW(SYNCHRONIZE, 0, wide(name).as_ptr())) } {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Exclusivity is established by atomic creation, not thread ownership.
/// The guard can move between threads. Drop the event before the mutex.
pub struct InstanceLock {
    replace: OwnedHandle,
    _mutex: OwnedHandle,
}

impl InstanceLock {
    pub fn try_acquire(sock: &Path) -> anyhow::Result<Self> {
        let name = lock_name(sock)?;
        if name != SERVICE_LOCK {
            return Ok(Self::create(&name)?);
        }
        Self::machine(SERVICE_LOCK, CLIENT_LOCK)
    }

    pub fn capture() -> anyhow::Result<Self> {
        Self::machine(CAPTURE_LOCK, LOCAL_CAPTURE_LOCK)
    }

    fn machine(global_name: &str, local_name: &str) -> anyhow::Result<Self> {
        // In Session 0 (services and SSH), `Local\` aliases `\BaseNamedObjects` (`Global\`),
        // so global and local fallback locks must never share the same base object name.
        debug_assert_ne!(
            global_name.rsplit_once('\\').map(|(_, base)| base),
            local_name.rsplit_once('\\').map(|(_, base)| base),
        );
        match Self::create(global_name) {
            Ok(global) => {
                // Check the other namespace after creation on both paths so
                // simultaneous global and fallback attempts cannot both win.
                anyhow::ensure!(!lock_exists(local_name)?, "local instance lock held");
                Ok(global)
            }
            // Never bypass an existing global mutex just because its DACL
            // denies us full access. Fall back only if the name is free.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && !lock_exists(global_name)? => {
                let local = Self::create(local_name)?;
                anyhow::ensure!(!lock_exists(global_name)?, "service instance lock held");
                Ok(local)
            }
            result => Ok(result?),
        }
    }

    fn create(name: &str) -> io::Result<Self> {
        let mutex_name = wide(name);
        let replace_name = event_name(name);
        unsafe {
            let mutex = owned(CreateMutexW(null(), 0, mutex_name.as_ptr()))?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "instance lock held",
                ));
            }
            let replace = owned(CreateEventW(null(), 1, 0, replace_name.as_ptr()))?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "replace event already exists",
                ));
            }
            Ok(Self {
                replace,
                _mutex: mutex,
            })
        }
    }

    /// Named objects cannot be unlinked while this guard holds its handles.
    pub fn restore(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Wait on a blocking thread or poll with Duration::ZERO. On true,
    /// shut down the control listener and release the guard after cleanup.
    pub fn wait_for_replace(&self, timeout: Duration) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.replace.as_raw_handle(), wait_ms(timeout)) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Windows uses kernel objects instead of PID files. In particular, never
/// derive a writable filesystem path from the name of a control pipe.
pub fn write_pidfile(_sock: &Path, _pid: u32) -> io::Result<()> {
    Ok(())
}

pub fn read_pidfile(_sock: &Path) -> io::Result<Option<u32>> {
    Ok(None)
}

/// Notify the holder once, then wait for lock release. Never kill by PID.
pub fn replace_existing(sock: &Path, grace: Duration) -> io::Result<()> {
    let start = Instant::now();
    let mut name = lock_name(sock)?;
    if name == SERVICE_LOCK && !lock_exists(SERVICE_LOCK)? {
        name = CLIENT_LOCK.to_owned();
    }
    let event = event_name(&name);
    let mut notified = false;
    while lock_exists(&name)? {
        if !notified {
            match unsafe { owned(OpenEventW(EVENT_MODIFY_STATE, 0, event.as_ptr())) } {
                Ok(handle) => {
                    if unsafe { SetEvent(handle.as_raw_handle()) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    notified = true;
                }
                // The owner may still be creating the event, or be exiting.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let remaining = grace.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(20)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_legacy_endpoints_share_the_service_lock() {
        for path in [
            DEFAULT_CONTROL_ENDPOINT,
            r"\\.\PIPE\DODO-PLUS-CLIENT",
            "/tmp/dodo-plus-client.sock",
        ] {
            assert_eq!(lock_name(Path::new(path)).unwrap(), SERVICE_LOCK);
        }
        for (global, local) in [
            (SERVICE_LOCK, CLIENT_LOCK),
            (CAPTURE_LOCK, LOCAL_CAPTURE_LOCK),
        ] {
            assert_ne!(
                global.rsplit_once('\\').map(|(_, b)| b),
                local.rsplit_once('\\').map(|(_, b)| b),
            );
        }
        let cap = InstanceLock::capture().unwrap();
        assert!(InstanceLock::capture().is_err());
        drop(cap);
        let _cap2 = InstanceLock::capture().unwrap();
    }

    #[test]
    fn replacement_is_cooperative_and_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.sock");
        let mut guard = InstanceLock::try_acquire(&path).unwrap();
        assert!(InstanceLock::try_acquire(&path).is_err());
        let _other = InstanceLock::try_acquire(&dir.path().join("other.sock")).unwrap();
        guard.restore().unwrap();
        assert!(!guard.wait_for_replace(Duration::ZERO).unwrap());
        let owner = std::thread::spawn(move || {
            assert!(guard.wait_for_replace(Duration::from_secs(5)).unwrap());
        });
        replace_existing(&path, Duration::from_secs(5)).unwrap();
        owner.join().unwrap();
        let guard = InstanceLock::try_acquire(&path).unwrap();
        assert_eq!(
            replace_existing(&path, Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(guard.wait_for_replace(Duration::ZERO).unwrap());
        assert!(InstanceLock::try_acquire(&path).is_err());
        drop(guard);
        replace_existing(&path, Duration::ZERO).unwrap();
    }
}
