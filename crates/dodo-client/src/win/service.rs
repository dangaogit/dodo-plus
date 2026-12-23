//! SCM lifecycle. The service owns its Tokio runtime on the dispatcher thread.
use crate::control_server::{self, ControlConfig};
use anyhow::{Context, Result};
use dodo_bridge::control::*;
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Write},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use windows_service::{
    Error,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult},
    service_manager::*,
};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
};

const LIMIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(100);
pub struct Hooks {
    stop: watch::Receiver<bool>,
    ready: Box<dyn FnOnce() -> Result<()>>,
}
impl Hooks {
    pub async fn run(self, cfg: ControlConfig) -> Result<()> {
        control_server::run_windows(cfg, Some(self.stop), self.ready).await
    }
}
type Startup = Box<dyn FnOnce(Hooks) -> Result<()> + Send>;
static START: Mutex<Option<Startup>> = Mutex::new(None);
windows_service::define_windows_service!(ffi_main, service_main);

pub fn dispatch(start: impl FnOnce(Hooks) -> Result<()> + Send + 'static) -> Result<()> {
    *START.lock().unwrap() = Some(Box::new(start));
    windows_service::service_dispatcher::start(WINDOWS_SERVICE_NAME, ffi_main)?;
    Ok(())
}
fn service_main(_: Vec<OsString>) {
    if let Err(e) = serve() {
        tracing::error!(error=%e,"service failed")
    }
}
fn serve() -> Result<()> {
    let (tx, rx) = watch::channel(false);
    let handle = service_control_handler::register(WINDOWS_SERVICE_NAME, move |code| {
        match code {
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                tx.send_replace(true);
            }
            ServiceControl::Interrogate => {}
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    })?;
    let report = move |state, code| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::PRESHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    let start = START
        .lock()
        .unwrap()
        .take()
        .context("missing service startup")?;
    let report = std::sync::Arc::new(report);
    let running = report.clone();
    let result = start(Hooks {
        stop: rx,
        ready: Box::new(move || {
            running(ServiceState::Running, 0)?;
            Ok(())
        }),
    });
    report(ServiceState::Stopped, u32::from(result.is_err()))?;
    result
}
fn manager() -> Result<ServiceManager> {
    Ok(ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::ALL_ACCESS,
    )?)
}
fn open(m: &ServiceManager) -> Result<Option<Service>> {
    match m.open_service(WINDOWS_SERVICE_NAME, ServiceAccess::ALL_ACCESS) {
        Ok(s) => Ok(Some(s)),
        Err(Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}
fn wait(deadline: Instant) -> Result<()> {
    anyhow::ensure!(Instant::now() < deadline, "SCM operation timed out");
    std::thread::sleep(POLL);
    Ok(())
}
fn stop(s: &Service) -> Result<()> {
    let deadline = Instant::now() + LIMIT;
    let mut sent = false;
    loop {
        match s.query_status()?.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::StopPending | ServiceState::StartPending => {}
            _ if !sent => {
                s.stop()?;
                sent = true;
            }
            _ => {}
        }
        wait(deadline)?;
    }
}
fn ping(deadline: Instant) -> Result<()> {
    let budget = || {
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(1))
    };
    let mut client = connect_control_endpoint(Path::new(DEFAULT_CONTROL_ENDPOINT), budget())?;
    client.set_io_timeout(Some(budget()))?;
    writeln!(client, "{}", serde_json::to_string(&ControlRequest::Ping)?)?;
    let mut line = String::new();
    client.set_io_timeout(Some(budget()))?;
    BufReader::new(client).read_line(&mut line)?;
    anyhow::ensure!(
        matches!(serde_json::from_str(&line)?, ControlResponse::Pong),
        "unexpected ping response"
    );
    Ok(())
}
fn info() -> Result<ServiceInfo> {
    Ok(ServiceInfo {
        name: WINDOWS_SERVICE_NAME.into(),
        display_name: WINDOWS_SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: super::executable()?,
        launch_arguments: vec!["--service".into()],
        dependencies: vec![],
        account_name: Some("LocalSystem".into()),
        account_password: None,
    })
}
fn protected_path(exe: &Path) -> Result<()> {
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree},
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::{SystemServices::*, WindowsProgramming::DRIVE_FIXED},
    };
    fn privileged(sid: PSID) -> Result<bool> {
        let mut text = null_mut();
        unsafe {
            if ConvertSidToStringSidW(sid, &mut text) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut len = 0;
            while *text.add(len) != 0 {
                len += 1;
            }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            Ok(matches!(
                name.as_str(),
                "S-1-5-18"
                    | "S-1-5-32-544"
                    | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
            ))
        }
    }

    super::reject_reparse(exe)?;
    let chain: Vec<_> = exe.ancestors().filter(|p| p.is_absolute()).collect();
    let root = chain.last().context("missing drive root")?;
    anyhow::ensure!(
        unsafe { GetDriveTypeW(super::wide(root).as_ptr()) } == DRIVE_FIXED,
        "service must be on a local fixed disk"
    );
    // Walk from the volume down. On the drive root, allowing creation of
    // unrelated directories is normal, allowing replacement of children isn't.
    for &path in chain.iter().rev() {
        let mut sd = super::Descriptor(null_mut());
        let mut owner = null_mut();
        let mut acl = null_mut();
        unsafe {
            super::check(GetNamedSecurityInfoW(
                super::wide(path).as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd.0,
            ))?;
            anyhow::ensure!(
                !owner.is_null() && privileged(owner)? && !acl.is_null(),
                "untrusted owner or missing DACL on {}",
                path.display()
            );
            let mut write =
                GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD;
            if path != *root {
                write |= FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
            }
            for index in 0..(*acl).AceCount {
                let mut raw = null_mut();
                if GetAce(acl, index.into(), &mut raw) == 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let header = &*raw.cast::<ACE_HEADER>();
                if header.AceFlags as u32 & INHERIT_ONLY_ACE != 0
                    || header.AceType as u32 == ACCESS_DENIED_ACE_TYPE
                {
                    continue;
                }
                anyhow::ensure!(
                    header.AceType as u32 == ACCESS_ALLOWED_ACE_TYPE,
                    "unsupported file ACE"
                );
                let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
                anyhow::ensure!(
                    ace.Mask & write == 0
                        || privileged((&raw const ace.SidStart).cast_mut().cast())?,
                    "non-administrator write permission on {}",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

pub fn install() -> Result<()> {
    let info = info()?;
    protected_path(&info.executable_path)
        .context("install in a protected directory under Program Files or use --console")?;
    super::secure_dir()?;
    let m = manager()?;
    let s = if let Some(s) = open(&m)? {
        stop(&s)?;
        s.change_config(&info)?;
        s
    } else {
        m.create_service(&info, ServiceAccess::ALL_ACCESS)?
    };
    let deadline = Instant::now() + LIMIT;
    s.start::<&str>(&[])?;
    loop {
        match s.query_status()?.current_state {
            ServiceState::Running if ping(deadline).is_ok() => return Ok(()),
            ServiceState::Stopped => anyhow::bail!("service stopped during startup"),
            _ => wait(deadline)?,
        }
    }
}
pub fn uninstall() -> Result<()> {
    let m = manager()?;
    if let Some(s) = open(&m)? {
        stop(&s)?;
        s.delete()?;
        drop(s);
        let deadline = Instant::now() + LIMIT;
        loop {
            match m.open_service(WINDOWS_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                Err(Error::Winapi(e))
                    if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
                {
                    break;
                }
                Err(Error::Winapi(e))
                    if e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {}
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            wait(deadline)?;
        }
    }
    if let Ok(_lock) =
        dodo_bridge::lifecycle::InstanceLock::try_acquire(Path::new(DEFAULT_CONTROL_ENDPOINT))
    {
        let lock = dodo_bridge::lifecycle::InstanceLock::capture()?;
        super::netcfg::cleanup(&lock)?;
    }
    Ok(())
}
#[test]
fn scm_command() {
    let cfg = info().unwrap();
    assert!(cfg.executable_path.is_absolute());
    assert_eq!(cfg.launch_arguments, [OsString::from("--service")]);
    assert_eq!(cfg.name, "DodoPlusService");
}
