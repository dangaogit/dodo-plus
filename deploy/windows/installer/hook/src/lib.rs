//! Dodo Plus Windows service, `%ProgramData%\DodoPlus\`, and tray process
//! lifecycle hooks layered around `oxiview-windows-installer` transactions.

use oxiview_installer_core::{Manifest, Trust, sha256};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

pub const PRODUCT_ID: &str = "app.dodoplus.client";
pub const CHANNEL: &str = "stable";
pub const SERVICE_NAME: &str = "DodoPlusService";
pub const PROGRAM_DATA_SUBDIR: &str = "DodoPlus";
pub const CLIENT_BINARY: &str = "dodo-client.exe";
pub const UI_BINARY: &str = "dodo-plus.exe";
pub const WINTUN_BINARY: &str = "wintun.dll";

const ACTIVE_STATE_REL: &str = "state/active.json";
const MAX_ACTIVE_STATE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct ActiveState {
    active: ActiveReceipt,
}

#[derive(Deserialize)]
struct ActiveReceipt {
    manifest: Manifest,
    proof: String,
    slot: u32,
}

/// Verified paths inside the active `oxiview` installation slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedActiveSlot {
    pub version_dir: PathBuf,
    pub client_exe: PathBuf,
}

/// Cryptographically verifies `root/state/active.json` against `trust` and
/// checks the on-disk SHA-256 of `dodo-client.exe` and `wintun.dll` before
/// allowing any elevated `LocalSystem` service registration or teardown.
pub fn resolve_verified_active_client(
    install_root: &Path,
    trust: Trust,
) -> Result<VerifiedActiveSlot, String> {
    let active_path = install_root.join(ACTIVE_STATE_REL);
    let mut raw = Vec::new();
    File::open(&active_path)
        .map_err(|e| format!("open {}: {e}", active_path.display()))?
        .take(MAX_ACTIVE_STATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", active_path.display()))?;
    if raw.len() as u64 > MAX_ACTIVE_STATE_BYTES {
        return Err("oversized active installation receipt".into());
    }
    let state: ActiveState = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", active_path.display()))?;
    let receipt = state.active;
    receipt
        .manifest
        .verify(&receipt.proof, trust)
        .map_err(|e| format!("active receipt verification failed: {e}"))?;
    if receipt.manifest.id != PRODUCT_ID
        || receipt.manifest.channel != CHANNEL
        || receipt.slot >= 4096
    {
        return Err("active receipt does not match Dodo Plus identity".into());
    }
    let digest = receipt.manifest.digest();
    if digest.is_empty() {
        return Err("active receipt has an invalid manifest digest".into());
    }
    let slot_name = format!("{}-{}-{}", receipt.manifest.revision, digest, receipt.slot);
    let version_dir = install_root.join("versions").join(slot_name);

    for required in [CLIENT_BINARY, WINTUN_BINARY] {
        let spec = receipt
            .manifest
            .files
            .iter()
            .find(|f| f.path == required)
            .ok_or_else(|| format!("active manifest is missing {required}"))?;
        let target = version_dir.join(required);
        let meta = target
            .symlink_metadata()
            .map_err(|e| format!("stat {}: {e}", target.display()))?;
        if !meta.is_file() || meta.len() != spec.size {
            return Err(format!("{} size or file type mismatch", target.display()));
        }
        let actual = sha256(
            File::open(&target).map_err(|e| format!("open {}: {e}", target.display()))?,
        )
        .map_err(|e| format!("hash {}: {e}", target.display()))?;
        if actual != spec.sha256 {
            return Err(format!("{} SHA-256 mismatch", target.display()));
        }
    }

    Ok(VerifiedActiveSlot {
        client_exe: version_dir.join(CLIENT_BINARY),
        version_dir,
    })
}

/// Returns whether `candidate_exe` is an installed `dodo-plus.exe` inside `install_root`
/// (case-insensitive Windows path boundary check; portable copies elsewhere return `false`).
pub fn is_installed_ui_image(install_root: &Path, candidate_exe: &Path) -> bool {
    let norm = |p: &Path| {
        let mut s = p.to_string_lossy().replace('/', "\\");
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            s = stripped.to_owned();
        }
        while s.ends_with('\\') && s.len() > 3 {
            s.pop();
        }
        s.to_ascii_lowercase()
    };
    let root = norm(install_root);
    let cand = norm(candidate_exe);
    if root.is_empty() || !cand.ends_with(&format!("\\{}", UI_BINARY)) {
        return false;
    }
    cand.strip_prefix(&root)
        .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        env, ffi::OsStr, io, os::windows::ffi::{OsStrExt, OsStringExt}, os::windows::fs::MetadataExt,
        os::windows::process::CommandExt, process::Command, ptr::{null, null_mut},
        time::{Duration, Instant},
    };
    use windows_sys::{
        Win32::{
            Foundation::*,
            Globalization::GetUserDefaultUILanguage,
            Security::{Authorization::*, *},
            Storage::FileSystem::{
                CreateDirectoryW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, SYNCHRONIZE,
            },
            System::{
                Console::{ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE},
                Diagnostics::ToolHelp::*,
                Services::*,
                Threading::*,
            },
            UI::WindowsAndMessaging::*,
        },
        core::w,
    };

    const DIR_ACL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const SERVICE_WAIT: Duration = Duration::from_secs(30);

    fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
        value.as_ref().encode_wide().chain([0]).collect()
    }

    pub fn attach_parent_console_if_cli() {
        if env::args_os().len() > 1 {
            unsafe {
                let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
                if stdout.is_null() || stdout == INVALID_HANDLE_VALUE {
                    AttachConsole(ATTACH_PARENT_PROCESS);
                }
            }
        }
    }

    pub fn is_elevated() -> Result<bool, String> {
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut len = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            let err = io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(err.to_string());
            }
            Ok(elevation.TokenIsElevated != 0)
        }
    }

    pub fn confirm_machine_uninstall() -> bool {
        let zh = unsafe { GetUserDefaultUILanguage() & 0x3ff == 4 };
        let message = if zh {
            w!("卸载 Dodo Plus？将保留用户配置数据。")
        } else {
            w!("Uninstall Dodo Plus? User configuration data will be kept.")
        };
        unsafe {
            MessageBoxW(
                null_mut(),
                message,
                w!("Dodo Plus"),
                MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2,
            ) == IDYES
        }
    }

    pub fn machine_install_root() -> Result<PathBuf, String> {
        let program_files = env::var_os("ProgramW6432")
            .or_else(|| env::var_os("ProgramFiles"))
            .ok_or_else(|| "missing ProgramFiles environment variable".to_owned())?;
        let root = PathBuf::from(program_files)
            .join("Oxiview Apps")
            .join(PRODUCT_ID)
            .join(CHANNEL);
        reject_reparse(&root)?;
        Ok(root)
    }

    fn reject_reparse(path: &Path) -> Result<(), String> {
        for ancestor in path.ancestors().filter(|p| p.is_absolute()) {
            match ancestor.symlink_metadata() {
                Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                    return Err(format!("refusing reparse point at {}", ancestor.display()));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("stat {}: {e}", ancestor.display())),
            }
        }
        Ok(())
    }

    pub fn secure_program_data_dir() -> Result<PathBuf, String> {
        let base = PathBuf::from(
            env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
        );
        reject_reparse(&base)?;
        let dir = base.join(PROGRAM_DATA_SUBDIR);
        unsafe {
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(DIR_ACL).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(format!(
                    "build ProgramData security descriptor: {}",
                    io::Error::last_os_error()
                ));
            }
            let result = (|| -> Result<(), String> {
                let path_w = wide(&dir);
                let sa = SECURITY_ATTRIBUTES {
                    nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                };
                if CreateDirectoryW(path_w.as_ptr(), &sa) == 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(format!("create {}: {err}", dir.display()));
                    }
                }
                reject_reparse(&dir)?;
                if !dir.is_dir() {
                    return Err(format!("{} is not a directory", dir.display()));
                }
                if SetFileSecurityW(
                    path_w.as_ptr(),
                    OWNER_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | PROTECTED_DACL_SECURITY_INFORMATION,
                    sd,
                ) == 0
                {
                    return Err(format!(
                        "secure {}: {}",
                        dir.display(),
                        io::Error::last_os_error()
                    ));
                }
                Ok(())
            })();
            LocalFree(sd);
            result?;
        }
        Ok(dir)
    }

    unsafe extern "system" fn notify_tray_quit(hwnd: HWND, lparam: LPARAM) -> i32 {
        let target_pid = lparam as u32;
        let mut pid = 0;
        let mut class = [0u16; 64];
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == target_pid {
                let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
                if len > 0
                    && class[..len as usize]
                        .iter()
                        .copied()
                        .eq("DodoPlus.TrayHost".encode_utf16())
                {
                    PostMessageW(hwnd, WM_ENDSESSION, 1, 0);
                }
            }
        }
        1
    }

    pub fn stop_installed_ui_processes(install_root: &Path) -> Result<(), String> {
        let canonical_root = install_root
            .canonicalize()
            .unwrap_or_else(|_| install_root.to_path_buf());
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "CreateToolhelp32Snapshot: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut pids = Vec::new();
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = std::ffi::OsString::from_wide(&entry.szExeFile[..end]);
                    if exe_name.to_string_lossy().eq_ignore_ascii_case(UI_BINARY)
                        && entry.th32ProcessID != GetCurrentProcessId()
                    {
                        pids.push(entry.th32ProcessID);
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);

            for pid in pids {
                let proc = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE,
                    0,
                    pid,
                );
                if proc.is_null() {
                    continue;
                }
                let mut buf = vec![0u16; 32768];
                let mut len = buf.len() as u32;
                let matched = if QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) != 0
                {
                    let raw_path =
                        PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
                    let norm_path = raw_path.canonicalize().unwrap_or(raw_path);
                    is_installed_ui_image(&canonical_root, &norm_path)
                        || is_installed_ui_image(install_root, &norm_path)
                } else {
                    false
                };
                if matched {
                    EnumWindows(Some(notify_tray_quit), pid as isize);
                    if WaitForSingleObject(proc, 3000) != WAIT_OBJECT_0 {
                        let _ = TerminateProcess(proc, 0);
                        if WaitForSingleObject(proc, 7000) != WAIT_OBJECT_0 {
                            CloseHandle(proc);
                            return Err(format!(
                                "timed out stopping running Dodo Plus tray process (PID {pid})"
                            ));
                        }
                    }
                }
                CloseHandle(proc);
            }
        }
        Ok(())
    }

    pub fn stop_service_if_exists(delete_after_stop: bool) -> Result<(), String> {
        unsafe {
            let scm = OpenSCManagerW(
                null(),
                null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            );
            if scm.is_null() {
                return Err(format!("OpenSCManagerW: {}", io::Error::last_os_error()));
            }
            let access = SERVICE_STOP
                | SERVICE_QUERY_STATUS
                | if delete_after_stop { DELETE } else { 0 };
            let svc = OpenServiceW(scm, wide(SERVICE_NAME).as_ptr(), access);
            if svc.is_null() {
                let err = io::Error::last_os_error();
                CloseServiceHandle(scm);
                if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                    return Ok(());
                }
                return Err(format!("OpenServiceW({SERVICE_NAME}): {err}"));
            }

            let deadline = Instant::now() + SERVICE_WAIT;
            let mut stop_sent = false;
            let stop_res = loop {
                let mut status = SERVICE_STATUS_PROCESS::default();
                let mut needed = 0;
                if QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    (&raw mut status).cast(),
                    size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                ) == 0
                {
                    break Err(format!(
                        "QueryServiceStatusEx({SERVICE_NAME}): {}",
                        io::Error::last_os_error()
                    ));
                }
                if status.dwCurrentState == SERVICE_STOPPED {
                    break Ok(());
                }
                if status.dwCurrentState != SERVICE_STOP_PENDING
                    && status.dwCurrentState != SERVICE_START_PENDING
                    && !stop_sent
                {
                    let mut ignored = SERVICE_STATUS::default();
                    if ControlService(svc, SERVICE_CONTROL_STOP, &mut ignored) == 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                            break Err(format!("ControlService(STOP): {err}"));
                        }
                    }
                    stop_sent = true;
                }
                if Instant::now() >= deadline {
                    break Err(format!("timed out waiting for {SERVICE_NAME} to stop"));
                }
                std::thread::sleep(Duration::from_millis(120));
            };

            let del_res = if stop_res.is_ok() && delete_after_stop {
                if DeleteService(svc) == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) {
                        Err(format!("DeleteService({SERVICE_NAME}): {err}"))
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            };

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            stop_res?;
            del_res?;

            if delete_after_stop {
                let deadline = Instant::now() + SERVICE_WAIT;
                loop {
                    let scm2 = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
                    if scm2.is_null() {
                        break;
                    }
                    let svc2 = OpenServiceW(scm2, wide(SERVICE_NAME).as_ptr(), SERVICE_QUERY_STATUS);
                    if svc2.is_null() {
                        let code = io::Error::last_os_error().raw_os_error();
                        CloseServiceHandle(scm2);
                        if code == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                            break;
                        }
                    } else {
                        CloseServiceHandle(svc2);
                        CloseServiceHandle(scm2);
                    }
                    if Instant::now() >= deadline {
                        return Err(format!("timed out waiting for {SERVICE_NAME} deletion"));
                    }
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        }
        Ok(())
    }

    pub fn prepare_machine_mutation(install_root: &Path) -> Result<(), String> {
        secure_program_data_dir()?;
        stop_installed_ui_processes(install_root)?;
        stop_service_if_exists(false)
    }

    fn run_client_flag(client_exe: &Path, flag: &str) -> Result<(), String> {
        let dir = client_exe
            .parent()
            .ok_or_else(|| "missing dodo-client parent directory".to_owned())?;
        let output = Command::new(client_exe)
            .current_dir(dir)
            .arg(flag)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("spawn {} {flag}: {e}", client_exe.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit status {}", output.status)
            };
            return Err(format!("dodo-client {flag} failed: {detail}"));
        }
        Ok(())
    }

    pub fn activate_installed_service(install_root: &Path, trust: Trust) -> Result<(), String> {
        secure_program_data_dir()?;
        let slot = resolve_verified_active_client(install_root, trust)?;
        run_client_flag(&slot.client_exe, "--install-service")
    }

    pub fn remove_installed_service(install_root: &Path, trust: Trust) -> Result<(), String> {
        stop_installed_ui_processes(install_root)?;
        if install_root.join(ACTIVE_STATE_REL).is_file() {
            match resolve_verified_active_client(install_root, trust) {
                Ok(slot) => run_client_flag(&slot.client_exe, "--uninstall-service")?,
                Err(_) => stop_service_if_exists(true)?,
            }
        }
        stop_service_if_exists(true)
    }
}

#[cfg(windows)]
pub use win::{
    activate_installed_service, attach_parent_console_if_cli, confirm_machine_uninstall,
    is_elevated, machine_install_root, prepare_machine_mutation, remove_installed_service,
    secure_program_data_dir, stop_installed_ui_processes, stop_service_if_exists,
};

#[cfg(not(windows))]
pub fn attach_parent_console_if_cli() {}

#[cfg(not(windows))]
pub fn is_elevated() -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn confirm_machine_uninstall() -> bool {
    false
}

#[cfg(not(windows))]
pub fn machine_install_root() -> Result<PathBuf, String> {
    Err("Windows machine installation requires Windows x64".into())
}

#[cfg(not(windows))]
pub fn prepare_machine_mutation(_install_root: &Path) -> Result<(), String> {
    Err("Windows machine installation requires Windows x64".into())
}

#[cfg(not(windows))]
pub fn activate_installed_service(_install_root: &Path, _trust: Trust) -> Result<(), String> {
    Err("Windows machine installation requires Windows x64".into())
}

#[cfg(not(windows))]
pub fn remove_installed_service(_install_root: &Path, _trust: Trust) -> Result<(), String> {
    Err("Windows machine installation requires Windows x64".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiview_installer_core::FileSpec;
    use std::fs;

    fn sample_manifest(client_bytes: &[u8], wintun_bytes: &[u8]) -> Manifest {
        let ui_bytes = b"MZ-ui";
        let mut files = vec![
            FileSpec {
                path: CLIENT_BINARY.into(),
                size: client_bytes.len() as u64,
                sha256: sha256(client_bytes).unwrap(),
            },
            FileSpec {
                path: UI_BINARY.into(),
                size: ui_bytes.len() as u64,
                sha256: sha256(&ui_bytes[..]).unwrap(),
            },
            FileSpec {
                path: WINTUN_BINARY.into(),
                size: wintun_bytes.len() as u64,
                sha256: sha256(wintun_bytes).unwrap(),
            },
        ];
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Manifest {
            scope: "user".into(),
            id: PRODUCT_ID.into(),
            name: "Dodo Plus".into(),
            publisher: "Dodo Plus".into(),
            version: "0.1.0".into(),
            revision: 3,
            channel: CHANNEL.into(),
            entrypoint: UI_BINARY.into(),
            files,
            maintenance: FileSpec {
                path: "Maintenance.exe".into(),
                size: 16,
                sha256: "a".repeat(64),
            },
            payload_size: 32,
            payload_sha256: "b".repeat(64),
            ..Manifest::default()
        }
    }

    #[test]
    fn installed_ui_image_boundary_only_matches_target_root() {
        let root = Path::new(r"C:\Program Files\Oxiview Apps\app.dodoplus.client\stable");
        assert!(is_installed_ui_image(
            root,
            Path::new(r"C:\Program Files\Oxiview Apps\app.dodoplus.client\stable\versions\1-abc-0\dodo-plus.exe"),
        ));
        assert!(is_installed_ui_image(
            root,
            Path::new(r"\\?\c:\program files\oxiview apps\app.dodoplus.client\stable\versions\2\DODO-PLUS.EXE"),
        ));
        assert!(!is_installed_ui_image(
            root,
            Path::new(r"C:\Users\Alice\Downloads\portable\dodo-plus.exe"),
        ));
        assert!(!is_installed_ui_image(
            root,
            Path::new(r"C:\Program Files\Oxiview Apps\app.dodoplus.client\stable-beta\dodo-plus.exe"),
        ));
        assert!(!is_installed_ui_image(
            root,
            Path::new(r"C:\Program Files\Oxiview Apps\app.dodoplus.client\stable\versions\1\dodo-client.exe"),
        ));
    }

    #[test]
    fn verified_active_client_checks_manifest_proof_and_file_digests() {
        let root = std::env::temp_dir().join(format!(
            "dodo-hook-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let client_bytes = b"MZ-verified-client";
        let wintun_bytes = b"MZ-verified-wintun";
        let manifest = sample_manifest(client_bytes, wintun_bytes);
        let digest = manifest.digest();
        let slot_dir = root.join("versions").join(format!("3-{digest}-0"));
        fs::create_dir_all(&slot_dir).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(slot_dir.join(CLIENT_BINARY), client_bytes).unwrap();
        fs::write(slot_dir.join(WINTUN_BINARY), wintun_bytes).unwrap();

        let active_json = serde_json::json!({
            "active": {
                "manifest": manifest,
                "proof": "development",
                "slot": 0,
                "options": { "start_menu": true, "desktop_shortcut": true }
            }
        });
        fs::write(
            root.join(ACTIVE_STATE_REL),
            serde_json::to_vec(&active_json).unwrap(),
        )
        .unwrap();

        let resolved = resolve_verified_active_client(&root, Trust::Development).unwrap();
        assert_eq!(resolved.client_exe, slot_dir.join(CLIENT_BINARY));

        // Tampering with dodo-client.exe on disk must be rejected.
        fs::write(slot_dir.join(CLIENT_BINARY), b"MZ-tampered-client").unwrap();
        assert!(resolve_verified_active_client(&root, Trust::Development).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
