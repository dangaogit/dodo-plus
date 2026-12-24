//! Stable launcher and maintenance entry point (`Launcher.exe` & `Maintenance.exe`).
//! Coordinates `DodoPlusService` and running tray `dodo-plus.exe` instances around
//! `oxiview-windows-installer` servicing transactions.

#![cfg_attr(windows, windows_subsystem = "windows")]

use dodo_installer_hook::{
    activate_installed_service, attach_parent_console_if_cli, confirm_machine_uninstall,
    is_elevated, machine_install_root, prepare_machine_mutation, remove_installed_service,
};
use oxiview_windows_installer::{Error, run_maintenance, trust};
use std::{
    env,
    ffi::OsString,
    fs,
    io::Write,
    path::Path,
    process::ExitCode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaintenanceKind {
    Launcher,
    Verify,
    Uninstall { silent: bool },
    ReactivateAfter { kind: &'static str },
    Recover,
    Passthrough,
}

fn classify(exe: &Path, args: &[OsString]) -> MaintenanceKind {
    let name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    if name.eq_ignore_ascii_case("Launcher.exe") {
        return MaintenanceKind::Launcher;
    }
    if !name.eq_ignore_ascii_case("Maintenance.exe") {
        return MaintenanceKind::Passthrough;
    }
    let mut filtered = Vec::with_capacity(args.len());
    let mut silent = false;
    for arg in args {
        if arg == "--silent" {
            silent = true;
        } else {
            filtered.push(arg.to_string_lossy().into_owned());
        }
    }
    match filtered.as_slice() {
        [cmd] if cmd == "--verify" => MaintenanceKind::Verify,
        [cmd] if cmd == "--uninstall" => MaintenanceKind::Uninstall { silent },
        [cmd] if cmd == "--rollback" => MaintenanceKind::ReactivateAfter { kind: "rollback" },
        [cmd, pkg] if cmd == "--repair" && !pkg.is_empty() => {
            MaintenanceKind::ReactivateAfter { kind: "repair" }
        }
        [cmd] if cmd == "--recover" => MaintenanceKind::Recover,
        _ => MaintenanceKind::Passthrough,
    }
}

fn exit_for(error: &Error) -> ExitCode {
    ExitCode::from(match error {
        Error::Cancelled => 2,
        Error::Busy => 3,
        Error::Usage => 4,
        Error::NeedsRepair(_) => 5,
        _ => 1,
    })
}

fn report(message: &str) {
    let _ = writeln!(std::io::stderr().lock(), "dodo-plus maintenance: {message}");
}

fn verified_machine_root_for(exe: &Path) -> Result<Option<std::path::PathBuf>, String> {
    let Some(parent) = exe.parent() else {
        return Ok(None);
    };
    let expected = machine_install_root()?;
    if !expected.exists() {
        return Ok(None);
    }
    let actual_canon = fs::canonicalize(parent).map_err(|e| e.to_string())?;
    let expected_canon = fs::canonicalize(&expected).map_err(|e| e.to_string())?;
    if actual_canon == expected_canon {
        Ok(Some(expected))
    } else {
        Ok(None)
    }
}

fn main() -> ExitCode {
    attach_parent_console_if_cli();
    let exe = match env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            report(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let kind = classify(&exe, &args);

    // Non-mutating actions and non-elevated callers delegate directly to
    // oxiview-windows-installer (which validates ownership and triggers UAC
    // elevation with `--silent --uninstall|--rollback|--recover` when needed).
    if matches!(
        kind,
        MaintenanceKind::Launcher | MaintenanceKind::Verify | MaintenanceKind::Passthrough
    ) || !is_elevated().unwrap_or(false)
    {
        return run_core(args);
    }

    let policy = match trust() {
        Ok(t) => t,
        Err(err) => {
            report(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    let machine_root = match verified_machine_root_for(&exe) {
        Ok(root) => root,
        Err(err) => {
            report(&err);
            return ExitCode::FAILURE;
        }
    };
    let Some(root) = machine_root else {
        return run_core(args);
    };

    match kind {
        MaintenanceKind::Uninstall { silent } => {
            if !silent && !confirm_machine_uninstall() {
                return ExitCode::from(2);
            }
            if let Err(err) = remove_installed_service(&root, policy) {
                report(&err);
                return ExitCode::FAILURE;
            }
            run_core(vec![OsString::from("--silent"), OsString::from("--uninstall")])
        }
        MaintenanceKind::ReactivateAfter { kind: op } => {
            if let Err(err) = prepare_machine_mutation(&root) {
                report(&err);
                return ExitCode::FAILURE;
            }
            let code = run_core(args);
            if root.join("state/active.json").is_file()
                && let Err(err) = activate_installed_service(&root, policy)
            {
                report(&format!("service reactivation after {op} failed: {err}"));
                return ExitCode::FAILURE;
            }
            code
        }
        MaintenanceKind::Recover => {
            let code = run_core(args);
            if code != ExitCode::SUCCESS {
                return code;
            }
            let res = if root.join("state/active.json").is_file() {
                activate_installed_service(&root, policy)
            } else {
                remove_installed_service(&root, policy)
            };
            if let Err(err) = res {
                report(&format!("service recovery failed: {err}"));
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        MaintenanceKind::Launcher | MaintenanceKind::Verify | MaintenanceKind::Passthrough => {
            run_core(args)
        }
    }
}

fn run_core(args: Vec<OsString>) -> ExitCode {
    match run_maintenance(args) {
        Ok(outcome) => {
            if outcome.pending_cleanup {
                report("cleanup deferred or user-modified files preserved");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report(&error.to_string());
            exit_for(&error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_launcher_and_maintenance_commands() {
        assert_eq!(
            classify(Path::new(r"C:\App\Launcher.exe"), &[]),
            MaintenanceKind::Launcher
        );
        assert_eq!(
            classify(
                Path::new(r"C:\App\Maintenance.exe"),
                &[OsString::from("--verify")]
            ),
            MaintenanceKind::Verify
        );
        assert_eq!(
            classify(
                Path::new(r"C:\App\Maintenance.exe"),
                &[OsString::from("--uninstall")]
            ),
            MaintenanceKind::Uninstall { silent: false }
        );
        assert_eq!(
            classify(
                Path::new(r"C:\App\Maintenance.exe"),
                &[OsString::from("--silent"), OsString::from("--uninstall")]
            ),
            MaintenanceKind::Uninstall { silent: true }
        );
        assert_eq!(
            classify(
                Path::new(r"C:\App\Maintenance.exe"),
                &[OsString::from("--rollback")]
            ),
            MaintenanceKind::ReactivateAfter { kind: "rollback" }
        );
        assert_eq!(
            classify(
                Path::new(r"C:\App\Maintenance.exe"),
                &[OsString::from("--repair"), OsString::from("setup.exe")]
            ),
            MaintenanceKind::ReactivateAfter { kind: "repair" }
        );
    }
}
