#![cfg_attr(windows, windows_subsystem = "windows")]

//! Binary entrypoint for the native `oxiview` Dodo Plus desktop client.

use clap::Parser;
use dodo_ui::{DEFAULT_CONTROL_SOCK, render_snapshots, run_headless_check, run_native};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(name = "dodo-plus", version = dodo_core::VERSION, about = "Dodo Plus desktop UI (oxiview)")]
struct Cli {
    /// Unix control socket or Windows named pipe (also honors `DODO_CONTROL_SOCK`).
    #[arg(long)]
    control_sock: Option<PathBuf>,

    /// Mount and render every screen headlessly using the CPU renderer, then exit.
    #[arg(long)]
    headless: bool,

    /// Render PNG snapshots of every screen into the given directory, then exit.
    #[arg(long, value_name = "DIR")]
    render: Option<PathBuf>,

    /// Start in Light appearance instead of Linear Precision Dark.
    #[arg(long)]
    light: bool,
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if std::env::args_os().len() > 1 {
        use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, System::Console::*};
        // Preserve inherited pipes when invoked by CI or a command-line caller.
        unsafe {
            let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
            if stdout.is_null() || stdout == INVALID_HANDLE_VALUE {
                AttachConsole(ATTACH_PARENT_PROCESS);
            }
        }
    }
    let cli = Cli::parse();
    let dark = !cli.light;

    let control_sock = cli
        .control_sock
        .or_else(|| std::env::var_os("DODO_CONTROL_SOCK").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCK));

    let result = if let Some(dir) = cli.render {
        render_snapshots(&dir, dark).map(|count| {
            println!("Rendered {count} screen snapshots into {}", dir.display());
        })
    } else if cli.headless {
        run_headless_check(dark).map(|count| {
            println!("Headless UI check passed ({count} screens painted and rasterized).");
        })
    } else {
        run_native(control_sock, dark)
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dodo-plus error: {err}");
            ExitCode::FAILURE
        }
    }
}
