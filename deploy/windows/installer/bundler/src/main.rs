//! Thin wrapper around `oxiview-bundler` so Windows packaging uses a locked
//! workspace dependency without requiring global `cargo install`, plus a
//! `pubkey <seed>` helper to derive `OXIVIEW_INSTALLER_PUBLIC_KEY` from an
//! existing Ed25519 signing seed.

use ed25519_dalek::SigningKey;
use oxiview_installer_core::Trust;
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;

fn derive_public_pin(path: &Path) -> Result<String, String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(65));
    File::open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?
        .take(65)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    // Trim trailing ASCII newline when a hex seed file was saved by a text tool.
    while matches!(bytes.last(), Some(b'\r' | b'\n')) && bytes.len() > 32 {
        bytes.pop();
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    match bytes.len() {
        32 => seed.copy_from_slice(&bytes),
        64 => {
            for (dst, pair) in seed.iter_mut().zip(bytes.as_chunks::<2>().0) {
                let hex = std::str::from_utf8(pair).map_err(|_| "invalid hex seed".to_owned())?;
                *dst = u8::from_str_radix(hex, 16).map_err(|_| "invalid hex seed".to_owned())?;
            }
        }
        _ => return Err("expected a 32-byte raw seed or 64-character hex seed".into()),
    }
    let key = SigningKey::from_bytes(&seed);
    Ok(Trust::Signed(key.verifying_key().to_bytes()).marker())
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os()
        .skip(1)
        .filter(|arg| arg != "oxiview")
        .collect();
    if args.len() == 2 && args[0] == "pubkey" {
        match derive_public_pin(Path::new(&args[1])) {
            Ok(pin) => {
                let _ = writeln!(std::io::stdout().lock(), "{pin}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                let _ = writeln!(std::io::stderr().lock(), "dodo-bundler pubkey: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Err(error) = oxiview_bundler::run(args) {
        let _ = writeln!(std::io::stderr().lock(), "dodo-bundler: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
