//! Shared emit logic for crate `build.rs` files.
//! Product version is the git commit (12-char), plus `-dirty` when the tree is dirty.

use std::path::{Path, PathBuf};
use std::process::Command;

pub fn emit() {
    println!("cargo:rerun-if-env-changed=DODO_GIT_SHA");
    println!("cargo:rerun-if-env-changed=DODO_GIT_DIRTY");

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let shared = if manifest.join("git_version.rs").is_file() {
        manifest.join("git_version.rs")
    } else {
        manifest.join("../dodo-core/git_version.rs")
    };
    println!("cargo:rerun-if-changed={}", shared.display());

    if let Some(git) = find_git(&manifest) {
        if git.is_dir() {
            println!("cargo:rerun-if-changed={}", git.join("HEAD").display());
            println!("cargo:rerun-if-changed={}", git.join("index").display());
        } else {
            println!("cargo:rerun-if-changed={}", git.display());
        }
    }

    let sha = env_nonempty("DODO_GIT_SHA")
        .or_else(|| git_stdout(&manifest, &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".into());
    let dirty = match env_nonempty("DODO_GIT_DIRTY") {
        Some(v) => matches!(v.as_str(), "1" | "true" | "yes"),
        None => git_stdout(&manifest, &["status", "--porcelain"])
            .map(|s| !s.is_empty())
            .unwrap_or(false),
    };
    let short = if sha == "unknown" || sha.len() < 12 {
        sha.clone()
    } else {
        sha.chars().take(12).collect()
    };
    let version = if dirty && short != "unknown" {
        format!("{short}-dirty")
    } else {
        short.clone()
    };

    println!("cargo:rustc-env=DODO_GIT_SHA={sha}");
    println!("cargo:rustc-env=DODO_GIT_SHA_SHORT={short}");
    println!(
        "cargo:rustc-env=DODO_GIT_DIRTY={}",
        if dirty { "1" } else { "0" }
    );
    println!("cargo:rustc-env=DODO_VERSION={version}");
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn find_git(start: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let git = dir.join(".git");
        if git.exists() {
            return Some(git);
        }
    }
    None
}

fn git_stdout(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}
