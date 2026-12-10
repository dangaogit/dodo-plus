//! Build identity. The product version is the git commit, not Cargo semver.

/// Cargo workspace semver (`0.1.0`). Keep for crate metadata only.
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Full git SHA (40 hex chars), or `unknown` when git was unavailable.
pub const GIT_SHA: &str = env!("DODO_GIT_SHA");

/// First 12 characters of [`GIT_SHA`].
pub const GIT_SHA_SHORT: &str = env!("DODO_GIT_SHA_SHORT");

/// True when the compiling worktree had uncommitted changes.
pub const GIT_DIRTY: bool = {
    let raw = env!("DODO_GIT_DIRTY").as_bytes();
    raw.len() == 1 && raw[0] == b'1'
};

/// Product version: 12-char git SHA, plus `-dirty` when [`GIT_DIRTY`].
pub const VERSION: &str = env!("DODO_VERSION");

/// One-line identity for `--version` / diagnostics.
pub const LONG_VERSION: &str = concat!(
    env!("DODO_VERSION"),
    " (git=",
    env!("DODO_GIT_SHA"),
    " dirty=",
    env!("DODO_GIT_DIRTY"),
    " pkg=",
    env!("CARGO_PKG_VERSION"),
    ")"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_nonempty() {
        assert!(!VERSION.is_empty());
        assert!(!GIT_SHA.is_empty());
        assert!(!GIT_SHA_SHORT.is_empty());
        assert!(!LONG_VERSION.is_empty());
    }

    #[test]
    fn version_is_git_hash_or_unknown() {
        let base = VERSION.strip_suffix("-dirty").unwrap_or(VERSION);
        if base != "unknown" {
            assert!(
                base.len() >= 7 && base.chars().all(|c| c.is_ascii_hexdigit()),
                "VERSION should be a git short hash, got {VERSION}"
            );
            assert!(
                GIT_SHA.chars().all(|c| c.is_ascii_hexdigit()),
                "GIT_SHA should be hex, got {GIT_SHA}"
            );
            assert!(
                GIT_SHA.starts_with(base)
                    || base.starts_with(&GIT_SHA[..base.len().min(GIT_SHA.len())])
            );
        }
        assert!(LONG_VERSION.contains(VERSION));
        assert!(LONG_VERSION.contains(GIT_SHA));
    }
}
