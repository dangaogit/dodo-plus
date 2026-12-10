//! Build identity (same emit as dodo-core; this crate does not depend on dodo-core).

pub const VERSION: &str = env!("DODO_VERSION");
pub const GIT_SHA: &str = env!("DODO_GIT_SHA");
pub const GIT_DIRTY: bool = {
    let raw = env!("DODO_GIT_DIRTY").as_bytes();
    raw.len() == 1 && raw[0] == b'1'
};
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
