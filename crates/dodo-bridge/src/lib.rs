//! Shared routing rules and redacted diagnostic reports for desktop and mobile.
//! Also provides the client control protocol, helper IPC and daemon lifecycle primitives.

pub mod control;
pub mod diagnostics_bundle;
pub mod helper;
pub mod lifecycle;
pub mod rules;

pub use control::{ControlRequest, ControlResponse};
pub use helper::{HELPER_VERSION, HelperRequest, HelperResponse};

#[cfg(windows)]
mod windows;
