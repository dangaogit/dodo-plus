//! Wire types for `dodo-client` Unix control sockets (`control`), privileged
//! helper IPC (`helper`), and daemon single-instance locking (`lifecycle`).

pub mod control;
pub mod helper;
pub mod lifecycle;

pub use control::{ControlRequest, ControlResponse};
pub use helper::{HELPER_VERSION, HelperRequest, HelperResponse};
