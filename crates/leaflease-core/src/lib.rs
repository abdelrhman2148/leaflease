//! Pure never-reuse state machine.
//!
//! No files, no network, no signature math. A leaf index is handed out at most
//! once because each sector cursor only moves forward, leases are cut from
//! that cursor, and a second commit of the same index is a hard error.

#![forbid(unsafe_code)]

mod error;
mod state;

pub use error::Error;
pub use state::*;
