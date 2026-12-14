use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("sector exhausted")]
    Exhausted,
    #[error("clone suspected: {0}")]
    CloneSuspected(String),
    #[error("epoch mismatch: lease has {found}, key has {expected}")]
    EpochMismatch { expected: u64, found: u64 },
    #[error("reuse detected at leaf index {index}")]
    Reuse { index: u64 },
    #[error("lease expired")]
    LeaseExpired,
    #[error("ledger chain is not intact: {0}")]
    Chain(String),
    #[error("invariant broken: {0}")]
    Invariant(String),
    #[error("{0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
}

impl Error {
    /// Process exit code. See the CLI table: 10 exhausted, 11 clone,
    /// 13 epoch, 30 reuse or a broken audit chain.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exhausted | Self::LeaseExpired => 10,
            Self::CloneSuspected(_) => 11,
            Self::EpochMismatch { .. } => 13,
            Self::Reuse { .. } | Self::Chain(_) => 30,
            Self::Invalid(_) | Self::NotFound(_) => 2,
            Self::Invariant(_) => 1,
        }
    }
}
