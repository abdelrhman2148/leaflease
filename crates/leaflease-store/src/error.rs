use leaflease_core::Error as CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("durability probe failed: {0}")]
    Durability(String),
    #[error(
        "refusing volatile filesystem {fstype} at {path}; pass --allow-volatile only for a lab"
    )]
    Volatile { fstype: String, path: String },
    #[error("backend conflict; retry")]
    Conflict,
    #[error("a cold backup cannot be opened as a live ledger; run `leaflease restore`")]
    Cold,
    #[error("ledger public key does not match the pinned key")]
    TrustPin,
    #[error(
        "hosted ledger is not in this build (phase 2). The Ledger trait is the extension point"
    )]
    HostedUnavailable,
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Invalid(String),
}

impl StoreError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Core(e) => e.exit_code(),
            Self::Durability(_) | Self::Volatile { .. } => 12,
            Self::Conflict => 20,
            Self::Cold | Self::TrustPin => 11,
            Self::HostedUnavailable | Self::Io(_) => 1,
            Self::Invalid(_) => 2,
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub(crate) fn io(err: impl std::fmt::Display) -> StoreError {
    StoreError::Io(err.to_string())
}
