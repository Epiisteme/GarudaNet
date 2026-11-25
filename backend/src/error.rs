use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid wire frame")]
    InvalidFrame,
    #[error("authentication failed")]
    Authentication,
    #[error("cryptographic suite downgrade rejected")]
    Downgrade,
    #[error("frame is stale or replayed")]
    Replay,
    #[error("threshold not met: got {got}, require {required}")]
    Threshold { got: usize, required: usize },
    #[error("duplicate identifier")]
    DuplicateId,
    #[error("invalid secret share")]
    InvalidShare,
    #[error("protocol state does not allow this operation")]
    InvalidState,
    #[error("roster mismatch")]
    RosterMismatch,
    #[error("fragment object is inconsistent")]
    FragmentConflict,
    #[error("fragment object is incomplete")]
    FragmentIncomplete,
    #[error("integrity check failed")]
    Integrity,
    #[error("persistence error")]
    Persistence,
    #[error("cryptographic key erasure could not be verified")]
    KeyErasure,
    #[error("entropy source failed")]
    Entropy,
    #[error("conflicting survivor roster for one epoch")]
    Equivocation,
    #[error("member is quarantined")]
    Quarantined,
}

pub type Result<T> = core::result::Result<T, Error>;
