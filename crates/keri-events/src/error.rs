#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::string::String;
use thiserror::Error;

use crate::member_set::MemberSetError;
use crate::threshold::SigningThresholdError;
use crate::toad::ToadError;

/// Errors from keri-core domain operations.
#[derive(Debug, Error)]
pub enum KeriError {
    /// Unknown message type code.
    #[error("unknown message type code: {0}")]
    UnknownMessageType(String),
    /// Unknown config trait code.
    #[error("unknown config trait code: {0}")]
    UnknownConfigTrait(String),
    /// Unknown role code.
    #[error("unknown role code: {0}")]
    UnknownRole(String),
}

/// Structural identity rules for an inception, independent of wire encoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InceptionIdentityError {
    /// A basic prefix has exactly one controlling key.
    #[error("basic inception requires exactly one key, got {actual}")]
    BasicKeyCount {
        /// Number of declared controlling keys.
        actual: usize,
    },
    /// A basic prefix has a one-of-one signing threshold.
    #[error("basic inception requires signing threshold one")]
    BasicThreshold,
    /// The sole key's qualified value differs from the basic prefix.
    #[error("basic inception prefix does not equal its controlling key")]
    BasicKeyMismatch,
    /// A non-transferable prefix cannot commit a next authority.
    #[error("non-transferable inception cannot commit next keys")]
    NonTransferableNextKeys,
    /// A non-transferable prefix cannot name witnesses.
    #[error("non-transferable inception cannot name witnesses")]
    NonTransferableWitnesses,
    /// A non-transferable prefix cannot carry seals.
    #[error("non-transferable inception cannot carry anchors")]
    NonTransferableAnchors,
}

/// Structural laws of an inception event that need no key state: the
/// witness list, its threshold, the signing thresholds against their key
/// lists, and the prefix identity rules.
///
/// The SAID binding and the sequence placement are not checked here: the
/// first needs the serialized body (`keri-codec`), the second is a
/// key-state rule owned by the `keri-rs` fold.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InceptionError {
    /// The witness list repeats an identifier or names a transferable one.
    #[error(transparent)]
    Witnesses(#[from] MemberSetError),
    /// The witness threshold is out of range for the witness list.
    #[error(transparent)]
    WitnessThreshold(#[from] ToadError),
    /// The signing threshold (`kt`) is not well-formed for the keys.
    #[error("signing threshold: {source}")]
    SigningThreshold {
        /// The well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },
    /// The next signing threshold (`nt`) is not well-formed for the
    /// committed next keys. Only checked when next keys are committed: an
    /// abandoned identifier carries `n: []` with `nt: 0`.
    #[error("next signing threshold: {source}")]
    NextThreshold {
        /// The well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },
    /// The prefix violates a basic or non-transferable identity rule.
    #[error(transparent)]
    Identity(#[from] InceptionIdentityError),
}

/// Structural laws of a rotation event that need no key state: the signing
/// thresholds against their key lists and the static witness-delta laws.
///
/// The witness threshold is not checked: a rotation carries only witness
/// deltas, so the governing witness set is known only to the `keri-rs` fold.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RotationError {
    /// The signing threshold (`kt`) is not well-formed for the keys.
    #[error("signing threshold: {source}")]
    SigningThreshold {
        /// The well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },
    /// The next signing threshold (`nt`) is not well-formed for the
    /// committed next keys. Only checked when next keys are committed.
    #[error("next signing threshold: {source}")]
    NextThreshold {
        /// The well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },
    /// The witness cuts or additions repeat an identifier, overlap, or name
    /// a transferable witness.
    #[error(transparent)]
    WitnessDeltas(#[from] MemberSetError),
}

/// A delegated key event whose identifier prefix is not self-addressing.
///
/// keripy's `SerderKERI._verify` requires a digestive delegatee prefix for
/// both `dip` and `drt` (`core/serdering.py`, `DigDex` check).
#[derive(Debug, Error, PartialEq, Eq)]
#[error("delegated key event requires a self-addressing identifier prefix")]
pub struct DelegatedPrefixError;
