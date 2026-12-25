//! The KERI domain vocabulary: typed events, identifiers, seals, thresholds.
//!
//! This module's one job is naming — pure data types with no serialization,
//! verification, or persistence (`keri-codec` owns the wire form;
//! the `keri-rs` crate owns the key-state fold). Primary entry point:
//! [`KeriEvent`], the unified event enum everything downstream consumes.
//!
//! # Construction
//!
//! Each event type's `new` enforces the structural laws that hold for a
//! single event without key state or serialization (witness membership,
//! threshold well-formedness, prefix identity, …) and returns a typed error.
//! SAID agreement is verified by `keri-codec` over the serialized body;
//! state-relative laws (sequence placement, chaining, delegation evidence)
//! by the `keri-rs` fold.
//!
//! The unchecked all-field constructors (`new_unchecked`) exist only behind
//! the `test-utils` feature, for tests that forge law-violating events.
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{borrow::ToOwned, string::String, vec, vec::Vec};

/// ACDC v1.1 credential SAD model.
pub mod acdc;
/// Blindable registry vocabulary (ACDC v2 `rip`/`bup`/`upd` and BLIDs).
pub mod blindable;
/// Configuration traits constraining identifier behavior.
pub mod config;
/// Error types for KERI domain operations.
pub mod error;
/// KERI event types.
pub mod event;
/// Typed KERI identifier (basic or self-addressing derivation).
pub mod identifier;
/// Static witness and backer membership laws.
pub mod member_set;
/// Event message-type tags.
pub mod message_type;
/// Role-distinct KERI primitive newtypes over cesr `Matter`.
pub mod primitive;
/// KERI protocol / CESR genus version a message is serialized in.
pub mod protocol;
/// Receipt (`rct`) — endorsement of a key event by its KEL coordinate.
pub mod receipt;
/// Infrastructure roles.
pub mod role;
/// Anchoring seals binding events to external data.
pub mod seal;
/// TEL (Transaction Event Log) registry and credential lifecycle events.
pub mod tel;
/// Signing threshold (keripy `Tholder`).
pub mod threshold;
/// Wire encoding of numeric threshold fields (keripy `intive`).
pub mod threshold_form;
/// Witness threshold (TOAD).
pub mod toad;

pub use acdc::{Acdc, AcdcAttributes, AcdcField, AcdcFields, SadBlock};
pub use blindable::{
    BlidAttributeBlock, BlindableIlk, BlindableRegistryInception, BlindableTelEvent,
    BlindedStateUpdate, EmptyTransactionState, InceptionSequenceError, KeyStateBinding,
    RegistryUpdateHeader, StateUpdate, TransactionDisclosure, TransactionState,
};
pub use config::ConfigTrait;
pub use error::{
    DelegatedPrefixError, InceptionError, InceptionIdentityError, KeriError, RotationError,
};
pub use event::{
    DelegatedInceptionEvent, DelegatedRotationEvent, InceptionEvent, InceptionFields,
    InteractionEvent, KeriEvent, RotationEvent, RotationFields,
};
pub use identifier::Identifier;
pub use member_set::MemberSetError;
pub use message_type::MessageType;
pub use primitive::{BasicPrefix, Digest, Said, SaidUrnError, VerifyingKey};
pub use protocol::{ProtocolGenusVersion, RotationRevision};
pub use receipt::Receipt;
pub use role::Role;
pub use seal::{OpaqueSeal, Seal};
pub use tel::{
    BackedAnchorError, BackedIssue, BackedRevoke, Issue, RegistryInception, RegistryInceptionError,
    RegistryInceptionFields, RegistryRotation, RegistryRotationFields, Revoke, TelEvent,
};
pub use threshold::{
    Positions, SigningThreshold, SigningThresholdError, ThresholdBitmask, ThresholdBitmaskError,
    ThresholdVerdict, Weight, WeightError, WeightedThreshold,
};
pub use threshold_form::ThresholdForm;
pub use toad::{Toad, ToadError};

/// Re-exports of the traits and headliner types for the KERI event vocabulary.
pub mod prelude {
    #[doc(no_inline)]
    pub use crate::{ConfigTrait, Identifier, KeriEvent};
}
