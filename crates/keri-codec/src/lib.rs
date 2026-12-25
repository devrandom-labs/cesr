//! The canonical event body codec: `keri` domain types ⇄ canonical JSON,
//! with SAID computation and verification.
//!
//! Serialization writes keripy's exact wire bytes (single canonical JSON
//! writer); deserialization is a strict single-pass canonical parser with
//! in-place SAID verification. This module also hosts both spines —
//! [`EventMessage::parse`] is the crate's front door for wire bytes, and
//! [`SerializedEvent::frame_v1`] is its write mirror (built event + indexed
//! signatures → framed wire bytes) — composing `stream` framing with the
//! body codec into one typed pipeline in each direction.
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
use alloc::{borrow::ToOwned, format, string::String, string::ToString, vec, vec::Vec};

/// BLID commitments over blinded attribute blocks.
mod blid;
/// Type-state builders for KERI events.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) mod builder;
/// Internal codec vocabulary: `Encode`/`Decode` over the canonical wire form.
pub(crate) mod codec;
/// The ACDC most-compact SAID algorithm.
mod compact;
/// Event deserialization from canonical JSON with SAID verification.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) mod deserialize;
/// Error types for serialization, deserialization, and SAID operations.
pub mod error;
/// Shared proptest strategies over the builder-reachable KERI event space.
///
/// Reused by the write-path and read-path differential property tests.
#[cfg(test)]
pub(crate) mod event_strategies;
/// The exn exchange envelope model (KERI `exn` ilk).
pub mod exn;
/// The typed IPEX routes over the exn envelope.
pub mod ipex;
/// Iterative RFC 8259 whitespace-tolerant JSON object view.
#[cfg(feature = "alloc")]
mod json_view;
/// The read spine: wire bytes → typed event + attached signatures.
pub(crate) mod message;
/// Strict V1 routed query and reply bodies.
pub mod routed;
/// SAID (Self-Addressing IDentifier) computation.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) mod said;
/// Schema verification of V1 ACDC credential bodies (`SaidPinnedSchema` under `alloc`, `VerifiedSchema` under `jsonschema`).
#[cfg(feature = "alloc")]
pub mod schema;
/// Event serialization to canonical JSON with SAID computation.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) mod serialize;
/// Serde traits for method-syntax serialization.
pub(crate) mod traits;

#[cfg(test)]
#[cfg(feature = "std")]
mod keripy_parity;

// The serde surface: trait-only. `event.serialize()` / `Event::deserialize`
// are the sole (de)serialization entry points.
pub use traits::{Deserialize, JsonLimits, Serialize};

pub use blid::{BlidCommitment, BlindingSalt, RevealCandidates};
pub use builder::{
    AcdcBuilder, AcdcDisclosure, BackedIssueBuilder, BackedRevokeBuilder,
    BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder, BoundStateUpdateBuilder,
    DelegatedInceptionBuilder, DelegatedRotationBuilder, EdgeOperator, EdgeRule, InceptionBuilder,
    InteractionBuilder, IssueBuilder, RegistryInceptionBuilder, RegistryRotationBuilder,
    RevokeBuilder, RotationBuilder, SectionDisclosure,
};
pub use codec::blindable::SerializedBlindableEvent;
pub use codec::threshold::ThresholdCodec;
pub use compact::{CompactLeaf, MostCompactForm};
pub use error::{
    BuilderError, CodecError, CompactSaidError, DeserializeError, EventMessageError, FrameError,
    FrameSpanError, InternalError, MessageError, OpaqueScanError, ParsedFrameError,
    ReceiptMessageError, SadCodesError, SaidError, VersionGrammarError,
};
pub use exn::{Exn, ExnAttributes, ExnDraft, ExnEmbeds, ExnRevision};
pub use ipex::{
    IpexAdmit, IpexAgree, IpexApply, IpexGrant, IpexMessage, IpexOffer, IpexRoute, IpexSpurn,
};
#[cfg(feature = "alloc")]
pub use json_view::{JsonObjectView, JsonValueView};
pub use message::{
    AttachmentRegion, BlindableTelMessage, CesrFrameLimits, EndorsementGroup, EventMessage,
    ExnMessage, FirstSeenGroup, FirstSeenReplay, FrameSpan, Message, MessageLimits,
    ParsedCesrFrame, PathedAttachment, ReceiptCouple, ReceiptMessage, RoutedMessage,
    SadPathAttachment, TelMessage, TelSource, TransferableReceipt, TransposableAttachments,
};
pub use routed::{
    DiscoveryClaim, KeyStateNotice, LogsQuery, RoutedBody, RoutedDraft, RoutedRevision,
};
pub use said::{ParsedSad, SAD_CODES_MAX, SadCodes};
#[cfg(feature = "jsonschema")]
pub use schema::VerifiedSchema;
#[cfg(feature = "alloc")]
pub use schema::{CredentialSchema, SaidPinnedSchema, SchemaDisclosure, SchemaError};
// Version-string types moved to `core::version` (#spine-1); re-exported here
// so codec imports keep one obvious home.
pub use cesr::core::version::{Protocol, SerializationKind, VersionString};
pub use serialize::{EventRef, SerializedAcdc, SerializedEvent, SerializedExn, SerializedReceipt};
