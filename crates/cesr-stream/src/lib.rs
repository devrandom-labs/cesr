//! Wire framing: find where a CESR message starts and ends.
//!
//! This module's one job is framing — cold-start detection, version-string
//! sizing, and counter-delimited attachment groups (V1.0 and V2.0 code
//! tables; all parsed groups are fully owned, `'static`). It slices spans
//! and parses groups; it never interprets an event body — that is the
//! protocol codec's job. Primary entry point: [`CesrStreamScanner`], which
//! frames text and binary streams; [`MessageFramer`] remains for text-only V1
//! callers.
//!
//! Attachment groups mirror how [`core`](cesr::core) models primitives with
//! its one generic `Matter<'a, C>` carrier: `group::Group<K>` carries every
//! element-counted group and `group::Frame<K>` every quadlet-counted framing
//! group, each parameterized by a sealed kind (`GroupKind`/`FrameKind`) that
//! declares the family's counter codes and element grammar. The concrete
//! group types ([`ControllerIdxSigs`](group::ControllerIdxSigs), `SealSourceCouples`, …) are type
//! aliases over those carriers, and the [`CesrEncode`] impls on the carriers
//! make encoding a V2-only group with V1 counters a compile-time error.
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

/// Cold start detection for CESR streams.
pub mod cold;
/// Stream parsing error types.
pub mod error;
/// Bounded sans-I/O V1 message framing over caller-owned bytes.
pub mod framing;
/// CESR attachment groups: the generic `Group<K>`/`Frame<K>` carriers, their
/// sealed kinds, and the version dispatch.
pub mod group;
/// First-field version sizing shared by the framer's serialization modes.
#[allow(
    clippy::redundant_pub_crate,
    reason = "crate-only version cursor in a private module; unreachable_pub denies plain pub"
)]
pub(crate) mod message;
/// qb64 <-> qb2 (text <-> binary) conversion.
pub mod qb2;

/// CESR qb64 encoding — counters and groups to wire format.
pub mod encode;
/// Compile-time version safety: sealed `Version` trait, `V1`/`V2` phantom types, `CesrEncode<V>`.
pub mod version;

/// Low-level span readers over a cold-started stream; every item is
/// `pub(crate)` — this module contributes no public surface.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) mod parse;

/// Typestate sans-I/O stream scanning in the text and binary domains.
pub mod scanner;

// Root re-export policy: the crate root headlines only the cross-module
// entry types — the framing headliners ([`MessageFramer`], [`CesrGroup`], the
// [`Groups`] iterator), the version machinery, and the shared error/cold-start
// vocabulary. The 29 individual group-kind aliases ([`ControllerIdxSigs`],
// [`SealSourceCouples`], …) live only under [`group`]; surfacing an arbitrary
// two of them here (as this crate once did) is the split the policy removes.
pub use cold::ColdCode;
pub use cold::Tritet;
pub use error::{LimitKind, ParseError, SpanKind};
pub use framing::{FrameLimits, FrameSpan, MessageFramer};
pub use group::CesrGroup;
pub use group::EnclosureKind;
pub use group::Groups;
pub use scanner::{
    CesrStreamScanner, EndOfInput, FinalStep, FrameDomain, FrameRejectReason, FrameWorkLimits,
    OpenStream, RawFrameOffsets, StreamStep, TranscodeError,
};
pub use version::CesrEncode;
pub use version::V1;
pub use version::V2;
pub use version::Version;

/// Re-exports of the traits and headliner types for stream framing.
pub mod prelude {
    #[doc(no_inline)]
    pub use crate::{CesrEncode, CesrGroup, CesrStreamScanner, MessageFramer};
}

#[cfg(test)]
#[cfg(feature = "std")]
mod keripy_diff;
