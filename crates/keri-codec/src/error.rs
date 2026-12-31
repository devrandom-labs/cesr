//! Error types for the KERI event codec: building, serialization,
//! deserialization, and SAID computation.
//!
//! One error enum per failure domain — [`VersionGrammarError`],
//! [`SaidError`], [`SadCodesError`], [`DeserializeError`], [`BuilderError`],
//! and [`InternalError`] — unioned at the crate boundary by [`CodecError`], the
//! type every codec entry point (`build`, `serialize`, `deserialize`) returns.
//! Message-level framing keeps its own [`EventMessageError`] / [`FrameError`]
//! unions.
//!
//! [`InternalError`] is deliberately kept apart from the input-domain enums:
//! its variants signal a broken codec invariant (a layout inconsistent with
//! the bytes just rendered/parsed, a placeholder primitive that failed to
//! construct), never a property of untrusted input. Distinguishing them is a
//! remediation split — an input error means "fix the message", an internal
//! error means "fix the codec".

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::string::String;

use cesr::b64::error::Error as Base64Error;
use cesr::core::matter::error::{MatterBuildError, ParsingError, ValidationError};
use cesr::core::primitives::{LabelerTextError, NumberError};
use cesr::core::version::{
    CesrVersion, Protocol, SerializationKind, VersionError, VersionStringV2,
};
use cesr::crypto::error::{DigestError, SaltError};
use cesr_stream::FrameRejectReason;
use cesr_stream::cold::ColdCode;
use cesr_stream::error::ParseError;
use core::num::TryFromIntError;
use keri_events::toad::ToadError;
use keri_events::{
    BackedAnchorError, DelegatedPrefixError, InceptionError, InceptionIdentityError,
    MemberSetError, MessageType, RegistryInceptionError, RotationError, SigningThresholdError,
    WeightError,
};
use keri_events::{EmptyTransactionState, InceptionSequenceError};

/// Version-string grammar failures: parsing or constructing the CESR version
/// string, or a version string that parsed but violates a codec-level rule.
#[derive(Debug, thiserror::Error)]
pub enum VersionGrammarError {
    /// Version string parsing or construction failed (see [`VersionError`]).
    #[error(transparent)]
    Version(#[from] VersionError),

    /// Version string parsed but violates a codec-level rule: a non-JSON
    /// serialization kind on the strict read path, or a size field that
    /// contradicts the actual input length.
    #[error("invalid version string: {0}")]
    InvalidVersionString(String),

    /// A serialization kind with no body codec. Only JSON events can be
    /// written today; the strict reader enforces the same limit on the
    /// read path (non-JSON version strings are rejected), so this is the
    /// write-path half of one invariant.
    #[error("no body codec for serialization kind {}", .0.as_str())]
    UnsupportedSerializationKind(SerializationKind),

    /// The version string is syntactically valid, but this typed codec has
    /// no contract for that protocol version's field domain.
    #[error("unsupported {} protocol version {major}.{minor}", protocol.as_str())]
    UnsupportedProtocolVersion {
        /// Protocol named by the wire version string.
        protocol: Protocol,
        /// Major version named by the wire version string.
        major: u8,
        /// Minor version named by the wire version string (one hex digit
        /// in a V1 frame, two Base64 characters in a V2 frame).
        minor: u16,
    },

    /// A V2 version string names a CESR genus version whose code tables
    /// this codec does not implement.
    #[error("unsupported CESR genus version {major}.{minor}")]
    UnsupportedGenusVersion {
        /// Genus major version named by the wire version string.
        major: u8,
        /// Genus minor version named by the wire version string.
        minor: u16,
    },

    /// A valid CESR version-string frame has no typed body codec here.
    #[error("unsupported CESR message version: {0:?}")]
    UnsupportedCesrVersion(CesrVersion),
}

impl VersionGrammarError {
    /// Reject a body whose first byte names a non-JSON serialization: the
    /// gate for readers that accept both KERI 1.0 and KERI 2.00 JSON.
    pub(crate) fn check_serialization_kind(raw: &[u8]) -> Result<(), Self> {
        let unsupported_kind = match raw.first().and_then(|byte| ColdCode::detect(*byte).ok()) {
            Some(ColdCode::Cbor) => Some(SerializationKind::Cbor),
            Some(ColdCode::MessagePack) => Some(SerializationKind::Mgpk),
            Some(ColdCode::CesrBinary) => Some(SerializationKind::Cesr),
            _ => None,
        };
        unsupported_kind.map_or(Ok(()), |kind| Err(Self::UnsupportedSerializationKind(kind)))
    }

    /// [`Self::check_serialization_kind`], plus a typed rejection of a
    /// KERI 2.00 body: the gate for readers with a KERI 1.0 field domain
    /// only.
    pub(crate) fn check_json_body(raw: &[u8]) -> Result<(), Self> {
        Self::check_serialization_kind(raw)?;
        if raw.starts_with(b"{\"v\":\"")
            && raw
                .get(6..)
                .is_some_and(|head| VersionStringV2::parse(head).is_ok())
        {
            return Err(Self::UnsupportedCesrVersion(CesrVersion::V2));
        }
        Ok(())
    }
}

/// SAID (self-addressing identifier) failures: a digest that does not match on
/// verification, or a failure computing the digest itself.
#[derive(Debug, thiserror::Error)]
pub enum SaidError {
    /// SAID verification failed: computed digest does not match.
    #[error("SAID mismatch: expected {expected}, computed {computed}")]
    SaidMismatch {
        /// The SAID from the event's `d` field.
        expected: String,
        /// The freshly computed SAID.
        computed: String,
    },

    /// Digest computation failed. Wraps the underlying cesr digest error,
    /// preserving its typed source chain.
    #[error(transparent)]
    Digest(#[from] DigestError),

    /// A configured digestive field was absent from the SAD's top level —
    /// keripy's `Saider.saidify` raises on a missing label rather than
    /// silently skipping it.
    #[error("missing digestive field `{label}`")]
    MissingDigestiveField {
        /// The configured label that was not found at the SAD's top level.
        label: String,
    },

    /// A digestive field's slot is the wrong width for its configured code.
    ///
    /// [`SadCodes::saidify`](crate::SadCodes::saidify) splices fixed-width qb64 values into
    /// the slots it dummies, so a slot that does not match the code's
    /// placeholder width cannot be backfilled. The read path has no such
    /// check — a wrong-width value simply cannot match any digest.
    #[error(
        "digestive field `{label}` slot is {found} bytes, expected {expected} (the code's placeholder width); write the placeholder into the slot before saidifying"
    )]
    InvalidSlotWidth {
        /// The configured label.
        label: String,
        /// The code's fixed placeholder width.
        expected: usize,
        /// The slot's actual width.
        found: usize,
    },

    /// A nested block's SAID field (`d` or `$id`) is malformed or carries a
    /// non-digest primitive.
    #[error("invalid nested SAID in `{label}`: {reason}")]
    InvalidNestedSaid {
        /// The digestive label (`d` or `$id`).
        label: &'static str,
        /// Why the value cannot be verified as a SAID.
        reason: String,
    },
}

/// [`SadCodes`](crate::SadCodes) construction failures: the per-label digest
/// configuration itself is invalid.
///
/// Distinct from [`SaidError`] — a bad configuration is a caller bug, not a
/// SAID computation failure.
#[derive(Debug, thiserror::Error)]
pub enum SadCodesError {
    /// More labels than the fixed slot capacity ([`crate::SAD_CODES_MAX`]).
    #[error("too many digestive labels for the fixed slot capacity")]
    Capacity,

    /// The `v` label is grammar-owned: the version string is validated and
    /// size-patched by the codec and is never a digest slot.
    #[error("`v` is reserved for the version string and cannot be a SAID slot")]
    ReservedVersionLabel,
}

/// Read-path failures deserializing a canonical KERI event body.
///
/// Unknown or missing fields, malformed CESR primitives, non-canonical framing,
/// and opaque anchor rejections. Broken layout invariants are not here — they
/// are codec bugs, carried by [`InternalError`].
#[derive(Debug, thiserror::Error)]
pub enum DeserializeError {
    /// The canonical JSON body has more object members than the caller permits.
    #[error("JSON field limit {limit} exceeded at byte {offset}")]
    JsonFieldLimit {
        /// Quote at the field token where the limit was reached.
        offset: usize,
        /// Maximum permitted field count.
        limit: usize,
    },
    /// The canonical JSON body has more open containers than the caller permits.
    #[error("JSON depth limit {limit} exceeded at byte {offset}")]
    JsonDepthLimit {
        /// Opening bracket of the container that exceeded the limit.
        offset: usize,
        /// Maximum permitted container depth.
        limit: usize,
    },
    /// A witness or backer list violates its static membership law.
    #[error(transparent)]
    MemberSet(#[from] MemberSetError),
    /// An inception prefix does not match its controlling authority.
    #[error(transparent)]
    InceptionIdentity(#[from] InceptionIdentityError),

    /// Delegated key events require a digestive identifier prefix.
    #[error(transparent)]
    DelegatedPrefix(#[from] DelegatedPrefixError),
    /// Unknown message type code in the `t` field.
    #[error("unknown message type: {0}")]
    UnknownMessageType(String),

    /// A TEL event whose ilk's sequence number is off its pinned domain —
    /// the `vcp`/`iss`/`bis` factories pin sn to 0 and `rev`/`brv` to 1, and
    /// the typed events have no stored sequence field for those ilks, so a
    /// wire value outside the pin cannot be represented. `vrt` stores its
    /// sequence number in the event, so any value parses — the ≥ 1 floor is
    /// the fold's law (registry replay), not the grammar's.
    #[error("TEL event {ilk} at sequence {sn} is off the ilk's pinned domain")]
    TelSequenceDomain {
        /// The rejected event's ilk.
        ilk: &'static str,
        /// The rejected wire sequence number.
        sn: u128,
    },

    /// A `vcp` backer threshold read off the wire is out of bounds for its
    /// own backer set — the read-path counterpart of
    /// [`BuilderError::Toad`] at build
    /// time. Same well-formedness rule as the KEL read path's kt/nt check:
    /// 0 iff the set is empty, else 1..=len.
    #[error("{field} threshold: {source}")]
    BackerThresholdOutOfRange {
        /// Which threshold: `bt`.
        field: &'static str,
        /// The specific bounds rule violated.
        #[source]
        source: ToadError,
    },

    /// A `vcp` whose registry identifier `i` differs from the event SAID
    /// `d`. keripy's `incept` derives both from one render — a mismatching
    /// pair is not a derivable registry identity, and the typed
    /// [`RegistryInception`](keri_events::RegistryInception) has no field to
    /// carry a distinct `i`.
    #[error("vcp registry identifier `i` does not equal the event SAID `d`")]
    RegistryIdentifierMismatch,

    /// The `t` field is `rct` — a receipt, not a key event. Receipts have
    /// their own body grammar and no self-SAID; parse the message via
    /// [`Message::parse`](crate::Message::parse) or the body via
    /// `Receipt::deserialize`.
    #[error("`rct` is a receipt, not a key event; parse via Message::parse or Receipt")]
    ReceiptNotKeyEvent,

    /// Required field missing from event JSON.
    #[error("missing field: {0}")]
    MissingField(&'static str),

    /// A field present on the wire that the event's v1 grammar forbids
    /// (e.g. `c` on `rot`/`drt` — config traits are inception-only in KERI v1).
    #[error("unexpected field `{0}` for this event type")]
    UnexpectedField(&'static str),

    /// Field value is not a valid qb64 CESR primitive.
    #[error("invalid primitive in field '{field}': {source}")]
    InvalidPrimitive {
        /// The JSON field name.
        field: &'static str,
        /// The underlying CESR validation error.
        source: ValidationError,
    },

    /// Field value could not be parsed as a CESR primitive (malformed code or
    /// length) — distinct from a value that parsed but failed validation.
    #[error("unparseable primitive in field '{field}': {source}")]
    UnparseablePrimitive {
        /// The JSON field name.
        field: &'static str,
        /// The underlying CESR parsing error.
        source: ParsingError,
    },

    /// An anchor (`a` array element) that is neither a codex seal shape nor
    /// a well-formed compact-JSON object.
    ///
    /// Two offset bases compose in the rendered message: `offset` is
    /// absolute (the anchor object's first byte within the raw event),
    /// while any offset carried by `source` is relative to that object
    /// start.
    #[error("invalid anchor object at offset {offset}: {source}")]
    InvalidAnchor {
        /// Absolute byte offset of the anchor object's start in the raw
        /// event; offsets inside `source` are relative to this point.
        offset: usize,
        /// The compact-JSON scan rejection, with offsets relative to the
        /// anchor object's start.
        #[source]
        source: OpaqueScanError,
    },

    /// Input deviates from the fixed canonical event grammar at a specific
    /// byte: whitespace, reordered/duplicate/unknown fields, string escapes,
    /// or malformed framing. Canonical KERI event JSON is byte-deterministic,
    /// so any deviation is rejected by construction.
    #[error("non-canonical event JSON at byte {offset}: expected {expected}, found {found:?}")]
    NonCanonical {
        /// Byte offset in the raw input where the grammar was violated.
        offset: usize,
        /// What the grammar required at that offset.
        expected: &'static str,
        /// The byte actually found, or `None` at end of input.
        found: Option<u8>,
    },

    /// A signing threshold read off the wire is out of range for its key set
    /// — the read-path counterpart of the build-time
    /// [`BuilderError::SigningThresholdOutOfRange`]. Same well-formedness rule,
    /// different remediation (malformed input vs. a bad builder call).
    #[error("{field} threshold: {source}")]
    ThresholdOutOfRange {
        /// Which threshold: "kt" or "nt".
        field: &'static str,
        /// The specific well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },

    /// A weighted-threshold fraction read off the wire is not a weight in
    /// `[0, 1]` (a zero denominator or a numerator above its denominator);
    /// keripy's `Tholder` rejects the same values.
    #[error("{field} threshold weight: {source}")]
    InvalidWeight {
        /// Which threshold: "kt" or "nt".
        field: &'static str,
        /// The specific weight rule violated.
        #[source]
        source: WeightError,
    },

    /// An exchange envelope's route is not one of the typed IPEX routes —
    /// the envelope itself parses, but [`crate::ipex::IpexMessage::parse`]
    /// has no typed lift for it.
    #[error("unknown exchange route: {0}")]
    UnknownRoute(String),

    /// An exchange embeds map carries a label outside the typed route's
    /// verified shape (e.g. `iss` on an offer, or an arbitrary label on a
    /// grant).
    #[error("unknown exchange embed {embed} for route {route}")]
    UnknownEmbed {
        /// The exchange route whose verified shape lacks the label.
        route: String,
        /// The embed label outside that shape.
        embed: String,
    },

    /// An exchange route's `a` (attributes) carries the v1 ESSR bare-SAID
    /// form; the six typed IPEX routes' verified shape is a payload map,
    /// so the typed lift has no representation for it.
    #[error("exchange attributes in ESSR SAID form on route {0}")]
    AttributeSaidForm(String),
}

/// Write-path validation failures building a KERI event.
///
/// Empty/duplicate key or witness lists, broken rotation set relations, and
/// out-of-range thresholds. Placeholder-construction failures are not here —
/// they are codec bugs, carried by [`InternalError`].
#[derive(Debug, thiserror::Error)]
pub enum BuilderError {
    /// Static witness membership law violated during construction.
    #[error(transparent)]
    MemberSet(#[from] MemberSetError),
    /// A delegated key event requires a digestive identifier prefix.
    #[error(transparent)]
    DelegatedPrefix(#[from] DelegatedPrefixError),
    /// Witness-threshold domain rule violated.
    #[error(transparent)]
    Toad(#[from] ToadError),
    /// An inception prefix does not match its controlling authority — the
    /// build-time counterpart of [`DeserializeError::InceptionIdentity`].
    #[error(transparent)]
    InceptionIdentity(#[from] InceptionIdentityError),

    /// A key list that must be non-empty.
    #[error("`{0}` must not be empty")]
    EmptyKeys(&'static str),

    /// A prefix list carrying duplicate entries.
    #[error("`{0}` must not contain duplicates")]
    DuplicatePrefixes(&'static str),

    /// A rotation witness removal that is not a prior witness.
    #[error("witness removals must all be prior witnesses")]
    CutNotPriorWitness,

    /// A rotation witness addition that is already a prior witness.
    #[error("witness additions must not already be prior witnesses")]
    AddAlreadyWitness,

    /// A backed event's `ra` anchor that is not the event-seal shape — the
    /// only form keripy's `SealEvent` anchor renders on the TEL wire.
    #[error(transparent)]
    BackedAnchor(#[from] BackedAnchorError),

    /// An opaque anchor (`a[index]`) that is not exactly one compact-JSON
    /// object — the write-path counterpart of
    /// [`DeserializeError::InvalidAnchor`]. `OpaqueSeal` carries its payload
    /// verbatim, so the writer enforces its contract before splicing it.
    #[error("anchor {index} is not exactly one compact-JSON object: {source}")]
    InvalidOpaqueAnchor {
        /// Position of the offending seal in the event's anchor list.
        index: usize,
        /// The compact-JSON scan rejection, with offsets relative to the
        /// payload's first byte.
        #[source]
        source: OpaqueScanError,
    },

    /// A `vcp` carrying the NB (no-backers) configuration trait together
    /// with a non-empty backer set — keripy's `incept` raises
    /// `backers specified for NB vcp, 0 allowed` (`vdr/eventing.py:90`).
    #[error("backers specified for NB vcp, 0 allowed")]
    NoBackersWithBackers,

    /// Post-rotation witness count exceeds addressable size.
    #[error("post-rotation witness count overflows usize")]
    WitnessCountOverflow,

    /// A sequence number that must be at least 1 (rotation, delegated
    /// rotation, and interaction events are never event 0).
    #[error("{0} sn must be >= 1")]
    SnBelowMinimum(&'static str),

    /// A signing threshold out of range for the named key set.
    #[error("{field} threshold: {source}")]
    SigningThresholdOutOfRange {
        /// Which threshold: "signing" or "next signing".
        field: &'static str,
        /// The specific well-formedness rule violated.
        #[source]
        source: SigningThresholdError,
    },

    /// Majority computation exceeded the threshold value range.
    #[error("majority for {keys} keys exceeds the threshold range")]
    MajorityOverflow {
        /// The governing key-set size.
        keys: usize,
    },

    /// A dummy/placeholder primitive failed to construct — an internal
    /// invariant, never input-dependent.
    #[error("placeholder primitive construction failed: {source}")]
    PlaceholderPrimitive {
        /// The underlying construction error.
        #[source]
        source: MatterBuildError,
    },

    /// Numeric threshold fields mixing integer and hex-string wire forms —
    /// not in keripy's output language (one `intive` flag per event).
    #[error("threshold field `{field}` wire form disagrees with `bt`")]
    MixedThresholdForms {
        /// The disagreeing field: "kt" or "nt".
        field: &'static str,
    },

    /// A signing threshold too large for integer wire form (keripy
    /// `MaxIntThold = 2^32 - 1`).
    #[error("threshold {value} exceeds integer wire form range (2^32-1)")]
    IntegerFormOverflow {
        /// The oversized threshold value.
        value: u64,
    },

    /// Metadata ACDC disclosure compacts every section and emits `"u":""`
    /// (`NoncerCode::Empty`), forbidding any non-empty correlatable top-level
    /// nonce.
    #[error("metadata ACDC disclosure forbids a non-empty top-level nonce (`u`)")]
    MetadataForbidsNonEmptyNonce,

    /// Aggregate attributes (`A`) carry no inline `a` block and cannot be
    /// combined with a subject attributes nonce (`a.u`).
    #[error("aggregate ACDC attributes (`A`) forbid a subject nonce (`a.u`)")]
    AggregateForbidsSubjectNonce,

    /// Extra section fields attempted to shadow a reserved section label.
    #[error("ACDC `{section}` section cannot shadow reserved field `{field}`")]
    ReservedSectionField {
        /// The section label (`a`, `e`, or `r`).
        section: &'static str,
        /// The reserved field name.
        field: String,
    },

    /// A section carries duplicate top-level labels.
    #[error("ACDC `{section}` section contains duplicate field `{field}`")]
    DuplicateSectionField {
        /// The section label (`a`, `e`, or `r`).
        section: &'static str,
        /// The duplicated field name.
        field: String,
    },
}

/// Broken codec invariants — never a property of untrusted input.
///
/// Both variants mean the codec produced or consumed bytes inconsistent with
/// its own bookkeeping: a slot layout that does not line up with the rendered
/// or parsed frame, or a fixed placeholder primitive that failed to construct.
/// They are surfaced as typed errors (rather than panics) so a corrupt frame
/// can never silently escape, but they carry a distinct remediation from the
/// input-domain enums — an internal error is a codec bug, not a bad message.
#[derive(Debug, thiserror::Error)]
pub enum InternalError {
    /// The JSON writer or the canonical parser reported a slot layout
    /// inconsistent with the bytes it rendered or parsed. Produced on both the
    /// read and write paths.
    #[error("invalid event layout: {0}")]
    EventLayout(&'static str),

    /// A dummy/placeholder primitive failed to construct.
    #[error("placeholder primitive construction failed: {source}")]
    PlaceholderPrimitive {
        /// The underlying construction error.
        #[source]
        source: MatterBuildError,
    },

    /// A static digestive-label configuration was rejected.
    #[error("static SAID configuration rejected")]
    SadConfiguration(#[from] SadCodesError),
}

/// A blindable registry body violates a keri-events constructor law.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BlindableCodecError {
    /// A `bup` or `upd` at sequence number 0.
    #[error(transparent)]
    InceptionSequence(#[from] InceptionSequenceError),
    /// A non-empty state text was rejected as empty.
    #[error(transparent)]
    EmptyState(#[from] EmptyTransactionState),
}

/// A BLID could not be computed, or a blinded attribute block does not
/// commit to the claimed BLID.
#[derive(Debug, thiserror::Error)]
pub enum BlidError {
    /// The block's recomputed BLID differs from the claimed one.
    #[error("blinded attribute block hashes to {computed}, not the claimed BLID {claimed}")]
    Mismatch {
        /// The claimed BLID.
        claimed: String,
        /// The BLID the block hashes to.
        computed: String,
    },
    /// No candidate disclosure hashes to the BLID.
    #[error("no candidate disclosure hashes to BLID {blid}")]
    NoCandidate {
        /// The BLID searched for.
        blid: String,
    },
    /// The state text has no labeler encoding.
    #[error(transparent)]
    State(#[from] LabelerTextError),
    /// The binding's sequence number has no number encoding.
    #[error(transparent)]
    BindingSequence(#[from] NumberError),
    /// The dummy placeholder of the digest code did not build.
    #[error(transparent)]
    Placeholder(#[from] MatterBuildError),
    /// The digest did not compute.
    #[error(transparent)]
    Digest(#[from] DigestError),
    /// The salt did not stretch into a blinding factor.
    #[error(transparent)]
    Salt(#[from] SaltError),
}

// ---------------------------------------------------------------------------
// keri-events constructor laws, rendered in the codec's builder domain. The
// read path keeps its own renderings (`deserialize.rs`), which differ for the
// membership and identity laws.
// ---------------------------------------------------------------------------

impl From<InceptionError> for BuilderError {
    fn from(error: InceptionError) -> Self {
        match error {
            InceptionError::Witnesses(source) => Self::MemberSet(source),
            InceptionError::WitnessThreshold(source) => Self::Toad(source),
            InceptionError::SigningThreshold { source } => Self::SigningThresholdOutOfRange {
                field: "signing",
                source,
            },
            InceptionError::NextThreshold { source } => Self::SigningThresholdOutOfRange {
                field: "next signing",
                source,
            },
            InceptionError::Identity(source) => Self::InceptionIdentity(source),
        }
    }
}

impl From<RotationError> for BuilderError {
    fn from(error: RotationError) -> Self {
        match error {
            RotationError::SigningThreshold { source } => Self::SigningThresholdOutOfRange {
                field: "signing",
                source,
            },
            RotationError::NextThreshold { source } => Self::SigningThresholdOutOfRange {
                field: "next signing",
                source,
            },
            RotationError::WitnessDeltas(source) => Self::MemberSet(source),
        }
    }
}

impl From<RegistryInceptionError> for BuilderError {
    fn from(error: RegistryInceptionError) -> Self {
        match error {
            RegistryInceptionError::Backers(source) => Self::MemberSet(source),
            RegistryInceptionError::BackerThreshold(source) => Self::Toad(source),
        }
    }
}

/// The codec-boundary error union: every domain error, lifted by `?` into the
/// single type that `build` / `serialize` / `deserialize` return.
///
/// Downstream code matches a domain by its variant
/// (`CodecError::Builder(BuilderError::EmptyKeys(_))`); the domains
/// ([`VersionGrammarError`], [`SaidError`], [`DeserializeError`],
/// [`BuilderError`], [`InternalError`]) are matchable in isolation off the
/// leaf helpers that return them.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    /// JSON parse/render failure inside the test-only tolerant reference
    /// oracle (`deserialize::reference`). Test builds only — no production
    /// code path uses `serde_json`.
    #[cfg(test)]
    #[error("reference-oracle JSON error: {0}")]
    ReferenceJson(#[from] serde_json::Error),

    /// A version-string grammar failure.
    #[error(transparent)]
    Version(#[from] VersionGrammarError),

    /// A SAID computation or verification failure.
    #[error(transparent)]
    Said(#[from] SaidError),

    /// A read-path deserialization failure.
    #[error(transparent)]
    Deserialize(#[from] DeserializeError),

    /// A write-path builder validation failure.
    #[error(transparent)]
    Builder(#[from] BuilderError),

    /// A broken codec invariant (never input-dependent).
    #[error(transparent)]
    Internal(#[from] InternalError),

    /// A blindable registry body violates a constructor law.
    #[error(transparent)]
    Blindable(#[from] BlindableCodecError),

    /// The most-compact SAID algorithm rejected a field map.
    #[error(transparent)]
    Compact(#[from] CompactSaidError),
}

/// Rejections from the ACDC most-compact SAID algorithm
/// ([`MostCompactForm`](crate::MostCompactForm)).
///
/// Paths are keripy's dotted leaf paths: `""` for the map itself, `.a.b` for
/// a block nested under `a.b`.
#[derive(Debug, thiserror::Error)]
pub enum CompactSaidError {
    /// A filled nested said field differs from its block's computed SAID.
    #[error("nested SAID at `{path}` is {claimed}, but its compacted block hashes to {computed}")]
    NestedSaidMismatch {
        /// The block's path.
        path: String,
        /// The value written in the block.
        claimed: String,
        /// The SAID of the block's compact rendering.
        computed: String,
    },

    /// A said field carries a known code that is not a digest code.
    #[error("said field at `{path}` carries a non-digest code")]
    NonDigestiveSaid {
        /// The block's path.
        path: String,
        /// Why the code is not a digest code.
        #[source]
        source: ValidationError,
    },

    /// A said field's value is not a JSON string.
    #[error("said field at `{path}` is not a string")]
    NonStringSaid {
        /// The block's path.
        path: String,
    },

    /// A non-empty `A` aggregate list, whose compaction (keripy `Aggor`) is
    /// not implemented.
    #[error("aggregate `A` sections are not supported")]
    UnsupportedAggregate,

    /// The message's ilk is not one keripy compacts.
    #[error("ilk {ilk} is not compactable")]
    NotCompactable {
        /// The `t` value as written.
        ilk: String,
    },

    /// A top-level field the algorithm needs is absent.
    #[error("missing top-level `{label}` field")]
    MissingField {
        /// The absent label.
        label: &'static str,
    },

    /// The message's first field is not `v`, so it carries no version
    /// string where a CESR body is framed by one.
    #[error("the message's first field is `{found}`, not its `v` version string")]
    VersionNotLeading {
        /// The label of the first field, as written.
        found: String,
    },
}

/// Rejections from the codec's compact-JSON scan of a non-codex anchor.
///
/// Produced by `OpaqueScan::object_len` and carried as the
/// [`DeserializeError::InvalidAnchor`] source; offsets are relative to the
/// anchor object's first byte. This is the read-path owner of opaque-anchor
/// validation (#193 P3): `keri-events` stores the payload verbatim and does
/// not itself parse JSON.
#[derive(Debug, thiserror::Error)]
pub enum OpaqueScanError {
    /// The object contains more fields than the caller permits.
    #[error("opaque anchor field limit {limit} exceeded at offset {offset}")]
    FieldLimit {
        /// Key opening-quote offset relative to the opaque object.
        offset: usize,
        /// Maximum permitted number of fields.
        limit: usize,
    },
    /// The object nests more containers than the caller permits.
    #[error("opaque anchor depth limit {limit} exceeded at offset {offset}")]
    DepthLimit {
        /// Opening-bracket offset relative to the opaque object.
        offset: usize,
        /// Maximum permitted number of open containers.
        limit: usize,
    },
    /// The payload does not start with `{`.
    #[error("opaque anchor payload must be a JSON object")]
    NotAnObject,
    /// A byte that no compact-JSON production allows at its position
    /// (this includes any whitespace between tokens).
    #[error("unexpected byte at offset {offset} in opaque anchor payload")]
    UnexpectedByte {
        /// Byte offset into the payload.
        offset: usize,
    },
    /// Input ended before the object closed.
    #[error("opaque anchor payload is truncated")]
    Truncated,
    /// An unescaped control character inside a string.
    #[error("control character at offset {offset} in opaque anchor string")]
    ControlCharacter {
        /// Byte offset into the payload.
        offset: usize,
    },
    /// A malformed `\` escape inside a string.
    #[error("invalid escape sequence at offset {offset} in opaque anchor string")]
    InvalidEscape {
        /// Byte offset into the payload.
        offset: usize,
    },
    /// Two object keys decode to the same JSON string.
    #[error("duplicate key at offset {offset} in opaque anchor payload")]
    DuplicateKey {
        /// Byte offset of the second key's opening quote.
        offset: usize,
    },
    /// A position computation overflowed `usize`.
    #[error("offset overflow while scanning opaque anchor payload")]
    OffsetOverflow,
}

/// Errors while parsing one framed key event message off the wire
/// ([`EventMessage::parse`](crate::EventMessage::parse)).
///
/// The first error union spanning the stream/codec seam: stream framing and
/// attachment parsing fail as [`Frame`](Self::Frame), body deserialization
/// and SAID verification fail as [`Body`](Self::Body), and the two
/// message-level shapes a key event message cannot carry get their own
/// variants.
#[derive(Debug, thiserror::Error)]
pub enum EventMessageError {
    /// CESR framing or attachment-group parsing failed (stream domain).
    #[error(transparent)]
    Frame(#[from] ParseError),

    /// The event body failed canonical deserialization or SAID verification
    /// (codec domain).
    #[error(transparent)]
    Body(#[from] CodecError),

    /// The input begins with a bare CESR attachment group — there is no event
    /// body to parse.
    #[error("input is a bare attachment group, not an event message")]
    BareAttachment,

    /// The genus-aware stream scanner rejected the frame
    /// (`parse_with_genus`): a work limit, a truncated frame, or a
    /// malformed group under the stream genus's code table.
    #[error(transparent)]
    Scan(#[from] FrameRejectReason),

    /// Binary-domain attachment groups did not transcode to text
    /// (`parse_with_genus`).
    #[error(transparent)]
    BinaryAttachments(#[from] Base64Error),

    /// An attachment group that cannot belong to a key event message
    /// (anything other than controller/witness indexed signatures, or a
    /// nested attachment frame).
    #[error("unexpected attachment group for a key event message: {group}")]
    UnexpectedGroup {
        /// Name of the offending [`CesrGroup`](cesr_stream::CesrGroup)
        /// variant.
        group: &'static str,
    },

    /// An EXN `-L` path or its nested CESR material is malformed.
    #[error("invalid EXN pathed attachment: {reason}")]
    InvalidPathedMaterial {
        /// The failed structural condition.
        reason: &'static str,
    },

    /// A TEL `-G` source couple's KEL sequence number is wider than the
    /// supported 128-bit ordinal domain.
    #[error("TEL source sequence number out of range: {qb64}")]
    TelSourceSnOutOfRange {
        /// The source sequence-number primitive as received.
        qb64: String,
    },
}

/// Errors while framing a serialized event with its attachments as a V1
/// CESR message
/// ([`SerializedEvent::frame_v1`](crate::SerializedEvent::frame_v1)),
/// the write mirror of [`EventMessageError`].
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// [`SerializedEvent::frame_tel_v1`](crate::SerializedEvent::frame_tel_v1)
    /// was called on a non-TEL event body.
    #[error("cannot frame `{}` as a TEL message; expected a TEL ilk", found.code())]
    NotTelEvent {
        /// The serialized event's non-TEL message type.
        found: MessageType,
    },

    /// Both signature groups are empty — a message must attach at least one
    /// authenticator (keripy's `messagize` refuses the same shape,
    /// `eventing.py:1582-1583` at the pin).
    #[error("nothing to attach: controller and witness signature groups are both empty")]
    MissingAuthenticator,

    /// Every endorsement group is empty — a receipt message must attach at
    /// least one endorsement (keripy's parser refuses a bare receipt the
    /// same way, `parsing.py:1434-1439` at the pin).
    #[error("nothing to attach: a receipt message needs at least one endorsement group")]
    MissingEndorsement,

    /// A non-transferable receipt couple carries a transferable prefix —
    /// the couple's prefix IS the verification key, so a transferable one
    /// is unverifiable (keripy's `messagize` refuses the same shape,
    /// `eventing.py:1684-1686` at the pin).
    #[error("transferable prefix in a non-transferable receipt couple: {prefix}")]
    TransferableCouple {
        /// The offending prefix, qb64.
        prefix: String,
    },

    /// Attachment qb64 encoding failed (stream domain): a group count
    /// exceeding its counter code's capacity, or a non-quadlet attachment
    /// region.
    #[error(transparent)]
    Encode(#[from] ParseError),
}

/// Errors while parsing one framed receipt message off the wire
/// ([`ReceiptMessage::parse`](crate::ReceiptMessage::parse)), the receipt
/// sibling of [`EventMessageError`].
#[derive(Debug, thiserror::Error)]
pub enum ReceiptMessageError {
    /// CESR framing or attachment-group parsing failed (stream domain).
    #[error(transparent)]
    Frame(#[from] ParseError),

    /// The receipt body failed canonical deserialization (codec domain).
    #[error(transparent)]
    Body(#[from] CodecError),

    /// The input begins with a bare CESR attachment group — there is no
    /// receipt body to parse.
    #[error("input is a bare attachment group, not a receipt message")]
    BareAttachment,

    /// The genus-aware stream scanner rejected the frame
    /// (`parse_with_genus`): a work limit, a truncated frame, or a
    /// malformed group under the stream genus's code table.
    #[error(transparent)]
    Scan(#[from] FrameRejectReason),

    /// Binary-domain attachment groups did not transcode to text
    /// (`parse_with_genus`).
    #[error(transparent)]
    BinaryAttachments(#[from] Base64Error),

    /// The receipt arrived with no endorsement group at all. A bare receipt
    /// body endorses nothing; keripy's parser drops the same shape
    /// (`parsing.py:1434-1439` at the pin).
    #[error("receipt message carries no endorsement group")]
    MissingEndorsement,

    /// A non-transferable receipt couple carries a transferable prefix —
    /// the couple's prefix IS the verification key, so a transferable one
    /// is unverifiable. keripy rejects this shape when writing
    /// (`messagize`, `eventing.py:1684-1686`) but silently skips it when
    /// reading (`processReceipt`, `eventing.py:4531`); rejecting on read is
    /// the stricter, symmetric rule.
    #[error("transferable prefix in a non-transferable receipt couple: {prefix}")]
    TransferableCouple {
        /// The offending prefix, qb64.
        prefix: String,
    },

    /// A transferable endorsement group's sequence number does not fit the
    /// ordinal domain (wider than 16 bytes on the wire).
    #[error("endorser sequence number out of range: {qb64}")]
    EndorserSnOutOfRange {
        /// The offending seqner primitive, qb64.
        qb64: String,
    },

    /// An attachment group that cannot belong to a receipt message.
    #[error("unexpected attachment group for a receipt message: {group}")]
    UnexpectedGroup {
        /// Name of the offending [`CesrGroup`](cesr_stream::CesrGroup)
        /// variant.
        group: &'static str,
    },
}

/// Errors while parsing one framed message of either kind off the wire
/// ([`Message::parse`](crate::Message::parse)).
///
/// The dispatch stage (framing + message-type peek) fails with
/// [`Frame`](Self::Frame)/[`Body`](Self::Body)/[`BareAttachment`](Self::BareAttachment);
/// after dispatch, the chosen parser's error is carried whole.
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    /// CESR framing failed before the message type was known (stream
    /// domain).
    #[error(transparent)]
    Frame(#[from] ParseError),

    /// The body head failed canonical parsing before the message type was
    /// known (codec domain).
    #[error(transparent)]
    Body(#[from] CodecError),

    /// The input begins with a bare CESR attachment group — there is no
    /// message body to parse.
    #[error("input is a bare attachment group, not a message")]
    BareAttachment,

    /// The genus-aware stream scanner rejected the frame before the message
    /// type was known.
    #[error(transparent)]
    Scan(#[from] FrameRejectReason),

    /// The frame's binary attachment groups do not transcode to text.
    #[error(transparent)]
    BinaryAttachments(#[from] Base64Error),

    /// The body is a key event and its message parse failed.
    #[error(transparent)]
    Event(#[from] EventMessageError),

    /// The body is a receipt and its message parse failed.
    #[error(transparent)]
    Receipt(#[from] ReceiptMessageError),
    /// The body is a TEL registry event and its message parse failed. TEL
    /// messages share the key-event attachment machinery (issuer's indexed
    /// signatures only — a TEL has no witness set), so the wrapped error is
    /// the same [`EventMessageError`] the key-event lane raises. Not a
    /// `#[from]` conversion: `Event` already claims that source type.
    #[error(transparent)]
    Tel(EventMessageError),

    /// The body is an exn exchange envelope and its message parse failed.
    /// Exchange messages share the key-event attachment machinery (sender's
    /// indexed signatures only — an exn has no witness set), so the wrapped
    /// error is the same [`EventMessageError`] the key-event lane raises.
    /// Not a `#[from]` conversion: `Event` already claims that source type.
    #[error(transparent)]
    Exn(EventMessageError),

    /// The body is a routed query or reply and its message parse failed.
    #[error(transparent)]
    Routed(ReceiptMessageError),

    /// The body is an ACDC v2 blindable registry event (`rip`/`bup`/`upd`)
    /// and its message parse failed.
    #[error(transparent)]
    BlindableTel(EventMessageError),
}

/// A frame region that cannot be represented as a [`FrameSpan`](crate::FrameSpan)
/// of its buffer.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameSpanError {
    /// The region ends before it starts.
    #[error("frame region {start}..{end} is inverted")]
    Inverted {
        /// Region start.
        start: usize,
        /// Region end.
        end: usize,
    },
    /// The region ends past the end of the buffer.
    #[error("frame region {start}..{end} exceeds the {raw_len}-byte buffer")]
    OutOfBounds {
        /// Region start.
        start: usize,
        /// Region end.
        end: usize,
        /// Buffer length.
        raw_len: usize,
    },
    /// The region's end (and so its offset and length) does not fit the span's 32-bit fields.
    #[error("frame region {start}..{end} exceeds 32-bit offsets")]
    ExceedsU32 {
        /// Region start.
        start: usize,
        /// Region end.
        end: usize,
        /// The failed narrowing.
        #[source]
        source: TryFromIntError,
    },
}

/// Why [`ParsedCesrFrame::parse`](crate::ParsedCesrFrame::parse) rejected a
/// buffer.
#[derive(Debug, thiserror::Error)]
pub enum ParsedFrameError {
    /// The buffer is empty.
    #[error("buffer holds no frame")]
    Empty,
    /// Stream framing rejected the buffer (limits, truncation, cold start,
    /// malformed groups).
    #[error(transparent)]
    Scan(#[from] FrameRejectReason),
    /// Bytes follow the one frame the buffer must hold.
    #[error("{trailing} bytes follow the {frame_len}-byte frame")]
    TrailingBytes {
        /// Length of the frame at the head of the buffer.
        frame_len: usize,
        /// Bytes after it.
        trailing: usize,
    },
    /// The frame is a standalone attachment group with no event body.
    #[error("frame is a bare attachment group, not an event message")]
    BareAttachment,
    /// The body is a serialization this codec does not decode.
    #[error("unsupported {domain:?} event body; only JSON is decoded")]
    UnsupportedBody {
        /// The body's cold-start domain.
        domain: ColdCode,
    },
    /// A frame region does not fit a [`FrameSpan`](crate::FrameSpan).
    #[error(transparent)]
    Span(#[from] FrameSpanError),
    /// The body is not a canonical KERI 1.0 JSON key event, or its SAID does
    /// not verify.
    #[error(transparent)]
    Body(#[from] CodecError),
    /// Binary-domain attachments do not transcode to text.
    #[error(transparent)]
    BinaryAttachments(#[from] Base64Error),
    /// An attachment group is malformed or is not one a key event frame
    /// carries.
    #[error(transparent)]
    Attachments(#[from] EventMessageError),
    /// The framed attachment region holds bytes that are not attachment
    /// groups the router consumed: framing and routing disagree.
    #[error("{unrouted} framed attachment bytes were not routed")]
    UnroutedAttachmentBytes {
        /// Bytes left after routing.
        unrouted: usize,
    },
    /// A transferable signature group (`-F` / `-X`) or first-seen ordinal
    /// does not lift to an endorser identifier or 128-bit ordinal.
    #[error(transparent)]
    Endorsements(#[from] ReceiptMessageError),
    /// An attachment offset in binary-domain groups is not quadlet-aligned,
    /// so it has no exact qb2 span.
    #[error("attachment offset {offset} is not quadlet-aligned")]
    MisalignedAttachment {
        /// The offending offset in the transcoded attachment text.
        offset: usize,
    },
    /// An attachment offset overflowed `usize`.
    #[error("attachment offset overflow")]
    AttachmentOffsetOverflow,
    /// A SAD path is followed by groups that count no signature,
    /// endorsement or first-seen couple: nothing is transposed to the
    /// message embedded at that path.
    #[error("SAD path {path} carries no attachments")]
    SadPathWithoutAttachments {
        /// The path primitive as qb64.
        path: String,
    },
    /// A first-seen replay couple's second primitive is not a `1AAG`
    /// datetime.
    #[error("first-seen replay couple carries {found}, not a DateTime")]
    FirstSeenWithoutDateTime {
        /// The offending primitive, qb64.
        found: String,
    },
}
