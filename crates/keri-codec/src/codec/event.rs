//! The five fixed canonical KERI event grammars (`icp`, `rot`, `ixn`,
//! `dip`, `drt`) — both wire directions in one module.
//!
//! Canonical event JSON is byte-deterministic: compact (no whitespace),
//! spec field order, and values that never require string escaping (qb64,
//! hex, ASCII constants — design §2.3 of the #79 write-up). The strict
//! parser accepts exactly that language, plus JSON integers for
//! `kt`/`nt`/`bt` (keripy `intive=True` emits them; their SAIDs are
//! computed over the integer form, so rejecting them would be a
//! conformance gap). The writer emits the same language straight into the
//! caller's buffer — no intermediate tree — recording the backpatchable
//! slot offsets by construction as it writes, never by re-scanning.
//!
//! Every parsed field is a borrowed `&str`; the `d` (and `i` for
//! `icp`/`dip`) value byte spans are reported so SAID verification can
//! copy the raw once, overwrite the spans with `#`, and hash — the
//! read-path mirror of the write path's `EventLayout` slots.

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{borrow::ToOwned, format, string::String, string::ToString, vec, vec::Vec};
use core::str;

use crate::codec::scanner::{Scanner, Spanned};
use crate::codec::threshold::{CountField, ParsedCount, ParsedTholder, ThresholdField};
use crate::codec::{Decode as _, Encode as _, JsonWriter};
use crate::error::{CodecError, DeserializeError, InternalError, VersionGrammarError};
use crate::serialize::{EventLayout, EventRef, HeadSlots, VersionSlot};
use crate::traits::JsonLimits;
use cesr::core::primitives::Ordinal;
use cesr::core::version::{
    CesrVersion, Protocol, SerializationKind, VersionField, VersionString, VersionStringV2,
};
use keri_events::{
    DelegatedInceptionEvent, DelegatedRotationEvent, Identifier, InceptionEvent, InteractionEvent,
    MessageType, ProtocolGenusVersion, RotationEvent, RotationRevision,
};

/// A seal object: one of the seven fixed codex shapes, or a verbatim
/// opaque capture of a non-codex anchor.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) enum ParsedSeal<'a> {
    /// Event digest seal.
    Digest {
        /// SAID digest, qb64.
        d: &'a str,
    },
    /// Merkle tree root seal.
    Root {
        /// Root digest, qb64.
        rd: &'a str,
    },
    /// Delegation source seal.
    Source {
        /// Sequence number, hex.
        s: &'a str,
        /// SAID digest of the delegating event, qb64.
        d: &'a str,
    },
    /// Full key event seal.
    Event {
        /// Identifier prefix, qb64.
        i: &'a str,
        /// Sequence number, hex.
        s: &'a str,
        /// SAID digest, qb64.
        d: &'a str,
    },
    /// Last-establishment-event seal.
    Last {
        /// Identifier prefix, qb64.
        i: &'a str,
    },
    /// Registrar-backer seal.
    Back {
        /// Backer identifier prefix, qb64.
        bi: &'a str,
        /// Metadata digest, qb64.
        d: &'a str,
    },
    /// Typed digest seal.
    Kind {
        /// Digest type tag, qb64 (Verser).
        t: &'a str,
        /// SAID digest, qb64.
        d: &'a str,
    },
    /// Non-codex anchor: the verbatim compact-JSON object span.
    Opaque {
        /// Raw object text.
        raw: &'a str,
    },
}

/// A parsed inception (`icp`) body: borrowed field views plus SAID spans.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct ParsedIcp<'a> {
    /// The protocol version the `v` field declares.
    pub(crate) protocol: ProtocolGenusVersion,
    /// The `d` field: SAID digest, value and byte span.
    pub(crate) said: Spanned<'a>,
    /// The `i` field: identifier prefix, value and byte span.
    pub(crate) prefix: Spanned<'a>,
    /// The `s` field: sequence number, hex.
    pub(crate) sn: &'a str,
    /// The `kt` field: signing threshold.
    pub(crate) threshold: ParsedTholder<'a>,
    /// The `k` field: signing keys, qb64.
    pub(crate) keys: Vec<&'a str>,
    /// The `nt` field: next signing threshold.
    pub(crate) next_threshold: ParsedTholder<'a>,
    /// The `n` field: next key digests, qb64.
    pub(crate) next_keys: Vec<&'a str>,
    /// The `bt` field: witness threshold.
    pub(crate) witness_threshold: ParsedCount<'a>,
    /// The `b` field: witness identifiers, qb64.
    pub(crate) witnesses: Vec<&'a str>,
    /// The `c` field: configuration traits.
    pub(crate) config: Vec<&'a str>,
    /// The `a` field: anchored seals.
    pub(crate) anchors: Vec<ParsedSeal<'a>>,
}

/// A parsed delegated inception (`dip`): an inception plus the delegator.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct ParsedDip<'a> {
    /// The inception fields shared with `icp`.
    pub(crate) icp: ParsedIcp<'a>,
    /// The `di` field: delegator identifier, qb64.
    pub(crate) delegator: &'a str,
}

/// A parsed rotation (`rot`) or delegated rotation (`drt`) body.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct ParsedRot<'a> {
    /// The protocol version the `v` field declares, with its
    /// version-specific fields.
    pub(crate) revision: ParsedRotRevision<'a>,
    /// The `d` field: SAID digest, value and byte span.
    pub(crate) said: Spanned<'a>,
    /// The `i` field: identifier prefix, qb64.
    pub(crate) prefix: &'a str,
    /// The `s` field: sequence number, hex.
    pub(crate) sn: &'a str,
    /// The `p` field: prior event SAID, qb64.
    pub(crate) prior: &'a str,
    /// The `kt` field: signing threshold.
    pub(crate) threshold: ParsedTholder<'a>,
    /// The `k` field: signing keys, qb64.
    pub(crate) keys: Vec<&'a str>,
    /// The `nt` field: next signing threshold.
    pub(crate) next_threshold: ParsedTholder<'a>,
    /// The `n` field: next key digests, qb64.
    pub(crate) next_keys: Vec<&'a str>,
    /// The `bt` field: witness threshold.
    pub(crate) witness_threshold: ParsedCount<'a>,
    /// The `br` field: witness removals, qb64.
    pub(crate) witness_removals: Vec<&'a str>,
    /// The `ba` field: witness additions, qb64.
    pub(crate) witness_additions: Vec<&'a str>,
    /// The `a` field: anchored seals.
    pub(crate) anchors: Vec<ParsedSeal<'a>>,
}

/// A parsed interaction (`ixn`) body.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct ParsedIxn<'a> {
    /// The protocol version the `v` field declares.
    pub(crate) protocol: ProtocolGenusVersion,
    /// The `d` field: SAID digest, value and byte span.
    pub(crate) said: Spanned<'a>,
    /// The `i` field: identifier prefix, qb64.
    pub(crate) prefix: &'a str,
    /// The `s` field: sequence number, hex.
    pub(crate) sn: &'a str,
    /// The `p` field: prior event SAID, qb64.
    pub(crate) prior: &'a str,
    /// The `a` field: anchored seals.
    pub(crate) anchors: Vec<ParsedSeal<'a>>,
}

/// The version-specific part of a parsed rotation: KERI 2.00 inserts the
/// configuration traits (`c`) between `ba` and `a`.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) enum ParsedRotRevision<'a> {
    /// KERI 1.0: no `c` field.
    Keri10,
    /// KERI 2.00: the `c` field's configuration traits.
    Keri20 {
        /// The `c` field.
        config: Vec<&'a str>,
    },
}

/// The validated fixed head of an event body: the scanner positioned after
/// the `t` value, that value, and the protocol version `v` declares.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct EventHead<'a> {
    /// Scanner positioned after the `t` value.
    pub(crate) scanner: Scanner<'a>,
    /// The `t` field.
    pub(crate) message_type: Spanned<'a>,
    /// The protocol version `v` declares.
    pub(crate) protocol: ProtocolGenusVersion,
}

/// The KERI version-string grammar of a [`ProtocolGenusVersion`]: the
/// zero-size `v` field the writer emits and the read-path rule that maps a
/// parsed `v` back to a protocol version. An extension trait because both
/// the version type (keri-events) and the version string (cesr) are foreign
/// to this crate.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) trait KeriVersionField: Sized {
    /// The zero-size JSON `v` field this protocol version serializes with.
    fn version_field(self) -> Result<VersionField, VersionGrammarError>;

    /// The protocol version a parsed JSON `v` field declares.
    fn of_field(field: &VersionField) -> Result<Self, VersionGrammarError>;
}

impl KeriVersionField for ProtocolGenusVersion {
    fn version_field(self) -> Result<VersionField, VersionGrammarError> {
        match self {
            Self::Keri10 => Ok(VersionField::V1(VersionString::keri_json_v1())),
            Self::Keri20 => VersionStringV2::new(Protocol::Keri, 0, 0, SerializationKind::Json, 0)
                .map(VersionField::V2)
                .map_err(VersionGrammarError::from),
        }
    }

    fn of_field(field: &VersionField) -> Result<Self, VersionGrammarError> {
        if field.proto() != Protocol::Keri {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "expected KERI protocol, got {}",
                field.proto().as_str()
            )));
        }
        let protocol = match field {
            VersionField::V1(vs) if vs.major() == 1 && vs.minor() == 0 => Self::Keri10,
            VersionField::V1(vs) => {
                return Err(VersionGrammarError::UnsupportedProtocolVersion {
                    protocol: vs.proto(),
                    major: vs.major(),
                    minor: u16::from(vs.minor()),
                });
            }
            VersionField::V2(vs) if vs.proto_minor() != 0 => {
                return Err(VersionGrammarError::UnsupportedProtocolVersion {
                    protocol: vs.proto(),
                    major: vs.proto_major(),
                    minor: vs.proto_minor(),
                });
            }
            VersionField::V2(vs) if vs.genus_minor() != 0 => {
                return Err(VersionGrammarError::UnsupportedGenusVersion {
                    major: vs.genus_major(),
                    minor: vs.genus_minor(),
                });
            }
            VersionField::V2(_) => Self::Keri20,
        };
        if field.kind() != SerializationKind::Json {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "expected JSON, got {}",
                field.kind().as_str()
            )));
        }
        Ok(protocol)
    }
}

/// Any parsed event, dispatched on the wire message type.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) enum ParsedEvent<'a> {
    /// `icp`.
    Inception(ParsedIcp<'a>),
    /// `rot`.
    Rotation(ParsedRot<'a>),
    /// `ixn`.
    Interaction(ParsedIxn<'a>),
    /// `dip`.
    DelegatedInception(ParsedDip<'a>),
    /// `drt`.
    DelegatedRotation(ParsedRot<'a>),
}

impl<'a> ParsedEvent<'a> {
    /// Parse and validate the fixed head `{"v":"<version string>","t":` of
    /// a KERI 1.0 body (`rct`, TEL, routed). A KERI 2.00 head is the typed
    /// [`VersionGrammarError::UnsupportedCesrVersion`]: those grammars have
    /// no V2 field domain here.
    pub(crate) fn head(
        raw: &'a [u8],
        limits: JsonLimits,
    ) -> Result<(Scanner<'a>, Spanned<'a>), CodecError> {
        let head = Self::versioned_head(raw, limits)?;
        match head.protocol {
            ProtocolGenusVersion::Keri10 => Ok((head.scanner, head.message_type)),
            ProtocolGenusVersion::Keri20 => {
                Err(VersionGrammarError::UnsupportedCesrVersion(CesrVersion::V2).into())
            }
        }
    }

    /// Parse and validate the fixed head `{"v":"<version string>","t":` in
    /// either the KERI 1.0 (17-byte) or KERI 2.00 (19-byte) frame: KERI
    /// protocol, the one supported minor of each, JSON, and a declared size
    /// equal to the input length.
    pub(crate) fn versioned_head(
        raw: &'a [u8],
        limits: JsonLimits,
    ) -> Result<EventHead<'a>, CodecError> {
        let mut sc = Scanner::with_budget(raw, limits.into());
        sc.expect("{\"v\":\"")?;
        let vs_start = sc.pos;
        let tail = raw
            .get(vs_start..)
            .ok_or_else(|| sc.err("version string"))?;
        let (field, _) = VersionField::parse(tail).map_err(VersionGrammarError::from)?;
        let protocol = ProtocolGenusVersion::of_field(&field)?;
        let expected_size = usize::try_from(field.size())
            .map_err(|e| VersionGrammarError::InvalidVersionString(e.to_string()))?;
        if expected_size != raw.len() {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "version string size {} does not match actual size {}",
                expected_size,
                raw.len()
            ))
            .into());
        }
        sc.pos = vs_start
            .checked_add(field.wire_len())
            .ok_or(InternalError::EventLayout("version span overflow"))?;
        sc.expect("\",\"t\":")?;
        let message_type = sc.string()?;
        Ok(EventHead {
            scanner: sc,
            message_type,
            protocol,
        })
    }
}

impl<'a> ParsedIcp<'a> {
    fn fields(sc: &mut Scanner<'a>, protocol: ProtocolGenusVersion) -> Result<Self, CodecError> {
        sc.expect(",\"d\":")?;
        let said = sc.string()?;
        sc.expect(",\"i\":")?;
        let prefix = sc.string()?;
        sc.expect(",\"s\":")?;
        let sn = sc.string()?.value;
        sc.expect(",\"kt\":")?;
        let threshold = ParsedTholder::decode(sc)?;
        sc.expect(",\"k\":")?;
        let keys = sc.string_array()?;
        sc.expect(",\"nt\":")?;
        let next_threshold = ParsedTholder::decode(sc)?;
        sc.expect(",\"n\":")?;
        let next_keys = sc.string_array()?;
        sc.expect(",\"bt\":")?;
        let witness_threshold = ParsedCount::decode(sc)?;
        sc.expect(",\"b\":")?;
        let witnesses = sc.string_array()?;
        sc.expect(",\"c\":")?;
        let config = sc.string_array()?;
        sc.expect(",\"a\":")?;
        let anchors = sc.delimited_list(ParsedSeal::decode)?;
        Ok(ParsedIcp {
            protocol,
            said,
            prefix,
            sn,
            threshold,
            keys,
            next_threshold,
            next_keys,
            witness_threshold,
            witnesses,
            config,
            anchors,
        })
    }
}

impl<'a> ParsedIcp<'a> {
    fn body(head: EventHead<'a>) -> Result<Self, CodecError> {
        let mut sc = head.scanner;
        let fields = Self::fields(&mut sc, head.protocol)?;
        sc.expect("}")?;
        sc.finish()?;
        Ok(fields)
    }
}

impl<'a> ParsedDip<'a> {
    fn body(head: EventHead<'a>) -> Result<Self, CodecError> {
        let mut sc = head.scanner;
        let icp = ParsedIcp::fields(&mut sc, head.protocol)?;
        sc.expect(",\"di\":")?;
        let delegator = sc.string()?.value;
        sc.expect("}")?;
        sc.finish()?;
        Ok(ParsedDip { icp, delegator })
    }
}

impl<'a> ParsedRot<'a> {
    fn body(head: EventHead<'a>) -> Result<Self, CodecError> {
        let mut sc = head.scanner;
        sc.expect(",\"d\":")?;
        let said = sc.string()?;
        sc.expect(",\"i\":")?;
        let prefix = sc.string()?.value;
        sc.expect(",\"s\":")?;
        let sn = sc.string()?.value;
        sc.expect(",\"p\":")?;
        let prior = sc.string()?.value;
        sc.expect(",\"kt\":")?;
        let threshold = ParsedTholder::decode(&mut sc)?;
        sc.expect(",\"k\":")?;
        let keys = sc.string_array()?;
        sc.expect(",\"nt\":")?;
        let next_threshold = ParsedTholder::decode(&mut sc)?;
        sc.expect(",\"n\":")?;
        let next_keys = sc.string_array()?;
        sc.expect(",\"bt\":")?;
        let witness_threshold = ParsedCount::decode(&mut sc)?;
        sc.expect(",\"br\":")?;
        let witness_removals = sc.string_array()?;
        sc.expect(",\"ba\":")?;
        let witness_additions = sc.string_array()?;
        let revision = match head.protocol {
            ProtocolGenusVersion::Keri10 => ParsedRotRevision::Keri10,
            ProtocolGenusVersion::Keri20 => {
                sc.expect(",\"c\":")?;
                ParsedRotRevision::Keri20 {
                    config: sc.string_array()?,
                }
            }
        };
        sc.expect(",\"a\":")?;
        let anchors = sc.delimited_list(ParsedSeal::decode)?;
        sc.expect("}")?;
        sc.finish()?;
        Ok(ParsedRot {
            revision,
            said,
            prefix,
            sn,
            prior,
            threshold,
            keys,
            next_threshold,
            next_keys,
            witness_threshold,
            witness_removals,
            witness_additions,
            anchors,
        })
    }
}

impl<'a> ParsedIxn<'a> {
    fn body(head: EventHead<'a>) -> Result<Self, CodecError> {
        let mut sc = head.scanner;
        sc.expect(",\"d\":")?;
        let said = sc.string()?;
        sc.expect(",\"i\":")?;
        let prefix = sc.string()?.value;
        sc.expect(",\"s\":")?;
        let sn = sc.string()?.value;
        sc.expect(",\"p\":")?;
        let prior = sc.string()?.value;
        sc.expect(",\"a\":")?;
        let anchors = sc.delimited_list(ParsedSeal::decode)?;
        sc.expect("}")?;
        sc.finish()?;
        Ok(ParsedIxn {
            protocol: head.protocol,
            said,
            prefix,
            sn,
            prior,
            anchors,
        })
    }
}

impl ParsedEvent<'_> {
    /// On mismatch the error's offset addresses the `message_type` value's first byte
    /// (inside the quotes) and `expected` carries the bare `message_type` name — the same
    /// start-offset convention as [`Scanner::expect`].
    pub(crate) fn require_message_type(
        sc: &Scanner<'_>,
        message_type: &Spanned<'_>,
        expected: &'static str,
    ) -> Result<(), CodecError> {
        if message_type.value == expected {
            Ok(())
        } else {
            Err(sc.err_at(message_type.span.start, expected).into())
        }
    }
}

impl<'a> ParsedEvent<'a> {
    /// Parse any of the five fixed canonical event grammars, dispatched on the
    /// wire `t` (`message_type`) field.
    ///
    /// # Errors
    ///
    /// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
    /// strict grammar, [`VersionGrammarError::InvalidVersionString`] if the version
    /// header is malformed or its size does not match the input length,
    /// [`DeserializeError::ReceiptNotKeyEvent`] if `t` is `rct` (a receipt
    /// has its own body grammar and never enters a KEL), or
    /// [`DeserializeError::UnknownMessageType`] if `t` is not one of `icp`/`rot`/`ixn`/`dip`/`drt`.
    pub(crate) fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = Self::versioned_head(raw, limits)?;
        match head.message_type.value {
            "icp" => Ok(ParsedEvent::Inception(ParsedIcp::body(head)?)),
            "rot" => Ok(ParsedEvent::Rotation(ParsedRot::body(head)?)),
            "ixn" => Ok(ParsedEvent::Interaction(ParsedIxn::body(head)?)),
            "dip" => Ok(ParsedEvent::DelegatedInception(ParsedDip::body(head)?)),
            "drt" => Ok(ParsedEvent::DelegatedRotation(ParsedRot::body(head)?)),
            "rct" => Err(DeserializeError::ReceiptNotKeyEvent.into()),
            other => Err(DeserializeError::UnknownMessageType(other.to_owned()).into()),
        }
    }

    /// Peek the message type from the fixed head without parsing the body —
    /// the dispatch probe for [`Message::parse`](crate::Message::parse).
    ///
    /// # Errors
    ///
    /// Returns the head-grammar errors of [`ParsedEvent::parse`], or
    /// [`DeserializeError::UnknownMessageType`] if `t` is not a known code.
    pub(crate) fn peek_message_type(
        raw: &'a [u8],
        limits: JsonLimits,
    ) -> Result<MessageType, CodecError> {
        let EventHead { message_type, .. } = Self::versioned_head(raw, limits)?;
        MessageType::from_code(message_type.value).map_err(|_err| {
            DeserializeError::UnknownMessageType(message_type.value.to_owned()).into()
        })
    }
}

impl<'a> ParsedIcp<'a> {
    /// Parse a strict canonical `icp` body.
    ///
    /// # Errors
    ///
    /// See [`ParsedEvent::parse`]. Additionally returns [`DeserializeError::NonCanonical`]
    /// if the wire `t` field is not `"icp"`.
    pub(crate) fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = ParsedEvent::versioned_head(raw, limits)?;
        ParsedEvent::require_message_type(&head.scanner, &head.message_type, "icp")?;
        Self::body(head)
    }
}

impl<'a> ParsedRot<'a> {
    /// Parse a strict canonical `rot` body.
    ///
    /// # Errors
    ///
    /// See [`ParsedEvent::parse`]. Additionally returns [`DeserializeError::NonCanonical`]
    /// if the wire `t` field is not `"rot"`.
    pub(crate) fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = ParsedEvent::versioned_head(raw, limits)?;
        ParsedEvent::require_message_type(&head.scanner, &head.message_type, "rot")?;
        Self::body(head)
    }
}

impl<'a> ParsedIxn<'a> {
    /// Parse a strict canonical `ixn` body.
    ///
    /// # Errors
    ///
    /// See [`ParsedEvent::parse`]. Additionally returns [`DeserializeError::NonCanonical`]
    /// if the wire `t` field is not `"ixn"`.
    pub(crate) fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = ParsedEvent::versioned_head(raw, limits)?;
        ParsedEvent::require_message_type(&head.scanner, &head.message_type, "ixn")?;
        Self::body(head)
    }
}

impl<'a> ParsedDip<'a> {
    /// Parse a strict canonical `dip` body.
    ///
    /// # Errors
    ///
    /// See [`ParsedEvent::parse`]. Additionally returns [`DeserializeError::NonCanonical`]
    /// if the wire `t` field is not `"dip"`.
    pub(crate) fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = ParsedEvent::versioned_head(raw, limits)?;
        ParsedEvent::require_message_type(&head.scanner, &head.message_type, "dip")?;
        Self::body(head)
    }
}

impl<'a> ParsedRot<'a> {
    /// Parse a strict canonical `drt` body.
    ///
    /// # Errors
    ///
    /// See [`ParsedEvent::parse`]. Additionally returns [`DeserializeError::NonCanonical`]
    /// if the wire `t` field is not `"drt"`.
    pub(crate) fn parse_delegated(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let head = ParsedEvent::versioned_head(raw, limits)?;
        ParsedEvent::require_message_type(&head.scanner, &head.message_type, "drt")?;
        ParsedRot::body(head)
    }
}

impl EventRef<'_> {
    /// Render one event's canonical JSON body into `buf` (appending),
    /// reporting the backpatchable slot layout. Slots are recorded by
    /// construction as the writer emits them — never by re-scanning.
    ///
    /// `prefix_placeholder` is the `i`-slot placeholder (the prefix's OWN
    /// digest code's width), present iff the prefix is self-addressing.
    pub(crate) fn render(
        &self,
        said_placeholder: &str,
        prefix_placeholder: Option<&str>,
        buf: &mut Vec<u8>,
    ) -> Result<EventLayout, CodecError> {
        match self {
            Self::Inception(e) => Self::render_icp(
                buf,
                e,
                said_placeholder,
                prefix_placeholder,
                InceptionEvent::MESSAGE_TYPE,
                None,
            ),
            Self::Rotation(e) => {
                Self::render_rot(buf, e, said_placeholder, RotationEvent::MESSAGE_TYPE)
            }
            Self::Interaction(e) => Self::render_ixn(buf, e, said_placeholder),
            Self::DelegatedInception(e) => Self::render_icp(
                buf,
                e.inception(),
                said_placeholder,
                prefix_placeholder,
                DelegatedInceptionEvent::MESSAGE_TYPE,
                Some(e.delegator()),
            ),
            Self::DelegatedRotation(e) => Self::render_rot(
                buf,
                e.rotation(),
                said_placeholder,
                DelegatedRotationEvent::MESSAGE_TYPE,
            ),
        }
    }
}

impl EventRef<'_> {
    /// Write the shared `{"v":"<zero-size vstring>","t":"<message_type>","d":"<placeholder>`
    /// head and report the version-string slot plus the `d` slot.
    pub(crate) fn write_head(
        buf: &mut Vec<u8>,
        message_type: MessageType,
        placeholder: &str,
        version: VersionField,
    ) -> HeadSlots {
        buf.extend_from_slice(b"{\"v\":\"");
        let vs_start = buf.len();
        buf.extend_from_slice(version.to_str().as_bytes());
        let vs_end = buf.len();

        buf.extend_from_slice(b"\",\"t\":");
        JsonWriter::write_str(buf, message_type.code());
        buf.extend_from_slice(b",\"d\":\"");
        let d_start = buf.len();
        buf.extend_from_slice(placeholder.as_bytes());
        let d_end = buf.len();
        buf.push(b'"');
        HeadSlots {
            version: VersionSlot {
                span: vs_start..vs_end,
                field: version,
            },
            said: d_start..d_end,
        }
    }
}

impl EventRef<'_> {
    #[allow(
        clippy::too_many_arguments,
        reason = "one render pass threads both SAID placeholders plus the delegator"
    )]
    fn render_icp(
        buf: &mut Vec<u8>,
        e: &InceptionEvent,
        placeholder: &str,
        prefix_placeholder: Option<&str>,
        message_type: MessageType,
        delegator: Option<&Identifier<'_>>,
    ) -> Result<EventLayout, CodecError> {
        let form = e.threshold_form();
        let head = Self::write_head(
            buf,
            message_type,
            placeholder,
            e.protocol().version_field()?,
        );

        let prefix_slot = match e.prefix() {
            Identifier::SelfAddressing(_) => {
                // A self-addressing `i` is dummied with the PREFIX's own
                // code's placeholder (its width may differ from `d`'s); a
                // `None` here means the orchestration mis-derived the layout.
                let prefix_ph = prefix_placeholder.ok_or(InternalError::EventLayout(
                    "self-addressing prefix without placeholder",
                ))?;
                buf.extend_from_slice(b",\"i\":\"");
                let i_start = buf.len();
                buf.extend_from_slice(prefix_ph.as_bytes());
                let slot = i_start..buf.len();
                buf.push(b'"');
                Some(slot)
            }
            Identifier::Basic(p) => {
                buf.extend_from_slice(b",\"i\":");
                p.encode(buf);
                None
            }
        };

        buf.extend_from_slice(b",\"s\":");
        JsonWriter::write_str(buf, &e.sn().numh().to_string());
        buf.extend_from_slice(b",\"kt\":");
        ThresholdField {
            threshold: e.threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"k\":");
        e.keys().encode(buf);
        buf.extend_from_slice(b",\"nt\":");
        ThresholdField {
            threshold: e.next_threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"n\":");
        e.next_keys().encode(buf);
        buf.extend_from_slice(b",\"bt\":");
        CountField {
            toad: e.witness_threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"b\":");
        e.witnesses().encode(buf);
        buf.extend_from_slice(b",\"c\":");
        e.config().encode(buf);
        buf.extend_from_slice(b",\"a\":");
        e.anchors().encode(buf);
        if let Some(di) = delegator {
            buf.extend_from_slice(b",\"di\":");
            di.encode(buf);
        }
        buf.push(b'}');

        Ok(EventLayout {
            version: head.version,
            said: head.said,
            prefix: prefix_slot,
        })
    }
}

impl EventRef<'_> {
    fn render_rot(
        buf: &mut Vec<u8>,
        e: &RotationEvent,
        placeholder: &str,
        message_type: MessageType,
    ) -> Result<EventLayout, CodecError> {
        let form = e.threshold_form();
        let head = Self::write_head(
            buf,
            message_type,
            placeholder,
            e.protocol().version_field()?,
        );

        buf.extend_from_slice(b",\"i\":");
        e.prefix().encode(buf);
        buf.extend_from_slice(b",\"s\":");
        JsonWriter::write_str(buf, &e.sn().numh().to_string());
        buf.extend_from_slice(b",\"p\":");
        e.prior_event_said().encode(buf);
        buf.extend_from_slice(b",\"kt\":");
        ThresholdField {
            threshold: e.threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"k\":");
        e.keys().encode(buf);
        buf.extend_from_slice(b",\"nt\":");
        ThresholdField {
            threshold: e.next_threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"n\":");
        e.next_keys().encode(buf);
        buf.extend_from_slice(b",\"bt\":");
        CountField {
            toad: e.witness_threshold(),
            form,
        }
        .encode(buf);
        buf.extend_from_slice(b",\"br\":");
        e.witness_removals().encode(buf);
        buf.extend_from_slice(b",\"ba\":");
        e.witness_additions().encode(buf);
        if let RotationRevision::Keri20 { config } = e.revision() {
            buf.extend_from_slice(b",\"c\":");
            config.encode(buf);
        }
        buf.extend_from_slice(b",\"a\":");
        e.anchors().encode(buf);
        buf.push(b'}');

        Ok(EventLayout {
            version: head.version,
            said: head.said,
            prefix: None,
        })
    }
}

impl EventRef<'_> {
    fn render_ixn(
        buf: &mut Vec<u8>,
        e: &InteractionEvent,
        placeholder: &str,
    ) -> Result<EventLayout, CodecError> {
        let head = Self::write_head(
            buf,
            InteractionEvent::MESSAGE_TYPE,
            placeholder,
            e.protocol().version_field()?,
        );

        buf.extend_from_slice(b",\"i\":");
        e.prefix().encode(buf);
        buf.extend_from_slice(b",\"s\":");
        JsonWriter::write_str(buf, &e.sn().numh().to_string());
        buf.extend_from_slice(b",\"p\":");
        e.prior_event_said().encode(buf);
        buf.extend_from_slice(b",\"a\":");
        e.anchors().encode(buf);
        buf.push(b'}');

        Ok(EventLayout {
            version: head.version,
            said: head.said,
            prefix: None,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unreachable,
    reason = "test code: variant destructuring assertions"
)]
mod tests {
    use super::*;
    use crate::traits::Serialize;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::primitives::Number;
    use keri_events::SigningThreshold;
    use keri_events::threshold_form::ThresholdForm;
    use keri_events::toad::Toad;
    use keri_events::{
        BasicPrefix, ConfigTrait, DelegatedInceptionEvent, DelegatedRotationEvent, Digest,
        Identifier, InceptionEvent, InteractionEvent, RotationEvent, Said, Seal, VerifyingKey,
    };
    use keri_events::{InceptionFields, RotationFields};

    #[test]
    fn seal_array_shapes() {
        assert!(
            Scanner::new(b"[]")
                .delimited_list(ParsedSeal::decode)
                .unwrap()
                .is_empty()
        );
        let seals = Scanner::new(b"[{\"d\":\"X\"},{\"i\":\"I\"}]")
            .delimited_list(ParsedSeal::decode)
            .unwrap();
        assert_eq!(seals.len(), 2);
        assert!(matches!(seals[0], ParsedSeal::Digest { d: "X" }));
        assert!(matches!(seals[1], ParsedSeal::Last { i: "I" }));
    }

    fn make_prefixer() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_witness() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519N)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_saider() -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_verfer() -> VerifyingKey<'static> {
        VerifyingKey::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_diger() -> Digest<'static> {
        Digest::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn probe_icp_bytes() -> Vec<u8> {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![make_witness()],
            witness_threshold: Toad::exact(1, 1).unwrap(),
            config: vec![ConfigTrait::EstOnly],
            anchors: vec![Seal::Digest { d: make_saider() }],
            threshold_form: ThresholdForm::HexString,
        });
        event.serialize().unwrap().as_bytes().to_vec()
    }

    fn probe_ixn_bytes() -> Vec<u8> {
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(3),
            make_saider(),
            make_saider(),
            vec![],
        );
        event.serialize().unwrap().as_bytes().to_vec()
    }

    fn make_rot() -> RotationEvent<'static> {
        RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(2),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![make_prefixer()],
            witness_removals: vec![make_prefixer()],
            witness_threshold: Toad::from_wire(1),
            anchors: vec![Seal::Digest { d: make_saider() }],
            threshold_form: ThresholdForm::HexString,
        })
    }

    fn probe_rot_bytes() -> Vec<u8> {
        make_rot().serialize().unwrap().as_bytes().to_vec()
    }

    fn probe_dip_bytes() -> Vec<u8> {
        let icp = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let delegator: Identifier<'static> = make_prefixer().into();
        let dip = DelegatedInceptionEvent::new_unchecked(icp, delegator);
        dip.serialize().unwrap().as_bytes().to_vec()
    }

    fn probe_drt_bytes() -> Vec<u8> {
        let drt = DelegatedRotationEvent::new_unchecked(make_rot());
        drt.serialize().unwrap().as_bytes().to_vec()
    }

    /// Rewrite the six size hex digits (bytes 16..22) to the buffer's actual
    /// length so grammar probes are not masked by the version-size check.
    fn fix_size(raw: &mut [u8]) {
        let size = raw.len();
        let hex = format!("{size:06x}");
        raw[16..22].copy_from_slice(hex.as_bytes());
    }

    #[test]
    fn parse_event_reads_writer_output_icp() {
        let raw = probe_icp_bytes();
        let ParsedEvent::Inception(p) =
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(p.sn, "0");
        assert_eq!(p.keys.len(), 1);
        assert_eq!(p.config, vec!["EO"]);
        assert_eq!(p.anchors.len(), 1);
        assert_eq!(p.said.span.len(), 44);
        assert_eq!(
            &raw[p.said.span.clone()],
            p.said.value.as_bytes(),
            "span must address the value bytes in raw"
        );
        assert_eq!(&raw[p.prefix.span.clone()], p.prefix.value.as_bytes());
    }

    #[test]
    fn parse_inception_reads_all_icp_fields() {
        let raw = probe_icp_bytes();
        let p = ParsedIcp::parse(&raw, crate::JsonLimits::new(4096, 64)).unwrap();
        assert!(matches!(p.threshold, ParsedTholder::Hex("1")));
        assert!(matches!(p.next_threshold, ParsedTholder::Hex("1")));
        assert_eq!(p.next_keys.len(), 1);
        assert!(matches!(p.witness_threshold, ParsedCount::Hex("1")));
        assert_eq!(p.witnesses.len(), 1);
    }

    #[test]
    fn parse_rotation_reads_all_rot_fields() {
        let raw = probe_rot_bytes();
        let p = ParsedRot::parse(&raw, crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(p.sn, "2");
        assert_eq!(&raw[p.said.span.clone()], p.said.value.as_bytes());
        assert!(!p.prefix.is_empty());
        assert!(!p.prior.is_empty());
        assert!(matches!(p.threshold, ParsedTholder::Hex("1")));
        assert_eq!(p.keys.len(), 1);
        assert!(matches!(p.next_threshold, ParsedTholder::Hex("1")));
        assert_eq!(p.next_keys.len(), 1);
        assert!(matches!(p.witness_threshold, ParsedCount::Hex("1")));
        assert_eq!(p.witness_removals.len(), 1);
        assert_eq!(p.witness_additions.len(), 1);
        assert_eq!(p.anchors.len(), 1);
    }

    #[test]
    fn parse_interaction_reads_all_ixn_fields() {
        let raw = probe_ixn_bytes();
        let p = ParsedIxn::parse(&raw, crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(p.sn, "3");
        assert_eq!(&raw[p.said.span.clone()], p.said.value.as_bytes());
        assert!(!p.prefix.is_empty());
        assert!(!p.prior.is_empty());
        assert!(p.anchors.is_empty());
    }

    #[test]
    fn parse_delegated_inception_reads_icp_and_delegator() {
        let raw = probe_dip_bytes();
        let p = ParsedDip::parse(&raw, crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(p.icp.sn, "0");
        assert!(!p.delegator.is_empty());
    }

    #[test]
    fn parse_delegated_rotation_reads_rot_fields() {
        let raw = probe_drt_bytes();
        let p = ParsedRot::parse_delegated(&raw, crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(p.sn, "2");
    }

    #[test]
    fn parse_event_dispatches_every_message_type_variant() {
        match ParsedEvent::parse(&probe_icp_bytes(), crate::JsonLimits::new(4096, 64)).unwrap() {
            ParsedEvent::Inception(p) => assert_eq!(p.sn, "0"),
            other => unreachable!("expected Inception, got {other:?}"),
        }
        match ParsedEvent::parse(&probe_rot_bytes(), crate::JsonLimits::new(4096, 64)).unwrap() {
            ParsedEvent::Rotation(p) => assert_eq!(p.sn, "2"),
            other => unreachable!("expected Rotation, got {other:?}"),
        }
        match ParsedEvent::parse(&probe_ixn_bytes(), crate::JsonLimits::new(4096, 64)).unwrap() {
            ParsedEvent::Interaction(p) => assert_eq!(p.sn, "3"),
            other => unreachable!("expected Interaction, got {other:?}"),
        }
        match ParsedEvent::parse(&probe_dip_bytes(), crate::JsonLimits::new(4096, 64)).unwrap() {
            ParsedEvent::DelegatedInception(p) => assert_eq!(p.icp.sn, "0"),
            other => unreachable!("expected DelegatedInception, got {other:?}"),
        }
        match ParsedEvent::parse(&probe_drt_bytes(), crate::JsonLimits::new(4096, 64)).unwrap() {
            ParsedEvent::DelegatedRotation(p) => assert_eq!(p.sn, "2"),
            other => unreachable!("expected DelegatedRotation, got {other:?}"),
        }
    }

    #[test]
    fn per_message_type_entry_rejects_wrong_message_type() {
        let raw = probe_ixn_bytes();
        assert!(matches!(
            ParsedRot::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(DeserializeError::NonCanonical {
                expected: "rot",
                ..
            }))
        ));
    }

    #[test]
    fn unknown_message_type_is_typed() {
        let mut raw = probe_ixn_bytes();
        let pos = raw.windows(5).position(|w| w == b"\"ixn\"").unwrap();
        raw[pos + 1..pos + 4].copy_from_slice(b"xxx");
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(DeserializeError::UnknownMessageType(ref s))) if s == "xxx"
        ));
    }

    #[test]
    fn whitespace_with_consistent_size_is_non_canonical() {
        // Insert one space after the first comma AND fix the version size so
        // the length check passes — the grammar itself must reject it.
        let raw = probe_ixn_bytes();
        let comma = raw.iter().position(|b| *b == b',').unwrap();
        let mut padded = Vec::with_capacity(raw.len() + 1);
        padded.extend_from_slice(&raw[..=comma]);
        padded.push(b' ');
        padded.extend_from_slice(&raw[comma + 1..]);
        fix_size(&mut padded);
        assert!(matches!(
            ParsedEvent::parse(&padded, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn duplicate_field_is_non_canonical() {
        // Overwrite the `,"i":` key with a second `,"d":` — same length, so
        // the version size stays consistent; the grammar must reject it.
        let mut raw = probe_ixn_bytes();
        let pos = raw.windows(5).position(|w| w == b",\"i\":").unwrap();
        raw[pos..pos + 5].copy_from_slice(b",\"d\":");
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn reordered_fields_are_non_canonical() {
        // Swap the `"s"` and `"p"` key names (same length) in an ixn.
        let mut raw = probe_ixn_bytes();
        let s_pos = raw.windows(5).position(|w| w == b",\"s\":").unwrap();
        let p_pos = raw.windows(5).position(|w| w == b",\"p\":").unwrap();
        raw[s_pos + 2] = b'p';
        raw[p_pos + 2] = b's';
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn escape_in_value_is_non_canonical() {
        // Replace sn value "3" with an escaped form and fix the size field.
        let raw = probe_ixn_bytes();
        let pos = raw.windows(8).position(|w| w == b",\"s\":\"3\"").unwrap();
        let mut mutated = Vec::with_capacity(raw.len() + 5);
        mutated.extend_from_slice(&raw[..pos]);
        mutated.extend_from_slice(b",\"s\":\"\\u0033\"");
        mutated.extend_from_slice(&raw[pos + 8..]);
        fix_size(&mut mutated);
        assert!(matches!(
            ParsedEvent::parse(&mutated, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn trailing_bytes_are_non_canonical() {
        let mut raw = probe_ixn_bytes();
        raw.push(b'X');
        fix_size(&mut raw);
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn length_lie_is_still_invalid_version_string() {
        // Without fixing the size field, a padded input fails the size check
        // first — preserving the #139 defence.
        let mut raw = probe_ixn_bytes();
        raw.push(b'X');
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Version(
                VersionGrammarError::InvalidVersionString(_)
            ))
        ));
    }

    #[test]
    fn every_strict_prefix_is_rejected_without_panicking() {
        let raw = probe_icp_bytes();
        for cut in 0..raw.len() {
            assert!(
                ParsedEvent::parse(&raw[..cut], crate::JsonLimits::new(4096, 64)).is_err(),
                "truncation at {cut} must be rejected"
            );
        }
    }

    #[test]
    fn multibyte_utf8_in_version_window_is_rejected_not_panicking() {
        // 23 bytes: char 'é' straddles the proto/major boundary at offset 4
        // of the version window — previously panicked inside
        // VersionString::parse via non-char-boundary &str slicing.
        assert!(
            ParsedEvent::parse(
                b"{\"v\":\"KER\xC3\xA9AJSONAAAAAA_",
                crate::JsonLimits::new(4096, 64)
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_first_byte_is_non_canonical() {
        assert!(matches!(
            ParsedEvent::parse(
                b"[\"v\":\"KERI10JSON000017_",
                crate::JsonLimits::new(4096, 64)
            ),
            Err(CodecError::Deserialize(DeserializeError::NonCanonical {
                offset: 0,
                ..
            }))
        ));
    }

    #[test]
    fn oversized_message_type_is_rejected() {
        let raw = probe_ixn_bytes();
        let pos = raw.windows(5).position(|w| w == b"\"ixn\"").unwrap();
        let mut mutated = Vec::with_capacity(raw.len() + 1);
        mutated.extend_from_slice(&raw[..pos + 4]);
        mutated.push(b'X');
        mutated.extend_from_slice(&raw[pos + 4..]);
        fix_size(&mut mutated);
        assert!(matches!(
            ParsedEvent::parse(&mutated, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(DeserializeError::UnknownMessageType(ref s))) if s == "ixnX"
        ));
        assert!(matches!(
            ParsedIxn::parse(&mutated, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn delegator_field_on_icp_is_rejected() {
        // icp grammar ends at the anchors; a trailing "di" is non-canonical.
        let mut raw = probe_dip_bytes();
        let pos = raw.windows(5).position(|w| w == b"\"dip\"").unwrap();
        raw[pos + 1..pos + 4].copy_from_slice(b"icp");
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn missing_delegator_on_dip_is_rejected() {
        // message_type says dip but the body is an icp body — fails at `,"di":`.
        let mut raw = probe_icp_bytes();
        let pos = raw.windows(5).position(|w| w == b"\"icp\"").unwrap();
        raw[pos + 1..pos + 4].copy_from_slice(b"dip");
        assert!(matches!(
            ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
    }

    #[test]
    fn corrupt_version_terminator_seam_is_rejected() {
        let mut raw = probe_ixn_bytes();
        // byte 23 is the closing quote of the version string value
        raw[23] = b'X';
        assert!(ParsedEvent::parse(&raw, crate::JsonLimits::new(4096, 64)).is_err());
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// A scanner over untrusted bytes must never panic, whatever the
            /// input — every failure is a typed error.
            #[test]
            fn scanner_never_panics(input in proptest::collection::vec(any::<u8>(), 0..64)) {
                let _ = Scanner::new(&input).string();
                let _ = Scanner::new(&input).integer();
                let mut sc = Scanner::new(&input);
                let _ = sc.expect("{\"v\":\"");
                let _ = sc.finish();
                let _ = Scanner::new(&input).string_array();
                let _ = ParsedTholder::decode(&mut Scanner::new(&input));
                let _ = ParsedCount::decode(&mut Scanner::new(&input));
                let _ = ParsedSeal::decode(&mut Scanner::new(&input));
                let _ = Scanner::new(&input).delimited_list(ParsedSeal::decode);
                let _ = ParsedEvent::parse(&input, crate::JsonLimits::new(4096, 64));
            }

            /// Load-bearing invariant: an accepted string's span addresses
            /// exactly its value bytes in the raw input (SAID verification
            /// overwrites raw[span] later).
            #[test]
            fn accepted_string_span_addresses_value(input in proptest::collection::vec(any::<u8>(), 0..64)) {
                if let Ok(s) = Scanner::new(&input).string() {
                    prop_assert_eq!(&input[s.span.clone()], s.value.as_bytes());
                }
            }
        }
    }
}
#[cfg(test)]
mod write_tests {
    use super::*;
    use crate::event_strategies::{EventSpec, Fixture, IcpSpec, IdSpec, IxnSpec, RotSpec};
    use crate::serialize::SerializedEvent;
    use crate::traits::{Deserialize, Serialize};
    use cesr::core::matter::code::CesrCode;
    use cesr::core::matter::matter::Matter;
    use cesr::core::primitives::{Number, Ordinal};
    use core::ops::Deref;
    use keri_events::ConfigTrait;
    use keri_events::InceptionFields;
    use keri_events::KeriEvent;
    use keri_events::Seal;
    use keri_events::SigningThreshold;
    use keri_events::threshold_form::ThresholdForm;
    use keri_events::toad::Toad;
    use keri_events::{DelegatedInceptionEvent, DelegatedRotationEvent, Identifier};
    use proptest::prelude::*;
    use serde_json::{Value, json};

    // ------------------------------------------------------------------
    // Structural oracle: an INDEPENDENT rendering of each event as a
    // serde_json::Value tree, built from domain fields in test code. The
    // writer's output must parse (via serde_json — no shared code with the
    // writer) to exactly this tree. The tree construction does reuse the
    // shared value encoders — qb64 (`Matter::to_qb64`/`identifier_qb64`),
    // `Number`'s hex rendering via `Ordinal::numh`, and
    // `ConfigTrait::code()` — all core/keri-tested elsewhere, none part of
    // this writer. `fraction` deliberately re-states the
    // weight-rendering rule rather than calling `weight_to_string`; that
    // duplication IS the oracle. Byte-level canonical form (field order,
    // framing) is asserted by the fixpoint tests
    // (`back_kind_and_opaque_seals_render_verbatim_and_fixpoint` here, the
    // `*_strict_equals_reference` suite in deserialize.rs) and keripy
    // corpora, which Value equality cannot see.
    // ------------------------------------------------------------------

    fn fraction(num: u64, den: u64) -> String {
        if den != 0 && (num == 0 || num == den) {
            format!("{}", num / den)
        } else {
            format!("{num}/{den}")
        }
    }

    fn hex_tholder(t: &SigningThreshold) -> Value {
        match t {
            SigningThreshold::Simple(n) => Value::String(format!("{n:x}")),
            SigningThreshold::Weighted(w) => {
                let clauses: Vec<Value> = w
                    .clauses()
                    .map(|clause| {
                        Value::Array(
                            clause
                                .iter()
                                .map(|weight| {
                                    Value::String(fraction(
                                        weight.numerator(),
                                        weight.denominator().get(),
                                    ))
                                })
                                .collect(),
                        )
                    })
                    .collect();
                match <[Value; 1]>::try_from(clauses) {
                    Ok([single]) => single,
                    Err(multiple) => Value::Array(multiple),
                }
            }
        }
    }

    fn qb64_values<'items, 'inner, T, C>(items: &'items [T]) -> Value
    where
        C: CesrCode,
        T: Deref<Target = Matter<'inner, C>>,
    {
        Value::Array(items.iter().map(|m| Value::String(m.to_qb64())).collect())
    }

    fn identifier_qb64(id: &Identifier<'_>) -> String {
        match id {
            Identifier::Basic(p) => p.to_qb64(),
            Identifier::SelfAddressing(s) => s.to_qb64(),
        }
    }

    fn seal_value(seal: &Seal) -> Value {
        match seal {
            Seal::Digest { d } => json!({"d": d.to_qb64()}),
            Seal::Root { rd } => json!({"rd": rd.to_qb64()}),
            Seal::Source { s, d } => json!({"s": s.numh().to_string(), "d": d.to_qb64()}),
            Seal::Event { i, s, d } => {
                json!({"i": identifier_qb64(i), "s": s.numh().to_string(), "d": d.to_qb64()})
            }
            Seal::Last { i } => json!({"i": identifier_qb64(i)}),
            Seal::Back { bi, d } => json!({"bi": bi.to_qb64(), "d": d.to_qb64()}),
            Seal::Kind { t, d } => json!({"t": t.to_qb64(), "d": d.to_qb64()}),
            Seal::Opaque(raw) => serde_json::from_str(raw.as_str())
                .expect("OpaqueSeal payloads are valid JSON by construction"),
        }
    }

    fn seal_values(seals: &[Seal]) -> Value {
        Value::Array(seals.iter().map(seal_value).collect())
    }

    // `v`, `d`, and (for double-SAID events) `i` are backpatched by the
    // orchestration, so they are taken from the output rather than the
    // event; the circularity is closed by the dedicated size assertion in
    // each proptest and SAID verification in the fixpoint tests
    // (`back_kind_and_opaque_seals_render_verbatim_and_fixpoint`, plus the
    // `*_strict_equals_reference` suite in deserialize.rs).
    fn expected_icp_tree(e: &InceptionEvent, out: &SerializedEvent, message_type: &str) -> Value {
        let prefix = match e.prefix() {
            Identifier::SelfAddressing(_) => out.said().to_qb64(),
            Identifier::Basic(p) => p.to_qb64(),
        };
        json!({
            "v": format!("KERI10JSON{:06x}_", out.size()),
            "t": message_type,
            "d": out.said().to_qb64(),
            "i": prefix,
            "s": e.sn().numh().to_string(),
            "kt": hex_tholder(e.threshold()),
            "k": qb64_values(e.keys()),
            "nt": hex_tholder(e.next_threshold()),
            "n": qb64_values(e.next_keys()),
            "bt": format!("{:x}", e.witness_threshold().value()),
            "b": qb64_values(e.witnesses()),
            "c": Value::Array(
                e.config().iter().map(|c| Value::String(c.code().to_owned())).collect()
            ),
            "a": seal_values(e.anchors()),
        })
    }

    fn expected_rot_tree(e: &RotationEvent, out: &SerializedEvent, message_type: &str) -> Value {
        json!({
            "v": format!("KERI10JSON{:06x}_", out.size()),
            "t": message_type,
            "d": out.said().to_qb64(),
            "i": identifier_qb64(e.prefix()),
            "s": e.sn().numh().to_string(),
            "p": e.prior_event_said().to_qb64(),
            "kt": hex_tholder(e.threshold()),
            "k": qb64_values(e.keys()),
            "nt": hex_tholder(e.next_threshold()),
            "n": qb64_values(e.next_keys()),
            "bt": format!("{:x}", e.witness_threshold().value()),
            "br": qb64_values(e.witness_removals()),
            "ba": qb64_values(e.witness_additions()),
            "a": seal_values(e.anchors()),
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn icp_output_matches_independent_tree(spec in IcpSpec::strategy()) {
            let event = spec.build();
            let out = event.serialize().unwrap();
            prop_assert_eq!(out.size(), out.as_bytes().len());
            let got: Value = serde_json::from_slice(out.as_bytes()).unwrap();
            prop_assert_eq!(got, expected_icp_tree(&event, &out, "icp"));
        }

        #[test]
        fn rot_output_matches_independent_tree(spec in RotSpec::strategy()) {
            let event = spec.build();
            let out = event.serialize().unwrap();
            prop_assert_eq!(out.size(), out.as_bytes().len());
            let got: Value = serde_json::from_slice(out.as_bytes()).unwrap();
            prop_assert_eq!(got, expected_rot_tree(&event, &out, "rot"));
        }

        #[test]
        fn ixn_output_matches_independent_tree(spec in IxnSpec::strategy()) {
            let event = spec.build();
            let out = event.serialize().unwrap();
            prop_assert_eq!(out.size(), out.as_bytes().len());
            let got: Value = serde_json::from_slice(out.as_bytes()).unwrap();
            let expected = json!({
                "v": format!("KERI10JSON{:06x}_", out.size()),
                "t": "ixn",
                "d": out.said().to_qb64(),
                "i": identifier_qb64(event.prefix()),
                "s": event.sn().numh().to_string(),
                "p": event.prior_event_said().to_qb64(),
                "a": seal_values(event.anchors()),
            });
            prop_assert_eq!(got, expected);
        }

        #[test]
        fn dip_output_matches_independent_tree(
            spec in IcpSpec::strategy(),
            delegator in any::<IdSpec>(),
        ) {
            let dip = DelegatedInceptionEvent::new_unchecked(spec.build(), delegator.build());
            let out = dip.serialize().unwrap();
            prop_assert_eq!(out.size(), out.as_bytes().len());
            let got: Value = serde_json::from_slice(out.as_bytes()).unwrap();
            let mut expected = expected_icp_tree(dip.inception(), &out, "dip");
            expected.as_object_mut().unwrap().insert(
                "di".to_owned(),
                Value::String(identifier_qb64(dip.delegator())),
            );
            prop_assert_eq!(got, expected);
        }

        #[test]
        fn drt_output_matches_independent_tree(spec in RotSpec::strategy()) {
            let drt = DelegatedRotationEvent::new_unchecked(spec.build());
            let out = drt.serialize().unwrap();
            prop_assert_eq!(out.size(), out.as_bytes().len());
            let got: Value = serde_json::from_slice(out.as_bytes()).unwrap();
            prop_assert_eq!(got, expected_rot_tree(drt.rotation(), &out, "drt"));
        }

        #[test]
        fn escaper_matches_serde_json_arbitrary_unicode(s in any::<String>()) {
            // any::<String>() reaches control characters and unpaired-surrogate
            // -adjacent code points that the ".*" regex strategy under-samples.
            let mut buf = Vec::new();
            JsonWriter::write_str(&mut buf, &s);
            let expected =
                serde_json::to_string(&serde_json::Value::String(s.clone())).unwrap();
            prop_assert_eq!(core::str::from_utf8(&buf).unwrap(), expected.as_str());
        }

        #[test]
        fn escaper_matches_serde_json(s in ".*") {
            let mut buf = Vec::new();
            JsonWriter::write_str(&mut buf, &s);
            let expected =
                serde_json::to_string(&serde_json::Value::String(s.clone())).unwrap();
            prop_assert_eq!(core::str::from_utf8(&buf).unwrap(), expected.as_str());
        }
    }

    #[test]
    fn escaper_covers_every_escape_class() {
        // One deterministic probe per escape class: quote, backslash, the
        // five short escapes, \u00xx fallbacks (NUL, 0x1F), the unescaped
        // DEL boundary (0x7F), and multi-byte UTF-8 passthrough.
        let s = "q\" b\\ \u{8}\t\n\u{c}\r \u{0}\u{1f}\u{7f} héllo → 日本";
        let mut buf = Vec::new();
        JsonWriter::write_str(&mut buf, s);
        let expected = serde_json::to_string(&serde_json::Value::String(s.to_owned())).unwrap();
        assert_eq!(core::str::from_utf8(&buf).unwrap(), expected);
    }

    #[test]
    fn render_into_prefilled_buffer_reports_absolute_slots() {
        let spec: IxnSpec = ((true, [0; 32]), 1, [1; 32], [2; 32], vec![]);
        let event = spec.build();
        let placeholder = "#".repeat(44);
        let mut buf = b"JUNK".to_vec();
        let layout = EventRef::Interaction(&event)
            .render(&placeholder, None, &mut buf)
            .unwrap();
        assert_eq!(&buf[..4], b"JUNK", "render must append, not overwrite");
        assert_eq!(&buf[layout.version.span], b"KERI10JSON000000_");
        assert_eq!(&buf[layout.said], placeholder.as_bytes());
        assert!(layout.prefix.is_none(), "ixn is single-SAID");
    }

    // The read path is now the strict canonical parser (#142); the assertion
    // is unchanged — the writer's output must still SAID-verify through it.
    #[test]
    fn output_verifies_through_unchanged_read_path() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::Basic(Fixture::prefixer([0; 32])),
            sn: Number::new(0),
            said: Fixture::saider([1; 32]),
            keys: vec![Fixture::verfer([0; 32])],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![Fixture::diger([3; 32])],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![Fixture::witness([4; 32])],
            witness_threshold: Toad::exact(1, 1).unwrap(),
            config: vec![ConfigTrait::EstOnly],
            anchors: vec![Seal::Digest {
                d: Fixture::saider([5; 32]),
            }],
            threshold_form: ThresholdForm::HexString,
        });
        let out = event.serialize().unwrap();
        let parsed =
            InceptionEvent::deserialize(out.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(
            parsed.said().to_qb64(),
            out.said().to_qb64(),
            "rendered event must SAID-verify through the strict canonical read path"
        );
    }

    #[test]
    fn back_kind_and_opaque_seals_render_verbatim_and_fixpoint() {
        use crate::traits::Serialize;
        use cesr::core::matter::builder::MatterBuilder;
        use cesr::core::matter::code::VerserCode;
        use keri_events::OpaqueSeal;

        // The reviewer counterexample: a Value round-trip rewrites `1e2` as
        // `100.0` and the `é` escape as a raw `é` — the writer must emit the
        // stored payload untouched, and the strict reader must hand it
        // back byte-identical.
        let payload = "{\"x\":1e2,\"u\":\"\\u00e9\"}";
        let verser = MatterBuilder::new()
            .from_qualified_base64(b"YKERIBAA")
            .unwrap()
            .narrow::<VerserCode>()
            .unwrap()
            .into_static();
        let event = InteractionEvent::new(
            Identifier::Basic(Fixture::prefixer([0; 32])),
            Number::new(1),
            Fixture::saider([1; 32]),
            Fixture::saider([2; 32]),
            vec![
                Seal::Back {
                    bi: Fixture::prefixer([3; 32]),
                    d: Fixture::saider([4; 32]),
                },
                Seal::Kind {
                    t: verser,
                    d: Fixture::saider([5; 32]),
                },
                Seal::Opaque(OpaqueSeal::verbatim(payload.to_owned())),
            ],
        );
        let out = event.serialize().unwrap();
        let text = core::str::from_utf8(out.as_bytes()).unwrap();
        assert!(
            text.contains(payload),
            "opaque payload must be emitted verbatim: {text}"
        );
        let parsed =
            KeriEvent::deserialize(out.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        let again = parsed.serialize().unwrap();
        assert_eq!(out.as_bytes(), again.as_bytes());
    }
}
