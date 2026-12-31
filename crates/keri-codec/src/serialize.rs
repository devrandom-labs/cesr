//! KERI event serialization to canonical JSON with SAID computation.
//!
//! Each event serializer builds ordered JSON matching keripy's wire format,
//! computes the SAID (self-addressing identifier), and returns a
//! [`SerializedEvent`] containing the final bytes.

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{borrow::ToOwned, boxed::Box, format, string::String, string::ToString, vec, vec::Vec};
use cesr::core::matter::code::DigestCode;
use cesr::core::matter::matter::Matter;
use core::ops::Range;
use keri_events::primitive::Said;
use keri_events::{
    Acdc, DelegatedInceptionEvent, DelegatedRotationEvent, Identifier, InceptionEvent,
    InteractionEvent, KeriEvent, MessageType, Receipt, RotationEvent, Seal, TelEvent,
};

use crate::codec::acdc::{AcdcBodyRef, ParsedAcdc};
use crate::codec::exn::ExnBodyRef;
use crate::codec::field::Field;
use crate::codec::tel::{TelBodyRef, TelSadConfig};
use crate::deserialize::opaque_scan::OpaqueScan;
use crate::error::{
    BuilderError, CodecError, DeserializeError, FrameError, InternalError, SaidError,
    VersionGrammarError,
};
use crate::exn::Exn;
use crate::message::TelSource;
use crate::said::SadCodes;
use crate::traits::Serialize;
use bytes::BytesMut;
use cesr::Pather;
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::code::CesrCode;
use cesr::core::primitives::{Saider, Seqner};
use cesr::core::version::{
    CesrVersion, SerializationKind, VERSION_SIZE_MAX, VersionError, VersionField,
};
use cesr_stream::encode::EncodeCount;
use cesr_stream::error::{ParseError, SpanKind};
use cesr_stream::group::{
    AttachmentGroup, ControllerIdxSigs, NonTransReceiptCouples, PathedMaterialCouples,
    SealSourceCouples, TransIdxSigGroups, WitnessIdxSigs,
};
use cesr_stream::version::{CesrEncode, V1, V2};

// ---------------------------------------------------------------------------
// The Serialize impls (the public write surface) over the single
// canonical writer
// ---------------------------------------------------------------------------

/// Serializes any [`KeriEvent`] variant by dispatching to the variant's
/// event-specific impl.
impl Serialize for KeriEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        match self {
            Self::Inception(e) => e.serialize(),
            Self::Rotation(e) => e.serialize(),
            Self::Interaction(e) => e.serialize(),
            Self::DelegatedInception(e) => e.serialize(),
            Self::DelegatedRotation(e) => e.serialize(),
        }
    }
}

/// Serializes an [`InceptionEvent`] (`icp`).
///
/// The `i` field follows the event's [`Identifier`] derivation: for a
/// self-addressing prefix `i` is dummied with the PREFIX's own digest code
/// and backpatched with the SAID computed under that code (so `i == d` only
/// when the prefix's code coincides with `d`'s); for a basic-derivation
/// prefix `i` is the public key serialized verbatim and only `d` carries
/// the SAID, computed with `i` left intact (single-SAID), matching keripy's
/// `makify`.
///
/// The resulting JSON has field order:
/// `v, t, d, i, s, kt, k, nt, n, bt, b, c, a`.
impl Serialize for InceptionEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        EventRef::Inception(self).serialize()
    }
}

/// Serializes a [`RotationEvent`] (`rot`).
///
/// Only the `d` field is self-addressing; `i` is the existing AID prefix.
///
/// The resulting JSON has field order:
/// `v, t, d, i, s, p, kt, k, nt, n, bt, br, ba, a`.
impl Serialize for RotationEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        EventRef::Rotation(self).serialize()
    }
}

/// Serializes an [`InteractionEvent`] (`ixn`).
///
/// The resulting JSON has field order: `v, t, d, i, s, p, a`.
impl Serialize for InteractionEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        EventRef::Interaction(self).serialize()
    }
}

/// Serializes a [`DelegatedInceptionEvent`] (`dip`).
///
/// The `i` field follows the event's [`Identifier`] derivation exactly as
/// for regular inceptions: a self-addressing prefix is dummied and
/// backpatched under its OWN digest code (`i == d` only when the codes
/// coincide), while a basic prefix is serialized verbatim with a
/// single-SAID `d`. The `di` field carries the delegator's prefix.
///
/// The resulting JSON has field order:
/// `v, t, d, i, s, kt, k, nt, n, bt, b, c, a, di`.
impl Serialize for DelegatedInceptionEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        EventRef::DelegatedInception(self).serialize()
    }
}

/// Serializes a [`DelegatedRotationEvent`] (`drt`).
///
/// Only the `d` field is self-addressing; `i` is the existing AID prefix.
/// The delegator is established at inception and looked up from the KEL, so
/// there is no `di` field — the only difference from `rot` is the message
/// type (`drt`).
///
/// The resulting JSON has field order:
/// `v, t, d, i, s, p, kt, k, nt, n, bt, br, ba, a`.
impl Serialize for DelegatedRotationEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        EventRef::DelegatedRotation(self).serialize()
    }
}

/// Serializes a [`Receipt`] (`rct`).
///
/// The resulting JSON has field order: `v, t, d, i, s` — keripy's
/// `receipt()` (`eventing.py:957` at the pin). The `d` value is the
/// *receipted* event's SAID, carried as data: no digest is computed and
/// nothing is spliced beyond the version string's size field, which is why
/// the output is a [`SerializedReceipt`], not a [`SerializedEvent`].
impl Serialize for Receipt<'_> {
    type Output = SerializedReceipt;

    fn serialize(&self) -> Result<SerializedReceipt, CodecError> {
        SerializedReceipt::build(self)
    }
}

/// Serializes a TEL registry event (`vcp`/`vrt`/`iss`/`rev`/`bis`/`brv`)
/// through the single canonical writer with no TEL-specific digest logic:
/// render the body once with a placeholder in every digestive slot, then
/// hand the buffer to the shared [`SadCodes::saidify`] core, which patches
/// the version size, computes every digest, and splices. The digestive
/// configuration comes from `TelSadConfig::tel_sad_config` — for `vcp`
/// both `d` and `i` digest under one render (the registry identity IS the
/// SAID, keripy's `makify` shape).
///
/// The derivation code is the event's own `d` code
/// (`TelBodyRef::said_code`): builders pin keripy's default (Blake3-256),
/// parsed events re-serialize under their original algorithm.
impl Serialize for TelEvent<'_> {
    type Output = SerializedEvent;

    fn serialize(&self) -> Result<SerializedEvent, CodecError> {
        let body = TelBodyRef::from(self);
        let message_type = body.message_type();
        let code = body.said_code();
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;

        let mut buf = Vec::new();
        body.render(&placeholder, &mut buf)?;
        let config = message_type.tel_sad_config(code)?;
        let parsed = config.saidify(&mut buf)?;

        // The computed digests are spliced into `buf`; recover them as owned
        // SAIDs. Both labels are configured, so `saidify` has verified they
        // are present — the `MissingField` arm is unreachable defensively.
        let said = Field::new(
            "d",
            parsed
                .said("d")
                .ok_or(DeserializeError::MissingField("d"))?,
        )
        .decode::<Matter<DigestCode>>()
        .map(|m| Said::from_matter(m.into_static()))?;
        // `vcp`'s `i` is the registry identity — the second digestive slot,
        // computed and spliced by the same saidify pass.
        let prefix = match message_type {
            MessageType::Vcp => Some(
                Field::new(
                    "i",
                    parsed
                        .said("i")
                        .ok_or(DeserializeError::MissingField("i"))?,
                )
                .decode::<Matter<DigestCode>>()
                .map(|m| Said::from_matter(m.into_static()))?,
            ),
            _ => None,
        };

        Ok(SerializedEvent {
            said,
            prefix,
            message_type,
            size: buf.len(),
            raw: buf,
        })
    }
}

// ---------------------------------------------------------------------------
// ACDC credentials
// ---------------------------------------------------------------------------

/// Serializes an [`Acdc`] credential through the single canonical writer.
///
/// The digest algorithm is the credential's own SAID code — builders pin
/// keripy's default [`DigestCode::Blake3_256`], parsed credentials
/// re-serialize under their wire code. Nested blocks render verbatim: they
/// arrive already canonical (SAIDified by whoever built them), and
/// re-rendering them would not be byte-guaranteed.
impl Serialize for Acdc<'_> {
    type Output = SerializedAcdc;

    fn serialize(&self) -> Result<SerializedAcdc, CodecError> {
        let view = AcdcBodyRef(self);
        let code = view.said_code();
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;

        let mut buf = Vec::new();
        view.render(&placeholder, &mut buf)?;
        let config = ParsedAcdc::sad_config(code)?;
        let parsed = config.saidify(&mut buf)?;

        // The computed digest is spliced into `buf`; recover it as an owned
        // SAID. `d` is configured, so `saidify` verified its presence — the
        // `MissingField` arm is unreachable defensively.
        let said = Field::new(
            "d",
            parsed
                .said("d")
                .ok_or(DeserializeError::MissingField("d"))?,
        )
        .decode::<Matter<DigestCode>>()
        .map(|m| Said::from_matter(m.into_static()))?;

        Ok(SerializedAcdc {
            said,
            size: buf.len(),
            raw: buf,
        })
    }
}

/// A fully serialized ACDC credential with computed SAID.
///
/// Produced by the [`Serialize`] impl for [`Acdc`] or [`crate::AcdcBuilder`];
/// there is no public constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedAcdc {
    pub(crate) raw: Vec<u8>,
    pub(crate) said: Said<'static>,
    pub(crate) size: usize,
}

impl SerializedAcdc {
    /// The canonical JSON bytes (SAID has been spliced in).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Consume into the canonical JSON bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.raw
    }

    /// The computed SAID for this credential.
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// The full serialized length in bytes — the version string's size slot.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }
}

/// The digest algorithm is the envelope's own SAID code — builders pin
/// keripy's default [`DigestCode::Blake3_256`], parsed envelopes
/// re-serialize under their wire code. The embeds map renders verbatim: it
/// arrives already SAIDified (the read path verified that digest), and
/// re-rendering it would not be byte-guaranteed.
///
/// Unlike the ACDC writer, the exn writer follows the KEL/TEL size law:
/// keripy routes `exn` through the standard `Serder` (`versify`), so the
/// version string's six-hex size field is patched to the measured length
/// before the outer SAID is computed.
impl Serialize for Exn<'_> {
    type Output = SerializedExn;

    fn serialize(&self) -> Result<SerializedExn, CodecError> {
        let view = ExnBodyRef(self);
        let code = view.said_code();
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;

        let mut buf = Vec::new();
        let layout = view.render(&placeholder, &mut buf)?;

        let size = buf.len();
        layout.version.backpatch(&mut buf, size)?;

        let computed = Saider::digest(code, &buf).map_err(SaidError::from)?;
        let said = Said::from_matter(computed);
        SadCodes::patch_slot(&mut buf, &layout.said, said.to_qb64().as_bytes())?;

        Ok(SerializedExn {
            said,
            size,
            raw: buf,
        })
    }
}

/// A fully serialized exn envelope with computed SAID.
///
/// Produced by the [`Serialize`] impl for [`Exn`]; there is no public
/// constructor.
pub struct SerializedExn {
    pub(crate) raw: Vec<u8>,
    pub(crate) said: Said<'static>,
    pub(crate) size: usize,
}

impl SerializedExn {
    /// The canonical JSON bytes (SAID has been spliced in).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The computed SAID for this envelope.
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// The full serialized length in bytes — the version string's size slot.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Frames this envelope with its attachments as a KERI/CESR V1
    /// message — the byte-exact write mirror of
    /// [`ExnMessage::parse`](crate::ExnMessage::parse).
    ///
    /// Layout, exactly as keripy's `messagize` emits it for an exchange
    /// message (at the pin, `src/keri/core/eventing.py`): body, then one
    /// `-V` attachment group counter whose count is the attachment
    /// region's size in quadlets (4-char units, `eventing.py:1692-1694`),
    /// then the `-A` controller indexed signature group
    /// (`eventing.py:1622-1624`). Exchange messages carry only controller
    /// signatures — the exchange paths pass no witness attachments to
    /// `messagize` — and the `-V` counter auto-promotes to its big `--V`
    /// form above 4095 quadlets like keripy's `Counter`
    /// (`counting.py:872-875`).
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingAuthenticator`] if the group is empty
    /// (messagize refuses the same shape, `eventing.py:1582-1583`), or
    /// [`FrameError::Encode`] if a group count or the quadlet count
    /// exceeds its counter code's capacity.
    pub fn frame_v1(&self, sigs: &ControllerIdxSigs) -> Result<Vec<u8>, FrameError> {
        self.frame_v1_with_pathed(sigs, &[])
    }

    /// Frames this envelope as a CESR V1 message (`-V` enclosure) with outer
    /// controller indexed signatures (`-A`) followed by optional pathed
    /// material couples (`-L`), one couple per `(path, material_qb64)` pair.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingAuthenticator`] if `sigs` is empty, or
    /// [`FrameError::Encode`] if any pathed material is empty/misaligned or a
    /// counter exceeds capacity.
    pub fn frame_v1_with_pathed(
        &self,
        sigs: &ControllerIdxSigs,
        pathed: &[(&Pather<'_>, &[u8])],
    ) -> Result<Vec<u8>, FrameError> {
        if sigs.count() == 0 {
            return Err(FrameError::MissingAuthenticator);
        }
        let mut attachment = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(sigs, &mut attachment)?;
        for &(path, material) in pathed {
            if material.is_empty() {
                return Err(FrameError::Encode(ParseError::Truncated { missing: 4 }));
            }
            let group =
                PathedMaterialCouples::from_pathed_material(path, material, CesrVersion::V1)?;
            CesrEncode::<V1>::encode_cesr(&group, &mut attachment)?;
        }
        if !attachment.len().is_multiple_of(4) {
            return Err(FrameError::Encode(ParseError::Misaligned {
                len: attachment.len(),
                unit: 4,
            }));
        }
        let quadlets = u32::try_from(attachment.len() / 4)
            .map_err(|_err| FrameError::Encode(ParseError::Overflow(SpanKind::QuadletCount)))?;
        let counter = CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?;
        let mut msg = self.raw.clone();
        msg.extend_from_slice(&counter);
        msg.extend_from_slice(&attachment);
        Ok(msg)
    }

    /// Frames this envelope as a CESR genus 2.00 message (`-C` / `--C`
    /// enclosure) with outer controller indexed signatures (`-K`) followed by
    /// optional pathed material couples (`-P`), one couple per `(path,
    /// material_qb64)` pair.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingAuthenticator`] if `sigs` is empty, or
    /// [`FrameError::Encode`] if any pathed material is empty/misaligned or a
    /// counter exceeds capacity.
    pub fn frame_v2(
        &self,
        sigs: &ControllerIdxSigs,
        pathed: &[(&Pather<'_>, &[u8])],
    ) -> Result<Vec<u8>, FrameError> {
        if sigs.count() == 0 {
            return Err(FrameError::MissingAuthenticator);
        }
        let mut attachment = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(sigs, &mut attachment)?;
        for &(path, material) in pathed {
            if material.is_empty() {
                return Err(FrameError::Encode(ParseError::Truncated { missing: 4 }));
            }
            let group =
                PathedMaterialCouples::from_pathed_material(path, material, CesrVersion::V2)?;
            CesrEncode::<V2>::encode_cesr(&group, &mut attachment)?;
        }
        let wrapped = AttachmentGroup::from_raw_bytes(attachment.freeze(), CesrVersion::V2)?;
        let mut out = BytesMut::from(self.raw.as_slice());
        CesrEncode::<V2>::encode_cesr(&wrapped, &mut out)?;
        Ok(out.to_vec())
    }
}

/// Borrowed view over any KERI event, used to hand an event to the writer
/// without cloning it into a [`KeriEvent`].
///
/// The single lifetime `'e` couples the borrow to the event's own data
/// lifetime (`&'e InceptionEvent<'e>`): the reference and the data it points
/// into must live equally long. This is adequate for the `'static` events
/// that every builder and [`EventMessage::parse`](crate::EventMessage::parse)
/// produce; a two-lifetime form (`&'e InceptionEvent<'a>`) would decouple them
/// but buys flexibility no current caller needs.
#[derive(Clone, Copy)]
pub enum EventRef<'e> {
    /// Inception (`icp`).
    Inception(&'e InceptionEvent<'e>),
    /// Rotation (`rot`).
    Rotation(&'e RotationEvent<'e>),
    /// Interaction (`ixn`).
    Interaction(&'e InteractionEvent<'e>),
    /// Delegated inception (`dip`).
    DelegatedInception(&'e DelegatedInceptionEvent<'e>),
    /// Delegated rotation (`drt`).
    DelegatedRotation(&'e DelegatedRotationEvent<'e>),
}

impl EventRef<'_> {
    /// The message type (the `t` field's wire tag) of the referenced event.
    #[must_use]
    pub const fn message_type(self) -> MessageType {
        match self {
            Self::Inception(_) => InceptionEvent::MESSAGE_TYPE,
            Self::Rotation(_) => RotationEvent::MESSAGE_TYPE,
            Self::Interaction(_) => InteractionEvent::MESSAGE_TYPE,
            Self::DelegatedInception(_) => DelegatedInceptionEvent::MESSAGE_TYPE,
            Self::DelegatedRotation(_) => DelegatedRotationEvent::MESSAGE_TYPE,
        }
    }

    /// The digest code of the event's `d` field, which steers the SAID
    /// computation. The `i` backpatch of a self-addressing `icp`/`dip` is
    /// steered separately by [`EventRef::prefix_said_code`].
    ///
    /// Builders select it via their `said_code` setter; parsed events carry
    /// the code inferred from the `d` value, so re-serialization preserves
    /// the original digest algorithm instead of forcing Blake3-256.
    #[must_use]
    pub const fn said_code(self) -> DigestCode {
        match self {
            Self::Inception(e) => *e.said().as_matter().code(),
            Self::Rotation(e) => *e.said().as_matter().code(),
            Self::Interaction(e) => *e.said().as_matter().code(),
            Self::DelegatedInception(e) => *e.inception().said().as_matter().code(),
            Self::DelegatedRotation(e) => *e.rotation().said().as_matter().code(),
        }
    }

    /// The digest code of the event's `i` field when that field is
    /// self-addressing (`icp`/`dip` with a [`Identifier::SelfAddressing`]
    /// prefix), taken from the prefix's own qb64 code; `None` for
    /// basic-derivation inceptions (whose `i` is a verbatim public key) and
    /// for all other message types.
    ///
    /// The `i` SAID is computed under this code — independently of `d`'s
    /// [`EventRef::said_code`] — so a mixed-code event (`i` under a different
    /// code than `d`) re-serializes byte-identically, matching keripy's
    /// `makify`.
    #[must_use]
    pub const fn prefix_said_code(self) -> Option<DigestCode> {
        let prefix = match self {
            Self::Inception(e) => e.prefix(),
            Self::DelegatedInception(e) => e.inception().prefix(),
            Self::Rotation(_) | Self::Interaction(_) | Self::DelegatedRotation(_) => {
                return None;
            }
        };
        match prefix {
            Identifier::SelfAddressing(s) => Some(*s.as_matter().code()),
            Identifier::Basic(_) => None,
        }
    }

    /// Whether the event's identifier prefix is self-addressing — the `i`
    /// field of an `icp`/`dip` carrying a SAID (of any digest code), which
    /// the writer dummies and backpatches alongside `d`.
    ///
    /// Derived from the event's [`Identifier`] variant via
    /// [`EventRef::prefix_said_code`] so the two can never disagree: a
    /// basic-derivation inception (`i` is a public key) is single-SAID —
    /// only `d` is dummied and backpatched, and `i` is serialized verbatim,
    /// matching keripy's `makify` (only digestive said-field codes are
    /// dummied).
    #[must_use]
    pub const fn is_double_said(self) -> bool {
        self.prefix_said_code().is_some()
    }
}

impl<'e> From<&'e KeriEvent<'e>> for EventRef<'e> {
    fn from(event: &'e KeriEvent<'e>) -> Self {
        match event {
            KeriEvent::Inception(e) => Self::Inception(e),
            KeriEvent::Rotation(e) => Self::Rotation(e),
            KeriEvent::Interaction(e) => Self::Interaction(e),
            KeriEvent::DelegatedInception(e) => Self::DelegatedInception(e),
            KeriEvent::DelegatedRotation(e) => Self::DelegatedRotation(e),
        }
    }
}

/// Byte ranges of the backpatchable slots inside a rendered event body.
///
/// Ranges are absolute indices into the buffer as it stands when the
/// writer's `render` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventLayout {
    /// The version string, backpatched with the measured size.
    pub version: VersionSlot,
    /// The `d` field's qb64 SAID value (placeholder until spliced).
    pub said: Range<usize>,
    /// The `i` field's qb64 value for double-SAID events (`icp`/`dip`).
    pub prefix: Option<Range<usize>>,
}

/// The rendered version string of a body and the frame it was rendered
/// in, so the measured size is backpatched through the version owner's own
/// grammar rather than by re-deriving the size field's offset and width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionSlot {
    /// Byte range of the whole version string.
    pub span: Range<usize>,
    /// The zero-size field the span currently holds.
    pub field: VersionField,
}

impl VersionSlot {
    /// Overwrite the version string with one declaring `size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError::FieldOverflow`] (wrapped) if `size` does not
    /// fit the frame's size field.
    pub(crate) fn backpatch(&self, buf: &mut [u8], size: usize) -> Result<(), CodecError> {
        let rendered = u32::try_from(size)
            .map_err(|_err| VersionError::FieldOverflow {
                field: "size",
                max: VERSION_SIZE_MAX,
            })
            .and_then(|declared| self.field.with_size(declared))
            .map_err(VersionGrammarError::from)?
            .to_str();
        SadCodes::patch_slot(buf, &self.span, rendered.as_bytes())
    }
}

/// The two slots every head writer reports: the version string and the
/// `d` placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeadSlots {
    /// The version string.
    pub version: VersionSlot,
    /// The `d` field's placeholder value.
    pub said: Range<usize>,
}

/// Body rendering for a [`SerializationKind`].
pub(crate) trait RenderBody {
    /// Render `event`'s body in this serialization kind into `buf`
    /// (appending), reporting the backpatchable slot layout.
    ///
    /// The trait is local to this crate because [`SerializationKind`] is a
    /// foreign type: the impl lives here — not in `version.rs` — so the
    /// version module stays free of event/render knowledge; the enum is the
    /// domain type, rendering is serialize-module behavior.
    ///
    /// The rendered body must carry a zero-size version string
    /// (`KERI10JSON000000_`) and a placeholder in every SAID slot; the
    /// orchestration in [`EventRef::serialize`] backpatches the measured size,
    /// computes the SAID over the size-corrected bytes, and splices it into
    /// the reported slots.
    ///
    /// `prefix_placeholder` is the `i`-slot placeholder, present iff the
    /// event's prefix is self-addressing; its width is the prefix's OWN
    /// digest code's width, which may differ from `said_placeholder`'s.
    ///
    /// # Errors
    ///
    /// Returns [`VersionGrammarError::UnsupportedSerializationKind`] for kinds with
    /// no body codec (everything but JSON today — mirroring the strict
    /// reader, which rejects non-JSON version strings), or any render error.
    fn render(
        self,
        event: EventRef<'_>,
        said_placeholder: &str,
        prefix_placeholder: Option<&str>,
        buf: &mut Vec<u8>,
    ) -> Result<EventLayout, CodecError>;
}

impl RenderBody for SerializationKind {
    fn render(
        self,
        event: EventRef<'_>,
        said_placeholder: &str,
        prefix_placeholder: Option<&str>,
        buf: &mut Vec<u8>,
    ) -> Result<EventLayout, CodecError> {
        match self {
            Self::Json => event.render(said_placeholder, prefix_placeholder, buf),
            Self::Cbor | Self::Mgpk | Self::Cesr => {
                Err(VersionGrammarError::UnsupportedSerializationKind(self).into())
            }
        }
    }
}

impl<'e> EventRef<'e> {
    /// The event's anchored seals (`a`).
    fn anchors(self) -> &'e [Seal<'e>] {
        match self {
            Self::Inception(e) => e.anchors(),
            Self::Rotation(e) => e.anchors(),
            Self::Interaction(e) => e.anchors(),
            Self::DelegatedInception(e) => e.inception().anchors(),
            Self::DelegatedRotation(e) => e.rotation().anchors(),
        }
    }

    /// Enforces the [`OpaqueSeal`](keri_events::OpaqueSeal) contract on the
    /// write path: every opaque anchor must be exactly one compact-JSON
    /// object, as the read path requires of the wire.
    fn check_opaque_anchors(self) -> Result<(), BuilderError> {
        self.anchors()
            .iter()
            .enumerate()
            .try_for_each(|(index, seal)| match seal {
                Seal::Opaque(raw) => OpaqueScan::check_payload(raw.as_str().as_bytes())
                    .map_err(|source| BuilderError::InvalidOpaqueAnchor { index, source }),
                _ => Ok(()),
            })
    }

    /// Serialize this event through the single canonical writer: render once
    /// with a placeholder SAID and zero-size version string, backpatch the
    /// measured size in place, compute the SAID over the size-corrected bytes,
    /// and splice it into the reported slot(s).
    ///
    /// The SAID digest algorithm is the event's own ([`EventRef::said_code`]) —
    /// not a hardcoded Blake3-256 — so parsed events re-serialize under their
    /// original code and builders can select any [`DigestCode`].
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] if rendering fails or the event exceeds the
    /// version string's size capacity.
    pub(crate) fn serialize(self) -> Result<SerializedEvent, CodecError> {
        self.check_opaque_anchors()?;
        let digest_code = self.said_code();
        let prefix_code = self.prefix_said_code();
        let placeholder = digest_code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
        let prefix_placeholder = prefix_code
            .map(|code| {
                code.placeholder()
                    .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })
            })
            .transpose()?;

        let mut buf = Vec::new();
        let layout = SerializationKind::Json.render(
            self,
            &placeholder,
            prefix_placeholder.as_deref(),
            &mut buf,
        )?;

        let size = buf.len();
        layout.version.backpatch(&mut buf, size)?;

        // Both digests are computed over the SAME size-patched,
        // placeholder-filled buffer BEFORE either slot is spliced — keripy's
        // `makify` hashes one dummied render per said field; splicing `d`
        // first would corrupt `i`'s digest. The render IS the dummied state:
        // every SAID slot carries its code's placeholder, so the shared SAID
        // core digests it directly. Digests land in stack locals — no
        // intermediate tree or render between buffer and splice (allocation
        // shape pinned by the serder_allocation test).
        if layout.prefix.is_some() != prefix_code.is_some() {
            return Err(InternalError::EventLayout(
                "prefix slot and prefix said code must be Some/None together",
            )
            .into());
        }
        let said_matter = Saider::digest(digest_code, &buf).map_err(SaidError::from)?;
        let prefix_matter = prefix_code
            .map(|code| Saider::digest(code, &buf).map_err(SaidError::from))
            .transpose()?;
        let said = Said::from_matter(said_matter);
        let said_qb64 = said.to_qb64();
        SadCodes::patch_slot(&mut buf, &layout.said, said_qb64.as_bytes())?;

        let prefix = match (layout.prefix.as_ref(), prefix_matter) {
            (Some(slot), Some(ps)) => {
                let prefix_said = Said::from_matter(ps);
                let prefix_qb64 = prefix_said.to_qb64();
                SadCodes::patch_slot(&mut buf, slot, prefix_qb64.as_bytes())?;
                Some(prefix_said)
            }
            (None, None) => None,
            _ => {
                return Err(InternalError::EventLayout(
                    "prefix slot and prefix said code must be Some/None together",
                )
                .into());
            }
        };

        Ok(SerializedEvent {
            raw: buf,
            said,
            prefix,
            message_type: self.message_type(),
            size,
        })
    }
}

/// A fully serialized KERI event with computed SAID.
///
/// Produced by `EventRef::serialize`; there is no public constructor.
pub struct SerializedEvent {
    pub(crate) raw: Vec<u8>,
    pub(crate) said: Said<'static>,
    pub(crate) prefix: Option<Said<'static>>,
    pub(crate) message_type: MessageType,
    pub(crate) size: usize,
}

impl SerializedEvent {
    /// The canonical JSON bytes (SAID has been spliced in).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The computed SAID for this event.
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// The self-addressing prefix, if this is an inception or delegated
    /// inception event whose identifier is self-addressing — the SAID
    /// computed under the prefix's OWN digest code (`i == d` only when that
    /// code coincides with `d`'s). `None` for basic-derivation inceptions,
    /// whose prefix is the public key carried in the event itself, and for
    /// all other message types.
    #[must_use]
    pub const fn prefix(&self) -> Option<&Said<'static>> {
        self.prefix.as_ref()
    }

    /// The identifier prefix as an [`Identifier`], if this event carries a
    /// self-addressing prefix (inception or delegated inception).
    ///
    /// This is the ergonomic bridge for building a self-addressing KEL chain:
    /// feed the returned value into a rotation or interaction builder's
    /// `prefix` setter to construct the next event without re-parsing the
    /// serialized JSON. Returns `None` for `rot`/`ixn` events, which do not
    /// store a self-addressing prefix (their identifier is carried forward from
    /// the inception), and for basic-derivation inceptions, whose identifier
    /// is the public key already held by the caller.
    #[must_use]
    pub fn identifier(&self) -> Option<Identifier<'static>> {
        self.prefix.clone().map(Identifier::SelfAddressing)
    }

    /// The event's message type (the `t` field's wire tag).
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        self.message_type
    }

    /// Total serialized size in bytes.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Frames this event with its attachments as a KERI/CESR V1 message —
    /// the byte-exact write mirror of
    /// [`EventMessage::parse`](crate::EventMessage::parse).
    ///
    /// Layout, exactly as keripy's `messagize` emits it (at the pin,
    /// `src/keri/core/eventing.py`): body, then one `-V` attachment group
    /// counter whose count is the attachment region's size in quadlets
    /// (4-char units, `eventing.py:1692-1694`), then the `-A` controller
    /// indexed signature group (`eventing.py:1622-1624`), then the optional
    /// `-B` witness indexed signature group (`eventing.py:1668-1673`).
    /// Empty groups are omitted, mirroring messagize's `if sigers:` /
    /// `if wigers:` guards (`eventing.py:1605`, `1668`), and the `-V`
    /// counter auto-promotes to its big `--V` form above 4095 quadlets like
    /// keripy's `Counter` (`counting.py:872-875`).
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingAuthenticator`] if both groups are
    /// empty (messagize refuses the same shape, `eventing.py:1582-1583`),
    /// or [`FrameError::Encode`] if a group count or the quadlet count
    /// exceeds its counter code's capacity.
    pub fn frame_v1(
        &self,
        sigs: &ControllerIdxSigs,
        wigs: Option<&WitnessIdxSigs>,
    ) -> Result<Vec<u8>, FrameError> {
        let mut attachment = BytesMut::new();
        if sigs.count() > 0 {
            CesrEncode::<V1>::encode_cesr(sigs, &mut attachment)?;
        }
        if let Some(receipts) = wigs.filter(|w| w.count() > 0) {
            CesrEncode::<V1>::encode_cesr(receipts, &mut attachment)?;
        }
        if attachment.is_empty() {
            return Err(FrameError::MissingAuthenticator);
        }
        // Group qb64 is quadlet-aligned by construction; keripy still
        // checks before counting (`eventing.py:1687-1689`), and so do we —
        // a misaligned region must fail typed, never frame corrupt bytes.
        if !attachment.len().is_multiple_of(4) {
            return Err(FrameError::Encode(ParseError::Misaligned {
                len: attachment.len(),
                unit: 4,
            }));
        }
        let quadlets = u32::try_from(attachment.len() / 4)
            .map_err(|_err| FrameError::Encode(ParseError::Overflow(SpanKind::QuadletCount)))?;
        let counter = CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?;
        let mut msg = self.raw.clone();
        msg.extend_from_slice(&counter);
        msg.extend_from_slice(&attachment);
        Ok(msg)
    }

    /// Frames a V1 TEL registry event (`vcp`, `vrt`, `iss`, `rev`, `bis`, `brv`)
    /// with optional issuer controller signatures (`-A`), anchoring KEL source
    /// couple (`-G` with 24-character `0A...` `Salt_128` sequence number), and
    /// backer indexed receipts (`-B`) inside one `-V` attachment group.
    ///
    /// At least one attachment group must be non-empty (`source`, non-empty
    /// `sigs`, or non-empty `backer_sigs`).
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::NotTelEvent`] if this serialized body is not a
    /// TEL event, [`FrameError::MissingAuthenticator`] when all three
    /// attachment inputs are absent/empty, or [`FrameError::Encode`] on counter
    /// overflow.
    pub fn frame_tel_v1(
        &self,
        sigs: Option<&ControllerIdxSigs>,
        source: Option<&TelSource<'_>>,
        backer_sigs: Option<&WitnessIdxSigs>,
    ) -> Result<Vec<u8>, FrameError> {
        if !self.message_type().is_tel() {
            return Err(FrameError::NotTelEvent {
                found: self.message_type(),
            });
        }
        let mut attachment = BytesMut::new();
        if let Some(controller_sigs) = sigs.filter(|s| s.count() > 0) {
            CesrEncode::<V1>::encode_cesr(controller_sigs, &mut attachment)?;
        }
        if let Some(src) = source {
            let couples = SealSourceCouples::from_v1_couples(&[(
                Seqner::new(src.sn().value()),
                src.said().as_matter().clone(),
            )])?;
            CesrEncode::<V1>::encode_cesr(&couples, &mut attachment)?;
        }
        if let Some(backers) = backer_sigs.filter(|b| b.count() > 0) {
            CesrEncode::<V1>::encode_cesr(backers, &mut attachment)?;
        }
        if attachment.is_empty() {
            return Err(FrameError::MissingAuthenticator);
        }
        if !attachment.len().is_multiple_of(4) {
            return Err(FrameError::Encode(ParseError::Misaligned {
                len: attachment.len(),
                unit: 4,
            }));
        }
        let quadlets = u32::try_from(attachment.len() / 4)
            .map_err(|_err| FrameError::Encode(ParseError::Overflow(SpanKind::QuadletCount)))?;
        let counter = CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?;
        let mut msg = self.raw.clone();
        msg.extend_from_slice(&counter);
        msg.extend_from_slice(&attachment);
        Ok(msg)
    }
}

/// A fully serialized receipt (`rct`) message body.
///
/// Produced by [`Receipt`]'s [`Serialize`] impl; there is no public
/// constructor. Unlike [`SerializedEvent`] it carries no computed SAID —
/// a receipt's `d` is the receipted event's SAID, already held by the
/// caller as data on the [`Receipt`] itself.
pub struct SerializedReceipt {
    pub(crate) raw: Vec<u8>,
    pub(crate) size: usize,
}

impl SerializedReceipt {
    /// The canonical JSON bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Total serialized size in bytes.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Frames this receipt with its endorsement groups as a KERI/CESR V1
    /// message — the byte-exact write mirror of
    /// [`ReceiptMessage::parse`](crate::ReceiptMessage::parse).
    ///
    /// Layout, exactly as keripy's `messagize` emits a V1 receipt
    /// (`eventing.py:1605-1690` at the pin): body, then one `-V` attachment
    /// group counter (quadlet count, auto `--V` above 4095), then the `-F`
    /// transferable indexed-sig groups, the `-B` witness indexed
    /// signatures, and the `-C` non-transferable receipt couples, in that
    /// order. Empty groups are omitted.
    ///
    /// Every couple prefix must be non-transferable: the prefix IS the
    /// verification key. keripy refuses the same shape at write time
    /// (`eventing.py:1684-1686`).
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingEndorsement`] if every group is absent
    /// or empty (keripy's parser refuses a bare receipt, `parsing.py:1434`),
    /// [`FrameError::TransferableCouple`] if a couple carries a
    /// transferable prefix, or [`FrameError::Encode`] if a group count or
    /// the quadlet count exceeds its counter code's capacity.
    pub fn frame_v1(
        &self,
        trans_receipts: Option<&TransIdxSigGroups>,
        wigs: Option<&WitnessIdxSigs>,
        couples: Option<&NonTransReceiptCouples>,
    ) -> Result<Vec<u8>, FrameError> {
        if let Some(couple_group) = couples {
            for element in couple_group {
                let (prefixer, _) = element?;
                if prefixer.code().is_transferable() {
                    return Err(FrameError::TransferableCouple {
                        prefix: prefixer.to_qb64(),
                    });
                }
            }
        }
        let mut attachment = BytesMut::new();
        if let Some(groups) = trans_receipts.filter(|g| g.count() > 0) {
            CesrEncode::<V1>::encode_cesr(groups, &mut attachment)?;
        }
        if let Some(sigs) = wigs.filter(|w| w.count() > 0) {
            CesrEncode::<V1>::encode_cesr(sigs, &mut attachment)?;
        }
        if let Some(couple_group) = couples.filter(|c| c.count() > 0) {
            CesrEncode::<V1>::encode_cesr(couple_group, &mut attachment)?;
        }
        if attachment.is_empty() {
            return Err(FrameError::MissingEndorsement);
        }
        if !attachment.len().is_multiple_of(4) {
            return Err(FrameError::Encode(ParseError::Misaligned {
                len: attachment.len(),
                unit: 4,
            }));
        }
        let quadlets = u32::try_from(attachment.len() / 4)
            .map_err(|_err| FrameError::Encode(ParseError::Overflow(SpanKind::QuadletCount)))?;
        let counter = CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?;
        let mut msg = self.raw.clone();
        msg.extend_from_slice(&counter);
        msg.extend_from_slice(&attachment);
        Ok(msg)
    }
}

#[cfg(test)]
#[allow(clippy::panic, reason = "panics are expected in test assertions")]
mod tests {
    use super::*;
    use crate::error::OpaqueScanError;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::primitives::{Number, Saider};
    use keri_events::SigningThreshold;
    use keri_events::primitive::{BasicPrefix, Digest, VerifyingKey};
    use keri_events::toad::Toad;
    use keri_events::{
        DelegatedInceptionEvent, DelegatedRotationEvent, InceptionEvent, InceptionFields,
        InteractionEvent, OpaqueSeal, RotationEvent, RotationFields, Seal, ThresholdForm,
    };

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
                .with_raw(Cow::<[u8]>::Owned(vec![2u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    mod frame_v1 {
        use super::*;
        use crate::builder::icp::InceptionBuilder;
        use cesr::core::indexer::IndexerBuilder;
        use cesr::core::indexer::code::IndexedSigCode;
        use cesr::core::primitives::Siger;

        fn make_siger(index: u32) -> Siger<'static> {
            Siger::new(
                IndexerBuilder::new()
                    .with_code(IndexedSigCode::Ed25519)
                    .with_index(index)
                    .unwrap()
                    .with_raw(vec![0x5Au8; 64])
                    .unwrap(),
            )
        }

        fn build_event() -> SerializedEvent {
            InceptionBuilder::new()
                .keys(vec![make_verfer()])
                .threshold(SigningThreshold::Simple(1))
                .next_keys(vec![make_diger()])
                .next_threshold(SigningThreshold::Simple(1))
                .build()
                .unwrap()
        }

        fn empty_sigs() -> ControllerIdxSigs {
            ControllerIdxSigs::from_indexed_signatures(&[]).unwrap()
        }

        #[test]
        fn layout_is_body_then_v_counter_then_controller_sigs() {
            // keripy messagize shape: 1 Ed25519 siger (88 chars) + `-A`
            // counter (4 chars) = 92 chars = 23 quadlets -> `-VAX`.
            let event = build_event();
            let siger = make_siger(0);
            let sigs =
                ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&siger)).unwrap();

            let framed = event.frame_v1(&sigs, None).unwrap();

            let mut expected = event.as_bytes().to_vec();
            expected.extend_from_slice(b"-VAX-AAB");
            expected.extend_from_slice(siger.to_qb64().as_bytes());
            assert_eq!(framed, expected);
        }

        #[test]
        fn witness_group_follows_controller_group() {
            // 2 groups: (4 + 88) + (4 + 88) = 184 chars = 46 quadlets -> `-VAu`.
            let event = build_event();
            let siger = make_siger(0);
            let wiger = make_siger(0);
            let sigs =
                ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&siger)).unwrap();
            let wigs =
                WitnessIdxSigs::from_indexed_signatures(core::slice::from_ref(&wiger)).unwrap();

            let framed = event.frame_v1(&sigs, Some(&wigs)).unwrap();

            let mut expected = event.as_bytes().to_vec();
            expected.extend_from_slice(b"-VAu-AAB");
            expected.extend_from_slice(siger.to_qb64().as_bytes());
            expected.extend_from_slice(b"-BAB");
            expected.extend_from_slice(wiger.to_qb64().as_bytes());
            assert_eq!(framed, expected);
        }

        #[test]
        fn empty_controller_group_is_omitted_like_messagize() {
            // keripy `if sigers:` guard (eventing.py:1605): receipts-only
            // messages carry just the `-B` group inside the `-V` frame.
            let event = build_event();
            let wiger = make_siger(0);
            let wigs =
                WitnessIdxSigs::from_indexed_signatures(core::slice::from_ref(&wiger)).unwrap();

            let framed = event.frame_v1(&empty_sigs(), Some(&wigs)).unwrap();

            let mut expected = event.as_bytes().to_vec();
            expected.extend_from_slice(b"-VAX-BAB");
            expected.extend_from_slice(wiger.to_qb64().as_bytes());
            assert_eq!(framed, expected);
        }

        #[test]
        fn no_authenticator_is_rejected() {
            // keripy raises "Missing authenticator" (eventing.py:1582-1583).
            let event = build_event();
            let err = event.frame_v1(&empty_sigs(), None).unwrap_err();
            assert!(matches!(err, FrameError::MissingAuthenticator));

            let empty_wigs = WitnessIdxSigs::from_indexed_signatures(&[]).unwrap();
            let err_with_empty_wigs = event
                .frame_v1(&empty_sigs(), Some(&empty_wigs))
                .unwrap_err();
            assert!(matches!(
                err_with_empty_wigs,
                FrameError::MissingAuthenticator
            ));
        }

        #[test]
        fn controller_count_over_v1_counter_capacity_is_an_encode_error() {
            // 4096 sigers exceed the `-A` counter's soft capacity (ss=2,
            // max 4095) and V1 has no big controller-sig code
            // (CounterCodex_1_0, counting.py:58) — the frame must fail
            // typed, never emit a corrupt counter.
            let event = build_event();
            let sigers = vec![make_siger(0); 4096];
            let sigs = ControllerIdxSigs::from_indexed_signatures(&sigers).unwrap();
            let err = event.frame_v1(&sigs, None).unwrap_err();
            let FrameError::Encode(inner) = err else {
                panic!("expected FrameError::Encode, got {err:?}");
            };
            assert_eq!(
                inner,
                ParseError::CountExceedsCapacity {
                    count: 4096,
                    capacity: 4095
                }
            );
        }
    }

    fn ixn_anchoring(payloads: &[&str]) -> InteractionEvent<'static> {
        InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            payloads
                .iter()
                .map(|raw| Seal::Opaque(OpaqueSeal::verbatim((*raw).to_owned())))
                .collect(),
        )
    }

    #[test]
    fn opaque_anchor_round_trips_through_the_write_check() {
        use crate::traits::Deserialize;
        let event = ixn_anchoring(&["{\"app\":[1,2]}", "{}"]);
        let serialized = event.serialize().unwrap();
        let decoded =
            InteractionEvent::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert_eq!(decoded.anchors(), event.anchors());
        assert_eq!(
            decoded.serialize().unwrap().as_bytes(),
            serialized.as_bytes()
        );
    }

    #[test]
    fn malformed_opaque_anchor_is_rejected_on_write_with_its_index() {
        type ScanCheck = fn(&OpaqueScanError) -> bool;
        let cases: [(&str, ScanCheck); 6] = [
            ("{\"a\":1}x", |e| {
                matches!(e, OpaqueScanError::UnexpectedByte { offset: 7 })
            }),
            ("{\"a\": 1}", |e| {
                matches!(e, OpaqueScanError::UnexpectedByte { offset: 5 })
            }),
            ("{\"a\":1", |e| matches!(e, OpaqueScanError::Truncated)),
            ("[1]", |e| matches!(e, OpaqueScanError::NotAnObject)),
            ("", |e| matches!(e, OpaqueScanError::NotAnObject)),
            ("{\"a\":1,\"a\":2}", |e| {
                matches!(e, OpaqueScanError::DuplicateKey { offset: 7 })
            }),
        ];
        for (raw, expected) in cases {
            let Err(err) = ixn_anchoring(&["{}", raw]).serialize() else {
                panic!("{raw:?}: malformed anchor serialized");
            };
            let CodecError::Builder(BuilderError::InvalidOpaqueAnchor { index, source }) = &err
            else {
                panic!("{raw:?}: expected InvalidOpaqueAnchor, got {err:?}");
            };
            assert_eq!(*index, 1, "{raw:?}");
            assert!(expected(source), "{raw:?}: wrong scan error {source:?}");
        }
    }

    #[test]
    fn serialize_dispatches_icp() {
        let event = KeriEvent::Inception(InceptionEvent::new_unchecked(InceptionFields {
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
        }));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Icp);
    }

    #[test]
    fn serialize_dispatches_rot() {
        let event = KeriEvent::Rotation(RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        }));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Rot);
    }

    #[test]
    fn serialize_dispatches_ixn() {
        let event = KeriEvent::Interaction(InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            vec![],
        ));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Ixn);
    }

    #[test]
    fn serialize_dispatches_dip() {
        let event = KeriEvent::DelegatedInception(DelegatedInceptionEvent::new_unchecked(
            InceptionEvent::new_unchecked(InceptionFields {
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
            }),
            make_prefixer().into(),
        ));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Dip);
    }

    #[test]
    fn serialize_dispatches_drt() {
        let event = KeriEvent::DelegatedRotation(DelegatedRotationEvent::new_unchecked(
            RotationEvent::new_unchecked(RotationFields {
                prefix: make_prefixer().into(),
                sn: Number::new(1),
                said: make_saider(),
                prior_event_said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witness_additions: vec![],
                witness_removals: vec![],
                witness_threshold: Toad::from_wire(0),
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            }),
        ));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Drt);
    }

    #[test]
    fn identifier_bridges_inception_prefix() {
        use crate::builder::icp::InceptionBuilder;

        let verfer = MatterBuilder::new()
            .with_code(VerKeyCode::Ed25519)
            .with_raw(alloc::vec![7u8; 32])
            .unwrap()
            .build()
            .unwrap();

        let icp = InceptionBuilder::new()
            .keys(alloc::vec![verfer.into()])
            .build()
            .unwrap();

        let id = icp
            .identifier()
            .expect("inception exposes a self-addressing identifier");
        let saider = id
            .as_saider()
            .expect("inception identifier must be self-addressing");
        assert_eq!(
            saider.raw(),
            icp.prefix().unwrap().raw(),
            "identifier wraps the prefix SAID"
        );
    }

    // patch_slot — the backpatch safety boundary: any layout inconsistency
    // must surface as a typed error, never a panic or silent corruption.

    #[test]
    fn patch_slot_overwrites_exact_window() {
        let mut buf = b"aaaaaa".to_vec();
        SadCodes::patch_slot(&mut buf, &(2..4), b"XY").unwrap();
        assert_eq!(&buf, b"aaXYaa");
    }

    #[test]
    fn patch_slot_out_of_bounds_is_rejected() {
        let mut buf = vec![0u8; 4];
        let result = SadCodes::patch_slot(&mut buf, &(2..8), b"XXXXXX");
        assert!(matches!(
            result,
            Err(CodecError::Internal(InternalError::EventLayout(
                "slot out of bounds"
            )))
        ));
    }

    #[test]
    fn patch_slot_reversed_range_is_rejected() {
        let mut buf = vec![0u8; 8];
        // Struct-literal form: the `6..2` expression is a compile-time lint,
        // but a reversed Range can still arise at runtime.
        let result = SadCodes::patch_slot(&mut buf, &Range { start: 6, end: 2 }, b"");
        assert!(matches!(
            result,
            Err(CodecError::Internal(InternalError::EventLayout(
                "slot out of bounds"
            )))
        ));
    }

    #[test]
    fn patch_slot_wrong_width_is_rejected() {
        let mut buf = vec![0u8; 8];
        let result = SadCodes::patch_slot(&mut buf, &(0..4), b"XX");
        assert!(matches!(
            result,
            Err(CodecError::Internal(InternalError::EventLayout(
                "slot width does not match replacement"
            )))
        ));
    }

    // -----------------------------------------------------------------------
    // EventRef — message_type / double-SAID / From<&KeriEvent> mapping
    // -----------------------------------------------------------------------

    fn probe_icp_event() -> InceptionEvent<'static> {
        InceptionEvent::new_unchecked(InceptionFields {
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
        })
    }

    fn probe_rot_event() -> RotationEvent<'static> {
        RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    fn probe_ixn_event() -> InteractionEvent<'static> {
        InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            vec![],
        )
    }

    fn probe_self_addressing_icp_event() -> InceptionEvent<'static> {
        InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::SelfAddressing(make_saider()),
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
        })
    }

    #[test]
    fn mixed_code_inception_round_trips_byte_identically() {
        use crate::traits::Deserialize;

        // Builder-independent mixed-code unit: a self-addressing prefix
        // whose digest code differs from `d`'s — SHA3-512 (a wider WIDTH
        // class) vs Blake3-256 — must serialize, parse, and re-serialize
        // byte-identically, with each field's own code preserved.
        let prefix_said = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::SHA3_512)
                .with_raw(Cow::<[u8]>::Owned(vec![9u8; 64]))
                .unwrap()
                .build()
                .unwrap(),
        );
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::SelfAddressing(prefix_said),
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
        let ser = event.serialize().unwrap();
        // decode(encode(x)) preserves each field's own code...
        let parsed =
            InceptionEvent::deserialize(ser.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        let Identifier::SelfAddressing(prefix) = parsed.prefix() else {
            panic!("prefix must stay self-addressing");
        };
        assert_eq!(*prefix.as_matter().code(), DigestCode::SHA3_512);
        assert_eq!(*parsed.said().as_matter().code(), DigestCode::Blake3_256);
        // ...and encode(decode(bytes)) reproduces the exact bytes.
        let reser = parsed.serialize().unwrap();
        assert_eq!(reser.as_bytes(), ser.as_bytes());
        assert_eq!(
            reser.prefix().map(|p| p.to_qb64()),
            ser.prefix().map(|p| p.to_qb64())
        );
    }

    #[test]
    fn event_ref_message_type_and_double_said_mapping() {
        // Double-SAID is a property of the prefix derivation, not the message_type
        // (#144): the probe icp/dip events carry a Basic prefix, so they are
        // single-SAID; their self-addressing counterparts are double-SAID.
        let icp = probe_icp_event();
        let icp_sa = probe_self_addressing_icp_event();
        let rot = probe_rot_event();
        let ixn = probe_ixn_event();
        let dip = DelegatedInceptionEvent::new_unchecked(probe_icp_event(), make_prefixer().into());
        let dip_sa = DelegatedInceptionEvent::new_unchecked(
            probe_self_addressing_icp_event(),
            make_prefixer().into(),
        );
        let drt = DelegatedRotationEvent::new_unchecked(probe_rot_event());

        let cases: [(EventRef<'_>, MessageType, bool); 7] = [
            (EventRef::Inception(&icp), MessageType::Icp, false),
            (EventRef::Inception(&icp_sa), MessageType::Icp, true),
            (EventRef::Rotation(&rot), MessageType::Rot, false),
            (EventRef::Interaction(&ixn), MessageType::Ixn, false),
            (EventRef::DelegatedInception(&dip), MessageType::Dip, false),
            (
                EventRef::DelegatedInception(&dip_sa),
                MessageType::Dip,
                true,
            ),
            (EventRef::DelegatedRotation(&drt), MessageType::Drt, false),
        ];
        for (event, message_type, double_said) in cases {
            assert_eq!(event.message_type(), message_type);
            assert_eq!(
                event.is_double_said(),
                double_said,
                "message_type {message_type:?}"
            );
        }
    }

    #[test]
    fn event_ref_from_keri_event_preserves_variant() {
        let events = [
            (KeriEvent::Inception(probe_icp_event()), MessageType::Icp),
            (KeriEvent::Rotation(probe_rot_event()), MessageType::Rot),
            (KeriEvent::Interaction(probe_ixn_event()), MessageType::Ixn),
            (
                KeriEvent::DelegatedInception(DelegatedInceptionEvent::new_unchecked(
                    probe_icp_event(),
                    make_prefixer().into(),
                )),
                MessageType::Dip,
            ),
            (
                KeriEvent::DelegatedRotation(DelegatedRotationEvent::new_unchecked(
                    probe_rot_event(),
                )),
                MessageType::Drt,
            ),
        ];
        for (event, message_type) in &events {
            assert_eq!(EventRef::from(event).message_type(), *message_type);
        }
    }

    #[test]
    fn non_json_kinds_fail_loud_with_typed_error() {
        let ixn = probe_ixn_event();
        let placeholder = "#".repeat(44);
        for kind in [
            SerializationKind::Cbor,
            SerializationKind::Mgpk,
            SerializationKind::Cesr,
        ] {
            let mut buf = Vec::new();
            let result = kind.render(EventRef::Interaction(&ixn), &placeholder, None, &mut buf);
            let Err(CodecError::Version(VersionGrammarError::UnsupportedSerializationKind(k))) =
                result
            else {
                panic!("expected UnsupportedSerializationKind for {kind:?}");
            };
            assert_eq!(k, kind);
            assert!(buf.is_empty(), "unsupported kind must not write");
        }
    }

    // -----------------------------------------------------------------------
    // Opaque-seal scanner and serde_json Value agree on generated payloads
    // except finite-range number conversion: the scanner preserves a valid
    // RFC 8259 number lexeme even when serde_json cannot represent its
    // magnitude. The production writer splices validated opaque bytes
    // verbatim. Generated depth stays below serde_json's recursion limit.
    // -----------------------------------------------------------------------

    use crate::deserialize::opaque_scan::OpaqueScan;
    use proptest::prelude::*;
    use serde_json::Value;

    fn json_fragment() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just("{"),
            Just("}"),
            Just("["),
            Just("]"),
            Just(","),
            Just(":"),
            Just("\""),
            Just("\"k\""),
            Just("\"k\":"),
            Just("0"),
            Just("1"),
            Just("01"),
            Just("-"),
            Just("-0"),
            Just("-2.5e+10"),
            Just("1e2"),
            Just("."),
            Just("true"),
            Just("false"),
            Just("null"),
            Just("tru"),
            Just(" "),
            Just("\t"),
            Just("\"\\t\""),
            Just("\"\\x\""),
            Just("\"\\u00e9\""),
            Just("\"\\ud800\""),
            Just("\"\\udc00\""),
            Just("\"\\ud83d\\ude00\""),
            Just("\u{e9}"),
            Just("\u{1F600}"),
        ]
    }

    fn fragment_concat() -> impl Strategy<Value = String> {
        proptest::collection::vec(json_fragment(), 0..12).prop_map(|tokens| tokens.concat())
    }

    fn opaque_candidate() -> impl Strategy<Value = String> {
        prop_oneof![
            // Fragments spliced into value position of a well-formed wrapper:
            // maximizes accepted payloads exercising the value grammar.
            fragment_concat().prop_map(|s| alloc::format!("{{\"k\":{s}}}")),
            // Raw concatenations probe framing (braces, commas, truncation).
            fragment_concat(),
        ]
    }

    proptest! {
        #[test]
        fn opaque_scanner_matches_serde_json_except_numeric_range(payload in opaque_candidate()) {
            // Whole-payload acceptance: the scan must succeed AND span the
            // full candidate (object_len measures a prefix; a valid object
            // followed by trailing bytes is not an accepted payload).
            if OpaqueScan::object_len(payload.as_bytes(), &mut crate::codec::scanner::JsonBudget::unlimited()).is_ok_and(|len| len == payload.len())
                && let Err(error) = serde_json::from_str::<Value>(&payload)
            {
                // serde_json::Value converts decimals to f64 and rejects
                // out-of-range magnitudes. OpaqueScan checks RFC number
                // grammar while preserving those exact signed bytes.
                prop_assert!(
                    error.to_string().starts_with("number out of range"),
                    "scanner accepted a payload serde_json rejects for another reason: {payload}: {error}"
                );
            }
        }
    }

    #[test]
    fn opaque_scanner_keeps_valid_number_bytes_beyond_f64_range() {
        // Opaque anchors are signed JSON bytes, not floating-point values.
        // The grammar accepts these exact finite decimal tokens even where
        // serde_json::Value materialization runs out of f64 range.
        for literal in [
            // f64::MAX exactly.
            "1.7976931348623157e308",
            // Rounds down to f64::MAX under correct rounding.
            "1.7976931348623158e308",
            // One more digit: the historical disagreement case.
            "1.79769313486231585e308",
            // Cases that overflow under correct rounding.
            "1.7976931348623159e308",
            "1e309",
            "-2.5e+1001",
        ] {
            let payload = alloc::format!("{{\"k\":{literal}}}");
            let scanner = OpaqueScan::object_len(
                payload.as_bytes(),
                &mut crate::codec::scanner::JsonBudget::unlimited(),
            )
            .is_ok_and(|len| len == payload.len());
            assert!(scanner, "scanner rejected valid JSON number {literal}");
        }
    }

    // -----------------------------------------------------------------------
    // Per-message_type writer behavior (folded from the former serialize/{icp,rot,
    // ixn,dip,drt}.rs delegate modules; the SUT is the Serialize impl)
    // -----------------------------------------------------------------------

    mod icp {
        use super::*;
        use keri_events::ConfigTrait;
        use keri_events::InceptionFields;
        use keri_events::{Weight, WeightedThreshold};
        use serde_json::Value;

        fn make_event() -> InceptionEvent<'static> {
            InceptionEvent::new_unchecked(InceptionFields {
                prefix: Identifier::SelfAddressing(make_saider()),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_prefixer()],
                witness_threshold: Toad::exact(1, 1).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            })
        }

        fn make_basic_event() -> InceptionEvent<'static> {
            InceptionEvent::new_unchecked(InceptionFields {
                prefix: make_prefixer().into(),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_prefixer()],
                witness_threshold: Toad::exact(1, 1).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            })
        }

        #[test]
        fn serialize_icp_field_order() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                &[
                    "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a"
                ]
            );
        }

        #[test]
        fn serialize_icp_message_type() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "icp");
            assert_eq!(result.message_type(), MessageType::Icp);
        }

        #[test]
        fn serialize_icp_self_addressing_prefix() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();
            assert_eq!(
                d, i,
                "d and i must be equal for self-addressing inception events"
            );
        }

        #[test]
        fn serialize_icp_basic_prefix_verbatim_single_said() {
            // #144: a basic-derivation inception carries its public key in `i`
            // and computes the SAID over the event with only `d` dummied.
            let event = make_basic_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();

            assert_eq!(
                i,
                event.prefix().as_prefixer().unwrap().to_qb64(),
                "basic prefix must serialize verbatim"
            );
            assert_ne!(d, i, "basic inception is single-SAID");

            let placeholder = DigestCode::Blake3_256.placeholder().unwrap();
            let mut verify_obj = parsed.clone();
            let obj = verify_obj.as_object_mut().unwrap();
            obj.insert("d".to_owned(), Value::String(placeholder));
            let reser = serde_json::to_string(&verify_obj).unwrap();
            let computed = Saider::digest(DigestCode::Blake3_256, reser.as_bytes()).unwrap();
            assert_eq!(
                d,
                computed.to_qb64(),
                "single-SAID must verify with `i` left intact"
            );
        }

        #[test]
        fn serialize_icp_said_is_valid() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();

            assert!(d.starts_with('E'), "Blake3_256 SAID should start with 'E'");
            assert_eq!(d.len(), 44);

            let placeholder = DigestCode::Blake3_256.placeholder().unwrap();
            let mut verify_obj = parsed.clone();
            let obj = verify_obj.as_object_mut().unwrap();
            obj.insert("d".to_owned(), Value::String(placeholder.clone()));
            obj.insert("i".to_owned(), Value::String(placeholder));
            let reser = serde_json::to_string(&verify_obj).unwrap();
            let computed = Saider::digest(DigestCode::Blake3_256, reser.as_bytes()).unwrap();
            let computed_qb64 = computed.to_qb64();
            assert_eq!(d, computed_qb64, "SAID verification should pass");
        }

        #[test]
        fn serialize_icp_version_string_size() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let vs_str = parsed["v"].as_str().unwrap();
            let (vs, _) = cesr::core::version::VersionString::parse(vs_str.as_bytes()).unwrap();
            assert_eq!(usize::try_from(vs.size()).unwrap(), result.size());
            assert_eq!(result.size(), result.as_bytes().len());
        }

        #[test]
        fn serialize_icp_simple_threshold() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["kt"].as_str().unwrap(), "1");
        }

        #[test]
        fn serialize_icp_weighted_threshold() {
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: make_prefixer().into(),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer(), make_verfer()],
                threshold: SigningThreshold::Weighted(
                    WeightedThreshold::from_nested(vec![
                        vec![Weight::new(1, 2).unwrap(); 2],
                        vec![Weight::new(1, 3).unwrap(); 3],
                    ])
                    .unwrap(),
                ),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_prefixer()],
                witness_threshold: Toad::exact(1, 1).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let kt = &parsed["kt"];
            assert!(kt.is_array(), "weighted threshold should be an array");
            let outer = kt.as_array().unwrap();
            assert_eq!(outer.len(), 2);
            let clause0 = outer[0].as_array().unwrap();
            assert_eq!(clause0.len(), 2);
            assert_eq!(clause0[0].as_str().unwrap(), "1/2");
            assert_eq!(clause0[1].as_str().unwrap(), "1/2");
            let clause1 = outer[1].as_array().unwrap();
            assert_eq!(clause1.len(), 3);
            assert_eq!(clause1[0].as_str().unwrap(), "1/3");
        }

        #[test]
        fn serialize_icp_keys_and_witnesses() {
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: make_prefixer().into(),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer(), make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger(), make_diger(), make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_prefixer(), make_prefixer()],
                witness_threshold: Toad::exact(1, 2).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();

            let k = parsed["k"].as_array().unwrap();
            assert_eq!(k.len(), 2);
            for v in k {
                let s = v.as_str().unwrap();
                assert_eq!(s.len(), 44, "qb64 key should be 44 chars");
            }

            let n = parsed["n"].as_array().unwrap();
            assert_eq!(n.len(), 3);
            for v in n {
                let s = v.as_str().unwrap();
                assert_eq!(s.len(), 44, "qb64 digest should be 44 chars");
            }

            let b = parsed["b"].as_array().unwrap();
            assert_eq!(b.len(), 2);
            for v in b {
                let s = v.as_str().unwrap();
                assert_eq!(s.len(), 44, "qb64 witness prefix should be 44 chars");
            }
        }

        #[test]
        fn serialize_icp_config_traits() {
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: make_prefixer().into(),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_prefixer()],
                witness_threshold: Toad::exact(1, 1).unwrap(),
                config: vec![ConfigTrait::EstOnly],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let c = parsed["c"].as_array().unwrap();
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].as_str().unwrap(), "EO");
        }
    }

    mod rot {
        use super::*;
        use keri_events::RotationFields;

        fn make_event() -> RotationEvent<'static> {
            probe_rot_event()
        }

        #[test]
        fn serialize_rot_field_order() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                &[
                    "v", "t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"
                ]
            );
        }

        #[test]
        fn serialize_rot_message_type() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "rot");
            assert_eq!(result.message_type(), MessageType::Rot);
        }

        #[test]
        fn serialize_rot_said_is_valid() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();

            assert!(d.starts_with('E'), "Blake3_256 SAID should start with 'E'");
            assert_eq!(d.len(), 44);

            crate::said::verify_said_raw(result.as_bytes()).expect("SAID verification should pass");
        }

        #[test]
        fn serialize_rot_version_string_size() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let vs_str = parsed["v"].as_str().unwrap();
            let (vs, _) = cesr::core::version::VersionString::parse(vs_str.as_bytes()).unwrap();
            assert_eq!(usize::try_from(vs.size()).unwrap(), result.size());
            assert_eq!(result.size(), result.as_bytes().len());
        }

        #[test]
        fn serialize_rot_prefix_is_not_saidive() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();
            assert_ne!(d, i, "rotation prefix must not equal the SAID");
        }

        #[test]
        fn serialize_rot_prior_event_said() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let p = parsed["p"].as_str().unwrap();
            assert_eq!(p.len(), 44, "prior event SAID should be 44 chars");
            assert!(p.starts_with('E'), "Blake3_256 qb64 should start with 'E'");
        }

        #[test]
        fn serialize_rot_witness_additions_removals() {
            let event = RotationEvent::new_unchecked(RotationFields {
                prefix: make_prefixer().into(),
                sn: Number::new(1),
                said: make_saider(),
                prior_event_said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witness_additions: vec![make_prefixer(), make_prefixer()],
                witness_removals: vec![make_prefixer()],
                witness_threshold: Toad::from_wire(1),
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();

            let ba = parsed["ba"].as_array().unwrap();
            assert_eq!(ba.len(), 2);
            for v in ba {
                let s = v.as_str().unwrap();
                assert_eq!(s.len(), 44, "qb64 witness prefix should be 44 chars");
            }

            let br = parsed["br"].as_array().unwrap();
            assert_eq!(br.len(), 1);
            for v in br {
                let s = v.as_str().unwrap();
                assert_eq!(s.len(), 44, "qb64 witness prefix should be 44 chars");
            }
        }

        #[test]
        fn rot_wire_has_no_config_field() {
            let event = make_event();
            let out = event.serialize().unwrap();
            let json = core::str::from_utf8(out.as_bytes()).unwrap();
            assert!(!json.contains("\"c\":"), "v1 rot must not emit a c field");
        }
    }

    mod ixn {
        use super::*;
        use cesr::core::version::{VERSION_SIZE_MAX, VersionError, VersionString};
        use keri_events::Seal;

        fn make_event() -> InteractionEvent<'static> {
            probe_ixn_event()
        }

        #[test]
        fn serialize_ixn_field_order() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
            assert_eq!(keys, &["v", "t", "d", "i", "s", "p", "a"]);
        }

        #[test]
        fn serialize_ixn_message_type() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "ixn");
            assert_eq!(result.message_type(), MessageType::Ixn);
        }

        #[test]
        fn serialize_ixn_rejects_event_beyond_version_size_capacity() {
            // Bug probe: an event whose JSON exceeds the six-hex-digit size
            // field (16 MiB - 1) previously rendered a widened version string,
            // silently corrupting the frame instead of returning an error.
            let anchors: Vec<Seal> = (0..340_000)
                .map(|_| Seal::Digest { d: make_saider() })
                .collect();
            let event = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                anchors,
            );
            let result = event.serialize();
            assert!(matches!(
                result,
                Err(CodecError::Version(VersionGrammarError::Version(
                    VersionError::FieldOverflow {
                        field: "size",
                        max: VERSION_SIZE_MAX,
                    }
                )))
            ));
        }

        #[test]
        fn serialize_ixn_version_string_size_matches() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let vs_str = parsed["v"].as_str().unwrap();
            let (vs, _) = VersionString::parse(vs_str.as_bytes()).unwrap();
            assert_eq!(usize::try_from(vs.size()).unwrap(), result.size());
            assert_eq!(result.size(), result.as_bytes().len());
        }

        #[test]
        fn serialize_ixn_said_is_valid() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();

            assert!(d.starts_with('E'), "Blake3_256 SAID should start with 'E'");
            assert_eq!(d.len(), 44);

            crate::said::verify_said_raw(result.as_bytes()).expect("SAID verification should pass");
        }

        #[test]
        fn serialize_ixn_with_digest_seal() {
            let event = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(3),
                make_saider(),
                make_saider(),
                vec![Seal::Digest { d: make_saider() }],
            );
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let anchors = parsed["a"].as_array().unwrap();
            assert_eq!(anchors.len(), 1);
            assert!(anchors[0].get("d").is_some(), "seal should have 'd' field");
        }
    }

    mod dip {
        use super::*;
        use keri_events::InceptionFields;
        use serde_json::Value;

        fn identifier_qb64(id: &Identifier<'_>) -> String {
            match id {
                Identifier::Basic(p) => p.to_qb64(),
                Identifier::SelfAddressing(s) => s.to_qb64(),
            }
        }

        fn make_event() -> DelegatedInceptionEvent<'static> {
            DelegatedInceptionEvent::new_unchecked(
                InceptionEvent::new_unchecked(InceptionFields {
                    prefix: Identifier::SelfAddressing(make_saider()),
                    sn: Number::new(0),
                    said: make_saider(),
                    keys: vec![make_verfer()],
                    threshold: SigningThreshold::Simple(1),
                    next_keys: vec![make_diger()],
                    next_threshold: SigningThreshold::Simple(1),
                    witnesses: vec![make_prefixer()],
                    witness_threshold: Toad::exact(1, 1).unwrap(),
                    config: vec![],
                    anchors: vec![],
                    threshold_form: ThresholdForm::HexString,
                }),
                make_prefixer().into(),
            )
        }

        #[test]
        fn serialize_dip_field_order() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                &[
                    "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di"
                ]
            );
        }

        #[test]
        fn serialize_dip_message_type() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "dip");
            assert_eq!(result.message_type(), MessageType::Dip);
        }

        #[test]
        fn serialize_dip_self_addressing_prefix() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();
            assert_eq!(
                d, i,
                "d and i must be equal for self-addressing delegated inception events"
            );
        }

        #[test]
        fn serialize_dip_basic_prefix_verbatim_single_said() {
            // #144: the dip writer follows the Identifier variant exactly like
            // icp — a basic prefix is carried verbatim with a single-SAID `d`.
            let event =
                DelegatedInceptionEvent::new_unchecked(probe_icp_event(), make_prefixer().into());
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();
            assert_eq!(
                i,
                identifier_qb64(event.inception().prefix()),
                "basic prefix must serialize verbatim"
            );
            assert_ne!(d, i, "basic delegated inception is single-SAID");
        }

        #[test]
        fn serialize_dip_said_is_valid() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();

            assert!(d.starts_with('E'), "Blake3_256 SAID should start with 'E'");
            assert_eq!(d.len(), 44);

            let placeholder = DigestCode::Blake3_256.placeholder().unwrap();
            let mut verify_obj = parsed.clone();
            let obj = verify_obj.as_object_mut().unwrap();
            obj.insert("d".to_owned(), Value::String(placeholder.clone()));
            obj.insert("i".to_owned(), Value::String(placeholder));
            let reser = serde_json::to_string(&verify_obj).unwrap();
            let computed = Saider::digest(DigestCode::Blake3_256, reser.as_bytes()).unwrap();
            let computed_qb64 = computed.to_qb64();
            assert_eq!(d, computed_qb64, "SAID verification should pass");
        }

        #[test]
        fn serialize_dip_delegator() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let di = parsed["di"].as_str().unwrap();
            assert_eq!(
                di.len(),
                44,
                "delegator prefix should be a 44-char qb64 string"
            );
        }
    }

    mod drt {
        use super::*;

        fn make_event() -> DelegatedRotationEvent<'static> {
            DelegatedRotationEvent::new_unchecked(probe_rot_event())
        }

        #[test]
        fn serialize_drt_field_order() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                &[
                    "v", "t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"
                ]
            );
        }

        #[test]
        fn serialize_drt_message_type() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "drt");
            assert_eq!(result.message_type(), MessageType::Drt);
        }

        #[test]
        fn serialize_drt_said_is_valid() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();

            assert!(d.starts_with('E'), "Blake3_256 SAID should start with 'E'");
            assert_eq!(d.len(), 44);

            crate::said::verify_said_raw(result.as_bytes()).expect("SAID verification should pass");
        }

        #[test]
        fn serialize_drt_prefix_is_not_saidive() {
            let event = make_event();
            let result = event.serialize().unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            let d = parsed["d"].as_str().unwrap();
            let i = parsed["i"].as_str().unwrap();
            assert_ne!(d, i, "delegated rotation prefix must not equal the SAID");
        }

        #[test]
        fn drt_wire_has_no_config_field() {
            let event = make_event();
            let out = event.serialize().unwrap();
            let json = core::str::from_utf8(out.as_bytes()).unwrap();
            assert!(!json.contains("\"c\":"), "v1 drt must not emit a c field");
        }
    }
}
