//! The read spine: one framed key event message off the wire.
//!
//! [`EventMessage::parse`] is the crate's front door for wire bytes. It
//! composes the modules end to end — `stream` finds the frame with a
//! caller-supplied work policy, this crate's body codec decodes the body
//! ([`Deserialize`] for [`KeriEvent`]: strict
//! canonical JSON + SAID verification), and the attachment groups are
//! routed into typed indexed
//! signatures — returning the parsed event, the exact byte span its
//! signatures sign, and the unconsumed remainder so multi-message streams
//! parse in a loop. The write mirror is
//! [`SerializedEvent::frame_v1`](crate::SerializedEvent::frame_v1),
//! whose output round-trips through this parser byte-exactly.
//!
//! Attachment layouts (KERI/CESR V1, as keripy emits them):
//!
//! - **Framed** (`messagize` default): one `-V` attachment group whose
//!   quadlet count delimits the attachment region; the remainder starts
//!   exactly after it.
//! - **Bare**: top-level groups follow the body until the next cold-start
//!   transition (the next body byte, or end of input).
//!
//! A nested `-V` inside an attachment frame is rejected
//! ([`EventMessageError::UnexpectedGroup`]): keripy V1 never nests
//! attachment frames (nesting is a CESR v2 genus feature), and refusing it
//! keeps the walk iterative — no recursion over untrusted input.

use alloc::borrow::Cow;
use core::fmt;

use crate::codec::blindable::AcdcV2Version;
use crate::codec::event::ParsedEvent;
#[cfg(test)]
use crate::error::{CodecError, SaidError};
use crate::error::{EventMessageError, MessageError, ReceiptMessageError};
use crate::traits::{Deserialize, JsonLimits};
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{boxed::Box, string::String, vec, vec::Vec};
use cesr::b64::Qb2;
use cesr::b64::error::Error as Base64Error;
use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, LabelerCode, MatterCode, VerKeyCode};
use cesr::core::primitives::{Cigar, Number, Siger};
use cesr::core::version::CesrVersion;
use cesr_stream::FrameRejectReason;
use cesr_stream::cold::ColdCode;
use cesr_stream::error::{LimitKind, ParseError, SpanKind};
use cesr_stream::group::{CesrGroup, TransIdxSigGroups};
use cesr_stream::{
    CesrStreamScanner, FinalStep, FrameDomain, FrameLimits, FrameWorkLimits, MessageFramer,
};
use keri_events::{BasicPrefix, Identifier, KeriEvent, MessageType, Receipt, Said, TelEvent};

use crate::Exn;
use crate::RoutedBody;

mod blindable;
mod frame;
mod transposed;

pub use blindable::BlindableTelMessage;
pub use frame::{AttachmentRegion, CesrFrameLimits, FrameSpan, ParsedCesrFrame};
pub use transposed::{
    EndorsementGroup, FirstSeenGroup, FirstSeenReplay, SadPathAttachment, TransposableAttachments,
};

/// Work policy for one typed message: CESR framing and canonical JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageLimits {
    /// CESR body, attachment, group, signature and enclosure bounds.
    pub frame: FrameLimits,
    /// Cumulative object-member and open-container bounds for the body.
    pub json: JsonLimits,
}

impl MessageLimits {
    /// Combine caller-selected framing and JSON work limits.
    #[must_use]
    pub const fn new(frame: FrameLimits, json: JsonLimits) -> Self {
        Self { frame, json }
    }
}

struct BodyFrame<'a> {
    body: Option<&'a [u8]>,
    attachments: &'a [u8],
    rest: &'a [u8],
}

fn frame_one(input: &[u8], limits: FrameLimits) -> Result<BodyFrame<'_>, ParseError> {
    if let Some(&first) = input.first() {
        let cold = ColdCode::detect(first)?;
        if matches!(cold, ColdCode::Cbor | ColdCode::MessagePack) {
            return Err(ParseError::UnsupportedColdStart { domain: cold });
        }
    }
    let span = MessageFramer::new(limits)
        .advance(input, true)?
        .ok_or(ParseError::Truncated { missing: 1 })?;
    let frame = input
        .get(..span.total_len)
        .ok_or(ParseError::Truncated { missing: 1 })?;
    let rest = input
        .get(span.total_len..)
        .ok_or(ParseError::Truncated { missing: 1 })?;
    let Some(body_len) = span.body_len else {
        return Ok(BodyFrame {
            body: None,
            attachments: frame,
            rest,
        });
    };
    let body = frame
        .get(..body_len)
        .ok_or(ParseError::Truncated { missing: 1 })?;
    let attachments = frame
        .get(body_len..)
        .ok_or(ParseError::Truncated { missing: 1 })?;
    Ok(BodyFrame {
        body: Some(body),
        attachments,
        rest,
    })
}

/// One message framed by the genus-aware stream scanner: the body the
/// attached signatures sign, its attachment groups as qb64 text (binary
/// groups transcoded) and the bytes after the frame.
struct ScannedFrame<'a> {
    body: &'a [u8],
    attachments: Cow<'a, [u8]>,
    rest: &'a [u8],
}

/// Why [`ScannedFrame::scan`] found no message body.
enum ScanFailure {
    Rejected(FrameRejectReason),
    Exhausted,
    BareAttachment,
    Binary(Base64Error),
}

impl ScannedFrame<'_> {
    /// Frame the message at the head of `input` with attachment groups
    /// counted under `genus`'s code table — the stream's genus, which only
    /// a genus-version counter changes (keripy `Parser.msgParsator`).
    fn scan(
        input: &[u8],
        work: FrameWorkLimits,
        genus: CesrVersion,
    ) -> Result<ScannedFrame<'_>, ScanFailure> {
        let (offsets, consumed) = match CesrStreamScanner::with_genus(work, genus)
            .into_eof()
            .scan(input)
        {
            FinalStep::Complete { frame, consumed } => (frame, consumed.get()),
            FinalStep::Exhausted => return Err(ScanFailure::Exhausted),
            FinalStep::Malformed(reason) => return Err(ScanFailure::Rejected(reason)),
        };
        let body = offsets
            .body()
            .and_then(|range| input.get(range))
            .ok_or(ScanFailure::BareAttachment)?;
        let region = input
            .get(offsets.attachments())
            .ok_or(ScanFailure::Exhausted)?;
        let attachments = match offsets.attachment_domain() {
            None | Some(FrameDomain::Text) => Cow::Borrowed(region),
            Some(FrameDomain::Binary) => {
                let mut text = Vec::new();
                Qb2(region)
                    .encode_into(&mut text)
                    .map_err(ScanFailure::Binary)?;
                Cow::Owned(text)
            }
        };
        let rest = input.get(consumed..).ok_or(ScanFailure::Exhausted)?;
        Ok(ScannedFrame {
            body,
            attachments,
            rest,
        })
    }
}

impl From<ScanFailure> for EventMessageError {
    fn from(failure: ScanFailure) -> Self {
        match failure {
            ScanFailure::Rejected(reason) => Self::Scan(reason),
            ScanFailure::Exhausted => Self::Frame(ParseError::Truncated { missing: 1 }),
            ScanFailure::BareAttachment => Self::BareAttachment,
            ScanFailure::Binary(source) => Self::BinaryAttachments(source),
        }
    }
}

impl From<ScanFailure> for ReceiptMessageError {
    fn from(failure: ScanFailure) -> Self {
        match failure {
            ScanFailure::Rejected(reason) => Self::Scan(reason),
            ScanFailure::Exhausted => Self::Frame(ParseError::Truncated { missing: 1 }),
            ScanFailure::BareAttachment => Self::BareAttachment,
            ScanFailure::Binary(source) => Self::BinaryAttachments(source),
        }
    }
}

impl From<ScanFailure> for MessageError {
    fn from(failure: ScanFailure) -> Self {
        match failure {
            ScanFailure::Rejected(reason) => Self::Scan(reason),
            ScanFailure::Exhausted => Self::Frame(ParseError::Truncated { missing: 1 }),
            ScanFailure::BareAttachment => Self::BareAttachment,
            ScanFailure::Binary(source) => Self::BinaryAttachments(source),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "shared test policy is used by sibling parity modules while this module stays crate-internal"
)]
pub(super) const fn test_message_limits() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 4 * 1024 * 1024,
            max_attachment_bytes: 4 * 1024 * 1024,
            max_attachment_groups: 4096,
            max_group_elements: 4096,
            max_signatures: 4096,
            max_nested_groups: 4096,
            max_nesting_depth: 64,
        },
        JsonLimits::new(4096, 64),
    )
}

/// A key event message as received from the wire: the parsed event, the
/// exact byte span its signatures sign, and its attached indexed signatures.
///
/// Constructed only by [`EventMessage::parse`], so `body` is by construction
/// the span `event` was deserialized from — the provenance the downstream
/// fold (`keri_rs::Signed`) otherwise has to take on faith.
///
/// The lifetime `'a` is carried by `body` alone. Only `body` is genuinely
/// zero-copy — it borrows `&'a [u8]` from the parsed input. Everything else is
/// owned and effectively `'static`:
///
/// - `event`'s primitives are freshly decoded from qb64 and detached with
///   `into_static` (near-free — a decoded payload owns no input bytes), so it
///   borrows nothing from `body`.
/// - `sigs` and `wigs` are `'static` [`Siger`]s riding their attachment groups'
///   owned frame buffers. [`CesrGroup::parse`] copies only each consumed group,
///   so retaining a signature does not retain following messages.
///
/// Callers should treat `'a` as the borrow of the signed span, not of the
/// whole message.
pub struct EventMessage<'a> {
    event: KeriEvent<'a>,
    body: &'a [u8],
    sigs: Vec<Siger<'a>>,
    wigs: Vec<Siger<'a>>,
}

impl fmt::Debug for EventMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventMessage")
            .field("body_len", &self.body.len())
            .field("sigs", &self.sigs.len())
            .field("wigs", &self.wigs.len())
            .finish_non_exhaustive()
    }
}

impl<'a> EventMessage<'a> {
    /// Parse one framed key event message from the head of `input` under the
    /// caller's CESR and JSON work limits,
    /// returning the message and the unconsumed remainder.
    ///
    /// The remainder is exactly the bytes after this message's attachments,
    /// so a concatenated stream parses by looping until the remainder is
    /// empty.
    ///
    /// # Errors
    ///
    /// Returns [`EventMessageError::Frame`] if the CESR framing or an
    /// attachment group is malformed or truncated,
    /// [`EventMessageError::Body`] if the body fails strict canonical
    /// deserialization or SAID verification,
    /// [`EventMessageError::BareAttachment`] if the input starts with a
    /// CESR group instead of an event body, or
    /// [`EventMessageError::UnexpectedGroup`] for an attachment group that
    /// cannot belong to a key event message.
    pub fn parse(
        input: &'a [u8],
        limits: MessageLimits,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = frame_one(input, limits.frame)?;
        let Some(payload) = frame.body else {
            return Err(EventMessageError::BareAttachment);
        };
        let message = Self::from_parts(payload, frame.attachments, limits.json, CesrVersion::V1)?;
        Ok((message, frame.rest))
    }

    /// Parse one complete key event message whose attachment groups are
    /// counted under `genus`'s code table, and return its exact remainder.
    /// The body may be KERI 1.0 or KERI 2.00 in either genus; [`Self::parse`]
    /// frames KERI 1.0 bodies only.
    ///
    /// # Errors
    ///
    /// [`EventMessageError::Scan`] when the stream scanner rejects the
    /// frame, [`EventMessageError::BareAttachment`] when it has no body,
    /// [`EventMessageError::BinaryAttachments`] when binary groups do not
    /// transcode, or the typed body or attachment error.
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(frame.body, &frame.attachments, limits.json, genus)?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        genus: CesrVersion,
    ) -> Result<Self, EventMessageError> {
        let event = KeriEvent::deserialize(payload, json)?;
        let mut sigs = Vec::new();
        let mut wigs = Vec::new();
        let rest = consume_attachments(attachments, genus, &mut sigs, &mut wigs)?;
        if !rest.is_empty() {
            return Err(EventMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        Ok(Self {
            event,
            body: payload,
            sigs,
            wigs,
        })
    }

    /// The parsed key event.
    #[must_use]
    pub const fn event(&self) -> &KeriEvent<'a> {
        &self.event
    }

    /// The exact serialized span the attached signatures sign, borrowed from
    /// the input.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Controller indexed signatures (`-A` `ControllerIdxSigs`).
    #[must_use]
    pub fn sigs(&self) -> &[Siger<'a>] {
        &self.sigs
    }

    /// Witness indexed signatures (`-B` `WitnessIdxSigs`).
    #[must_use]
    pub fn wigs(&self) -> &[Siger<'a>] {
        &self.wigs
    }
}

/// One framed message of either kind off the wire: a key event, a TEL
/// registry event, or a receipt, dispatched on the body's `t` field.
///
/// This is the entry point for mixed streams — a witness's KEL replay
/// interleaves key event messages with receipt messages, and the consumer
/// cannot know which comes next without parsing.
#[derive(Debug)]
pub enum Message<'a> {
    /// A key event message (`icp`/`rot`/`ixn`/`dip`/`drt`). Boxed, as is
    /// the receipt variant: both payloads are hundreds of bytes, and
    /// boxing keeps the dispatch enum itself pointer-sized.
    Event(Box<EventMessage<'a>>),
    /// A receipt message (`rct`). Boxed like the event variant.
    Receipt(Box<ReceiptMessage<'a>>),
    /// A TEL registry event message (`vcp`/`vrt`/`iss`/`rev`/`bis`/`brv`).
    /// Boxed like the event variant.
    Tel(Box<TelMessage<'a>>),
    /// An exn exchange envelope message (`exn`). Boxed like the event
    /// variant.
    Exn(Box<ExnMessage<'a>>),
    /// A KERI 1.0 or KERI 2.00 routed query or reply (`qry`/`rpy`).
    /// [`Message::parse_with_genus`] frames both; [`Message::parse`] frames
    /// KERI 1.0 bodies only.
    Routed(Box<RoutedMessage<'a>>),
    /// An ACDC 2.00 blindable registry event message (`rip`/`bup`/`upd`).
    BlindableTel(Box<BlindableTelMessage<'a>>),
}

impl<'a> Message<'a> {
    /// Parse one framed message of any supported kind from the head of `input`
    /// under the caller's CESR and JSON work limits,
    /// returning the message and the unconsumed remainder.
    ///
    /// This is the genus 1.00 framer: it sizes a body by its KERI 1.0
    /// version string and refuses a KERI 2.00 body as
    /// [`ParseError::UnsupportedVersion`]. [`Self::parse_with_genus`] frames
    /// both.
    ///
    /// The body's `t` field steers dispatch: `rct` parses as a
    /// [`ReceiptMessage`], every key event `message_type` as an
    /// [`EventMessage`], every TEL ilk as a [`TelMessage`], and the
    /// exchange ilk `exn` as an [`ExnMessage`]. A
    /// concatenated mixed stream parses by looping until the remainder is
    /// empty.
    ///
    /// # Errors
    ///
    /// Returns [`MessageError::Frame`]/[`MessageError::Body`] if framing or
    /// the head fails before the message type is known,
    /// [`MessageError::BareAttachment`] if the input starts with a CESR
    /// group instead of a body, or the chosen parser's error wrapped in
    /// [`MessageError::Event`] / [`MessageError::Receipt`] /
    /// [`MessageError::Tel`] / [`MessageError::Exn`].
    pub fn parse(input: &'a [u8], limits: MessageLimits) -> Result<(Self, &'a [u8]), MessageError> {
        let frame = frame_one(input, limits.frame)?;
        let Some(payload) = frame.body else {
            return Err(MessageError::BareAttachment);
        };
        let message = Self::from_parts(
            payload,
            frame.attachments,
            limits.json,
            ExnAttachmentGrammar::Genus1(limits.frame),
        )?;
        Ok((message, frame.rest))
    }

    /// Parse one framed message of any supported kind whose attachment
    /// groups are counted under `genus`'s code table, and return its exact
    /// remainder. A key event, exchange, query or reply body may be KERI 1.0
    /// or KERI 2.00 in either genus; dispatch on the body's `t` field is
    /// that of [`Self::parse`].
    ///
    /// # Errors
    ///
    /// [`MessageError::Scan`] when the stream scanner rejects the frame,
    /// [`MessageError::BareAttachment`] when it has no body,
    /// [`MessageError::BinaryAttachments`] when binary groups do not
    /// transcode, [`MessageError::Body`] when the head fails before the
    /// message type is known, or the chosen parser's error wrapped as in
    /// [`Self::parse`].
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), MessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(
            frame.body,
            &frame.attachments,
            limits.json,
            ExnAttachmentGrammar::of(genus, limits.work),
        )?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        grammar: ExnAttachmentGrammar,
    ) -> Result<Self, MessageError> {
        let genus = grammar.genus();
        if AcdcV2Version::peek_blindable_ilk(payload, json)?.is_some() {
            return BlindableTelMessage::from_parts(payload, attachments, json, genus)
                .map(|message| Self::BlindableTel(Box::new(message)))
                .map_err(MessageError::BlindableTel);
        }
        match ParsedEvent::peek_message_type(payload, json)? {
            MessageType::Rct => ReceiptMessage::from_parts(payload, attachments, json, genus)
                .map(|message| Self::Receipt(Box::new(message)))
                .map_err(MessageError::Receipt),
            MessageType::Icp
            | MessageType::Rot
            | MessageType::Ixn
            | MessageType::Dip
            | MessageType::Drt => EventMessage::from_parts(payload, attachments, json, genus)
                .map(|message| Self::Event(Box::new(message)))
                .map_err(MessageError::Event),
            MessageType::Vcp
            | MessageType::Vrt
            | MessageType::Iss
            | MessageType::Rev
            | MessageType::Bis
            | MessageType::Brv => TelMessage::from_parts(payload, attachments, json, genus)
                .map(|message| Self::Tel(Box::new(message)))
                .map_err(MessageError::Tel),
            MessageType::Exn => ExnMessage::from_parts(payload, attachments, json, grammar)
                .map(|message| Self::Exn(Box::new(message)))
                .map_err(MessageError::Exn),
            MessageType::Qry | MessageType::Rpy => {
                RoutedMessage::from_parts(payload, attachments, json, genus)
                    .map(|message| Self::Routed(Box::new(message)))
                    .map_err(MessageError::Routed)
            }
        }
    }
}

/// One framed `qry` or `rpy` and its unverified authenticator material.
///
/// A parsed SAID and present signatures do not establish authorization;
/// callers must check historical signing state and route bindings.
pub struct RoutedMessage<'a> {
    body: &'a [u8],
    routed: RoutedBody<'a>,
    nontransferable: Vec<ReceiptCouple<'a>>,
    transferable: Vec<TransferableReceipt<'a>>,
}

impl fmt::Debug for RoutedMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutedMessage")
            .field("kind", &self.routed.kind())
            .field("route", &self.routed.route())
            .field("nontransferable", &self.nontransferable.len())
            .field("transferable", &self.transferable.len())
            .finish_non_exhaustive()
    }
}

impl<'a> RoutedMessage<'a> {
    /// Parse one complete routed message and return its exact remainder.
    ///
    /// # Errors
    ///
    /// Returns a typed frame, body or attachment error.
    pub fn parse(
        input: &'a [u8],
        limits: MessageLimits,
    ) -> Result<(Self, &'a [u8]), ReceiptMessageError> {
        let frame = frame_one(input, limits.frame)?;
        let body = frame.body.ok_or(ReceiptMessageError::BareAttachment)?;
        let message = Self::from_parts(body, frame.attachments, limits.json, CesrVersion::V1)?;
        Ok((message, frame.rest))
    }

    /// Parse one complete routed message whose attachment groups are
    /// counted under `genus`'s code table, and return its exact remainder.
    /// The body may be KERI 1.0 or KERI 2.00 in either genus.
    ///
    /// # Errors
    ///
    /// [`ReceiptMessageError::Scan`] when the stream scanner rejects the
    /// frame, [`ReceiptMessageError::BareAttachment`] when it has no body,
    /// [`ReceiptMessageError::BinaryAttachments`] when binary groups do not
    /// transcode, or the typed body or attachment error.
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), ReceiptMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(frame.body, &frame.attachments, limits.json, genus)?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        body: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        genus: CesrVersion,
    ) -> Result<Self, ReceiptMessageError> {
        let routed = RoutedBody::parse(body, json)?;
        let mut nontransferable = Vec::new();
        let mut witness_sigs = Vec::new();
        let mut transferable = Vec::new();
        let rest = consume_receipt_attachments(
            attachments,
            genus,
            &mut nontransferable,
            &mut witness_sigs,
            &mut transferable,
        )?;
        if !witness_sigs.is_empty() {
            return Err(ReceiptMessageError::UnexpectedGroup {
                group: "WitnessIdxSigs",
            });
        }
        if !rest.is_empty() {
            return Err(ReceiptMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        Ok(Self {
            body,
            routed,
            nontransferable,
            transferable,
        })
    }

    /// SAID-verified body fields.
    #[must_use]
    pub const fn routed(&self) -> &RoutedBody<'a> {
        &self.routed
    }

    /// Exact serialized bytes covered by signatures.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Nontransferable signer couples (`-C`, genus 2.00 `-M`), unverified.
    #[must_use]
    pub fn nontransferable_signers(&self) -> &[ReceiptCouple<'a>] {
        &self.nontransferable
    }

    /// Transferable signer groups (`-F`, genus 2.00 `-X`) with historical establishment seals,
    /// unverified until their referenced KEL state is supplied and checked.
    #[must_use]
    pub fn transferable_signers(&self) -> &[TransferableReceipt<'a>] {
        &self.transferable
    }
}

/// A TEL registry event message as received from the wire: the parsed
/// registry event, the exact byte span its signatures sign, and the
/// issuer's attached indexed signatures.
///
/// Constructed only by [`TelMessage::parse`], so `body` is by construction
/// the span `event` was deserialized from. The lifetime discipline matches
/// [`EventMessage`]: `body` borrows the input, everything else is owned
/// (`'static` detached at parse).
///
/// A TEL event is signed by the issuer's current keys
/// (keripy's `messagize` attaches `ControllerIdxSigs`), so only `-A`
/// controller signatures are accepted — a `-B` witness group is rejected
/// at parse: a registry event has no witness set for witness signatures to
/// verify against.
pub struct TelMessage<'a> {
    event: TelEvent<'a>,
    body: &'a [u8],
    sigs: Vec<Siger<'a>>,
    source: Option<TelSource<'a>>,
    backer_sigs: Vec<Siger<'a>>,
}

/// The `-G` source couple naming an issuer KEL event that anchors a TEL event.
///
/// Its issuer prefix is supplied by the registry state, not repeated in the
/// attachment; the host must resolve this exact `(sn, SAID)` in the accepted
/// issuer KEL before the registry fold can authenticate the TEL event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelSource<'a> {
    sn: Number,
    said: Said<'a>,
}

impl<'a> TelSource<'a> {
    /// Construct a source coordinate from a host-accepted TEL record.
    /// The registry fold still checks it against the accepted KEL event.
    #[must_use]
    pub const fn new(sn: Number, said: Said<'a>) -> Self {
        Self { sn, said }
    }

    /// The anchoring KEL event's sequence number.
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// The anchoring KEL event's SAID.
    #[must_use]
    pub const fn said(&self) -> &Said<'_> {
        &self.said
    }
}

impl fmt::Debug for TelMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelMessage")
            .field("body_len", &self.body.len())
            .field("sigs", &self.sigs.len())
            .field("source", &self.source)
            .field("backer_sigs", &self.backer_sigs.len())
            .finish_non_exhaustive()
    }
}

impl<'a> TelMessage<'a> {
    /// Parse one framed TEL registry event message from the head of
    /// `input`, returning the message and the unconsumed remainder.
    ///
    /// The remainder is exactly the bytes after this message's attachments,
    /// so a concatenated stream parses by looping until the remainder is
    /// empty.
    ///
    /// # Errors
    ///
    /// Returns [`EventMessageError::Frame`] if the CESR framing or an
    /// attachment group is malformed or truncated,
    /// [`EventMessageError::Body`] if the body fails strict canonical
    /// deserialization or SAID verification,
    /// [`EventMessageError::BareAttachment`] if the input starts with a
    /// CESR group instead of a message body,
    /// [`EventMessageError::UnexpectedGroup`] for a witness signature group
    /// (a TEL event has no witness set), or any other
    /// [`EventMessageError`] raised by the shared attachment machinery.
    pub fn parse(
        input: &'a [u8],
        limits: MessageLimits,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = frame_one(input, limits.frame)?;
        let Some(payload) = frame.body else {
            return Err(EventMessageError::BareAttachment);
        };
        let message = Self::from_parts(payload, frame.attachments, limits.json, CesrVersion::V1)?;
        Ok((message, frame.rest))
    }

    /// Parse one complete TEL registry event message whose attachment
    /// groups are counted under `genus`'s code table, and return its exact
    /// remainder.
    ///
    /// # Errors
    ///
    /// [`EventMessageError::Scan`] when the stream scanner rejects the
    /// frame, [`EventMessageError::BareAttachment`] when it has no body,
    /// [`EventMessageError::BinaryAttachments`] when binary groups do not
    /// transcode, or the typed body or attachment error.
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(frame.body, &frame.attachments, limits.json, genus)?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        genus: CesrVersion,
    ) -> Result<Self, EventMessageError> {
        let event = TelEvent::deserialize(payload, json)?;
        let mut sigs = Vec::new();
        let mut source = None;
        let mut backer_sigs = Vec::new();
        let rest =
            consume_tel_attachments(attachments, genus, &mut sigs, &mut source, &mut backer_sigs)?;
        if !rest.is_empty() {
            return Err(EventMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        Ok(Self {
            event,
            body: payload,
            sigs,
            source,
            backer_sigs,
        })
    }

    /// The parsed registry event.
    #[must_use]
    pub const fn event(&self) -> &TelEvent<'a> {
        &self.event
    }

    /// The exact serialized span the attached signatures sign, borrowed
    /// from the input.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// The issuer's controller indexed signatures (`-A` `ControllerIdxSigs`).
    #[must_use]
    pub fn sigs(&self) -> &[Siger<'a>] {
        &self.sigs
    }

    /// Last `-G` KEL source couple, matching pinned keripy's TEL parser.
    #[must_use]
    pub const fn source(&self) -> Option<&TelSource<'a>> {
        self.source.as_ref()
    }

    /// Indexed backer receipts (`-B`) over the exact TEL body.
    #[must_use]
    pub fn backer_sigs(&self) -> &[Siger<'a>] {
        &self.backer_sigs
    }
}

/// Route TEL attachment groups while retaining the KEL source coordinate and
/// backer receipts that keripy passes to `Tevery.processEvent`.
fn consume_tel_attachments<'i>(
    input: &'i [u8],
    genus: CesrVersion,
    sigs: &mut Vec<Siger<'static>>,
    source: &mut Option<TelSource<'static>>,
    backer_sigs: &mut Vec<Siger<'static>>,
) -> Result<&'i [u8], EventMessageError> {
    let mut rest = input;
    while let Some(&first) = rest.first() {
        if !matches!(
            ColdCode::detect(first),
            Ok(ColdCode::CesrBase64 | ColdCode::CesrBinary)
        ) {
            break;
        }
        let (group, remainder) = match genus {
            CesrVersion::V1 => CesrGroup::parse(rest)?,
            CesrVersion::V2 => CesrGroup::parse_v2(rest)?,
        };
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    route_tel_group(inner?, sigs, source, backer_sigs)?;
                }
            }
            other => route_tel_group(other, sigs, source, backer_sigs)?,
        }
        rest = remainder;
    }
    Ok(rest)
}

fn route_tel_group(
    group: CesrGroup,
    sigs: &mut Vec<Siger<'static>>,
    source: &mut Option<TelSource<'static>>,
    backer_sigs: &mut Vec<Siger<'static>>,
) -> Result<(), EventMessageError> {
    match group {
        CesrGroup::ControllerIdxSigs(g) => {
            sigs.extend(g.into_vec().map_err(EventMessageError::Frame)?);
        }
        CesrGroup::SealSourceCouples(g) => {
            for (seqner, saider) in g.into_vec().map_err(EventMessageError::Frame)? {
                let raw = seqner.raw();
                if raw.len() > 16 {
                    return Err(EventMessageError::TelSourceSnOutOfRange {
                        qb64: seqner.to_qb64(),
                    });
                }
                let sn = raw
                    .iter()
                    .fold(0u128, |n, byte| (n << 8) | u128::from(*byte));
                *source = Some(TelSource {
                    sn: Number::new(sn),
                    said: Said::from_matter(saider),
                });
            }
        }
        CesrGroup::WitnessIdxSigs(g) => {
            backer_sigs.extend(g.into_vec().map_err(EventMessageError::Frame)?);
        }
        other => {
            return Err(EventMessageError::UnexpectedGroup {
                group: group_name(&other),
            });
        }
    }
    Ok(())
}

/// An exn exchange envelope message as received from the wire: the parsed
/// envelope, the exact byte span its signatures sign, and the sender's
/// attached indexed signatures.
///
/// Constructed only by [`ExnMessage::parse`], so `body` is by construction
/// the span `exn` was deserialized from. The lifetime discipline matches
/// [`EventMessage`]: `body` borrows the input, everything else is owned
/// (`'static` detached at parse).
///
/// An exn envelope is signed by the sender's current keys (keripy's
/// `messagize` attaches `ControllerIdxSigs`). `-L` pathed material is retained
/// for IPEX proof binding. A `-B` witness group is rejected at parse: an
/// exchange envelope has no witness set for witness signatures to verify
/// against.
pub struct ExnMessage<'a> {
    exn: Exn<'a>,
    body: &'a [u8],
    sigs: Vec<Siger<'a>>,
    pathed: Vec<PathedAttachment>,
}

/// One structurally parsed EXN pathed-material couple (`-L`, genus 2.00 `-P`).
///
/// A SAD path and the attachment groups that follow it; a group holding
/// several couples yields one value per couple. Authentication and binding
/// to an embedded SAD are protocol decisions.
#[derive(Debug)]
pub struct PathedAttachment {
    path_qb64: String,
    material: Vec<u8>,
    genus: CesrVersion,
}

impl PathedAttachment {
    /// Canonical qualified CESR path. The selected IPEX verifier currently
    /// binds only the pinned V1 `e.acdc` path.
    #[must_use]
    pub fn path_qb64(&self) -> &str {
        &self.path_qb64
    }

    /// Nested CESR material after the path primitive, structurally parsed
    /// but not yet authenticated against its embedded body.
    #[must_use]
    pub fn material(&self) -> &[u8] {
        &self.material
    }

    /// The counter code table the material's groups are counted under.
    #[must_use]
    pub const fn genus(&self) -> CesrVersion {
        self.genus
    }

    /// Read one controller signature group (`-A`, genus 2.00 `-K`) from
    /// this path's material. The caller still binds those signatures to the
    /// intended embedded body and historical signer state.
    ///
    /// # Errors
    ///
    /// Rejects a different group kind, malformed signatures or extra material.
    pub fn controller_signatures(&self) -> Result<Vec<Siger<'static>>, EventMessageError> {
        let (group, rest) = match self.genus {
            CesrVersion::V1 => CesrGroup::parse(&self.material)?,
            CesrVersion::V2 => CesrGroup::parse_v2(&self.material)?,
        };
        let CesrGroup::ControllerIdxSigs(signatures) = group else {
            return Err(EventMessageError::InvalidPathedMaterial {
                reason: "path does not carry controller signatures",
            });
        };
        if !rest.is_empty() {
            return Err(EventMessageError::InvalidPathedMaterial {
                reason: "extra material after controller signatures",
            });
        }
        signatures.into_vec().map_err(EventMessageError::Frame)
    }
}

impl fmt::Debug for ExnMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExnMessage")
            .field("body_len", &self.body.len())
            .field("sigs", &self.sigs.len())
            .field("pathed", &self.pathed.len())
            .finish_non_exhaustive()
    }
}

impl<'a> ExnMessage<'a> {
    /// Parse one framed exn exchange envelope message from the head of
    /// `input`, returning the message and the unconsumed remainder.
    ///
    /// The remainder is exactly the bytes after this message's attachments,
    /// so a concatenated stream parses by looping until the remainder is
    /// empty.
    ///
    /// # Errors
    ///
    /// Returns [`EventMessageError::Frame`] if the CESR framing or an
    /// attachment group is malformed or truncated,
    /// [`EventMessageError::Body`] if the body fails strict canonical
    /// deserialization or SAID verification,
    /// [`EventMessageError::BareAttachment`] if the input starts with a CESR
    /// group instead of a message body,
    /// [`EventMessageError::UnexpectedGroup`] for a witness signature group
    /// (an exn envelope has no witness set), or any other
    /// [`EventMessageError`] raised by the shared attachment machinery.
    pub fn parse(
        input: &'a [u8],
        limits: MessageLimits,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = frame_one(input, limits.frame)?;
        let Some(payload) = frame.body else {
            return Err(EventMessageError::BareAttachment);
        };
        let message = Self::from_parts(
            payload,
            frame.attachments,
            limits.json,
            ExnAttachmentGrammar::Genus1(limits.frame),
        )?;
        Ok((message, frame.rest))
    }

    /// Parse one complete exn message whose attachment groups are counted
    /// under `genus`'s code table, and return its exact remainder. The body
    /// may be KERI 1.0 or KERI 2.00 in either genus.
    ///
    /// The signature budget of `limits.work` is enforced by the stream
    /// scanner over the whole frame, pathed material (`-L`, genus 2.00 `-P`)
    /// included.
    ///
    /// # Errors
    ///
    /// [`EventMessageError::Scan`] when the stream scanner rejects the
    /// frame, [`EventMessageError::BareAttachment`] when it has no body,
    /// [`EventMessageError::BinaryAttachments`] when binary groups do not
    /// transcode, or the typed body or attachment error.
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(
            frame.body,
            &frame.attachments,
            limits.json,
            ExnAttachmentGrammar::of(genus, limits.work),
        )?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        grammar: ExnAttachmentGrammar,
    ) -> Result<Self, EventMessageError> {
        let exn = Exn::deserialize(payload, json)?;
        let mut sigs = Vec::new();
        let mut pathed = Vec::new();
        let rest = consume_exn_attachments(attachments, &mut sigs, &mut pathed, grammar)?;
        if !rest.is_empty() {
            return Err(EventMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        Ok(Self {
            exn,
            body: payload,
            sigs,
            pathed,
        })
    }

    /// The parsed exchange envelope.
    #[must_use]
    pub const fn exn(&self) -> &Exn<'a> {
        &self.exn
    }

    /// The exact serialized span the attached signatures sign, borrowed
    /// from the input.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// The sender's controller indexed signatures (`-A`
    /// `ControllerIdxSigs`).
    #[must_use]
    pub fn sigs(&self) -> &[Siger<'a>] {
        &self.sigs
    }

    /// Structurally parsed pathed material (`-L`, genus 2.00 `-P`), one
    /// entry per `(path, attachments)` couple in wire order. Callers must
    /// bind each path and its signatures to the corresponding embedded SAD
    /// before trusting it.
    #[must_use]
    pub fn pathed(&self) -> &[PathedAttachment] {
        &self.pathed
    }
}

/// The attachment grammar an exn frame is read under.
#[derive(Clone, Copy)]
enum ExnAttachmentGrammar {
    /// Genus 1.00 groups, with `-L` pathed material bounded by the limits.
    Genus1(FrameLimits),
    /// Genus 2.00 groups; the stream scanner already enforced the work
    /// limits over the whole frame.
    Genus2,
}

impl ExnAttachmentGrammar {
    /// The grammar of a frame the stream scanner admitted under `genus`.
    fn of(genus: CesrVersion, work: FrameWorkLimits) -> Self {
        match genus {
            CesrVersion::V1 => Self::Genus1(work.into()),
            CesrVersion::V2 => Self::Genus2,
        }
    }

    /// The counter code table the grammar's groups are counted under.
    const fn genus(self) -> CesrVersion {
        match self {
            Self::Genus1(_) => CesrVersion::V1,
            Self::Genus2 => CesrVersion::V2,
        }
    }
}

fn consume_exn_attachments<'a>(
    input: &'a [u8],
    sigs: &mut Vec<Siger<'static>>,
    pathed: &mut Vec<PathedAttachment>,
    grammar: ExnAttachmentGrammar,
) -> Result<&'a [u8], EventMessageError> {
    let mut rest = input;
    let mut used_signatures = 0;
    while let Some(&first) = rest.first() {
        if !matches!(
            ColdCode::detect(first),
            Ok(ColdCode::CesrBase64 | ColdCode::CesrBinary)
        ) {
            break;
        }
        let (group, remainder) = match grammar {
            ExnAttachmentGrammar::Genus1(_) => CesrGroup::parse(rest)?,
            ExnAttachmentGrammar::Genus2 => CesrGroup::parse_v2(rest)?,
        };
        let mut route = |inner: CesrGroup| match grammar {
            ExnAttachmentGrammar::Genus1(limits) => {
                route_exn_group(inner, sigs, pathed, limits, &mut used_signatures)
            }
            ExnAttachmentGrammar::Genus2 => route_exn_group_v2(inner, sigs, pathed),
        };
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    route(inner?)?;
                }
            }
            other => route(other)?,
        }
        rest = remainder;
    }
    Ok(rest)
}

/// Route one genus 2.00 exn group: the sender's controller signatures or
/// pathed material. The stream scanner already bounded the frame's groups
/// and signatures, so a couple's groups are only sized here.
fn route_exn_group_v2(
    group: CesrGroup,
    sigs: &mut Vec<Siger<'static>>,
    pathed: &mut Vec<PathedAttachment>,
) -> Result<(), EventMessageError> {
    match group {
        CesrGroup::ControllerIdxSigs(signature_group) => {
            sigs.extend(
                signature_group
                    .into_vec()
                    .map_err(EventMessageError::Frame)?,
            );
            Ok(())
        }
        CesrGroup::PathedMaterialCouples(frame) => {
            let mut rest = frame.raw_bytes();
            while !rest.is_empty() {
                let couple = PathedCouple::split(rest, |groups| {
                    let (_, after) = CesrGroup::parse_v2(groups)?;
                    span_before(groups, after)
                })?;
                rest = couple.rest;
                pathed.push(couple.into_attachment(CesrVersion::V2));
            }
            Ok(())
        }
        other => Err(EventMessageError::UnexpectedGroup {
            group: group_name(&other),
        }),
    }
}

fn route_exn_group(
    group: CesrGroup,
    sigs: &mut Vec<Siger<'static>>,
    pathed: &mut Vec<PathedAttachment>,
    limits: FrameLimits,
    used_signatures: &mut usize,
) -> Result<(), EventMessageError> {
    match group {
        CesrGroup::ControllerIdxSigs(signature_group) => {
            let signatures = signature_group
                .into_vec()
                .map_err(EventMessageError::Frame)?;
            let actual = used_signatures
                .checked_add(signatures.len())
                .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
            if actual > limits.max_signatures {
                return Err(ParseError::LimitExceeded {
                    kind: LimitKind::Signatures,
                    limit: limits.max_signatures,
                    actual,
                }
                .into());
            }
            *used_signatures = actual;
            sigs.extend(signatures);
            Ok(())
        }
        CesrGroup::PathedMaterialCouples(frame) => {
            *used_signatures =
                parse_pathed_material(frame.raw_bytes(), limits, *used_signatures, pathed)?;
            Ok(())
        }
        other => Err(EventMessageError::UnexpectedGroup {
            group: group_name(&other),
        }),
    }
}

/// Split one pathed-material payload into its SAD path (a CESR base64
/// string label, keripy `Pather`) and the non-empty material after it.
fn split_path(raw: &[u8]) -> Result<(String, &[u8]), EventMessageError> {
    let path = MatterBuilder::new()
        .from_qualified_base64(raw)
        .map_err(|_err| EventMessageError::InvalidPathedMaterial {
            reason: "invalid path primitive",
        })?
        .narrow::<LabelerCode>()
        .map_err(|_err| EventMessageError::InvalidPathedMaterial {
            reason: "path must be a CESR label",
        })?;
    if !matches!(
        path.code(),
        LabelerCode::StrB64_L0
            | LabelerCode::StrB64_L1
            | LabelerCode::StrB64_L2
            | LabelerCode::StrB64Big_L0
            | LabelerCode::StrB64Big_L1
            | LabelerCode::StrB64Big_L2
    ) {
        return Err(EventMessageError::InvalidPathedMaterial {
            reason: "path must be a CESR base64 string",
        });
    }
    let path_qb64 = path.to_qb64();
    let material = raw
        .get(path_qb64.len()..)
        .ok_or(EventMessageError::InvalidPathedMaterial {
            reason: "path extends beyond group",
        })?;
    if material.is_empty() {
        return Err(EventMessageError::InvalidPathedMaterial {
            reason: "path has no material",
        });
    }
    Ok((path_qb64, material))
}

/// The lead byte of every text-domain counter: a group opens with it, a
/// primitive never does.
const COUNTER_LEAD: u8 = b'-';

/// `whole.len() - tail.len()` for a `tail` of `whole`, checked.
fn span_before(whole: &[u8], tail: &[u8]) -> Result<usize, EventMessageError> {
    whole
        .len()
        .checked_sub(tail.len())
        .ok_or_else(|| ParseError::Overflow(SpanKind::GroupSpan).into())
}

/// The `(path, attachments)` couple at the head of a pathed-material
/// payload. keripy writes one couple per group (`peer/exchanging.py`
/// `exchange`); the group counts quadlets, so further couples may follow,
/// each opening where a primitive succeeds the previous couple's groups.
struct PathedCouple<'p> {
    path_qb64: String,
    /// The couple's attachment groups, never empty.
    material: &'p [u8],
    /// The payload after the couple.
    rest: &'p [u8],
}

impl<'p> PathedCouple<'p> {
    /// Split the couple at the head of `raw`; `group_len` sizes the group at
    /// the head of its argument.
    fn split(
        raw: &'p [u8],
        mut group_len: impl FnMut(&'p [u8]) -> Result<usize, EventMessageError>,
    ) -> Result<Self, EventMessageError> {
        let (path_qb64, groups) = split_path(raw)?;
        let mut rest = groups;
        while rest.first() == Some(&COUNTER_LEAD) {
            let len = group_len(rest)?;
            rest = rest
                .get(len..)
                .ok_or(ParseError::Truncated { missing: 1 })?;
        }
        let material = groups
            .get(..span_before(groups, rest)?)
            .ok_or(ParseError::Truncated { missing: 1 })?;
        if material.is_empty() {
            return Err(EventMessageError::InvalidPathedMaterial {
                reason: "path has no material",
            });
        }
        Ok(Self {
            path_qb64,
            material,
            rest,
        })
    }

    fn into_attachment(self, genus: CesrVersion) -> PathedAttachment {
        PathedAttachment {
            path_qb64: self.path_qb64,
            material: self.material.to_vec(),
            genus,
        }
    }
}

/// Read every couple of one genus 1.00 pathed-material payload under the
/// frame limits, appending to `pathed`; returns the frame's signature count
/// after the payload, `prior_signatures` included.
fn parse_pathed_material(
    raw: &[u8],
    limits: FrameLimits,
    prior_signatures: usize,
    pathed: &mut Vec<PathedAttachment>,
) -> Result<usize, EventMessageError> {
    let mut rest = raw;
    let mut groups = 0_usize;
    let mut signatures = prior_signatures;
    while !rest.is_empty() {
        if pathed.len() >= limits.max_attachment_groups {
            return Err(EventMessageError::InvalidPathedMaterial {
                reason: "too many pathed groups",
            });
        }
        let couple = PathedCouple::split(rest, |material| {
            if groups >= limits.max_nested_groups {
                return Err(EventMessageError::InvalidPathedMaterial {
                    reason: "too many material groups",
                });
            }
            let exceeded = |actual| ParseError::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: limits.max_signatures,
                actual,
            };
            let remaining = FrameLimits {
                max_signatures: limits
                    .max_signatures
                    .checked_sub(signatures)
                    .ok_or_else(|| exceeded(signatures))?,
                ..limits
            };
            let (len, counted) =
                remaining
                    .scan_group_v1(material)
                    .map_err(|error| match error {
                        ParseError::LimitExceeded {
                            kind: LimitKind::Signatures,
                            actual,
                            ..
                        } => signatures
                            .checked_add(actual)
                            .map_or(ParseError::Overflow(SpanKind::ElementCount), exceeded),
                        other => other,
                    })?;
            signatures = signatures
                .checked_add(counted)
                .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
            groups = groups
                .checked_add(1)
                .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
            Ok(len)
        })?;
        rest = couple.rest;
        pathed.push(couple.into_attachment(CesrVersion::V1));
    }
    Ok(signatures)
}

/// One non-transferable endorsement (a `-C` `NonTransReceiptCouples`
/// element): the endorser's key prefix and its non-indexed signature over
/// the receipted event's serialized bytes.
///
/// The prefix IS the verification key — which is why a transferable prefix
/// in this position is rejected at parse
/// ([`ReceiptMessageError::TransferableCouple`]).
#[derive(Debug)]
pub struct ReceiptCouple<'a> {
    receiptor: BasicPrefix<'a>,
    signature: Cigar<'a>,
}

impl<'a> ReceiptCouple<'a> {
    /// The endorser's non-transferable key prefix.
    #[must_use]
    pub const fn receiptor(&self) -> &BasicPrefix<'a> {
        &self.receiptor
    }

    /// The non-indexed signature over the receipted event's bytes.
    #[must_use]
    pub const fn signature(&self) -> &Cigar<'a> {
        &self.signature
    }
}

/// One transferable endorsement (a `-F` `TransIdxSigGroups` element).
///
/// Carries the endorser's identifier, the establishment coordinate
/// `(sn, said)` whose keys signed, and the indexed signatures over the
/// receipted event's serialized bytes.
///
/// Verifying one requires the endorser's establishment event at that
/// coordinate — host-supplied evidence, the K5 judge's input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferableReceipt<'a> {
    receiptor: Identifier<'a>,
    sn: Number,
    said: Said<'a>,
    signatures: Vec<Siger<'a>>,
}

impl TransferableReceipt<'static> {
    /// Lift every element of one `-F`/`-X` group: the endorser prefix,
    /// its establishment coordinate and the nested signatures.
    fn from_group(group: TransIdxSigGroups) -> Result<Vec<Self>, ReceiptMessageError> {
        group
            .into_vec()
            .map_err(ReceiptMessageError::Frame)?
            .into_iter()
            .map(|(prefixer, seqner, saider, sigs)| {
                Ok(Self {
                    receiptor: endorser_identifier(prefixer)?,
                    sn: seqner_number(&seqner)?,
                    said: Said::from_matter(saider),
                    signatures: sigs.into_vec().map_err(ReceiptMessageError::Frame)?,
                })
            })
            .collect()
    }
}

impl<'a> TransferableReceipt<'a> {
    /// The endorser's identifier (basic or self-addressing derivation).
    #[must_use]
    pub const fn receiptor(&self) -> &Identifier<'a> {
        &self.receiptor
    }

    /// Sequence number of the endorser's establishment event.
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// SAID of the endorser's establishment event.
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        &self.said
    }

    /// Indexed signatures, indexed into that establishment event's key
    /// list.
    #[must_use]
    pub fn signatures(&self) -> &[Siger<'a>] {
        &self.signatures
    }
}

/// A receipt message as received from the wire: the parsed receipt body,
/// the exact byte span it was parsed from, and its endorsement groups.
///
/// Constructed only by [`ReceiptMessage::parse`] (directly or via
/// [`Message::parse`]), which guarantees at least one endorsement group is
/// present — a bare receipt body endorses nothing.
///
/// The lifetime `'a` is carried by `body` alone, exactly as on
/// [`EventMessage`]: everything else is owned and effectively `'static`.
pub struct ReceiptMessage<'a> {
    receipt: Receipt<'a>,
    body: &'a [u8],
    couples: Vec<ReceiptCouple<'a>>,
    wigs: Vec<Siger<'a>>,
    trans_receipts: Vec<TransferableReceipt<'a>>,
}

impl fmt::Debug for ReceiptMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptMessage")
            .field("body_len", &self.body.len())
            .field("couples", &self.couples.len())
            .field("wigs", &self.wigs.len())
            .field("trans_receipts", &self.trans_receipts.len())
            .finish_non_exhaustive()
    }
}

impl<'a> ReceiptMessage<'a> {
    /// Parse one framed receipt message from the head of `input`,
    /// returning the message and the unconsumed remainder.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptMessageError::Frame`] if the CESR framing or an
    /// attachment group is malformed or truncated,
    /// [`ReceiptMessageError::Body`] if the body fails strict canonical
    /// deserialization (including a non-`rct` `t` field),
    /// [`ReceiptMessageError::BareAttachment`] if the input starts with a
    /// CESR group instead of a body,
    /// [`ReceiptMessageError::MissingEndorsement`] if no endorsement group
    /// is attached (keripy's parser refuses the same shape,
    /// `parsing.py:1434` at the pin),
    /// [`ReceiptMessageError::TransferableCouple`] if a couple carries a
    /// transferable prefix, or
    /// [`ReceiptMessageError::UnexpectedGroup`] for an attachment group
    /// that cannot belong to a receipt message.
    pub fn parse(
        input: &'a [u8],
        limits: MessageLimits,
    ) -> Result<(Self, &'a [u8]), ReceiptMessageError> {
        let frame = frame_one(input, limits.frame)?;
        let Some(payload) = frame.body else {
            return Err(ReceiptMessageError::BareAttachment);
        };
        let message = Self::from_parts(payload, frame.attachments, limits.json, CesrVersion::V1)?;
        Ok((message, frame.rest))
    }

    /// Parse one complete receipt message whose endorsement groups are
    /// counted under `genus`'s code table, and return its exact remainder.
    /// The receipt body is KERI 1.0 in either genus.
    ///
    /// # Errors
    ///
    /// [`ReceiptMessageError::Scan`] when the stream scanner rejects the
    /// frame, [`ReceiptMessageError::BareAttachment`] when it has no body,
    /// [`ReceiptMessageError::BinaryAttachments`] when binary groups do not
    /// transcode, or the typed body or attachment error of [`Self::parse`].
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), ReceiptMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(frame.body, &frame.attachments, limits.json, genus)?;
        Ok((message, frame.rest))
    }

    fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        genus: CesrVersion,
    ) -> Result<Self, ReceiptMessageError> {
        let receipt = Receipt::deserialize(payload, json)?;
        let mut couples = Vec::new();
        let mut wigs = Vec::new();
        let mut trans_receipts = Vec::new();
        let rest = consume_receipt_attachments(
            attachments,
            genus,
            &mut couples,
            &mut wigs,
            &mut trans_receipts,
        )?;
        if !rest.is_empty() {
            return Err(ReceiptMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        if couples.is_empty() && wigs.is_empty() && trans_receipts.is_empty() {
            return Err(ReceiptMessageError::MissingEndorsement);
        }
        Ok(Self {
            receipt,
            body: payload,
            couples,
            wigs,
            trans_receipts,
        })
    }

    /// The parsed receipt body.
    #[must_use]
    pub const fn receipt(&self) -> &Receipt<'a> {
        &self.receipt
    }

    /// The exact serialized receipt-body span, borrowed from the input.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Non-transferable endorsements (`-C` `NonTransReceiptCouples`).
    #[must_use]
    pub fn couples(&self) -> &[ReceiptCouple<'a>] {
        &self.couples
    }

    /// Witness indexed signatures (`-B` `WitnessIdxSigs`), indexed into the
    /// receipted event's governing witness set.
    #[must_use]
    pub fn wigs(&self) -> &[Siger<'a>] {
        &self.wigs
    }

    /// Transferable endorsements (`-F` `TransIdxSigGroups`).
    #[must_use]
    pub fn trans_receipts(&self) -> &[TransferableReceipt<'a>] {
        &self.trans_receipts
    }
}

/// Route the attachment region following a receipt body into its typed
/// endorsement groups, returning the unconsumed remainder. The walk is the
/// same iterative one as [`consume_attachments`]; only the routing differs.
fn consume_receipt_attachments<'i>(
    input: &'i [u8],
    genus: CesrVersion,
    couples: &mut Vec<ReceiptCouple<'static>>,
    wigs: &mut Vec<Siger<'static>>,
    trans_receipts: &mut Vec<TransferableReceipt<'static>>,
) -> Result<&'i [u8], ReceiptMessageError> {
    let mut rest = input;
    while let Some(&first) = rest.first() {
        if !matches!(
            ColdCode::detect(first),
            Ok(ColdCode::CesrBase64 | ColdCode::CesrBinary)
        ) {
            break;
        }
        let (group, remainder) = match genus {
            CesrVersion::V1 => CesrGroup::parse(rest)?,
            CesrVersion::V2 => CesrGroup::parse_v2(rest)?,
        };
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    route_receipt_group(inner?, couples, wigs, trans_receipts)?;
                }
            }
            other => route_receipt_group(other, couples, wigs, trans_receipts)?,
        }
        rest = remainder;
    }
    Ok(rest)
}

/// Route one endorsement-bearing group; anything else cannot belong to a
/// receipt message (keripy's rct extraction set: cigars, wigers, tsgs —
/// `parsing.py:1434` at the pin).
fn route_receipt_group(
    group: CesrGroup,
    couples: &mut Vec<ReceiptCouple<'static>>,
    wigs: &mut Vec<Siger<'static>>,
    trans_receipts: &mut Vec<TransferableReceipt<'static>>,
) -> Result<(), ReceiptMessageError> {
    match group {
        CesrGroup::NonTransReceiptCouples(g) => {
            for (prefixer, signature) in g.into_vec().map_err(ReceiptMessageError::Frame)? {
                if prefixer.code().is_transferable() {
                    return Err(ReceiptMessageError::TransferableCouple {
                        prefix: prefixer.to_qb64(),
                    });
                }
                couples.push(ReceiptCouple {
                    receiptor: BasicPrefix::from_matter(prefixer),
                    signature,
                });
            }
            Ok(())
        }
        CesrGroup::WitnessIdxSigs(g) => {
            wigs.extend(g.into_vec().map_err(ReceiptMessageError::Frame)?);
            Ok(())
        }
        CesrGroup::TransIdxSigGroups(g) => {
            trans_receipts.extend(TransferableReceipt::from_group(g)?);
            Ok(())
        }
        other => Err(ReceiptMessageError::UnexpectedGroup {
            group: group_name(&other),
        }),
    }
}

/// Lift a wide endorser prefix into an [`Identifier`]: a verification-key
/// code is a basic derivation, a digest code a self-addressing one — the
/// same admission rule the stream layer's element grammar enforces,
/// re-checked at this module's boundary.
fn endorser_identifier(
    prefixer: Matter<'static, MatterCode>,
) -> Result<Identifier<'static>, ReceiptMessageError> {
    if VerKeyCode::try_from(*prefixer.code()).is_ok() {
        let key = prefixer.narrow::<VerKeyCode>().map_err(|e| {
            ReceiptMessageError::Frame(ParseError::UnexpectedCodeType {
                expected: "VerKeyCode",
                source: e,
            })
        })?;
        return Ok(Identifier::Basic(BasicPrefix::from_matter(key)));
    }
    prefixer
        .narrow::<DigestCode>()
        .map(|digest| Identifier::SelfAddressing(Said::from_matter(digest)))
        .map_err(|e| {
            ReceiptMessageError::Frame(ParseError::UnexpectedCodeType {
                expected: "VerKeyCode or DigestCode",
                source: e,
            })
        })
}

/// Lift a seqner primitive into an ordinal [`Number`]: the raw big-endian
/// value, whatever number code carried it (keripy emits minimal `Number`
/// codes in `messagize` and 16-byte `Seqner`s elsewhere).
fn seqner_number(seqner: &Matter<'_, MatterCode>) -> Result<Number, ReceiptMessageError> {
    let raw = seqner.raw();
    if raw.len() > 16 {
        return Err(ReceiptMessageError::EndorserSnOutOfRange {
            qb64: seqner.to_qb64(),
        });
    }
    let value = raw
        .iter()
        .try_fold(0u128, |acc, byte| {
            acc.checked_shl(8)
                .map(|shifted| shifted | u128::from(*byte))
        })
        .ok_or_else(|| ReceiptMessageError::EndorserSnOutOfRange {
            qb64: seqner.to_qb64(),
        })?;
    Ok(Number::new(value))
}

/// Route the attachment region following an event body into controller and
/// witness indexed signatures, returning the unconsumed remainder.
///
/// Consumes consecutive top-level CESR groups, counted under `genus`'s code
/// table, until the input ends or the next byte is not a CESR cold start
/// (i.e. the next message's body begins).
/// A top-level `-V` attachment frame delimits its own contents by quadlet
/// count; its inner groups are routed one level deep, keeping the walk
/// iterative.
fn consume_attachments<'i, S: Extend<Siger<'static>>>(
    input: &'i [u8],
    genus: CesrVersion,
    sigs: &mut S,
    wigs: &mut S,
) -> Result<&'i [u8], EventMessageError> {
    let mut rest = input;
    while let Some(&first) = rest.first() {
        if !matches!(
            ColdCode::detect(first),
            Ok(ColdCode::CesrBase64 | ColdCode::CesrBinary)
        ) {
            break;
        }
        let (group, remainder) = match genus {
            CesrVersion::V1 => CesrGroup::parse(rest)?,
            CesrVersion::V2 => CesrGroup::parse_v2(rest)?,
        };
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    route_signature_group(inner?, sigs, wigs)?;
                }
            }
            other => route_signature_group(other, sigs, wigs)?,
        }
        rest = remainder;
    }
    Ok(rest)
}

/// Route one signature-bearing group; anything else cannot belong to a key
/// event message.
fn route_signature_group<S: Extend<Siger<'static>>>(
    group: CesrGroup,
    sigs: &mut S,
    wigs: &mut S,
) -> Result<(), EventMessageError> {
    match group {
        CesrGroup::ControllerIdxSigs(g) => {
            sigs.extend(g.into_vec().map_err(EventMessageError::Frame)?);
            Ok(())
        }
        CesrGroup::WitnessIdxSigs(g) => {
            wigs.extend(g.into_vec().map_err(EventMessageError::Frame)?);
            Ok(())
        }
        other => Err(EventMessageError::UnexpectedGroup {
            group: group_name(&other),
        }),
    }
}

/// The [`CesrGroup`] variant name, for [`EventMessageError::UnexpectedGroup`].
const fn group_name(group: &CesrGroup) -> &'static str {
    match group {
        CesrGroup::ControllerIdxSigs(_) => "ControllerIdxSigs",
        CesrGroup::WitnessIdxSigs(_) => "WitnessIdxSigs",
        CesrGroup::NonTransReceiptCouples(_) => "NonTransReceiptCouples",
        CesrGroup::TransReceiptQuadruples(_) => "TransReceiptQuadruples",
        CesrGroup::FirstSeenReplayCouples(_) => "FirstSeenReplayCouples",
        CesrGroup::TransIdxSigGroups(_) => "TransIdxSigGroups",
        CesrGroup::SealSourceCouples(_) => "SealSourceCouples",
        CesrGroup::TransLastIdxSigGroups(_) => "TransLastIdxSigGroups",
        CesrGroup::SealSourceTriples(_) => "SealSourceTriples",
        CesrGroup::PathedMaterialCouples(_) => "PathedMaterialCouples",
        CesrGroup::AttachmentGroup(_) => "AttachmentGroup",
        CesrGroup::GenericGroup(_) => "GenericGroup",
        CesrGroup::BodyWithAttachmentGroup(_) => "BodyWithAttachmentGroup",
        CesrGroup::NonNativeBodyGroup(_) => "NonNativeBodyGroup",
        CesrGroup::ESSRPayloadGroup(_) => "ESSRPayloadGroup",
        CesrGroup::DatagramSegmentGroup(_) => "DatagramSegmentGroup",
        CesrGroup::ESSRWrapperGroup(_) => "ESSRWrapperGroup",
        CesrGroup::FixBodyGroup(_) => "FixBodyGroup",
        CesrGroup::MapBodyGroup(_) => "MapBodyGroup",
        CesrGroup::GenericMapGroup(_) => "GenericMapGroup",
        CesrGroup::GenericListGroup(_) => "GenericListGroup",
        CesrGroup::DigestSealSingles(_) => "DigestSealSingles",
        CesrGroup::MerkleRootSealSingles(_) => "MerkleRootSealSingles",
        CesrGroup::SealSourceLastSingles(_) => "SealSourceLastSingles",
        CesrGroup::BackerRegistrarSealCouples(_) => "BackerRegistrarSealCouples",
        CesrGroup::TypedDigestSealCouples(_) => "TypedDigestSealCouples",
        CesrGroup::BlindedStateQuadruples(_) => "BlindedStateQuadruples",
        CesrGroup::BoundStateSextuples(_) => "BoundStateSextuples",
        CesrGroup::TypedMediaQuadruples(_) => "TypedMediaQuadruples",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: panics acceptable"
)]
mod tests {
    use core::num::NonZeroUsize;

    use super::*;
    use crate::builder::icp::InceptionBuilder;
    use crate::builder::ixn::InteractionBuilder;
    use crate::serialize::SerializedEvent;
    use alloc::string::String;
    use alloc::vec::Vec;
    use cesr::core::counter::CounterCodeV1;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::IndexedSigCode;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::crypto::{Ed25519, KeyPair, digest};
    use cesr_stream::error::ParseError;
    use keri_events::SigningThreshold;

    fn build_siger_qb64(index: u32) -> Vec<u8> {
        IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap()
            .to_qb64()
            .into_bytes()
    }

    fn build_counter_qb64(code: CounterCodeV1, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let soft = cesr::b64::encode_int(count, NonZeroUsize::new(code.soft_size()).unwrap());
        let mut out = String::from(hard);
        out.push_str(&soft);
        out.into_bytes()
    }

    /// A genuine builder-produced inception body (valid SAID) to frame under test.
    fn build_icp_body() -> SerializedEvent {
        let kp = KeyPair::<Ed25519>::generate().unwrap();
        let verfer = kp.verfer(VerKeyCode::Ed25519).unwrap().into_static();
        let next = digest(DigestCode::Blake3_256, &verfer.to_qb64b()).unwrap();
        InceptionBuilder::new()
            .keys(vec![verfer.into()])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next.into()])
            .next_threshold(SigningThreshold::Simple(1))
            .build()
            .unwrap()
    }

    /// One controller-sig group (`-A` counter + `count` sigers), bare.
    fn controller_sigs_group(count: u32) -> Vec<u8> {
        let mut out = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, count);
        for i in 0..count {
            out.extend_from_slice(&build_siger_qb64(i));
        }
        out
    }

    /// Wrap an attachment payload in a `-V` frame (count in quadlets).
    fn framed(payload: &[u8]) -> Vec<u8> {
        assert_eq!(payload.len() % 4, 0, "attachments are whole quadlets");
        let quadlets = u32::try_from(payload.len() / 4).unwrap();
        let mut out = build_counter_qb64(CounterCodeV1::AttachmentGroup, quadlets);
        out.extend_from_slice(payload);
        out
    }

    /// keripy `messagize` shape: body + framed controller sigs.
    fn framed_message(body: &[u8], sig_count: u32) -> Vec<u8> {
        let mut msg = body.to_vec();
        msg.extend_from_slice(&framed(&controller_sigs_group(sig_count)));
        msg
    }

    // ── Round-trip / sequence ────────────────────────────────────────────

    #[test]
    fn parses_framed_message_and_routes_controller_sigs() {
        let body = build_icp_body();
        let msg = framed_message(body.as_bytes(), 2);

        let (parsed, rest) = EventMessage::parse(&msg, test_message_limits()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(parsed.body(), body.as_bytes());
        assert_eq!(parsed.sigs().len(), 2);
        assert!(parsed.wigs().is_empty());
        assert!(matches!(parsed.event(), KeriEvent::Inception(_)));
    }

    #[test]
    fn parses_bare_layout_and_routes_witness_sigs() {
        let body = build_icp_body();
        let mut msg = body.as_bytes().to_vec();
        msg.extend_from_slice(&controller_sigs_group(1));
        msg.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
        msg.extend_from_slice(&build_siger_qb64(0));

        let (parsed, rest) = EventMessage::parse(&msg, test_message_limits()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(parsed.sigs().len(), 1);
        assert_eq!(parsed.wigs().len(), 1);
    }

    #[test]
    fn framed_witness_sigs_route_to_wigs() {
        let body = build_icp_body();
        let mut attachment = controller_sigs_group(1);
        attachment.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 2));
        attachment.extend_from_slice(&build_siger_qb64(0));
        attachment.extend_from_slice(&build_siger_qb64(1));
        let mut msg = body.as_bytes().to_vec();
        msg.extend_from_slice(&framed(&attachment));

        let (parsed, rest) = EventMessage::parse(&msg, test_message_limits()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(parsed.sigs().len(), 1);
        assert_eq!(parsed.wigs().len(), 2);
    }

    #[test]
    fn multi_message_stream_parses_in_a_loop_with_exact_remainders() {
        let icp = build_icp_body();
        let prefix = icp.identifier().unwrap();
        let ixn = InteractionBuilder::new()
            .prefix(prefix.clone())
            .prior_event_said(icp.said().clone().into_static())
            .sn(1)
            .build()
            .unwrap();

        let first = framed_message(icp.as_bytes(), 1);
        let second = framed_message(ixn.as_bytes(), 1);
        let mut stream = first;
        stream.extend_from_slice(&second);

        let (msg1, rest1) = EventMessage::parse(&stream, test_message_limits()).unwrap();
        assert_eq!(msg1.body(), icp.as_bytes());
        assert_eq!(rest1, second.as_slice(), "remainder is exactly message 2");
        let (msg2, rest2) = EventMessage::parse(rest1, test_message_limits()).unwrap();
        assert_eq!(msg2.body(), ixn.as_bytes());
        assert!(matches!(msg2.event(), KeriEvent::Interaction(_)));
        assert!(rest2.is_empty());
    }

    #[test]
    fn body_borrows_the_input_buffer() {
        let body = build_icp_body();
        let msg = framed_message(body.as_bytes(), 1);
        let (parsed, _) = EventMessage::parse(&msg, test_message_limits()).unwrap();
        assert_eq!(
            parsed.body().as_ptr(),
            msg.as_ptr(),
            "body must be the zero-copy head of the input"
        );
    }

    #[test]
    fn event_with_no_attachments_parses_with_empty_sigs() {
        let body = build_icp_body();
        let (parsed, rest) = EventMessage::parse(body.as_bytes(), test_message_limits()).unwrap();
        assert!(rest.is_empty());
        assert!(parsed.sigs().is_empty());
        assert!(parsed.wigs().is_empty());
    }

    // ── Defensive boundaries ─────────────────────────────────────────────

    #[test]
    fn bare_attachment_input_is_rejected() {
        let input = controller_sigs_group(1);
        let err = EventMessage::parse(&input, test_message_limits()).unwrap_err();
        assert!(matches!(err, EventMessageError::BareAttachment));
    }

    #[test]
    fn unexpected_group_is_rejected_with_its_name() {
        // A seal-source couple cannot belong to a key event message.
        let body = build_icp_body();
        let mut attachment = build_counter_qb64(CounterCodeV1::SealSourceCouples, 1);
        attachment.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAB"); // seqner
        attachment.extend_from_slice(build_icp_body().said().to_qb64().as_bytes()); // saider
        let mut msg = body.as_bytes().to_vec();
        msg.extend_from_slice(&framed(&attachment));

        let err = EventMessage::parse(&msg, test_message_limits()).unwrap_err();
        let EventMessageError::UnexpectedGroup { group } = err else {
            panic!("expected UnexpectedGroup, got {err:?}");
        };
        assert_eq!(group, "SealSourceCouples");
    }

    #[test]
    fn nested_attachment_frame_is_rejected() {
        let body = build_icp_body();
        let inner = framed(&controller_sigs_group(1));
        let mut msg = body.as_bytes().to_vec();
        msg.extend_from_slice(&framed(&inner));

        let err = EventMessage::parse(&msg, test_message_limits()).unwrap_err();
        assert!(matches!(
            err,
            EventMessageError::UnexpectedGroup {
                group: "AttachmentGroup"
            }
        ));
    }

    #[test]
    fn truncated_attachment_is_a_frame_error() {
        let body = build_icp_body();
        let mut msg = framed_message(body.as_bytes(), 1);
        msg.truncate(msg.len() - 10);
        let err = EventMessage::parse(&msg, test_message_limits()).unwrap_err();
        assert!(matches!(
            err,
            EventMessageError::Frame(ParseError::Truncated { .. })
        ));
    }

    #[test]
    fn tampered_body_is_a_body_error() {
        let body = build_icp_body();
        let mut msg = framed_message(body.as_bytes(), 1);
        // Flip the sequence number: the SAID no longer verifies.
        let tampered = String::from_utf8(msg.clone())
            .unwrap()
            .replace("\"s\":\"0\"", "\"s\":\"1\"");
        msg = tampered.into_bytes();
        let err = EventMessage::parse(&msg, test_message_limits()).unwrap_err();
        assert!(matches!(
            err,
            EventMessageError::Body(CodecError::Said(SaidError::SaidMismatch { .. }))
        ));
    }

    #[test]
    fn empty_input_is_a_frame_error() {
        let err = EventMessage::parse(b"", test_message_limits()).unwrap_err();
        assert!(matches!(
            err,
            EventMessageError::Frame(ParseError::Truncated { missing: 1 })
        ));
    }

    #[test]
    fn garbage_after_attachments_stays_in_the_remainder() {
        // Bytes that are not a CESR cold start belong to the next message;
        // this message's framing must not claim (or choke on) them.
        let body = build_icp_body();
        let mut msg = framed_message(body.as_bytes(), 1);
        msg.extend_from_slice(&[0x00, 0x01]);
        let (parsed, rest) = EventMessage::parse(&msg, test_message_limits()).unwrap();
        assert_eq!(parsed.sigs().len(), 1);
        assert_eq!(rest, &[0x00, 0x01]);
    }

    // ── Receipt messages (#82) ───────────────────────────────────────────
    //
    // Spec invariants under test (KERI spec receipt section; keripy oracle
    // at pin de59bc7d): body grammar `v,t,d,i,s` with `d` = receipted
    // event's SAID (eventing.py:957), receipt signatures verify over the
    // RECEIPTED EVENT's serialized bytes (processReceipt,
    // eventing.py:4531+), couples are non-transferable by definition
    // (messagize, eventing.py:1684-1686), and a bare receipt endorses
    // nothing (parsing.py:1434).

    mod receipt {
        use super::*;
        use crate::traits::Serialize;
        use alloc::borrow::Cow;
        use alloc::format;
        use alloc::string::String;
        use cesr::core::indexer::code::IndexMode;
        use cesr::core::matter::builder::MatterBuilder;
        use cesr::core::matter::code::MatterCode;
        use cesr::crypto::{verify, verify_indexed};
        use cesr_stream::group::ControllerIdxSigs as NestedSigs;
        use cesr_stream::group::{NonTransReceiptCouples, TransIdxSigGroups, WitnessIdxSigs};
        use cesr_stream::version::{CesrEncode, V1};
        use keri_events::MessageType;

        /// A controller with a real KEL inception plus an independent
        /// endorser key pair — receipts sign the EVENT's bytes, so the
        /// tests need genuine crypto, not fill-byte primitives.
        struct Receipted {
            event: SerializedEvent,
            receipt: Receipt<'static>,
        }

        fn receipted(sn_value: u128) -> Receipted {
            let event = build_icp_body();
            let receipt = Receipt::new(
                event.identifier().unwrap(),
                Number::new(sn_value),
                event.said().clone().into_static(),
            );
            Receipted { event, receipt }
        }

        fn wide_matter(code: MatterCode, raw: &[u8]) -> Matter<'static, MatterCode> {
            MatterBuilder::new()
                .with_code(code)
                .with_raw(Cow::<[u8]>::Owned(raw.to_vec()))
                .unwrap()
                .build()
                .unwrap()
        }

        /// keripy `Seqner` form: code `0A` (Salt128/Huge), 16-byte
        /// big-endian ordinal.
        fn seqner(sn_value: u128) -> Matter<'static, MatterCode> {
            wide_matter(MatterCode::Salt128, &sn_value.to_be_bytes())
        }

        // ── The body grammar, asserted against an INDEPENDENT rendering ──

        /// The exact body bytes per keripy `receipt()` (eventing.py:957):
        /// field order `v,t,d,i,s`, `d` the receipted event's SAID
        /// verbatim, `s` minimal lowercase hex, size backpatched into the
        /// 17-byte version string. The expected string is assembled by the
        /// test itself, not by the code under test.
        #[test]
        fn receipt_body_matches_spec_grammar_byte_for_byte() {
            for (sn_value, sn_hex) in [(0u128, "0"), (26, "1a"), (u128::MAX, &"f".repeat(32))] {
                let Receipted { event, receipt } = receipted(sn_value);
                let serialized = receipt.serialize().unwrap();

                let d = event.said().to_qb64();
                let i = event.identifier().unwrap().as_saider().unwrap().to_qb64();
                let skeleton = format!(
                    "{{\"v\":\"KERI10JSON000000_\",\"t\":\"rct\",\"d\":\"{d}\",\"i\":\"{i}\",\"s\":\"{sn_hex}\"}}"
                );
                let expected = skeleton.replace(
                    "KERI10JSON000000_",
                    &format!("KERI10JSON{:06x}_", skeleton.len()),
                );

                assert_eq!(
                    core::str::from_utf8(serialized.as_bytes()).unwrap(),
                    expected,
                    "sn={sn_value}"
                );
                assert_eq!(serialized.size(), expected.len());
            }
        }

        /// The body round-trips through the strict reader into the same
        /// domain value, and `d` is carried as DATA — a receipt whose `d`
        /// deliberately differs from any self-hash still parses (there is
        /// no self-SAID to verify, per the spec's receipt shape).
        #[test]
        fn receipt_body_round_trips_and_d_is_not_self_addressed() {
            let Receipted { receipt, .. } = receipted(3);
            let serialized = receipt.serialize().unwrap();
            let recovered =
                Receipt::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                    .unwrap();
            assert_eq!(recovered, receipt);
        }

        // ── Non-transferable couples: the signature signs the EVENT ──────

        #[test]
        fn couple_signature_verifies_over_receipted_event_bytes() {
            let Receipted { event, receipt } = receipted(0);
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            // Non-transferable derivation: the prefix IS the key (spec rule
            // for receipt couples).
            let endorser_prefix = endorser.verfer(VerKeyCode::Ed25519N).unwrap().into_static();
            let cigar = endorser.sign(event.as_bytes()).unwrap();

            let couples =
                NonTransReceiptCouples::from_couples(&[(endorser_prefix.clone(), cigar)]).unwrap();
            let framed = receipt
                .serialize()
                .unwrap()
                .frame_v1(None, None, Some(&couples))
                .unwrap();

            let (parsed, rest) = ReceiptMessage::parse(&framed, test_message_limits()).unwrap();
            assert!(rest.is_empty());
            assert_eq!(parsed.receipt(), &receipt);
            assert_eq!(parsed.couples().len(), 1);
            let couple = &parsed.couples()[0];
            assert_eq!(couple.receiptor().as_matter(), &endorser_prefix);

            // The parsed couple verifies over the receipted event's bytes…
            verify(
                couple.receiptor().as_matter(),
                event.as_bytes(),
                couple.signature(),
            )
            .expect("endorsement must verify over the receipted event's serialization");
            // …and over nothing else.
            assert!(
                verify(
                    couple.receiptor().as_matter(),
                    parsed.body(),
                    couple.signature()
                )
                .is_err(),
                "the signature signs the event, not the receipt body"
            );
        }

        // ── Witness indexed sigs: index into the governing witness set ───

        #[test]
        fn witness_indexed_sigs_verify_and_recover_their_indices() {
            let Receipted { event, receipt } = receipted(0);
            let witnesses: Vec<KeyPair<Ed25519>> = (0..2)
                .map(|_| KeyPair::<Ed25519>::generate().unwrap())
                .collect();
            let verfers: Vec<_> = witnesses
                .iter()
                .map(|w| w.verfer(VerKeyCode::Ed25519N).unwrap().into_static())
                .collect();
            let wigs_vec: Vec<Siger<'static>> = witnesses
                .iter()
                .enumerate()
                .map(|(index, w)| {
                    w.sign_indexed(
                        event.as_bytes(),
                        u32::try_from(index).unwrap(),
                        IndexMode::CurrentOnly,
                    )
                    .unwrap()
                })
                .collect();
            let wigs = WitnessIdxSigs::from_indexed_signatures(&wigs_vec).unwrap();

            let framed = receipt
                .serialize()
                .unwrap()
                .frame_v1(None, Some(&wigs), None)
                .unwrap();
            let (parsed, _) = ReceiptMessage::parse(&framed, test_message_limits()).unwrap();
            assert_eq!(parsed.wigs().len(), 2);

            let indices: Vec<u32> = verify_indexed(&verfers, event.as_bytes(), parsed.wigs())
                .collect::<Result<Vec<_>, _>>()
                .expect("every wig verifies against the witness set");
            assert_eq!(indices, vec![0, 1], "each wig verifies at its own index");
        }

        // ── Transferable endorsements: establishment coordinate + sigs ───

        #[test]
        fn transferable_endorsement_carries_coordinate_and_verifying_sigs() {
            let Receipted { event, receipt } = receipted(0);
            // The endorser has its own KEL; its receipt names ITS
            // establishment coordinate whose keys signed.
            let endorser_inception = build_icp_body();
            let endorser_key = KeyPair::<Ed25519>::generate().unwrap();
            let endorser_verfer = endorser_key
                .verfer(VerKeyCode::Ed25519)
                .unwrap()
                .into_static();
            let sig = endorser_key
                .sign_indexed(event.as_bytes(), 0, IndexMode::Both)
                .unwrap();
            let nested = NestedSigs::from_indexed_signatures(core::slice::from_ref(&sig)).unwrap();
            let trans = TransIdxSigGroups::from_groups(&[(
                wide_matter(
                    MatterCode::Blake3_256,
                    endorser_inception.said().as_matter().raw(),
                ),
                seqner(0),
                endorser_inception.said().as_matter().clone().into_static(),
                nested,
            )])
            .unwrap();

            let framed = receipt
                .serialize()
                .unwrap()
                .frame_v1(Some(&trans), None, None)
                .unwrap();
            let (parsed, _) = ReceiptMessage::parse(&framed, test_message_limits()).unwrap();
            assert_eq!(parsed.trans_receipts().len(), 1);
            let endorsement = &parsed.trans_receipts()[0];

            // Coordinate: (self-addressing AID, sn 0, establishment SAID).
            assert!(matches!(
                endorsement.receiptor(),
                Identifier::SelfAddressing(_)
            ));
            assert_eq!(
                endorsement.receiptor().as_saider().unwrap().to_qb64(),
                endorser_inception.said().to_qb64()
            );
            assert_eq!(endorsement.sn().value(), 0);
            assert_eq!(endorsement.said(), endorser_inception.said());

            // The nested sigs verify over the receipted event's bytes
            // against the endorser's key at the named coordinate.
            let indices: Vec<u32> = verify_indexed(
                core::slice::from_ref(&endorser_verfer),
                event.as_bytes(),
                endorsement.signatures(),
            )
            .collect::<Result<Vec<_>, _>>()
            .expect("the endorsement sigs verify against the endorser's key");
            assert_eq!(indices, vec![0]);
        }

        /// keripy `messagize` writes seqners as minimal `Number` codes and
        /// the older Seqner form as 16-byte `0A` — both are ordinals and
        /// must lift to the same value.
        #[test]
        fn seqner_lifts_identically_from_huge_and_minimal_forms() {
            let Receipted { receipt, .. } = receipted(0);
            let sn_value = 0x1a2bu128;
            for seqner_matter in [
                seqner(sn_value),
                wide_matter(MatterCode::Salt128, &sn_value.to_be_bytes()),
            ] {
                let nested = NestedSigs::from_indexed_signatures(&[]).unwrap();
                let trans = TransIdxSigGroups::from_groups(&[(
                    wide_matter(MatterCode::Blake3_256, &[6u8; 32]),
                    seqner_matter,
                    receipt.said().as_matter().clone().into_static(),
                    nested,
                )])
                .unwrap();
                let framed = receipt
                    .serialize()
                    .unwrap()
                    .frame_v1(Some(&trans), None, None)
                    .unwrap();
                let (parsed, _) = ReceiptMessage::parse(&framed, test_message_limits()).unwrap();
                assert_eq!(parsed.trans_receipts()[0].sn().value(), sn_value);
            }
        }

        // ── Frame layout: -V quadlet count and group order ───────────────

        #[test]
        fn frame_counter_counts_quadlets_and_groups_keep_spec_order() {
            let Receipted { event, receipt } = receipted(0);
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            let couples = NonTransReceiptCouples::from_couples(&[(
                endorser.verfer(VerKeyCode::Ed25519N).unwrap().into_static(),
                endorser.sign(event.as_bytes()).unwrap(),
            )])
            .unwrap();
            let wig = endorser
                .sign_indexed(event.as_bytes(), 0, IndexMode::CurrentOnly)
                .unwrap();
            let wigs =
                WitnessIdxSigs::from_indexed_signatures(core::slice::from_ref(&wig)).unwrap();
            let nested = NestedSigs::from_indexed_signatures(core::slice::from_ref(&wig)).unwrap();
            let trans = TransIdxSigGroups::from_groups(&[(
                wide_matter(MatterCode::Blake3_256, &[6u8; 32]),
                seqner(0),
                receipt.said().as_matter().clone().into_static(),
                nested,
            )])
            .unwrap();

            let serialized = receipt.serialize().unwrap();
            let framed = serialized
                .frame_v1(Some(&trans), Some(&wigs), Some(&couples))
                .unwrap();

            // After the body: a `-V` counter whose count is the attachment
            // region's length in quadlets (keripy eventing.py:1692-1694).
            let attachment_start = serialized.as_bytes().len();
            let counter = &framed[attachment_start..attachment_start + 4];
            assert_eq!(&counter[..2], b"-V");
            let quadlets: u32 =
                cesr::b64::decode_int(core::str::from_utf8(&counter[2..]).unwrap()).unwrap();
            let region = &framed[attachment_start + 4..];
            assert_eq!(region.len(), usize::try_from(quadlets).unwrap() * 4);

            // Compare complete encoded groups in spec order. Searching for
            // bare counter substrings is unsafe: random base64 signatures can
            // contain `-B` or `-C` before those actual group boundaries.
            let mut expected = bytes::BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&trans, &mut expected).unwrap();
            CesrEncode::<V1>::encode_cesr(&wigs, &mut expected).unwrap();
            CesrEncode::<V1>::encode_cesr(&couples, &mut expected).unwrap();
            assert_eq!(region, expected.as_ref());

            // And the whole frame round-trips.
            let (parsed, rest) = ReceiptMessage::parse(&framed, test_message_limits()).unwrap();
            assert!(rest.is_empty());
            assert_eq!(parsed.couples().len(), 1);
            assert_eq!(parsed.wigs().len(), 1);
            assert_eq!(parsed.trans_receipts().len(), 1);
        }

        // ── Dispatch over mixed streams ──────────────────────────────────

        #[test]
        fn message_parse_dispatches_a_mixed_witness_stream() {
            let icp = build_icp_body();
            let event_msg = framed_message(icp.as_bytes(), 1);
            let receipt = Receipt::new(
                icp.identifier().unwrap(),
                Number::new(0),
                icp.said().clone().into_static(),
            );
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            let couples = NonTransReceiptCouples::from_couples(&[(
                endorser.verfer(VerKeyCode::Ed25519N).unwrap().into_static(),
                endorser.sign(icp.as_bytes()).unwrap(),
            )])
            .unwrap();
            let receipt_msg = receipt
                .serialize()
                .unwrap()
                .frame_v1(None, None, Some(&couples))
                .unwrap();

            let mut stream = event_msg;
            stream.extend_from_slice(&receipt_msg);

            let (first, rest1) = Message::parse(&stream, test_message_limits()).unwrap();
            let Message::Event(event) = first else {
                panic!("expected Event, got {first:?}");
            };
            assert_eq!(event.event().message_type(), MessageType::Icp);
            assert_eq!(
                rest1,
                receipt_msg.as_slice(),
                "remainder is exactly the receipt"
            );

            let (second, rest2) = Message::parse(rest1, test_message_limits()).unwrap();
            let Message::Receipt(parsed) = second else {
                panic!("expected Receipt, got {second:?}");
            };
            assert_eq!(parsed.receipt(), &receipt);
            assert!(rest2.is_empty());
        }

        // ── Defensive boundaries ─────────────────────────────────────────

        /// A bare receipt body endorses nothing — keripy's parser refuses
        /// the same shape (parsing.py:1434-1439).
        #[test]
        fn bare_receipt_body_is_missing_endorsement() {
            let serialized = receipted(1).receipt.serialize().unwrap();
            let err =
                ReceiptMessage::parse(serialized.as_bytes(), test_message_limits()).unwrap_err();
            assert!(matches!(err, ReceiptMessageError::MissingEndorsement));
        }

        /// Spec rule: a couple's prefix IS the verification key, so a
        /// transferable prefix is unverifiable. keripy refuses it at write
        /// time (messagize, eventing.py:1684-1686) but skips it on read —
        /// this parser rejects on read too, so the shape must be crafted
        /// as raw wire bytes.
        #[test]
        fn transferable_couple_prefix_is_rejected_on_read() {
            let Receipted { event, receipt } = receipted(1);
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            let transferable_prefix = endorser.verfer(VerKeyCode::Ed25519).unwrap().into_static();
            let cigar = endorser.sign(event.as_bytes()).unwrap();

            let mut msg = receipt.serialize().unwrap().as_bytes().to_vec();
            let mut attachment = build_counter_qb64(CounterCodeV1::NonTransReceiptCouples, 1);
            attachment.extend_from_slice(transferable_prefix.to_qb64().as_bytes());
            attachment.extend_from_slice(cigar.to_qb64().as_bytes());
            msg.extend_from_slice(&framed(&attachment));

            let err = ReceiptMessage::parse(&msg, test_message_limits()).unwrap_err();
            let ReceiptMessageError::TransferableCouple { prefix } = err else {
                panic!("expected TransferableCouple, got {err:?}");
            };
            assert_eq!(prefix, transferable_prefix.to_qb64());
        }

        /// The same rule holds on the write side.
        #[test]
        fn transferable_couple_prefix_is_rejected_on_write() {
            let Receipted { event, receipt } = receipted(1);
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            let couples = NonTransReceiptCouples::from_couples(&[(
                endorser.verfer(VerKeyCode::Ed25519).unwrap().into_static(),
                endorser.sign(event.as_bytes()).unwrap(),
            )])
            .unwrap();
            let err = receipt
                .serialize()
                .unwrap()
                .frame_v1(None, None, Some(&couples))
                .unwrap_err();
            assert!(matches!(
                err,
                crate::error::FrameError::TransferableCouple { .. }
            ));
        }

        /// All groups empty (present but count 0) is still no endorsement.
        #[test]
        fn empty_endorsement_groups_cannot_frame() {
            let serialized = receipted(1).receipt.serialize().unwrap();
            let empty = NestedSigs::from_indexed_signatures(&[]).unwrap();
            let err = serialized
                .frame_v1(
                    None,
                    Some(&WitnessIdxSigs::from_indexed_signatures(&[]).unwrap()),
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, crate::error::FrameError::MissingEndorsement));
            drop(empty);
        }

        /// Controller indexed sigs belong to key event messages, never to
        /// receipts (keripy's rct extraction set: cigars, wigers, tsgs).
        #[test]
        fn controller_sigs_group_cannot_belong_to_a_receipt() {
            let serialized = receipted(1).receipt.serialize().unwrap();
            let mut msg = serialized.as_bytes().to_vec();
            msg.extend_from_slice(&framed(&controller_sigs_group(1)));
            let err = ReceiptMessage::parse(&msg, test_message_limits()).unwrap_err();
            assert!(matches!(
                err,
                ReceiptMessageError::UnexpectedGroup {
                    group: "ControllerIdxSigs"
                }
            ));
        }

        /// An `rct` body fed to the key-event spine fails typed, never
        /// panics, and never mis-parses as an event.
        #[test]
        fn receipt_body_through_event_parse_is_a_typed_body_error() {
            let serialized = receipted(1).receipt.serialize().unwrap();
            let err =
                EventMessage::parse(serialized.as_bytes(), test_message_limits()).unwrap_err();
            assert!(matches!(
                err,
                EventMessageError::Body(CodecError::Deserialize(
                    crate::error::DeserializeError::ReceiptNotKeyEvent
                ))
            ));
        }

        #[test]
        fn truncated_receipt_attachment_is_a_frame_error() {
            let Receipted { event, receipt } = receipted(1);
            let endorser = KeyPair::<Ed25519>::generate().unwrap();
            let couples = NonTransReceiptCouples::from_couples(&[(
                endorser.verfer(VerKeyCode::Ed25519N).unwrap().into_static(),
                endorser.sign(event.as_bytes()).unwrap(),
            )])
            .unwrap();
            let mut msg = receipt
                .serialize()
                .unwrap()
                .frame_v1(None, None, Some(&couples))
                .unwrap();
            msg.truncate(msg.len() - 10);
            let err = ReceiptMessage::parse(&msg, test_message_limits()).unwrap_err();
            assert!(matches!(
                err,
                ReceiptMessageError::Frame(ParseError::Truncated { .. })
            ));
        }

        // ── Property: round-trip stability over the sn/derivation space ──

        mod properties {
            use super::*;
            use proptest::prelude::*;

            fn sn_strategy() -> impl Strategy<Value = u128> {
                prop_oneof![
                    Just(0u128),
                    Just(1u128),
                    Just(u128::MAX - 1),
                    Just(u128::MAX),
                    any::<u128>(),
                ]
            }

            fn identifier_strategy() -> impl Strategy<Value = Identifier<'static>> {
                use cesr::core::matter::builder::MatterBuilder;
                (any::<[u8; 32]>(), any::<bool>()).prop_map(|(raw, basic)| {
                    if basic {
                        Identifier::Basic(BasicPrefix::from_matter(
                            MatterBuilder::new()
                                .with_code(VerKeyCode::Ed25519)
                                .with_raw(Cow::<[u8]>::Owned(raw.to_vec()))
                                .unwrap()
                                .build()
                                .unwrap(),
                        ))
                    } else {
                        Identifier::SelfAddressing(Said::from_matter(
                            MatterBuilder::new()
                                .with_code(DigestCode::Blake3_256)
                                .with_raw(Cow::<[u8]>::Owned(raw.to_vec()))
                                .unwrap()
                                .build()
                                .unwrap(),
                        ))
                    }
                })
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(64))]

                /// `decode(encode(x)) == x` and `encode(decode(bytes)) ==
                /// bytes` over sn boundaries and both prefix derivations.
                #[test]
                fn receipt_round_trips_over_sn_and_derivation_space(
                    sn_value in sn_strategy(),
                    prefix in identifier_strategy(),
                ) {
                    let receipt = Receipt::new(
                        prefix,
                        Number::new(sn_value),
                        receipted(0).receipt.said().clone(),
                    );
                    let serialized = receipt.serialize().unwrap();
                    let recovered = Receipt::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                    prop_assert_eq!(&recovered, &receipt);
                    let re_serialized = recovered.serialize().unwrap();
                    prop_assert_eq!(re_serialized.as_bytes(), serialized.as_bytes());
                }
            }
        }

        /// Non-canonical receipt bodies are rejected at their exact
        /// deviation: a non-hex `s` value.
        #[test]
        fn receipt_with_invalid_hex_sn_is_a_body_error() {
            let serialized = receipted(1).receipt.serialize().unwrap();
            let tampered = String::from_utf8(serialized.as_bytes().to_vec())
                .unwrap()
                .replace("\"s\":\"1\"", "\"s\":\"z\"");
            let err = Receipt::deserialize(tampered.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap_err();
            assert!(matches!(
                err,
                CodecError::Deserialize(crate::error::DeserializeError::InvalidPrimitive {
                    field: "s",
                    ..
                })
            ));
        }
    }
}
