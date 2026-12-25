//! The blindable-registry wire grammar, both directions in one place.
//!
//! Write form: keripy's ACDC protocol v2 registry factories at the pin
//! (`src/keri/acdc/messaging.py` `regcept`, `blindate`, `update`, keripy
//! `de59bc7d`) render `SerderACDC` bodies with the version string
//! `ACDCCAACAAJSON…` (protocol ACDC 2.00, genus 2.00) and fixed field orders:
//! `rip` `v,t,d,u,i,n,dt`; `bup` `v,t,d,rd,n,p,dt,b`; `upd`
//! `v,t,d,rd,n,p,dt,td,ts`. `n` is the sequence number as lowercase hex
//! without leading zeros (keripy `Number.numh`). Read form: one strict
//! scanner in the same field orders; any deviation is a typed
//! [`DeserializeError::NonCanonical`].
//!
//! The SAID lifecycle is the generic [`SadCodes`] machinery with the single
//! digestive label `d`. keripy's `upd` empty `td`/`ts` placeholders lift to
//! `None`.

use core::ops::Range;

use crate::codec::field::Field;
use crate::codec::scanner::{Scanner, Spanned};
use crate::codec::{Encode as _, JsonWriter};
use crate::error::{
    BlindableCodecError, CodecError, DeserializeError, FrameError, InternalError,
    VersionGrammarError,
};
use crate::message::TelSource;
use crate::said::{SadCodes, infer_digest_code};
use crate::traits::{Deserialize, JsonLimits, Serialize};
use bytes::BytesMut;
use cesr::core::matter::code::{CesrCode as _, DigestCode};
use cesr::core::primitives::{Noncer, Number, Ordinal as _};
use cesr::core::version::{
    CesrVersion, Protocol, SerializationKind, VersionField, VersionStringV2,
};
use cesr_stream::group::{
    AttachmentGroup, BlindedStateQuadruples, BoundStateSextuples, ControllerIdxSigs,
    SealSourceCouples, TypedMediaQuadruples,
};
use cesr_stream::version::{CesrEncode, V2};
use keri_events::{
    BlindableIlk, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate, Identifier,
    RegistryUpdateHeader, Said, StateUpdate, TransactionDisclosure, TransactionState,
};

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The canonical bytes of a serialized blindable registry event and its
/// computed SAID, governing registry identifier, and sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedBlindableEvent {
    raw: Vec<u8>,
    said: Said<'static>,
    registry: Said<'static>,
    sn: Number,
}

impl SerializedBlindableEvent {
    /// The canonical JSON bytes, SAID spliced in.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The computed SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// The governing blindable registry identifier (`d` on `rip`, `rd` on `bup`/`upd`).
    #[must_use]
    pub const fn registry(&self) -> &Said<'static> {
        &self.registry
    }

    /// The event's sequence number (`0` on `rip`, `n` on `bup`/`upd`).
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// Consume into the canonical JSON bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.raw
    }

    /// Frame this blindable registry event with its CESR genus 2.00 attachment
    /// groups inside one `-C` (or `--C`) attachment enclosure.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::MissingAuthenticator`] when every optional
    /// attachment group is absent or empty, or [`FrameError::Encode`] if any
    /// group count or quadlet count exceeds its counter capacity.
    #[allow(
        clippy::too_many_arguments,
        reason = "one optional argument per CESR v2 blindable TEL attachment group"
    )]
    pub fn frame_v2(
        &self,
        source: Option<&TelSource<'_>>,
        sigs: Option<&ControllerIdxSigs>,
        blinded: Option<&BlindedStateQuadruples>,
        bound: Option<&BoundStateSextuples>,
        media: Option<&TypedMediaQuadruples>,
    ) -> Result<Vec<u8>, FrameError> {
        let mut attachment = BytesMut::new();
        if let Some(src) = source {
            let couples =
                SealSourceCouples::from_v2_couples(&[(src.sn(), src.said().as_matter().clone())])?;
            CesrEncode::<V2>::encode_cesr(&couples, &mut attachment)?;
        }
        if let Some(sig_group) = sigs.filter(|g| g.count() > 0) {
            CesrEncode::<V2>::encode_cesr(sig_group, &mut attachment)?;
        }
        if let Some(blinded_group) = blinded.filter(|g| g.count() > 0) {
            CesrEncode::<V2>::encode_cesr(blinded_group, &mut attachment)?;
        }
        if let Some(bound_group) = bound.filter(|g| g.count() > 0) {
            CesrEncode::<V2>::encode_cesr(bound_group, &mut attachment)?;
        }
        if let Some(media_group) = media.filter(|g| g.count() > 0) {
            CesrEncode::<V2>::encode_cesr(media_group, &mut attachment)?;
        }
        if attachment.is_empty() {
            return Err(FrameError::MissingAuthenticator);
        }
        let wrapped = AttachmentGroup::from_raw_bytes(attachment.freeze(), CesrVersion::V2)?;
        let mut out = BytesMut::from(self.raw.as_slice());
        CesrEncode::<V2>::encode_cesr(&wrapped, &mut out)?;
        Ok(out.to_vec())
    }
}

/// The shared update fields as scanned spans.
struct ParsedHeader<'a> {
    said: &'a str,
    registry: &'a str,
    sn: &'a str,
    prior: &'a str,
    datetime: &'a str,
}

/// A scanned blindable body: borrowed spans, lifted after SAID verification.
enum ParsedBlindable<'a> {
    Rip {
        said: &'a str,
        uuid: &'a str,
        issuer: &'a str,
        sn: &'a str,
        datetime: &'a str,
    },
    Bup {
        header: ParsedHeader<'a>,
        blid: &'a str,
    },
    Upd {
        header: ParsedHeader<'a>,
        acdc: &'a str,
        state: &'a str,
    },
}

impl<'a> ParsedBlindable<'a> {
    fn parse(raw: &'a [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let mut sc = Self::head(raw, limits)?;
        let ilk = sc.string()?;
        sc.expect(",\"d\":")?;
        let said = sc.string()?.value;
        let parsed = match ilk.value {
            "rip" => {
                sc.expect(",\"u\":")?;
                let uuid = sc.string()?.value;
                sc.expect(",\"i\":")?;
                let issuer = sc.string()?.value;
                sc.expect(",\"n\":")?;
                let sn = Self::hex(&mut sc)?;
                sc.expect(",\"dt\":")?;
                let datetime = sc.string()?.value;
                Self::Rip {
                    said,
                    uuid,
                    issuer,
                    sn,
                    datetime,
                }
            }
            "bup" => {
                let header = Self::header(&mut sc, said)?;
                sc.expect(",\"b\":")?;
                let blid = sc.string()?.value;
                Self::Bup { header, blid }
            }
            "upd" => {
                let header = Self::header(&mut sc, said)?;
                sc.expect(",\"td\":")?;
                let acdc = sc.string()?.value;
                sc.expect(",\"ts\":")?;
                let state = sc.string()?.value;
                Self::Upd {
                    header,
                    acdc,
                    state,
                }
            }
            other => return Err(DeserializeError::UnknownMessageType(String::from(other)).into()),
        };
        sc.expect("}")?;
        sc.finish()?;
        Ok(parsed)
    }

    /// `{"v":"<ACDC 2.00 JSON version string>","t":` with a declared size
    /// equal to the input length.
    fn head(raw: &'a [u8], limits: JsonLimits) -> Result<Scanner<'a>, CodecError> {
        let mut sc = Scanner::with_budget(raw, limits.into());
        sc.expect("{\"v\":\"")?;
        let start = sc.pos;
        let tail = raw.get(start..).ok_or_else(|| sc.err("version string"))?;
        let (field, _) = VersionField::parse(tail).map_err(VersionGrammarError::from)?;
        AcdcV2Version::check(&field)?;
        if !usize::try_from(field.size()).is_ok_and(|size| size == raw.len()) {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "version string size {} does not match actual size {}",
                field.size(),
                raw.len()
            ))
            .into());
        }
        sc.pos = start
            .checked_add(field.wire_len())
            .ok_or(InternalError::EventLayout("version span overflow"))?;
        sc.expect("\",\"t\":")?;
        Ok(sc)
    }

    /// `rd,n,p,dt` after `d`.
    fn header(sc: &mut Scanner<'a>, said: &'a str) -> Result<ParsedHeader<'a>, CodecError> {
        sc.expect(",\"rd\":")?;
        let registry = sc.string()?.value;
        sc.expect(",\"n\":")?;
        let sn = Self::hex(sc)?;
        sc.expect(",\"p\":")?;
        let prior = sc.string()?.value;
        sc.expect(",\"dt\":")?;
        let datetime = sc.string()?.value;
        Ok(ParsedHeader {
            said,
            registry,
            sn,
            prior,
            datetime,
        })
    }

    /// A sequence number in keripy's `numh` form: lowercase hex, no leading
    /// zeros.
    fn hex(sc: &mut Scanner<'a>) -> Result<&'a str, CodecError> {
        let Spanned { value, span } = sc.string()?;
        let canonical = !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && (value == "0" || !value.starts_with('0'));
        if !canonical {
            return Err(sc
                .err_at(
                    span.start,
                    "lowercase hex sequence number without leading zeros",
                )
                .into());
        }
        Ok(value)
    }

    const fn said(&self) -> &'a str {
        match self {
            Self::Rip { said, .. } => said,
            Self::Bup { header, .. } | Self::Upd { header, .. } => header.said,
        }
    }

    fn lift(&self) -> Result<BlindableTelEvent<'a>, CodecError> {
        match self {
            Self::Rip {
                said,
                uuid,
                issuer,
                sn,
                datetime,
            } => {
                let number = Field::new("n", *sn).decode::<Number>()?;
                if number.value() != 0 {
                    return Err(DeserializeError::TelSequenceDomain {
                        ilk: BlindableIlk::Rip.code(),
                        sn: number.value(),
                    }
                    .into());
                }
                Ok(BlindableTelEvent::Inception(
                    BlindableRegistryInception::new(
                        Field::new("d", *said).decode::<Said>()?,
                        Field::new("u", *uuid).decode::<Noncer>()?,
                        Field::new("i", *issuer).decode::<Identifier>()?,
                        Cow::Borrowed(datetime),
                    ),
                ))
            }
            Self::Bup { header, blid } => Ok(BlindableTelEvent::BlindedUpdate(
                BlindedStateUpdate::new(
                    Self::lift_header(header)?,
                    Field::new("b", *blid).decode::<Said>()?,
                )
                .map_err(BlindableCodecError::from)?,
            )),
            Self::Upd {
                header,
                acdc,
                state,
            } => {
                let disclosure = TransactionDisclosure {
                    acdc: (!acdc.is_empty())
                        .then(|| Field::new("td", *acdc).decode::<Said>())
                        .transpose()?,
                    state: (!state.is_empty())
                        .then(|| TransactionState::new(Cow::Borrowed(state)))
                        .transpose()
                        .map_err(BlindableCodecError::from)?,
                };
                Ok(BlindableTelEvent::Update(
                    StateUpdate::new(Self::lift_header(header)?, disclosure)
                        .map_err(BlindableCodecError::from)?,
                ))
            }
        }
    }

    fn lift_header(header: &ParsedHeader<'a>) -> Result<RegistryUpdateHeader<'a>, CodecError> {
        Ok(RegistryUpdateHeader {
            said: Field::new("d", header.said).decode::<Said>()?,
            registry: Field::new("rd", header.registry).decode::<Said>()?,
            sn: Field::new("n", header.sn).decode::<Number>()?,
            prior: Field::new("p", header.prior).decode::<Said>()?,
            datetime: Cow::Borrowed(header.datetime),
        })
    }
}

/// The ACDC v2.0 JSON version-string frame: every blindable registry body
/// and every most-compact-SAID message carries it.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct AcdcV2Version;

impl AcdcV2Version {
    fn field() -> Result<VersionField, VersionGrammarError> {
        VersionStringV2::new(Protocol::Acdc, 0, 0, SerializationKind::Json, 0)
            .map(VersionField::V2)
            .map_err(VersionGrammarError::from)
    }

    /// The same classification as the KERI head reader: a protocol version
    /// this codec has no contract for, then an unimplemented genus, then a
    /// serialization kind with no body codec.
    pub(crate) fn check(field: &VersionField) -> Result<(), VersionGrammarError> {
        let vs = match field {
            VersionField::V2(vs) if vs.proto() == Protocol::Acdc && vs.proto_minor() == 0 => vs,
            VersionField::V2(vs) => {
                return Err(VersionGrammarError::UnsupportedProtocolVersion {
                    protocol: vs.proto(),
                    major: vs.proto_major(),
                    minor: vs.proto_minor(),
                });
            }
            VersionField::V1(vs) => {
                return Err(VersionGrammarError::UnsupportedProtocolVersion {
                    protocol: vs.proto(),
                    major: vs.major(),
                    minor: u16::from(vs.minor()),
                });
            }
        };
        if vs.genus_minor() != 0 {
            return Err(VersionGrammarError::UnsupportedGenusVersion {
                major: vs.genus_major(),
                minor: vs.genus_minor(),
            });
        }
        if vs.kind() != SerializationKind::Json {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "expected JSON, got {}",
                vs.kind().as_str()
            )));
        }
        Ok(())
    }

    /// Peek whether `raw` opens with an ACDC protocol v2 head, and if so
    /// validate its version string and `t` ilk (`rip`, `bup`, `upd`).
    ///
    /// Returns `Ok(None)` when `raw` does not open with an ACDC protocol
    /// version string so KERI-protocol dispatch continues untouched.
    pub(crate) fn peek_blindable_ilk(
        raw: &[u8],
        limits: JsonLimits,
    ) -> Result<Option<BlindableIlk>, CodecError> {
        let Some(tail) = raw.strip_prefix(b"{\"v\":\"") else {
            return Ok(None);
        };
        let Ok((field, _)) = VersionField::parse(tail) else {
            return Ok(None);
        };
        if field.proto() != Protocol::Acdc {
            return Ok(None);
        }
        let mut sc = ParsedBlindable::head(raw, limits)?;
        let ilk = sc.string()?.value;
        match ilk {
            "rip" => Ok(Some(BlindableIlk::Rip)),
            "bup" => Ok(Some(BlindableIlk::Bup)),
            "upd" => Ok(Some(BlindableIlk::Upd)),
            other => Err(DeserializeError::UnknownMessageType(String::from(other)).into()),
        }
    }
}

/// A blindable event borrowed for rendering.
struct BlindableBody<'e>(&'e BlindableTelEvent<'e>);

impl BlindableBody<'_> {
    const fn said_code(&self) -> DigestCode {
        *self.0.said().as_matter().code()
    }

    /// Render the body with `placeholder` in the `d` slot, appending to
    /// `buf`.
    fn render(&self, placeholder: &str, buf: &mut Vec<u8>) -> Result<Range<usize>, CodecError> {
        buf.extend_from_slice(b"{\"v\":\"");
        buf.extend_from_slice(AcdcV2Version::field()?.to_str().as_bytes());
        buf.extend_from_slice(b"\",\"t\":");
        JsonWriter::write_str(buf, self.0.ilk().code());
        buf.extend_from_slice(b",\"d\":\"");
        let start = buf.len();
        buf.extend_from_slice(placeholder.as_bytes());
        let slot = start..buf.len();
        buf.push(b'"');
        match self.0 {
            BlindableTelEvent::Inception(rip) => {
                buf.extend_from_slice(b",\"u\":");
                JsonWriter::write_str(buf, &rip.uuid().to_qb64());
                buf.extend_from_slice(b",\"i\":");
                rip.issuer().encode(buf);
                buf.extend_from_slice(b",\"n\":\"0\",\"dt\":");
                JsonWriter::write_str(buf, rip.datetime());
            }
            BlindableTelEvent::BlindedUpdate(bup) => {
                Self::render_header(bup.header(), buf);
                buf.extend_from_slice(b",\"b\":");
                bup.blid().encode(buf);
            }
            BlindableTelEvent::Update(upd) => {
                Self::render_header(upd.header(), buf);
                let disclosure = upd.disclosure();
                buf.extend_from_slice(b",\"td\":");
                JsonWriter::write_str(
                    buf,
                    &disclosure
                        .acdc
                        .as_ref()
                        .map(|said| said.to_qb64())
                        .unwrap_or_default(),
                );
                buf.extend_from_slice(b",\"ts\":");
                JsonWriter::write_str(
                    buf,
                    disclosure
                        .state
                        .as_ref()
                        .map_or("", TransactionState::as_str),
                );
            }
        }
        buf.push(b'}');
        Ok(slot)
    }

    fn render_header(header: &RegistryUpdateHeader<'_>, buf: &mut Vec<u8>) {
        buf.extend_from_slice(b",\"rd\":");
        header.registry.encode(buf);
        buf.extend_from_slice(b",\"n\":");
        JsonWriter::write_str(buf, &header.sn.numh().to_string());
        buf.extend_from_slice(b",\"p\":");
        header.prior.encode(buf);
        buf.extend_from_slice(b",\"dt\":");
        JsonWriter::write_str(buf, &header.datetime);
    }
}

/// The `d`-only SAID configuration of a blindable body.
struct BlindableSaid;

impl BlindableSaid {
    fn codes(code: DigestCode) -> Result<SadCodes, CodecError> {
        SadCodes::from_pairs(&[("d", code)])
            .map_err(|source| InternalError::SadConfiguration(source).into())
    }
}

impl Serialize for BlindableTelEvent<'_> {
    type Output = SerializedBlindableEvent;

    fn serialize(&self) -> Result<SerializedBlindableEvent, CodecError> {
        let body = BlindableBody(self);
        let code = body.said_code();
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
        let mut raw = Vec::new();
        body.render(&placeholder, &mut raw)?;
        let parsed = BlindableSaid::codes(code)?.saidify(&mut raw)?;
        let said = Field::new(
            "d",
            parsed
                .said("d")
                .ok_or(DeserializeError::MissingField("d"))?,
        )
        .decode::<Said>()?
        .into_static();
        let (registry, sn) = match self {
            Self::Inception(_) => (said.clone(), Number::new(0)),
            Self::BlindedUpdate(bup) => {
                (bup.header().registry.clone().into_static(), bup.header().sn)
            }
            Self::Update(upd) => (upd.header().registry.clone().into_static(), upd.header().sn),
        };
        Ok(SerializedBlindableEvent {
            raw,
            said,
            registry,
            sn,
        })
    }
}

impl Deserialize for BlindableTelEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let parsed = ParsedBlindable::parse(raw, limits)?;
        let code = infer_digest_code(parsed.said())?;
        BlindableSaid::codes(code)?.verify(raw)?;
        parsed.lift().map(BlindableTelEvent::into_static)
    }
}
