//! The group families: one sealed kind per counter-code family.
//!
//! Each kind is an uninhabited marker enum — or, where the element has named
//! fields, the element struct itself — that declares a family's wire
//! knowledge in one place — its counter code(s) and its element grammar
//! ([`GroupKind::element`] / [`GroupKind::skip`]) for element-counted
//! groups, or its counter code(s) alone ([`FrameKind`]) for quadlet-counted
//! framing groups. The public group types are aliases of the carriers:
//! `ControllerIdxSigs` is [`Group`]`<`[`ControllerIdxSig`]`>`,
//! `AttachmentGroup` is [`Frame`]`<`[`Attachment`]`>`, and so on.
//!
//! Group framing is deliberately more lenient than element typing: [`skip`]
//! sizes elements with the `TextStream` cursor's lenient `skip_matter`/
//! `skip_indexer` methods (any code of the right class), while [`element`]
//! narrows to the family's typed primitives.
//! A group whose payload holds well-formed primitives of an unexpected code
//! therefore frames successfully and fails typed on iteration — exactly the
//! behavior of the per-group parsers this module replaces.
//!
//! [`skip`]: GroupKind::skip
//! [`element`]: GroupKind::element
//! [`ControllerIdxSig`]: crate::group::kinds::ControllerIdxSig
//! [`Attachment`]: crate::group::kinds::Attachment

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, vec::Vec};
use bytes::{Bytes, BytesMut};

use crate::error::ParseError;
use crate::error::SpanKind;
use crate::parse::TextStream;
use crate::version::{CesrEncode, V1};
use cesr::core::counter::CounterCodeV1;
use cesr::core::counter::CounterCodeV2;
use cesr::core::matter::Matter;
use cesr::core::matter::code::CesrCode;
use cesr::core::matter::code::MatterCode;
use cesr::core::primitives::Cigar;
use cesr::core::primitives::Diger;
use cesr::core::primitives::Labeler;
use cesr::core::primitives::Noncer;
use cesr::core::primitives::Number;
use cesr::core::primitives::Pather;
use cesr::core::primitives::Prefixer;
use cesr::core::primitives::Saider;
use cesr::core::primitives::Seqner;
use cesr::core::primitives::Siger;
use cesr::core::primitives::Texter;
use cesr::core::primitives::Verser;
use cesr::core::version::CesrVersion;

use super::Frame;
use super::FrameKind;
use super::Group;
use super::GroupKind;
use super::NestedSigCursor;
use super::QuadletGroup;
use super::QuadletPayload;
use super::V1FrameKind;
use super::V1GroupKind;
use super::frame_quadlet_count;
use super::private;

// ── Shared grammar helpers ───────────────────────────────────────────────

/// Parse the nested controller-sig sub-group heading `input` into a
/// [`ControllerIdxSigs`], returning it with the bytes consumed. The counter
/// code is not re-validated here — framing ([`GroupKind::skip`]) already
/// validated it over the same span.
fn nested_controller_sigs(
    input: &[u8],
    version: CesrVersion,
) -> Result<(ControllerIdxSigs, usize), ParseError> {
    let mut ts = TextStream::new(input);
    ts.skip_counter()?;
    let counter_size = ts.offset();
    let (sub_count, end) = match version {
        CesrVersion::V1 => {
            let sub_count = TextStream::new(input).read_counter_v1()?.1;
            for _ in 0..sub_count {
                ts.skip_indexer()?;
            }
            (sub_count, ts.offset())
        }
        CesrVersion::V2 => {
            let quadlets = TextStream::new(input).read_counter_v2()?.1;
            let payload = QuadletPayload::at(ts.remaining(), quadlets)?;
            let sub_count = payload.elements(|sig| {
                let mut sig_stream = TextStream::new(sig);
                sig_stream.skip_indexer()?;
                Ok(sig_stream.offset())
            })?;
            let end = counter_size
                .checked_add(payload.bytes().len())
                .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
            (sub_count, end)
        }
    };
    let raw = Bytes::copy_from_slice(&input[counter_size..end]);
    Ok((ControllerIdxSigs::new(raw, sub_count, version), end))
}

/// Encode indexed signatures into a group's backing bytes, deriving the
/// element count from the input so the count/raw invariant holds by
/// construction ([`Siger::to_qb64`] is infallible; the count conversion is
/// checked).
fn encode_sigers(sigers: &[Siger<'_>]) -> Result<(Bytes, u32), ParseError> {
    let count =
        u32::try_from(sigers.len()).map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
    let raw: Vec<u8> = sigers
        .iter()
        .flat_map(|siger| siger.to_qb64().into_bytes())
        .collect();
    Ok((Bytes::from(raw), count))
}

/// Encode a group's elements into its backing bytes, deriving the element
/// count from the input as [`encode_sigers`] does.
fn encode_elements<T>(
    elements: &[T],
    mut append: impl FnMut(&T, &mut Vec<u8>) -> Result<(), ParseError>,
) -> Result<(Bytes, u32), ParseError> {
    let count = u32::try_from(elements.len())
        .map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
    let mut raw = Vec::new();
    for element in elements {
        append(element, &mut raw)?;
    }
    Ok((Bytes::from(raw), count))
}

/// Appends an AID, checking as the reader does that its code is a basic or
/// self-addressing derivation.
fn append_identifier_prefix<C: CesrCode>(
    prefixer: &Matter<'_, C>,
    out: &mut Vec<u8>,
) -> Result<(), ParseError> {
    TextStream::check_identifier_prefix(prefixer.code().to_matter_code())?;
    prefixer.append_qb64(out);
    Ok(())
}

/// The CESR version that the sequence number codes of one group agree on.
struct SequenceVersion {
    group: &'static str,
    agreed: Option<CesrVersion>,
}

impl SequenceVersion {
    const fn undecided(group: &'static str) -> Self {
        Self {
            group,
            agreed: None,
        }
    }

    fn admit(&mut self, seqner: &Matter<'_, MatterCode>) -> Result<(), ParseError> {
        Seqner::from_matter(seqner)?;
        let version = if *seqner.code() == MatterCode::Salt128 {
            CesrVersion::V1
        } else {
            CesrVersion::V2
        };
        match self.agreed.replace(version) {
            Some(group_version) if group_version != version => Err(ParseError::VersionMismatch {
                group: self.group,
                group_version,
                target_version: version,
            }),
            _ => Ok(()),
        }
    }

    fn or_v1(self) -> CesrVersion {
        self.agreed.unwrap_or(CesrVersion::V1)
    }
}

// ── Element-counted kinds, shared V1 + V2 ────────────────────────────────

/// One controller indexed signature (`-A`/`-K` element grammar).
pub enum ControllerIdxSig {}
impl private::Sealed for ControllerIdxSig {}
impl GroupKind for ControllerIdxSig {
    type Element = Siger<'static>;
    const SIGNATURES_PER_ELEMENT: usize = 1;
    const VERSION_NEUTRAL: bool = true;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::ControllerIdxSigs;
    const NAME: &'static str = "ControllerIdxSigs";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let siger = ts.read_siger()?;
        Ok((siger, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_indexer()?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for ControllerIdxSig {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::ControllerIdxSigs;
}

/// `-A` (V1) / `-K` (V2) — Controller indexed signatures.
pub type ControllerIdxSigs = Group<ControllerIdxSig>;

/// One witness indexed signature (`-B`/`-L` element grammar).
pub enum WitnessIdxSig {}
impl private::Sealed for WitnessIdxSig {}
impl GroupKind for WitnessIdxSig {
    type Element = Siger<'static>;
    const SIGNATURES_PER_ELEMENT: usize = 1;
    const VERSION_NEUTRAL: bool = true;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::WitnessIdxSigs;
    const NAME: &'static str = "WitnessIdxSigs";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let siger = ts.read_siger()?;
        Ok((siger, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_indexer()?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for WitnessIdxSig {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::WitnessIdxSigs;
}

/// `-B` (V1) / `-L` (V2) — Witness indexed signatures.
pub type WitnessIdxSigs = Group<WitnessIdxSig>;

/// One non-transferable receipt couple: (prefix, non-indexed signature).
pub enum NonTransReceiptCouple {}
impl private::Sealed for NonTransReceiptCouple {}
impl GroupKind for NonTransReceiptCouple {
    type Element = (Prefixer<'static>, Cigar<'static>);
    const SIGNATURES_PER_ELEMENT: usize = 1;
    const VERSION_NEUTRAL: bool = true;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::NonTransReceiptCouples;
    const NAME: &'static str = "NonTransReceiptCouples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_prefixer()?;
        let cigar = ts.read_cigar()?;
        Ok(((prefixer, cigar), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(2)?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for NonTransReceiptCouple {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::NonTransReceiptCouples;
}

/// `-C` (V1) / `-M` (V2) — Non-transferable receipt couples: (prefix, non-indexed signature)
pub type NonTransReceiptCouples = Group<NonTransReceiptCouple>;

/// One transferable receipt quadruple: (prefix, sequence number, SAID,
/// indexed signature).
///
/// The prefix is a transferable endorser's AID — basic or self-addressing
/// derivation — so it stays wide `Matter`.
pub enum TransReceiptQuadruple {}
impl private::Sealed for TransReceiptQuadruple {}
impl GroupKind for TransReceiptQuadruple {
    type Element = (
        Matter<'static, MatterCode>,
        Matter<'static, MatterCode>,
        Saider<'static>,
        Siger<'static>,
    );
    const SIGNATURES_PER_ELEMENT: usize = 1;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::TransReceiptQuadruples;
    const NAME: &'static str = "TransReceiptQuadruples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_identifier_prefix()?;
        let seqner = ts.read_matter()?;
        let saider = ts.read_saider()?;
        let siger = ts.read_siger()?;
        Ok(((prefixer, seqner, saider, siger), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(3)?;
        ts.skip_indexer()?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for TransReceiptQuadruple {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::TransReceiptQuadruples;
}

/// `-D` (V1) / `-N` (V2) — Transferable receipt quadruples: (prefix, sequence number, SAID, indexed sig)
pub type TransReceiptQuadruples = Group<TransReceiptQuadruple>;

/// One first-seen replay couple: (sequence number, datetime).
pub enum FirstSeenReplayCouple {}
impl private::Sealed for FirstSeenReplayCouple {}
impl GroupKind for FirstSeenReplayCouple {
    type Element = (Matter<'static, MatterCode>, Matter<'static, MatterCode>);
    const CODE_V2: CounterCodeV2 = CounterCodeV2::FirstSeenReplayCouples;
    const NAME: &'static str = "FirstSeenReplayCouples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let seqner = ts.read_matter()?;
        let dater = ts.read_matter()?;
        Ok(((seqner, dater), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(2)?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for FirstSeenReplayCouple {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::FirstSeenReplayCouples;
}

/// `-E` (V1) / `-O` (V2) — First-seen replay couples: (sequence number, datetime)
pub type FirstSeenReplayCouples = Group<FirstSeenReplayCouple>;

/// One transferable indexed-sig group element: (prefix, sequence number,
/// SAID, nested controller sigs).
///
/// The prefix is a transferable endorser's AID — basic or self-addressing
/// derivation — so it stays wide `Matter`.
pub enum TransIdxSigGroup {}
impl private::Sealed for TransIdxSigGroup {}
impl GroupKind for TransIdxSigGroup {
    type Element = (
        Matter<'static, MatterCode>,
        Matter<'static, MatterCode>,
        Saider<'static>,
        ControllerIdxSigs,
    );
    const CODE_V2: CounterCodeV2 = CounterCodeV2::TransIdxSigGroups;
    const NAME: &'static str = "TransIdxSigGroups";
    fn element(input: &[u8], version: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_identifier_prefix()?;
        let seqner = ts.read_matter()?;
        let saider = ts.read_saider()?;
        let head = ts.offset();
        let (sigs, nested) = nested_controller_sigs(ts.remaining(), version)?;
        let consumed = head
            .checked_add(nested)
            .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
        Ok(((prefixer, seqner, saider, sigs), consumed))
    }
    fn skip(input: &[u8], version: CesrVersion) -> Result<usize, ParseError> {
        NestedSigCursor::new(3, "-F", "-X").advance(input, version)
    }
    fn nested_sig_grammar() -> Option<(u8, &'static str, &'static str)> {
        Some((3, "-F", "-X"))
    }
}
impl V1GroupKind for TransIdxSigGroup {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::TransIdxSigGroups;
}

/// `-F` (V1) / `-X` (V2) — Transferable indexed sig groups: (prefix, seqner, SAID, controller sigs)
pub type TransIdxSigGroups = Group<TransIdxSigGroup>;

/// One seal source couple: (sequence number, SAID).
pub enum SealSourceCouple {}
impl private::Sealed for SealSourceCouple {}
impl GroupKind for SealSourceCouple {
    type Element = (Matter<'static, MatterCode>, Saider<'static>);
    const CODE_V2: CounterCodeV2 = CounterCodeV2::SealSourceCouples;
    const NAME: &'static str = "SealSourceCouples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let seqner = ts.read_matter()?;
        let saider = ts.read_saider()?;
        Ok(((seqner, saider), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(2)?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for SealSourceCouple {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::SealSourceCouples;
}

/// `-G` (V1) / `-S` (V2) — Seal source couples: (sequence number, SAID)
pub type SealSourceCouples = Group<SealSourceCouple>;

/// One transferable last-event indexed-sig group element: (prefix, nested
/// controller sigs).
///
/// The prefix is a transferable endorser's AID — basic or self-addressing
/// derivation — so it stays wide `Matter`.
pub enum TransLastIdxSigGroup {}
impl private::Sealed for TransLastIdxSigGroup {}
impl GroupKind for TransLastIdxSigGroup {
    type Element = (Matter<'static, MatterCode>, ControllerIdxSigs);
    const CODE_V2: CounterCodeV2 = CounterCodeV2::TransLastIdxSigGroups;
    const NAME: &'static str = "TransLastIdxSigGroups";
    fn element(input: &[u8], version: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_identifier_prefix()?;
        let head = ts.offset();
        let (sigs, nested) = nested_controller_sigs(ts.remaining(), version)?;
        let consumed = head
            .checked_add(nested)
            .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
        Ok(((prefixer, sigs), consumed))
    }
    fn skip(input: &[u8], version: CesrVersion) -> Result<usize, ParseError> {
        NestedSigCursor::new(1, "-H", "-Y").advance(input, version)
    }
    fn nested_sig_grammar() -> Option<(u8, &'static str, &'static str)> {
        Some((1, "-H", "-Y"))
    }
}
impl V1GroupKind for TransLastIdxSigGroup {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::TransLastIdxSigGroups;
}

/// `-H` (V1) / `-Y` (V2) — Transferable last-event indexed sig groups: (prefix, controller sigs)
pub type TransLastIdxSigGroups = Group<TransLastIdxSigGroup>;

/// One seal source triple: (prefix, sequence number, SAID).
///
/// The prefix is the sealed event's AID — basic or self-addressing
/// derivation (keripy `PreDex`) — so it stays wide `Matter`.
pub enum SealSourceTriple {}
impl private::Sealed for SealSourceTriple {}
impl GroupKind for SealSourceTriple {
    type Element = (
        Matter<'static, MatterCode>,
        Matter<'static, MatterCode>,
        Saider<'static>,
    );
    const CODE_V2: CounterCodeV2 = CounterCodeV2::SealSourceTriples;
    const NAME: &'static str = "SealSourceTriples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_identifier_prefix()?;
        let seqner = ts.read_matter()?;
        let saider = ts.read_saider()?;
        Ok(((prefixer, seqner, saider), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(3)?;
        Ok(ts.offset())
    }
}
impl V1GroupKind for SealSourceTriple {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::SealSourceTriples;
}

/// `-I` (V1) / `-T` (V2) — Seal source triples: (prefix, sequence number, SAID)
pub type SealSourceTriples = Group<SealSourceTriple>;

// ── Element-counted kinds, V2 only ───────────────────────────────────────

/// One digest seal single: (digest).
pub enum DigestSealSingle {}
impl private::Sealed for DigestSealSingle {}
impl GroupKind for DigestSealSingle {
    type Element = Diger<'static>;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::DigestSealSingles;
    const NAME: &'static str = "DigestSealSingles";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let diger = ts.read_diger()?;
        Ok((diger, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(1)?;
        Ok(ts.offset())
    }
}

/// `-Q` (V2 only) — Digest seal singles: (digest)
pub type DigestSealSingles = Group<DigestSealSingle>;

/// One Merkle root seal single: (digest).
pub enum MerkleRootSealSingle {}
impl private::Sealed for MerkleRootSealSingle {}
impl GroupKind for MerkleRootSealSingle {
    type Element = Diger<'static>;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::MerkleRootSealSingles;
    const NAME: &'static str = "MerkleRootSealSingles";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let diger = ts.read_diger()?;
        Ok((diger, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(1)?;
        Ok(ts.offset())
    }
}

/// `-R` (V2 only) — Merkle root seal singles: (digest)
pub type MerkleRootSealSingles = Group<MerkleRootSealSingle>;

/// One seal source last single: (prefix).
pub enum SealSourceLastSingle {}
impl private::Sealed for SealSourceLastSingle {}
impl GroupKind for SealSourceLastSingle {
    type Element = Prefixer<'static>;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::SealSourceLastSingles;
    const NAME: &'static str = "SealSourceLastSingles";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_prefixer()?;
        Ok((prefixer, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(1)?;
        Ok(ts.offset())
    }
}

/// `-U` (V2 only) — Seal source last singles: (prefix)
pub type SealSourceLastSingles = Group<SealSourceLastSingle>;

/// One backer registrar seal couple: (prefix, digest).
pub enum BackerRegistrarSealCouple {}
impl private::Sealed for BackerRegistrarSealCouple {}
impl GroupKind for BackerRegistrarSealCouple {
    type Element = (Prefixer<'static>, Diger<'static>);
    const CODE_V2: CounterCodeV2 = CounterCodeV2::BackerRegistrarSealCouples;
    const NAME: &'static str = "BackerRegistrarSealCouples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let prefixer = ts.read_prefixer()?;
        let diger = ts.read_diger()?;
        Ok(((prefixer, diger), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(2)?;
        Ok(ts.offset())
    }
}

/// `-V` (V2 only) — Backer registrar seal couples: (prefix, digest)
pub type BackerRegistrarSealCouples = Group<BackerRegistrarSealCouple>;

/// One typed digest seal couple: (version, digest).
pub enum TypedDigestSealCouple {}
impl private::Sealed for TypedDigestSealCouple {}
impl GroupKind for TypedDigestSealCouple {
    type Element = (Verser<'static>, Diger<'static>);
    const CODE_V2: CounterCodeV2 = CounterCodeV2::TypedDigestSealCouples;
    const NAME: &'static str = "TypedDigestSealCouples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let verser = ts.read_verser()?;
        let diger = ts.read_diger()?;
        Ok(((verser, diger), ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(2)?;
        Ok(ts.offset())
    }
}

/// `-W` (V2 only) — Typed digest seal couples: (version, digest)
pub type TypedDigestSealCouples = Group<TypedDigestSealCouple>;

/// One blinded state quadruple (keripy `BlindState`), the element and kind
/// of [`BlindedStateQuadruples`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindedStateQuadruple<'a> {
    /// The SAID of the blinded state block (BLID).
    pub blid: Diger<'a>,
    /// The blinding nonce.
    pub uuid: Noncer<'a>,
    /// The SAID of the credential, a digest or the empty nonce.
    pub acdc: Noncer<'a>,
    /// The transaction state label.
    pub state: Labeler<'a>,
}
impl private::Sealed for BlindedStateQuadruple<'static> {}
impl GroupKind for BlindedStateQuadruple<'static> {
    type Element = Self;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::BlindedStateQuadruples;
    const NAME: &'static str = "BlindedStateQuadruples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let element = Self {
            blid: ts.read_diger()?,
            uuid: ts.read_noncer()?,
            acdc: ts.read_noncer()?,
            state: ts.read_labeler()?,
        };
        Ok((element, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(4)?;
        Ok(ts.offset())
    }
}

/// `-a` (V2 only) — Blinded state quadruples: (digest, nonce, nonce, label)
pub type BlindedStateQuadruples = Group<BlindedStateQuadruple<'static>>;

/// One bound state sextuple (keripy `BoundState`), the element and kind of
/// [`BoundStateSextuples`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundStateSextuple<'a> {
    /// The SAID of the blinded state block (BLID).
    pub blid: Diger<'a>,
    /// The blinding nonce.
    pub uuid: Noncer<'a>,
    /// The SAID of the credential, a digest or the empty nonce.
    pub acdc: Noncer<'a>,
    /// The transaction state label.
    pub state: Labeler<'a>,
    /// The sequence number of the issuee key event the state is bound to.
    pub bound_sn: Number,
    /// The SAID of that issuee key event, a digest or the empty nonce.
    pub bound_said: Noncer<'a>,
}
impl private::Sealed for BoundStateSextuple<'static> {}
impl GroupKind for BoundStateSextuple<'static> {
    type Element = Self;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::BoundStateSextuples;
    const NAME: &'static str = "BoundStateSextuples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let element = Self {
            blid: ts.read_diger()?,
            uuid: ts.read_noncer()?,
            acdc: ts.read_noncer()?,
            state: ts.read_labeler()?,
            bound_sn: ts.read_number()?,
            bound_said: ts.read_noncer()?,
        };
        Ok((element, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(6)?;
        Ok(ts.offset())
    }
}

/// `-b` (V2 only) — Bound state sextuples: (digest, nonce, nonce, label, number, nonce)
pub type BoundStateSextuples = Group<BoundStateSextuple<'static>>;

/// One typed media quadruple (keripy `TypeMedia`), the element and kind of
/// [`TypedMediaQuadruples`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypedMediaQuadruple<'a> {
    /// The SAID of the blinded media block.
    pub blid: Diger<'a>,
    /// The blinding nonce.
    pub uuid: Noncer<'a>,
    /// The IANA media type.
    pub mt: Labeler<'a>,
    /// The media value.
    pub mv: Texter<'a>,
}
impl private::Sealed for TypedMediaQuadruple<'static> {}
impl GroupKind for TypedMediaQuadruple<'static> {
    type Element = Self;
    const CODE_V2: CounterCodeV2 = CounterCodeV2::TypedMediaQuadruples;
    const NAME: &'static str = "TypedMediaQuadruples";
    fn element(input: &[u8], _: CesrVersion) -> Result<(Self::Element, usize), ParseError> {
        let mut ts = TextStream::new(input);
        let element = Self {
            blid: ts.read_diger()?,
            uuid: ts.read_noncer()?,
            mt: ts.read_labeler()?,
            mv: ts.read_texter()?,
        };
        Ok((element, ts.offset()))
    }
    fn skip(input: &[u8], _: CesrVersion) -> Result<usize, ParseError> {
        let mut ts = TextStream::new(input);
        ts.skip_matters(4)?;
        Ok(ts.offset())
    }
}

/// `-c` (V2 only) — Typed media quadruples: (digest, nonce, label, text)
pub type TypedMediaQuadruples = Group<TypedMediaQuadruple<'static>>;

// ── Public construction (the write spine) ────────────────────────────────

impl ControllerIdxSigs {
    /// Builds a controller indexed signature group from indexed signatures.
    ///
    /// The count is derived from the input — the count/raw invariant that a
    /// parsed group holds by framing is held here by construction. An empty
    /// slice yields a count-0 group: the CESR counter grammar admits count 0
    /// (keripy `counting.py:878` at the pin rejects only negative or
    /// over-capacity counts), though keripy's `messagize` never emits an
    /// empty group (`eventing.py:1605`) — `serder`'s
    /// `SerializedEvent::frame_v1` mirrors that omission.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the signature count exceeds
    /// `u32`.
    pub fn from_indexed_signatures(signatures: &[Siger<'_>]) -> Result<Self, ParseError> {
        let (raw, count) = encode_sigers(signatures)?;
        Ok(Self::new(raw, count, CesrVersion::V1))
    }
}

impl WitnessIdxSigs {
    /// Builds a witness indexed signature (receipt) group from indexed
    /// signatures.
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the signature count exceeds
    /// `u32`.
    pub fn from_indexed_signatures(signatures: &[Siger<'_>]) -> Result<Self, ParseError> {
        let (raw, count) = encode_sigers(signatures)?;
        Ok(Self::new(raw, count, CesrVersion::V1))
    }
}

impl NonTransReceiptCouples {
    /// Builds a non-transferable receipt couple group from
    /// (prefix, signature) couples.
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical. The prefix codes are not narrowed
    /// here: this layer owns the wire grammar (any prefix primitive frames),
    /// while the non-transferability rule is the message layer's to enforce
    /// (keripy rejects a transferable prefix in `messagize`,
    /// `eventing.py:1684-1686` at the pin, not in the counter grammar).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the couple count exceeds `u32`.
    pub fn from_couples(couples: &[(Prefixer<'_>, Cigar<'_>)]) -> Result<Self, ParseError> {
        let count = u32::try_from(couples.len())
            .map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
        let raw: Vec<u8> = couples
            .iter()
            .flat_map(|(prefixer, cigar)| {
                let mut qb64 = prefixer.to_qb64().into_bytes();
                qb64.extend_from_slice(cigar.to_qb64().as_bytes());
                qb64
            })
            .collect();
        Ok(Self::new(Bytes::from(raw), count, CesrVersion::V1))
    }
}

impl TransIdxSigGroups {
    /// Builds a transferable indexed-sig group from (prefix, sequence
    /// number, SAID, nested controller sigs) elements.
    ///
    /// The element layout is the qb64 form keripy's `messagize` emits for
    /// a transferable endorser (`eventing.py:1605-1612` at the pin).
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical. Each nested group is written with
    /// its own `-A` counter via its V1 encoding.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the group count exceeds `u32`,
    /// or a nested group's count exceeds its counter code's capacity.
    pub fn from_groups(
        groups: &[(
            Matter<'_, MatterCode>,
            Matter<'_, MatterCode>,
            Saider<'_>,
            ControllerIdxSigs,
        )],
    ) -> Result<Self, ParseError> {
        let count = u32::try_from(groups.len())
            .map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
        let mut version = SequenceVersion {
            group: TransIdxSigGroup::NAME,
            agreed: Some(CesrVersion::V1),
        };
        let mut raw = BytesMut::new();
        for (prefixer, seqner, saider, sigs) in groups {
            version.admit(seqner)?;
            raw.extend_from_slice(prefixer.to_qb64().as_bytes());
            raw.extend_from_slice(seqner.to_qb64().as_bytes());
            raw.extend_from_slice(saider.to_qb64().as_bytes());
            CesrEncode::<V1>::encode_cesr(sigs, &mut raw)?;
        }
        Ok(Self::new(raw.freeze(), count, CesrVersion::V1))
    }
}

impl SealSourceCouples {
    /// Builds a seal source couple group from (sequence number, SAID)
    /// couples whose sequence numbers are already in wire form.
    ///
    /// The two CESR versions write a sequence number with different codes —
    /// the `0A` salt in 1.00, a number code in 2.00 — so the codes given
    /// decide the group's version; without couples it is 1.00.
    /// [`from_v1_couples`](Self::from_v1_couples) and
    /// [`from_v2_couples`](Self::from_v2_couples) choose the code for a
    /// version. The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Number`] for a primitive that is no sequence
    /// number, [`ParseError::VersionMismatch`] when the couples mix both
    /// versions' codes, or [`ParseError::Overflow`] if the couple count
    /// exceeds `u32`.
    pub fn from_couples(
        couples: &[(Matter<'_, MatterCode>, Saider<'_>)],
    ) -> Result<Self, ParseError> {
        let mut version = SequenceVersion::undecided(SealSourceCouple::NAME);
        let (raw, count) = encode_elements(couples, |(seqner, saider), out| {
            version.admit(seqner)?;
            seqner.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, version.or_v1()))
    }

    /// Builds the group a CESR 1.00 stream carries (`-G`), each sequence
    /// number a 24-character `0A` salt primitive (keripy `messagize`,
    /// `eventing.py:1530-1540` at the pin).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the couple count exceeds `u32`.
    pub fn from_v1_couples(couples: &[(Seqner, Saider<'_>)]) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(couples, |(seqner, saider), out| {
            seqner.to_v1_matter()?.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V1))
    }

    /// Builds the group a CESR 2.00 stream carries (`-S`), each sequence
    /// number a number primitive.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Number`] for a number that does not fit its own
    /// code, or [`ParseError::Overflow`] if the couple count exceeds `u32`.
    pub fn from_v2_couples(couples: &[(Number, Saider<'_>)]) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(couples, |(number, saider), out| {
            number.to_matter()?.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V2))
    }
}

impl SealSourceTriples {
    /// Builds a seal source triple group from (prefix, sequence number,
    /// SAID) triples whose sequence numbers are already in wire form.
    ///
    /// The prefix is a basic or self-addressing AID: a verification key, a
    /// digest, or a wide `Matter` holding either. See
    /// [`SealSourceCouples::from_couples`] for how the sequence number codes
    /// decide the group's version and the count semantics, which are
    /// identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::UnexpectedCodeType`] for a prefix that is
    /// neither a verification key nor a digest, and otherwise as
    /// [`SealSourceCouples::from_couples`].
    pub fn from_triples<C: CesrCode>(
        triples: &[(Matter<'_, C>, Matter<'_, MatterCode>, Saider<'_>)],
    ) -> Result<Self, ParseError> {
        let mut version = SequenceVersion::undecided(SealSourceTriple::NAME);
        let (raw, count) = encode_elements(triples, |(prefixer, seqner, saider), out| {
            append_identifier_prefix(prefixer, out)?;
            version.admit(seqner)?;
            seqner.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, version.or_v1()))
    }

    /// Builds the group a CESR 1.00 stream carries (`-I`), each sequence
    /// number a 24-character `0A` salt primitive.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::UnexpectedCodeType`] for a prefix that is
    /// neither a verification key nor a digest, or [`ParseError::Overflow`]
    /// if the triple count exceeds `u32`.
    pub fn from_v1_triples<C: CesrCode>(
        triples: &[(Matter<'_, C>, Seqner, Saider<'_>)],
    ) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(triples, |(prefixer, seqner, saider), out| {
            append_identifier_prefix(prefixer, out)?;
            seqner.to_v1_matter()?.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V1))
    }

    /// Builds the group a CESR 2.00 stream carries (`-T`), each sequence
    /// number a number primitive.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::UnexpectedCodeType`] for a prefix that is
    /// neither a verification key nor a digest, [`ParseError::Number`] for a
    /// number that does not fit its own code, or [`ParseError::Overflow`] if
    /// the triple count exceeds `u32`.
    pub fn from_v2_triples<C: CesrCode>(
        triples: &[(Matter<'_, C>, Number, Saider<'_>)],
    ) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(triples, |(prefixer, number, saider), out| {
            append_identifier_prefix(prefixer, out)?;
            number.to_matter()?.append_qb64(out);
            saider.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V2))
    }
}

impl BlindedStateQuadruples {
    /// Builds a blinded state group from its quadruples.
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the quadruple count exceeds
    /// `u32`.
    pub fn from_quadruples(quadruples: &[BlindedStateQuadruple<'_>]) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(quadruples, |quadruple, out| {
            quadruple.blid.append_qb64(out);
            quadruple.uuid.append_qb64(out);
            quadruple.acdc.append_qb64(out);
            quadruple.state.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V2))
    }
}

impl BoundStateSextuples {
    /// Builds a bound state group from its sextuples.
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Number`] for a number that does not fit its own
    /// code, or [`ParseError::Overflow`] if the sextuple count exceeds
    /// `u32`.
    pub fn from_sextuples(sextuples: &[BoundStateSextuple<'_>]) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(sextuples, |sextuple, out| {
            sextuple.blid.append_qb64(out);
            sextuple.uuid.append_qb64(out);
            sextuple.acdc.append_qb64(out);
            sextuple.state.append_qb64(out);
            sextuple.bound_sn.to_matter()?.append_qb64(out);
            sextuple.bound_said.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V2))
    }
}

impl TypedMediaQuadruples {
    /// Builds a typed media group from its quadruples.
    ///
    /// The count is derived from the input — see
    /// [`ControllerIdxSigs::from_indexed_signatures`] for the count-0
    /// semantics, which are identical.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Overflow`] if the quadruple count exceeds
    /// `u32`.
    pub fn from_quadruples(quadruples: &[TypedMediaQuadruple<'_>]) -> Result<Self, ParseError> {
        let (raw, count) = encode_elements(quadruples, |quadruple, out| {
            quadruple.blid.append_qb64(out);
            quadruple.uuid.append_qb64(out);
            quadruple.mt.append_qb64(out);
            quadruple.mv.append_qb64(out);
            Ok(())
        })?;
        Ok(Self::new(raw, count, CesrVersion::V2))
    }
}

impl<K: FrameKind> Frame<K> {
    /// Frames qb64 material that is already encoded, whose nested groups are
    /// written with `version`'s counter codes.
    ///
    /// Only the payload's quadlet alignment is checked; the nested groups
    /// are parsed as the frame is iterated.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Misaligned`] if `payload` is not whole
    /// quadlets, or [`ParseError::Overflow`] if their count exceeds `u32`.
    pub fn from_raw_bytes(payload: Bytes, version: CesrVersion) -> Result<Self, ParseError> {
        frame_quadlet_count(&payload)?;
        Ok(Self::new(QuadletGroup::new(payload, version)))
    }
}

impl PathedMaterialCouples {
    /// Frames CESR material attached at the document path `pather`, whose
    /// groups are written with `version`'s counter codes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Misaligned`] if `material_qb64` is not whole
    /// quadlets, or [`ParseError::Overflow`] if the payload's quadlet count
    /// exceeds `u32`.
    pub fn from_pathed_material(
        pather: &Pather<'_>,
        material_qb64: &[u8],
        version: CesrVersion,
    ) -> Result<Self, ParseError> {
        frame_quadlet_count(material_qb64)?;
        let mut payload = pather.to_qb64b();
        payload.extend_from_slice(material_qb64);
        Self::from_raw_bytes(Bytes::from(payload), version)
    }
}

// ── Quadlet-counted framing kinds, shared V1 + V2 ────────────────────────

/// Pathed material framing (`-L`/`-P`), counted in quadlets.
///
/// The payload is a Pather primitive plus arbitrary CESR material; keripy
/// treats this counter code as quadlet-counted, so this layer stores the
/// raw bytes without parsing the individual primitives.
pub enum PathedMaterial {}
impl private::Sealed for PathedMaterial {}
impl FrameKind for PathedMaterial {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::PathedMaterialCouples;
    const NAME: &'static str = "PathedMaterialCouples";
}
impl V1FrameKind for PathedMaterial {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::PathedMaterialCouples;
}

/// `-L` (V1) / `-P` (V2) — Pathed material (quadlet-counted raw bytes).
pub type PathedMaterialCouples = Frame<PathedMaterial>;

/// Attachment framing (`-V`/`-C`): the generic container for nested
/// attachment groups, counted in quadlets.
pub enum Attachment {}
impl private::Sealed for Attachment {}
impl FrameKind for Attachment {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::AttachmentGroup;
    const NAME: &'static str = "AttachmentGroup";
}
impl V1FrameKind for Attachment {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::AttachmentGroup;
}

/// `-V` (V1) / `-C` (V2) — Attachment group (generic container for nested groups, count in quadlets)
pub type AttachmentGroup = Frame<Attachment>;

/// Generic pipeline framing (`-T`/`-A`), counted in quadlets.
pub enum Generic {}
impl private::Sealed for Generic {}
impl FrameKind for Generic {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::GenericGroup;
    const NAME: &'static str = "GenericGroup";
}
impl V1FrameKind for Generic {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::GenericGroup;
}

/// `-T` (V1) / `-A` (V2) — Generic group (count in quadlets)
pub type GenericGroup = Frame<Generic>;

/// Body-with-attachment framing (`-U`/`-B`), counted in quadlets.
pub enum BodyWithAttachment {}
impl private::Sealed for BodyWithAttachment {}
impl FrameKind for BodyWithAttachment {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::BodyWithAttachmentGroup;
    const NAME: &'static str = "BodyWithAttachmentGroup";
}
impl V1FrameKind for BodyWithAttachment {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::BodyWithAttachmentGroup;
}

/// `-U` (V1) / `-B` (V2) — Body with attachment group (count in quadlets)
pub type BodyWithAttachmentGroup = Frame<BodyWithAttachment>;

/// Non-native body framing (`-W`/`-H`), counted in quadlets.
pub enum NonNativeBody {}
impl private::Sealed for NonNativeBody {}
impl FrameKind for NonNativeBody {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::NonNativeBodyGroup;
    const NAME: &'static str = "NonNativeBodyGroup";
}
impl V1FrameKind for NonNativeBody {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::NonNativeBodyGroup;
}

/// `-W` (V1) / `-H` (V2) — Non-native body group (count in quadlets)
pub type NonNativeBodyGroup = Frame<NonNativeBody>;

/// ESSR payload framing (`-Z`/`-Z`), counted in quadlets.
pub enum ESSRPayload {}
impl private::Sealed for ESSRPayload {}
impl FrameKind for ESSRPayload {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::ESSRPayloadGroup;
    const NAME: &'static str = "ESSRPayloadGroup";
}
impl V1FrameKind for ESSRPayload {
    const CODE_V1: CounterCodeV1 = CounterCodeV1::ESSRPayloadGroup;
}

/// `-Z` (V1) / `-Z` (V2) — ESSR payload group (count in quadlets)
pub type ESSRPayloadGroup = Frame<ESSRPayload>;

// ── Quadlet-counted framing kinds, V2 only ───────────────────────────────

/// Datagram segment framing (`-D`, V2 only), counted in quadlets.
pub enum DatagramSegment {}
impl private::Sealed for DatagramSegment {}
impl FrameKind for DatagramSegment {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::DatagramSegmentGroup;
    const NAME: &'static str = "DatagramSegmentGroup";
}

/// `-D` (V2 only) — Datagram segment group (count in quadlets)
pub type DatagramSegmentGroup = Frame<DatagramSegment>;

/// ESSR wrapper framing (`-E`, V2 only), counted in quadlets.
pub enum ESSRWrapper {}
impl private::Sealed for ESSRWrapper {}
impl FrameKind for ESSRWrapper {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::ESSRWrapperGroup;
    const NAME: &'static str = "ESSRWrapperGroup";
}

/// `-E` (V2 only) — ESSR wrapper group (count in quadlets)
pub type ESSRWrapperGroup = Frame<ESSRWrapper>;

/// Fixed body framing (`-F`, V2 only), counted in quadlets.
pub enum FixBody {}
impl private::Sealed for FixBody {}
impl FrameKind for FixBody {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::FixBodyGroup;
    const NAME: &'static str = "FixBodyGroup";
}

/// `-F` (V2 only) — Fixed body group (count in quadlets)
pub type FixBodyGroup = Frame<FixBody>;

/// Map body framing (`-G`, V2 only), counted in quadlets.
pub enum MapBody {}
impl private::Sealed for MapBody {}
impl FrameKind for MapBody {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::MapBodyGroup;
    const NAME: &'static str = "MapBodyGroup";
}

/// `-G` (V2 only) — Map body group (count in quadlets)
pub type MapBodyGroup = Frame<MapBody>;

/// Generic map framing (`-I`, V2 only), counted in quadlets.
pub enum GenericMap {}
impl private::Sealed for GenericMap {}
impl FrameKind for GenericMap {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::GenericMapGroup;
    const NAME: &'static str = "GenericMapGroup";
}

/// `-I` (V2 only) — Generic map group (count in quadlets)
pub type GenericMapGroup = Frame<GenericMap>;

/// Generic list framing (`-J`, V2 only), counted in quadlets.
pub enum GenericList {}
impl private::Sealed for GenericList {}
impl FrameKind for GenericList {
    const CODE_V2: CounterCodeV2 = CounterCodeV2::GenericListGroup;
    const NAME: &'static str = "GenericListGroup";
}

/// `-J` (V2 only) — Generic list group (count in quadlets)
pub type GenericListGroup = Frame<GenericList>;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::as_conversions,
    reason = "test code: panics and type conversions acceptable"
)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use base64::{Engine, engine::general_purpose as b64};
    use bytes::BytesMut;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::IndexedSigCode;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, NumberCode, VerKeyCode};
    use cesr::core::primitives::NumberError;
    use core::num::NonZeroUsize;

    use crate::group::CesrGroup;
    use crate::version::V2;

    // ── shared fixtures ──────────────────────────────────────────────────

    fn build_siger(index: u32, byte: u8) -> Siger<'static> {
        Siger::new(
            IndexerBuilder::new()
                .with_code(IndexedSigCode::Ed25519)
                .with_index(index)
                .unwrap()
                .with_raw(vec![byte; 64])
                .unwrap(),
        )
    }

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

    fn build_ed25519_qb64() -> Vec<u8> {
        let raw = [0xAB_u8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("D{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_ed25519_sig_qb64() -> Vec<u8> {
        let raw = [0xAB_u8; 64];
        let ps = 2_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("0B{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_blake3_256_qb64() -> Vec<u8> {
        let raw = [0xCD_u8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("E{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_tag7_verser_qb64() -> Vec<u8> {
        b"YAAAAAAA".to_vec()
    }

    fn build_tag3_labeler_qb64() -> Vec<u8> {
        b"XAAA".to_vec()
    }

    fn build_short_number_qb64() -> Vec<u8> {
        b"MAAF".to_vec()
    }

    fn build_texter_qb64() -> Vec<u8> {
        b"4BACW19uJT6H".to_vec()
    }

    fn build_counter_qb64(code: CounterCodeV1, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn parse_v1<K: GroupKind>(input: &[u8], count: u32) -> (Group<K>, Bytes) {
        Group::parse(&Bytes::copy_from_slice(input), 0, count, CesrVersion::V1).unwrap()
    }

    /// Parse the first `elements` elements of `input` as a CESR 2.00 group:
    /// the counter declares their quadlet size, which the parser then walks
    /// back into an element count.
    fn parse_v2<K: GroupKind>(input: &[u8], elements: u32) -> (Group<K>, Bytes) {
        let mut len = 0;
        for _ in 0..elements {
            len += K::skip(&input[len..], CesrVersion::V2).unwrap();
        }
        let quadlets = u32::try_from(len / 4).unwrap();
        Group::parse(&Bytes::copy_from_slice(input), 0, quadlets, CesrVersion::V2).unwrap()
    }

    // ── ControllerIdxSig ─────────────────────────────────────────────────

    mod controller_idx_sig {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<ControllerIdxSig>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_siger() {
            let input = build_siger_qb64(0);
            let (group, rest) = parse_v1::<ControllerIdxSig>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(group.iter().next().unwrap().unwrap().index(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_sigers() {
            let mut input = Vec::new();
            for i in 0..3 {
                input.extend_from_slice(&build_siger_qb64(i));
            }
            let (group, rest) = parse_v1::<ControllerIdxSig>(&input, 3);
            assert_eq!(group.count(), 3);
            for (i, sig) in group.iter().enumerate() {
                assert_eq!(sig.unwrap().index(), u32::try_from(i).unwrap());
            }
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_siger_qb64(0);
            input.extend_from_slice(b"TRAILING");
            let (group, rest) = parse_v1::<ControllerIdxSig>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TRAILING"));
        }

        #[test]
        fn insufficient_data_errors() {
            let input = build_siger_qb64(0);
            let buf = Bytes::copy_from_slice(&input);
            let result = ControllerIdxSigs::parse(&buf, 0, 2, CesrVersion::V1);
            assert!(result.is_err());
        }

        #[test]
        fn parse_slices_without_copying() {
            let input = build_siger_qb64(0);
            let parent = Bytes::copy_from_slice(&input);
            let parent_start = parent.as_ptr() as usize;
            let parent_end = parent_start + parent.len();

            let (group, _rest) = ControllerIdxSigs::parse(&parent, 0, 1, CesrVersion::V1).unwrap();
            let raw_ptr = group.raw_bytes().as_ptr() as usize;

            // A slice points INTO the parent buffer; a copy would point to a fresh alloc.
            assert!(
                raw_ptr >= parent_start && raw_ptr < parent_end,
                "group raw must be a slice of the parent buffer, not a copy"
            );
        }
    }

    // ── WitnessIdxSig ────────────────────────────────────────────────────

    mod witness_idx_sig {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<WitnessIdxSig>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_siger() {
            let input = build_siger_qb64(0);
            let (group, rest) = parse_v1::<WitnessIdxSig>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(group.iter().next().unwrap().unwrap().index(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_sigers() {
            let mut input = Vec::new();
            for i in 0..2 {
                input.extend_from_slice(&build_siger_qb64(i));
            }
            let (group, rest) = parse_v1::<WitnessIdxSig>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_siger_qb64(0);
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v1::<WitnessIdxSig>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }
    }

    // ── NonTransReceiptCouple ────────────────────────────────────────────

    mod non_trans_receipt_couple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<NonTransReceiptCouple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_couple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_sig_qb64());
            let (group, rest) = parse_v1::<NonTransReceiptCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_couples() {
            let mut input = Vec::new();
            for _ in 0..2 {
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_ed25519_sig_qb64());
            }
            let (group, rest) = parse_v1::<NonTransReceiptCouple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_sig_qb64());
            input.extend_from_slice(b"EXTRA");
            let (group, rest) = parse_v1::<NonTransReceiptCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"EXTRA"));
        }

        #[test]
        fn parse_slices_without_copying() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_sig_qb64());
            let parent = Bytes::copy_from_slice(&input);
            let parent_start = parent.as_ptr() as usize;
            let parent_end = parent_start + parent.len();

            let (group, _rest) =
                NonTransReceiptCouples::parse(&parent, 0, 1, CesrVersion::V1).unwrap();
            let raw_ptr = group.raw_bytes().as_ptr() as usize;

            assert!(
                raw_ptr >= parent_start && raw_ptr < parent_end,
                "NonTransReceiptCouples raw must be a slice of the parent buffer, not a copy"
            );
        }
    }

    // ── TransReceiptQuadruple ────────────────────────────────────────────

    mod trans_receipt_quadruple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<TransReceiptQuadruple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_quadruple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_siger_qb64(0));
            let (group, rest) = parse_v1::<TransReceiptQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_siger_qb64(0));
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v1::<TransReceiptQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }
    }

    // ── FirstSeenReplayCouple ────────────────────────────────────────────

    mod first_seen_replay_couple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<FirstSeenReplayCouple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_couple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            let (group, rest) = parse_v1::<FirstSeenReplayCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_couples() {
            let mut input = Vec::new();
            for _ in 0..2 {
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_ed25519_qb64());
            }
            let (group, rest) = parse_v1::<FirstSeenReplayCouple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(b"REST");
            let (group, rest) = parse_v1::<FirstSeenReplayCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"REST"));
        }
    }

    // ── SealSourceCouple ─────────────────────────────────────────────────

    mod seal_source_couple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<SealSourceCouple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_couple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            let (group, rest) = parse_v1::<SealSourceCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_couples() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v1::<SealSourceCouple>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(b"EXTRA");
            let (group, rest) = parse_v1::<SealSourceCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"EXTRA"));
        }
    }

    // ── SealSourceTriple ─────────────────────────────────────────────────

    mod seal_source_triple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<SealSourceTriple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_triple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            let (group, rest) = parse_v1::<SealSourceTriple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_triples() {
            let mut input = Vec::new();
            for _ in 0..2 {
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v1::<SealSourceTriple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v1::<SealSourceTriple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }
    }

    // ── TransIdxSigGroup ─────────────────────────────────────────────────

    mod trans_idx_sig_group {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<TransIdxSigGroup>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_group_with_two_sigs() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 2));
            input.extend_from_slice(&build_siger_qb64(0));
            input.extend_from_slice(&build_siger_qb64(1));

            let (group, rest) = parse_v1::<TransIdxSigGroup>(&input, 1);
            assert_eq!(group.count(), 1);
            let elem = group.iter().next().unwrap().unwrap();
            assert_eq!(elem.3.count() as usize, 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1));
            input.extend_from_slice(&build_siger_qb64(0));
            input.extend_from_slice(b"TAIL");

            let (group, rest) = parse_v1::<TransIdxSigGroup>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }

        // The framing skip validates the nested counter code — a `-B`
        // (witness) counter inside a `-F` group is malformed, with the
        // enclosing group named in the message.
        #[test]
        fn wrong_nested_counter_code_is_rejected() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
            input.extend_from_slice(&build_siger_qb64(0));

            let err =
                TransIdxSigGroups::parse(&Bytes::copy_from_slice(&input), 0, 1, CesrVersion::V1)
                    .unwrap_err();
            assert_eq!(
                err,
                ParseError::NestedCounterMismatch {
                    outer: "-F",
                    expected: "-A",
                    got: "-B",
                }
            );
        }
    }

    // ── TransLastIdxSigGroup ─────────────────────────────────────────────

    mod trans_last_idx_sig_group {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v1::<TransLastIdxSigGroup>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_group_with_two_sigs() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 2));
            input.extend_from_slice(&build_siger_qb64(0));
            input.extend_from_slice(&build_siger_qb64(1));

            let (group, rest) = parse_v1::<TransLastIdxSigGroup>(&input, 1);
            assert_eq!(group.count(), 1);
            let elem = group.iter().next().unwrap().unwrap();
            assert_eq!(elem.1.count() as usize, 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1));
            input.extend_from_slice(&build_siger_qb64(0));
            input.extend_from_slice(b"MORE");

            let (group, rest) = parse_v1::<TransLastIdxSigGroup>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"MORE"));
        }

        #[test]
        fn wrong_nested_counter_code_is_rejected() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
            input.extend_from_slice(&build_siger_qb64(0));

            let err = TransLastIdxSigGroups::parse(
                &Bytes::copy_from_slice(&input),
                0,
                1,
                CesrVersion::V1,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ParseError::NestedCounterMismatch {
                    outer: "-H",
                    expected: "-A",
                    got: "-B",
                }
            );
        }
    }

    // ── DigestSealSingle / MerkleRootSealSingle / SealSourceLastSingle ───

    mod digest_seal_single {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<DigestSealSingle>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_element() {
            let input = build_blake3_256_qb64();
            let (group, rest) = parse_v2::<DigestSealSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_elements() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v2::<DigestSealSingle>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_blake3_256_qb64();
            input.extend_from_slice(b"TRAILING");
            let (group, rest) = parse_v2::<DigestSealSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TRAILING"));
        }
    }

    mod merkle_root_seal_single {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<MerkleRootSealSingle>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_element() {
            let input = build_blake3_256_qb64();
            let (group, rest) = parse_v2::<MerkleRootSealSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_elements() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v2::<MerkleRootSealSingle>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_blake3_256_qb64();
            input.extend_from_slice(b"TRAILING");
            let (group, rest) = parse_v2::<MerkleRootSealSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TRAILING"));
        }
    }

    mod seal_source_last_single {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<SealSourceLastSingle>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_element() {
            let input = build_ed25519_qb64();
            let (group, rest) = parse_v2::<SealSourceLastSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_elements() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_ed25519_qb64());
            }
            let (group, rest) = parse_v2::<SealSourceLastSingle>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(b"TRAILING");
            let (group, rest) = parse_v2::<SealSourceLastSingle>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TRAILING"));
        }
    }

    // ── BackerRegistrarSealCouple / TypedDigestSealCouple ────────────────

    mod backer_registrar_seal_couple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<BackerRegistrarSealCouple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_couple() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            let (group, rest) = parse_v2::<BackerRegistrarSealCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_couples() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_ed25519_qb64());
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v2::<BackerRegistrarSealCouple>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_ed25519_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(b"EXTRA");
            let (group, rest) = parse_v2::<BackerRegistrarSealCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"EXTRA"));
        }
    }

    mod typed_digest_seal_couple {
        use super::*;

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<TypedDigestSealCouple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_couple() {
            let mut input = build_tag7_verser_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            let (group, rest) = parse_v2::<TypedDigestSealCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_three_couples() {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.extend_from_slice(&build_tag7_verser_qb64());
                input.extend_from_slice(&build_blake3_256_qb64());
            }
            let (group, rest) = parse_v2::<TypedDigestSealCouple>(&input, 3);
            assert_eq!(group.count(), 3);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_tag7_verser_qb64();
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(b"EXTRA");
            let (group, rest) = parse_v2::<TypedDigestSealCouple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"EXTRA"));
        }
    }

    // ── BlindedStateQuadruple / BoundStateSextuple / TypedMediaQuadruple ─

    mod blinded_state_quadruple {
        use super::*;

        fn build_one_quadruple() -> Vec<u8> {
            let mut e = build_blake3_256_qb64();
            e.extend_from_slice(&build_blake3_256_qb64());
            e.extend_from_slice(&build_blake3_256_qb64());
            e.extend_from_slice(&build_tag3_labeler_qb64());
            e
        }

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<BlindedStateQuadruple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_quadruple() {
            let input = build_one_quadruple();
            let (group, rest) = parse_v2::<BlindedStateQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_quadruples() {
            let mut input = build_one_quadruple();
            input.extend_from_slice(&build_one_quadruple());
            let (group, rest) = parse_v2::<BlindedStateQuadruple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_one_quadruple();
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v2::<BlindedStateQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }

        #[test]
        fn parse_slices_without_copying() {
            let input = build_one_quadruple();
            let parent = Bytes::copy_from_slice(&input);
            let parent_start = parent.as_ptr() as usize;
            let parent_end = parent_start + parent.len();

            let (group, _rest) =
                BlindedStateQuadruples::parse(&parent, 0, 34, CesrVersion::V2).unwrap();
            let raw_ptr = group.raw_bytes().as_ptr() as usize;

            assert!(
                raw_ptr >= parent_start && raw_ptr < parent_end,
                "BlindedStateQuadruples raw must be a slice of the parent buffer, not a copy"
            );
        }
    }

    mod bound_state_sextuple {
        use super::*;

        fn build_one_sextuple() -> Vec<u8> {
            let mut e = build_blake3_256_qb64();
            e.extend_from_slice(&build_blake3_256_qb64());
            e.extend_from_slice(&build_blake3_256_qb64());
            e.extend_from_slice(&build_tag3_labeler_qb64());
            e.extend_from_slice(&build_short_number_qb64());
            e.extend_from_slice(&build_blake3_256_qb64());
            e
        }

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<BoundStateSextuple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_sextuple() {
            let input = build_one_sextuple();
            let (group, rest) = parse_v2::<BoundStateSextuple>(&input, 1);
            assert_eq!(group.count(), 1);
            let elem = group.iter().next().unwrap().unwrap();
            assert_eq!(elem.bound_sn.value(), 5);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_sextuples() {
            let mut input = build_one_sextuple();
            input.extend_from_slice(&build_one_sextuple());
            let (group, rest) = parse_v2::<BoundStateSextuple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_one_sextuple();
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v2::<BoundStateSextuple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }
    }

    mod typed_media_quadruple {
        use super::*;

        fn build_one_quadruple() -> Vec<u8> {
            let mut e = build_blake3_256_qb64();
            e.extend_from_slice(&build_blake3_256_qb64());
            e.extend_from_slice(&build_tag3_labeler_qb64());
            e.extend_from_slice(&build_texter_qb64());
            e
        }

        #[test]
        fn parse_zero_elements() {
            let (group, rest) = parse_v2::<TypedMediaQuadruple>(&[], 0);
            assert_eq!(group.count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_one_quadruple() {
            let input = build_one_quadruple();
            let (group, rest) = parse_v2::<TypedMediaQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_two_quadruples() {
            let mut input = build_one_quadruple();
            input.extend_from_slice(&build_one_quadruple());
            let (group, rest) = parse_v2::<TypedMediaQuadruple>(&input, 2);
            assert_eq!(group.count(), 2);
            assert!(rest.is_empty());
        }

        #[test]
        fn trailing_bytes_preserved() {
            let mut input = build_one_quadruple();
            input.extend_from_slice(b"TAIL");
            let (group, rest) = parse_v2::<TypedMediaQuadruple>(&input, 1);
            assert_eq!(group.count(), 1);
            assert_eq!(rest, Bytes::from_static(b"TAIL"));
        }
    }

    // ── from_indexed_signatures (the write spine, phase 4) ────────────────

    mod from_indexed_signatures {
        use super::*;

        fn parse_roundtrip_controller(group: &ControllerIdxSigs) -> ControllerIdxSigs {
            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(group, &mut dst).unwrap();
            let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
            assert!(rest.is_empty());
            let CesrGroup::ControllerIdxSigs(g) = parsed else {
                panic!("expected ControllerIdxSigs, got {parsed:?}");
            };
            g
        }

        #[test]
        fn controller_from_indexed_signatures_roundtrips_through_parse() {
            let sigers = vec![build_siger(0, 0xAB), build_siger(1, 0xCD)];
            let group = ControllerIdxSigs::from_indexed_signatures(&sigers).unwrap();
            assert_eq!(group.count(), 2, "count is derived from the input");

            let reparsed = parse_roundtrip_controller(&group).into_vec().unwrap();
            let reparsed_qb64: Vec<String> = reparsed.iter().map(Siger::to_qb64).collect();
            let original_qb64: Vec<String> = sigers.iter().map(Siger::to_qb64).collect();
            assert_eq!(reparsed_qb64, original_qb64);
        }

        #[test]
        fn witness_from_indexed_signatures_roundtrips_through_parse() {
            let sigers = vec![build_siger(0, 0x11), build_siger(2, 0x22)];
            let group = WitnessIdxSigs::from_indexed_signatures(&sigers).unwrap();
            assert_eq!(group.count(), 2);

            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();
            let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
            assert!(rest.is_empty());
            let CesrGroup::WitnessIdxSigs(g) = parsed else {
                panic!("expected WitnessIdxSigs, got {parsed:?}");
            };
            let reparsed_qb64: Vec<String> =
                g.into_vec().unwrap().iter().map(Siger::to_qb64).collect();
            let original_qb64: Vec<String> = sigers.iter().map(Siger::to_qb64).collect();
            assert_eq!(reparsed_qb64, original_qb64);
        }

        #[test]
        fn from_indexed_signatures_empty_slice_yields_count_zero_group() {
            // The counter grammar admits count 0 (keripy counting.py:878 rejects
            // only negative/over-capacity counts); messagize simply never emits
            // an empty group (eventing.py:1605).
            let group = ControllerIdxSigs::from_indexed_signatures(&[]).unwrap();
            assert_eq!(group.count(), 0);
            assert!(group.raw_bytes().is_empty());
            assert!(
                parse_roundtrip_controller(&group)
                    .into_vec()
                    .unwrap()
                    .is_empty()
            );
        }

        #[test]
        fn from_indexed_signatures_single_siger_boundary() {
            let sigers = vec![build_siger(0, 0x01)];
            let group = ControllerIdxSigs::from_indexed_signatures(&sigers).unwrap();
            assert_eq!(group.count(), 1);
            assert_eq!(group.raw_bytes(), sigers[0].to_qb64().as_bytes());
        }

        #[test]
        fn from_indexed_signatures_count_and_raw_stay_consistent_at_counter_capacity_boundary() {
            // 4095 is the V1 small-counter capacity (ss=2): the group itself is
            // constructible above it (V2 has a big controller-sig code), and the
            // count always equals the number of encoded elements.
            let siger = build_siger(0, 0x77);
            let sigers = vec![siger; 4096];
            let group = ControllerIdxSigs::from_indexed_signatures(&sigers).unwrap();
            assert_eq!(group.count(), 4096);
            assert_eq!(group.raw_bytes().len(), 4096 * 88);
        }
    }

    // ── receipt group construction + widened endorser prefixes (#82) ─────

    mod receipt_groups {
        use super::*;
        use cesr::core::matter::builder::MatterBuilder;
        use cesr::core::matter::code::{DigestCode, SignatureCode, VerKeyCode};

        fn build_matter<C: cesr::core::matter::code::CesrCode>(
            code: C,
            raw: Vec<u8>,
        ) -> Matter<'static, C> {
            MatterBuilder::new()
                .with_code(code)
                .with_raw(raw)
                .unwrap()
                .build()
                .unwrap()
        }

        fn nontrans_prefixer(byte: u8) -> Prefixer<'static> {
            build_matter(VerKeyCode::Ed25519N, vec![byte; 32])
        }

        fn cigar(byte: u8) -> Cigar<'static> {
            build_matter(SignatureCode::Ed25519Sig, vec![byte; 64])
        }

        #[test]
        fn from_couples_roundtrips_through_parse() {
            let couples = vec![
                (nontrans_prefixer(0x11), cigar(0x22)),
                (nontrans_prefixer(0x33), cigar(0x44)),
            ];
            let group = NonTransReceiptCouples::from_couples(&couples).unwrap();
            assert_eq!(group.count(), 2, "count is derived from the input");

            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();
            let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
            assert!(rest.is_empty());
            let CesrGroup::NonTransReceiptCouples(g) = parsed else {
                panic!("expected NonTransReceiptCouples, got {parsed:?}");
            };
            let reparsed = g.into_vec().unwrap();
            assert_eq!(reparsed.len(), 2);
            for ((prefixer, sig), (expected_prefixer, expected_sig)) in
                reparsed.iter().zip(&couples)
            {
                assert_eq!(prefixer.to_qb64(), expected_prefixer.to_qb64());
                assert_eq!(sig.to_qb64(), expected_sig.to_qb64());
            }
        }

        #[test]
        fn from_groups_roundtrips_with_nested_sigs_and_self_addressing_prefix() {
            // A transferable endorser's AID is commonly self-addressing
            // (digest code) — keripy's Prefixer admits both classes
            // (PreDex), so the element grammar must too (#82 widening).
            let sigs = ControllerIdxSigs::from_indexed_signatures(&[build_siger(0, 0x55)]).unwrap();
            let elements = vec![(
                build_matter(MatterCode::Blake3_256, vec![0x66; 32]),
                build_matter(MatterCode::Salt128, vec![0x00; 16]),
                build_matter(DigestCode::Blake3_256, vec![0x77; 32]),
                sigs,
            )];
            let group = TransIdxSigGroups::from_groups(&elements).unwrap();
            assert_eq!(group.count(), 1);

            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();
            let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
            assert!(rest.is_empty());
            let CesrGroup::TransIdxSigGroups(g) = parsed else {
                panic!("expected TransIdxSigGroups, got {parsed:?}");
            };
            let reparsed = g.into_vec().unwrap();
            assert_eq!(reparsed.len(), 1);
            let (prefixer, seqner, saider, nested) = &reparsed[0];
            assert_eq!(prefixer.to_qb64(), elements[0].0.to_qb64());
            assert_eq!(seqner.to_qb64(), elements[0].1.to_qb64());
            assert_eq!(saider.to_qb64(), elements[0].2.to_qb64());
            let nested_qb64: Vec<String> = nested
                .into_iter()
                .map(|element| element.unwrap().to_qb64())
                .collect();
            assert_eq!(nested_qb64, vec![build_siger(0, 0x55).to_qb64()]);
        }

        #[test]
        fn basic_derivation_endorser_prefix_still_frames() {
            let sigs = ControllerIdxSigs::from_indexed_signatures(&[]).unwrap();
            let elements = vec![(
                build_matter(MatterCode::Ed25519, vec![0x21; 32]),
                build_matter(MatterCode::Salt128, vec![0x01; 16]),
                build_matter(DigestCode::Blake3_256, vec![0x22; 32]),
                sigs,
            )];
            let group = TransIdxSigGroups::from_groups(&elements).unwrap();
            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();
            let (parsed, _) = CesrGroup::parse(&dst).unwrap();
            let CesrGroup::TransIdxSigGroups(g) = parsed else {
                panic!("expected TransIdxSigGroups, got {parsed:?}");
            };
            let (prefixer, ..) = &g.into_vec().unwrap()[0];
            assert_eq!(prefixer.to_qb64(), elements[0].0.to_qb64());
        }

        #[test]
        fn non_prefix_code_in_endorser_position_fails_typed_on_iteration() {
            // Framing is lenient (skip_matters), typing strict: a Salt128 in
            // the prefix position is neither a key nor a digest — the
            // element grammar must reject it as a typed error, never panic.
            let sigs = ControllerIdxSigs::from_indexed_signatures(&[]).unwrap();
            let elements = vec![(
                build_matter(MatterCode::Salt128, vec![0x13; 16]),
                build_matter(MatterCode::Salt128, vec![0x01; 16]),
                build_matter(DigestCode::Blake3_256, vec![0x22; 32]),
                sigs,
            )];
            let group = TransIdxSigGroups::from_groups(&elements).unwrap();
            let mut dst = BytesMut::new();
            CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();
            let (parsed, _) = CesrGroup::parse(&dst).unwrap();
            let CesrGroup::TransIdxSigGroups(g) = parsed else {
                panic!("expected TransIdxSigGroups, got {parsed:?}");
            };
            let err = g.into_vec().unwrap_err();
            assert!(matches!(
                err,
                ParseError::UnexpectedCodeType {
                    expected: "VerKeyCode or DigestCode",
                    ..
                }
            ));
        }
    }

    fn write_spine_saider() -> Saider<'static> {
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(alloc::vec![0x5A; 32])
            .unwrap()
            .build()
            .unwrap()
    }

    #[test]
    fn v1_element_groups_past_4095_have_no_big_counter() {
        let couple = (Seqner::new(1), write_spine_saider());
        let encode = |len: usize| {
            let group =
                SealSourceCouples::from_v1_couples(&alloc::vec![couple.clone(); len]).unwrap();
            let mut wire = BytesMut::new();
            let outcome = CesrEncode::<V1>::encode_cesr(&group, &mut wire);
            (outcome, wire)
        };
        let (fits, wire) = encode(4095);
        assert_eq!(fits, Ok(()));
        assert_eq!(&wire[..4], b"-G__");
        let (overflow, untouched) = encode(4096);
        assert_eq!(
            overflow,
            Err(ParseError::CountExceedsCapacity {
                count: 4096,
                capacity: 4095
            })
        );
        assert!(untouched.is_empty());
    }

    #[test]
    fn v2_element_groups_promote_past_4095_quadlets_and_reparse() {
        // One couple is a 1-quadlet number and an 11-quadlet SAID.
        for (couples, head) in [(341, &b"-S_8"[..]), (342, &b"--SAABAI"[..])] {
            let group = SealSourceCouples::from_v2_couples(&alloc::vec![
                (Number::new(9), write_spine_saider());
                couples
            ])
            .unwrap();
            let mut wire = BytesMut::new();
            CesrEncode::<V2>::encode_cesr(&group, &mut wire).unwrap();
            assert_eq!(&wire[..head.len()], head);
            let (CesrGroup::SealSourceCouples(parsed), rest) = CesrGroup::parse_v2(&wire).unwrap()
            else {
                panic!("expected SealSourceCouples");
            };
            assert!(rest.is_empty());
            assert_eq!(usize::try_from(parsed.count()).unwrap(), couples);
            assert_eq!(parsed.raw_bytes(), group.raw_bytes());
        }
    }

    #[test]
    fn wire_form_constructors_match_the_versioned_ones() {
        let saider = write_spine_saider();
        let prefixer: Prefixer<'static> = MatterBuilder::new()
            .with_code(VerKeyCode::Ed25519)
            .with_raw(alloc::vec![0x11; 32])
            .unwrap()
            .build()
            .unwrap();
        let v1 = Seqner::new(3).to_v1_matter().unwrap();
        let v2 = Number::new(3).to_matter().unwrap();
        for (seqner, couples, triples) in [
            (
                v1.to_wide(),
                SealSourceCouples::from_v1_couples(&[(Seqner::new(3), saider.clone())]),
                SealSourceTriples::from_v1_triples(&[(
                    prefixer.clone(),
                    Seqner::new(3),
                    saider.clone(),
                )]),
            ),
            (
                v2.to_wide(),
                SealSourceCouples::from_v2_couples(&[(Number::new(3), saider.clone())]),
                SealSourceTriples::from_v2_triples(&[(
                    prefixer.clone(),
                    Number::new(3),
                    saider.clone(),
                )]),
            ),
        ] {
            assert_eq!(
                SealSourceCouples::from_couples(&[(seqner.clone(), saider.clone())])
                    .unwrap()
                    .raw_bytes(),
                couples.unwrap().raw_bytes()
            );
            assert_eq!(
                SealSourceTriples::from_triples(&[(prefixer.clone(), seqner, saider.clone())])
                    .unwrap()
                    .raw_bytes(),
                triples.unwrap().raw_bytes()
            );
        }
    }

    #[test]
    fn a_number_wider_than_its_code_does_not_encode() {
        let too_wide = Number::with_code(NumberCode::Short, 0x1_0000);
        assert!(matches!(
            SealSourceCouples::from_v2_couples(&[(too_wide, write_spine_saider())]),
            Err(ParseError::Number(source))
                if *source == NumberError::ValueExceedsCode {
                    code: NumberCode::Short,
                    value: 0x1_0000,
                }
        ));
    }
}
