//! Transposable attachments on a key event frame, and the SAD-path groups
//! that carry them.
//!
//! keripy embeds a message by moving its attachments under a SAD path
//! (`peer/exchanging.py` `exchange`: a `PathedMaterialCouples` counter,
//! `Pather(parts=["e", label])`, then the embedded message's attachments
//! verbatim). The attachments that travel this way are the ones that stay
//! meaningful away from their original stream: controller and witness
//! signatures, transferable signature groups made under a signer's
//! establishment seal (`-F` in genus 1.00, `-X` in genus 2.00) and
//! first-seen replay couples (`-E` / `-O`, `db/basing.py` `cloneEvtMsg`).
//!
//! Every group is recorded with its exact [`FrameSpan`] in the frame's own
//! buffer, in the domain the attachments arrived in: qb64 text and qb2
//! binary differ by 4:3 per quadlet, and every CESR group and primitive
//! boundary is quadlet-aligned, so a span maps back exactly.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use cesr::core::matter::Matter;
use cesr::core::matter::code::MatterCode;
use cesr::core::primitives::{Number, Siger};
use cesr::core::version::CesrVersion;
use cesr_stream::FrameDomain;
use cesr_stream::cold::ColdCode;
use cesr_stream::group::{CesrGroup, FirstSeenReplayCouples};
use smallvec::SmallVec;

use super::frame::FrameSpan;
use super::{COUNTER_LEAD, TransferableReceipt, group_name, seqner_number, split_path};
use crate::error::{EventMessageError, ParsedFrameError};

/// One `-F` / `-X` transferable indexed-signature group: signatures made
/// under each endorser's establishment seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementGroup {
    span: FrameSpan,
    endorsements: Vec<TransferableReceipt<'static>>,
}

impl EndorsementGroup {
    /// The whole group, counter included, in the frame's buffer.
    #[must_use]
    pub const fn span(&self) -> FrameSpan {
        self.span
    }

    /// The group's elements: endorser, establishment coordinate and
    /// signatures, unverified.
    #[must_use]
    pub fn endorsements(&self) -> &[TransferableReceipt<'static>] {
        &self.endorsements
    }
}

/// One first-seen replay couple: the ordinal at which the replaying
/// controller first saw the event, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstSeenReplay {
    ordinal: Number,
    datetime: Matter<'static, MatterCode>,
}

impl FirstSeenReplay {
    /// The first-seen ordinal (`fn`).
    #[must_use]
    pub const fn ordinal(&self) -> Number {
        self.ordinal
    }

    /// The first-seen datetime primitive (`1AAG`, keripy `Dater`).
    #[must_use]
    pub const fn datetime(&self) -> &Matter<'static, MatterCode> {
        &self.datetime
    }
}

/// One `-E` / `-O` first-seen replay group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstSeenGroup {
    span: FrameSpan,
    replays: Vec<FirstSeenReplay>,
}

impl FirstSeenGroup {
    /// The whole group, counter included, in the frame's buffer.
    #[must_use]
    pub const fn span(&self) -> FrameSpan {
        self.span
    }

    /// The group's replay couples.
    #[must_use]
    pub fn replays(&self) -> &[FirstSeenReplay] {
        &self.replays
    }
}

/// The attachments that keep their meaning when transposed to another
/// stream, all unverified.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransposableAttachments {
    controller_sigs: SmallVec<[Siger<'static>; 3]>,
    witness_sigs: SmallVec<[Siger<'static>; 3]>,
    endorsements: Vec<EndorsementGroup>,
    first_seen: Vec<FirstSeenGroup>,
}

impl TransposableAttachments {
    /// Controller indexed signatures (`-A` / `-K`).
    #[must_use]
    pub fn controller_sigs(&self) -> &[Siger<'static>] {
        &self.controller_sigs
    }

    /// Witness indexed signatures (`-B` / `-L`).
    #[must_use]
    pub fn witness_sigs(&self) -> &[Siger<'static>] {
        &self.witness_sigs
    }

    /// Transferable signature groups (`-F` / `-X`).
    #[must_use]
    pub fn endorsements(&self) -> &[EndorsementGroup] {
        &self.endorsements
    }

    /// First-seen replay groups (`-E` / `-O`).
    #[must_use]
    pub fn first_seen(&self) -> &[FirstSeenGroup] {
        &self.first_seen
    }

    /// Whether no signature, endorsement or first-seen couple is carried:
    /// groups that count zero elements carry nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.controller_sigs.is_empty()
            && self.witness_sigs.is_empty()
            && self
                .endorsements
                .iter()
                .all(|group| group.endorsements.is_empty())
            && self.first_seen.iter().all(|group| group.replays.is_empty())
    }
}

/// One `(path, attachments)` couple of a `-L` / `-P` pathed-material group.
///
/// A SAD path and the transposed attachments of the message embedded at
/// that path. keripy writes one couple per group; a group holding several
/// yields one value per couple, each reporting the same group span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SadPathAttachment {
    span: FrameSpan,
    path: FrameSpan,
    path_qb64: String,
    material: FrameSpan,
    attachments: TransposableAttachments,
}

impl SadPathAttachment {
    /// The whole group, counter included, in the frame's buffer.
    #[must_use]
    pub const fn span(&self) -> FrameSpan {
        self.span
    }

    /// The path primitive in the frame's buffer.
    #[must_use]
    pub const fn path(&self) -> FrameSpan {
        self.path
    }

    /// The path primitive as qb64 (keripy `Pather`).
    #[must_use]
    pub fn path_qb64(&self) -> &str {
        &self.path_qb64
    }

    /// The material after the path in the frame's buffer.
    #[must_use]
    pub const fn material(&self) -> FrameSpan {
        self.material
    }

    /// The transposed attachments the material carries.
    #[must_use]
    pub const fn attachments(&self) -> &TransposableAttachments {
        &self.attachments
    }
}

/// Where the attachment text sits in the frame's buffer.
#[derive(Debug, Clone, Copy)]
pub(super) struct AttachmentMap {
    pub(super) offset: usize,
    pub(super) domain: FrameDomain,
    pub(super) raw_len: usize,
}

impl AttachmentMap {
    /// The buffer span of a quadlet-aligned range of the attachment text.
    fn span(self, text: Range<usize>) -> Result<FrameSpan, ParsedFrameError> {
        let text_len = back(text.end, text.start)?;
        let (relative, len) = match self.domain {
            FrameDomain::Text => (text.start, text_len),
            FrameDomain::Binary => (Self::triplets(text.start)?, Self::triplets(text_len)?),
        };
        let start = ahead(self.offset, relative)?;
        Ok(FrameSpan::within(start..ahead(start, len)?, self.raw_len)?)
    }

    /// The qb2 byte length of `quadlet_bytes` of qb64 text.
    fn triplets(quadlet_bytes: usize) -> Result<usize, ParsedFrameError> {
        if !quadlet_bytes.is_multiple_of(4) {
            return Err(ParsedFrameError::MisalignedAttachment {
                offset: quadlet_bytes,
            });
        }
        (quadlet_bytes / 4)
            .checked_mul(3)
            .ok_or(ParsedFrameError::AttachmentOffsetOverflow)
    }
}

/// `base + by`, checked.
fn ahead(base: usize, by: usize) -> Result<usize, ParsedFrameError> {
    base.checked_add(by)
        .ok_or(ParsedFrameError::AttachmentOffsetOverflow)
}

/// `end - start`, checked.
fn back(end: usize, start: usize) -> Result<usize, ParsedFrameError> {
    end.checked_sub(start)
        .ok_or(ParsedFrameError::AttachmentOffsetOverflow)
}

/// Where a walk runs: at the frame's top level, inside one attachment
/// group, or inside a SAD path's material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    TopLevel,
    Enclosed,
    Path,
    EnclosedInPath,
}

impl Scope {
    const fn enclosed(self) -> Option<Self> {
        match self {
            Self::TopLevel => Some(Self::Enclosed),
            Self::Path => Some(Self::EnclosedInPath),
            Self::Enclosed | Self::EnclosedInPath => None,
        }
    }

    const fn admits_paths(self) -> bool {
        matches!(self, Self::TopLevel | Self::Enclosed)
    }

    /// Whether a primitive ends the walk: directly under a SAD path it is
    /// the next couple's path, anywhere else it is not a group.
    const fn ends_at_primitive(self) -> bool {
        matches!(self, Self::Path)
    }
}

/// The routed attachments of one frame.
#[derive(Debug, Default)]
pub(super) struct RoutedAttachments {
    pub(super) transposable: TransposableAttachments,
    pub(super) sad_paths: Vec<SadPathAttachment>,
}

/// Routes a frame's attachment text into [`RoutedAttachments`], one group
/// at a time and one enclosure level deep.
pub(super) struct AttachmentWalker<'t> {
    pub(super) text: &'t [u8],
    pub(super) map: AttachmentMap,
    pub(super) genus: CesrVersion,
}

impl AttachmentWalker<'_> {
    /// Route the whole attachment text; bytes the walk cannot consume are
    /// [`ParsedFrameError::UnroutedAttachmentBytes`].
    pub(super) fn route_all(&self) -> Result<RoutedAttachments, ParsedFrameError> {
        let mut routed = RoutedAttachments::default();
        let consumed = self.route(0..self.text.len(), Scope::TopLevel, &mut routed)?;
        let unrouted = back(self.text.len(), consumed)?;
        if unrouted > 0 {
            return Err(ParsedFrameError::UnroutedAttachmentBytes { unrouted });
        }
        Ok(routed)
    }

    /// Route consecutive groups of `self.text[range]` until it ends, the
    /// next byte is not a CESR cold start, or — under a SAD path — the next
    /// couple's path begins; returns the bytes consumed.
    fn route(
        &self,
        range: Range<usize>,
        scope: Scope,
        into: &mut RoutedAttachments,
    ) -> Result<usize, ParsedFrameError> {
        let window =
            self.text
                .get(range.clone())
                .ok_or(ParsedFrameError::MisalignedAttachment {
                    offset: range.start,
                })?;
        let mut rest = window;
        while let Some(&first) = rest.first() {
            if !matches!(
                ColdCode::detect(first),
                Ok(ColdCode::CesrBase64 | ColdCode::CesrBinary)
            ) || (scope.ends_at_primitive() && first != COUNTER_LEAD)
            {
                break;
            }
            let (group, remainder) = match self.genus {
                CesrVersion::V1 => CesrGroup::parse(rest),
                CesrVersion::V2 => CesrGroup::parse_v2(rest),
            }
            .map_err(EventMessageError::Frame)?;
            let start = ahead(range.start, back(window.len(), rest.len())?)?;
            let end = ahead(range.start, back(window.len(), remainder.len())?)?;
            self.route_group(group, start..end, scope, into)?;
            rest = remainder;
        }
        back(window.len(), rest.len())
    }

    fn route_group(
        &self,
        group: CesrGroup,
        span: Range<usize>,
        scope: Scope,
        into: &mut RoutedAttachments,
    ) -> Result<(), ParsedFrameError> {
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                let inner = scope.enclosed().ok_or(EventMessageError::UnexpectedGroup {
                    group: "AttachmentGroup",
                })?;
                let payload = back(span.end, frame.raw_bytes().len())?..span.end;
                let consumed = self.route(payload.clone(), inner, into)?;
                let unrouted = back(payload.len(), consumed)?;
                if unrouted > 0 {
                    return Err(ParsedFrameError::UnroutedAttachmentBytes { unrouted });
                }
            }
            CesrGroup::ControllerIdxSigs(sigs) => into
                .transposable
                .controller_sigs
                .extend(sigs.into_vec().map_err(EventMessageError::Frame)?),
            CesrGroup::WitnessIdxSigs(sigs) => into
                .transposable
                .witness_sigs
                .extend(sigs.into_vec().map_err(EventMessageError::Frame)?),
            CesrGroup::TransIdxSigGroups(groups) => {
                into.transposable.endorsements.push(EndorsementGroup {
                    span: self.map.span(span)?,
                    endorsements: TransferableReceipt::from_group(groups)?,
                });
            }
            CesrGroup::FirstSeenReplayCouples(couples) => {
                into.transposable.first_seen.push(FirstSeenGroup {
                    span: self.map.span(span)?,
                    replays: first_seen_replays(couples)?,
                });
            }
            CesrGroup::PathedMaterialCouples(frame) if scope.admits_paths() => {
                let payload = back(span.end, frame.raw_bytes().len())?..span.end;
                self.sad_paths(&span, payload, &mut into.sad_paths)?;
            }
            other => {
                return Err(EventMessageError::UnexpectedGroup {
                    group: group_name(&other),
                }
                .into());
            }
        }
        Ok(())
    }

    /// Route every `(path, attachments)` couple of one pathed-material
    /// payload: a path, then the groups up to the next path.
    fn sad_paths(
        &self,
        span: &Range<usize>,
        payload: Range<usize>,
        into: &mut Vec<SadPathAttachment>,
    ) -> Result<(), ParsedFrameError> {
        let mut cursor = payload.start;
        while cursor < payload.end {
            let couple = self.text.get(cursor..payload.end).ok_or(
                ParsedFrameError::MisalignedAttachment {
                    offset: payload.end,
                },
            )?;
            let (path_qb64, _) = split_path(couple)?;
            let path = cursor..ahead(cursor, path_qb64.len())?;
            let mut nested = RoutedAttachments::default();
            let consumed = self.route(path.end..payload.end, Scope::Path, &mut nested)?;
            if consumed == 0 {
                return Err(EventMessageError::InvalidPathedMaterial {
                    reason: "path has no material",
                }
                .into());
            }
            if nested.transposable.is_empty() {
                return Err(ParsedFrameError::SadPathWithoutAttachments { path: path_qb64 });
            }
            let material = path.end..ahead(path.end, consumed)?;
            cursor = material.end;
            into.push(SadPathAttachment {
                span: self.map.span(span.clone())?,
                path: self.map.span(path)?,
                path_qb64,
                material: self.map.span(material)?,
                attachments: nested.transposable,
            });
        }
        Ok(())
    }
}

fn first_seen_replays(
    couples: FirstSeenReplayCouples,
) -> Result<Vec<FirstSeenReplay>, ParsedFrameError> {
    couples
        .into_vec()
        .map_err(EventMessageError::Frame)?
        .into_iter()
        .map(|(ordinal, datetime)| {
            if *datetime.code() != MatterCode::DateTime {
                return Err(ParsedFrameError::FirstSeenWithoutDateTime {
                    found: datetime.to_qb64(),
                });
            }
            Ok(FirstSeenReplay {
                ordinal: seqner_number(&ordinal)?,
                datetime,
            })
        })
        .collect()
}
