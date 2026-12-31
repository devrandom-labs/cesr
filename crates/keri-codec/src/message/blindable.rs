//! Read spine for ACDC protocol v2 blindable registry messages (`rip`, `bup`, `upd`).

use alloc::vec::Vec;
use core::fmt;

use cesr::core::primitives::{Number, Seqner, Siger};
use cesr::core::version::CesrVersion;
use cesr_stream::cold::ColdCode;
use cesr_stream::group::{
    BlindedStateQuadruple, BoundStateSextuple, CesrGroup, TypedMediaQuadruple,
};
use keri_events::{BlindableTelEvent, Said};

use super::{CesrFrameLimits, ScannedFrame, TelSource, group_name};
use crate::error::EventMessageError;
use crate::traits::{Deserialize as _, JsonLimits};

/// A framed blindable TEL message (`rip`, `bup`, `upd`) and its CESR v2
/// attachment material.
///
/// Retains issuer signatures, the anchoring KEL source seal, and optional
/// blinded-state, bound-state, and typed-media disclosures.
pub struct BlindableTelMessage<'a> {
    event: BlindableTelEvent<'static>,
    body: &'a [u8],
    source: Option<TelSource<'static>>,
    sigs: Vec<Siger<'static>>,
    blinded_quadruples: Vec<BlindedStateQuadruple<'static>>,
    bound_sextuples: Vec<BoundStateSextuple<'static>>,
    typed_media: Vec<TypedMediaQuadruple<'static>>,
}

impl fmt::Debug for BlindableTelMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindableTelMessage")
            .field("ilk", &self.event.ilk())
            .field("body_len", &self.body.len())
            .field("source", &self.source)
            .field("sigs", &self.sigs.len())
            .field("blinded_quadruples", &self.blinded_quadruples.len())
            .field("bound_sextuples", &self.bound_sextuples.len())
            .field("typed_media", &self.typed_media.len())
            .finish_non_exhaustive()
    }
}

impl<'a> BlindableTelMessage<'a> {
    /// Parse one complete blindable registry message whose attachment groups
    /// are counted under `genus`'s counter table, returning the message and
    /// any unconsumed trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EventMessageError`] on framing, canonical body / SAID, or
    /// attachment-group failures.
    pub fn parse_with_genus(
        input: &'a [u8],
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<(Self, &'a [u8]), EventMessageError> {
        let frame = ScannedFrame::scan(input, limits.work, genus)?;
        let message = Self::from_parts(frame.body, &frame.attachments, limits.json, genus)?;
        Ok((message, frame.rest))
    }

    pub(super) fn from_parts(
        payload: &'a [u8],
        attachments: &[u8],
        json: JsonLimits,
        genus: CesrVersion,
    ) -> Result<Self, EventMessageError> {
        let event = BlindableTelEvent::deserialize(payload, json)?;
        let mut out = Self {
            event,
            body: payload,
            source: None,
            sigs: Vec::new(),
            blinded_quadruples: Vec::new(),
            bound_sextuples: Vec::new(),
            typed_media: Vec::new(),
        };
        let rest = out.consume_attachments(attachments, genus)?;
        if !rest.is_empty() {
            return Err(EventMessageError::UnexpectedGroup {
                group: "unparsed attachment bytes",
            });
        }
        Ok(out)
    }

    fn consume_attachments<'i>(
        &mut self,
        input: &'i [u8],
        genus: CesrVersion,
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
                        self.route_group(inner?)?;
                    }
                }
                other => self.route_group(other)?,
            }
            rest = remainder;
        }
        Ok(rest)
    }

    fn route_group(&mut self, group: CesrGroup) -> Result<(), EventMessageError> {
        match group {
            CesrGroup::ControllerIdxSigs(sigs) => {
                self.sigs
                    .extend(sigs.into_vec().map_err(EventMessageError::Frame)?);
            }
            CesrGroup::SealSourceCouples(couples) => {
                for (seqner_matter, saider) in
                    couples.into_vec().map_err(EventMessageError::Frame)?
                {
                    let seqner = Seqner::from_matter(&seqner_matter).map_err(|_err| {
                        EventMessageError::TelSourceSnOutOfRange {
                            qb64: seqner_matter.to_qb64(),
                        }
                    })?;
                    self.source = Some(TelSource::new(
                        Number::new(seqner.value()),
                        Said::from_matter(saider),
                    ));
                }
            }
            CesrGroup::BlindedStateQuadruples(quads) => {
                self.blinded_quadruples
                    .extend(quads.into_vec().map_err(EventMessageError::Frame)?);
            }
            CesrGroup::BoundStateSextuples(sextuples) => {
                self.bound_sextuples
                    .extend(sextuples.into_vec().map_err(EventMessageError::Frame)?);
            }
            CesrGroup::TypedMediaQuadruples(media) => {
                self.typed_media
                    .extend(media.into_vec().map_err(EventMessageError::Frame)?);
            }
            other => {
                return Err(EventMessageError::UnexpectedGroup {
                    group: group_name(&other),
                });
            }
        }
        Ok(())
    }

    /// The parsed blindable registry event (`rip`, `bup`, or `upd`).
    #[must_use]
    pub const fn event(&self) -> &BlindableTelEvent<'static> {
        &self.event
    }

    /// Exact serialized body bytes covered by attached signatures.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Last anchoring KEL source couple (`-S` / `-G`), if attached.
    #[must_use]
    pub const fn source(&self) -> Option<&TelSource<'static>> {
        self.source.as_ref()
    }

    /// Attached controller indexed signatures (`-K` / `-A`).
    #[must_use]
    pub fn sigs(&self) -> &[Siger<'static>] {
        &self.sigs
    }

    /// Attached blinded-state quadruples (`-a`).
    #[must_use]
    pub fn blinded_quadruples(&self) -> &[BlindedStateQuadruple<'static>] {
        &self.blinded_quadruples
    }

    /// Attached bound-state sextuples (`-b`).
    #[must_use]
    pub fn bound_sextuples(&self) -> &[BoundStateSextuple<'static>] {
        &self.bound_sextuples
    }

    /// Attached typed-media quadruples (`-c`).
    #[must_use]
    pub fn typed_media(&self) -> &[TypedMediaQuadruple<'static>] {
        &self.typed_media
    }
}
