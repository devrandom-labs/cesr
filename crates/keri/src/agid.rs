//! ACDC attribute-aggregate (`AGID`) and bulk-issuance aggregate verification.
//!
//! Matches `keripy` `Aggor` (`src/keri/core/mapping.py:1229-1450`, pin
//! `de59bc7d`, `kind = Kinds.json`) byte-for-byte in `#![no_std]` + `alloc`.

use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::code::{CesrCode as _, DigestCode};
use cesr::core::matter::error::MatterBuildError;
use cesr::core::primitives::Saider;
use cesr::crypto::error::DigestError;
use keri_codec::{CodecError, CompactSaidError, Deserialize, JsonLimits, MostCompactForm};
use keri_events::{Acdc, Digest, Said};

/// Failures computing or verifying an ACDC `AGID` aggregate.
#[derive(Debug, thiserror::Error)]
pub enum AgidError {
    /// An aggregate list must contain at least one element.
    #[error("AGID element list must not be empty")]
    EmptyElements,
    /// A disclosed block or credential failed canonical JSON or SAID verification.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// Digest placeholder construction failed.
    #[error(transparent)]
    Placeholder(#[from] MatterBuildError),
    /// Digest computation failed.
    #[error(transparent)]
    Digest(#[from] DigestError),
    /// Recomputed AGID does not match the claimed AGID.
    #[error("AGID mismatch: expected {expected}, computed {computed}")]
    Mismatch {
        /// Claimed AGID qb64.
        expected: String,
        /// Recomputed AGID qb64.
        computed: String,
    },
}

/// One element of an ACDC `A` selective-disclosure attribute aggregate (`Aggor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgidElement<'a> {
    /// Disclosed canonical JSON block whose own `d` and nested `d`s verify and
    /// compact via [`MostCompactForm::verify_saidified_map`].
    DisclosedBlock(&'a str),
    /// Undisclosed sibling element represented by its compacted digest/SAID.
    CompactedDigest(Digest<'static>),
}

impl AgidElement<'_> {
    fn compact_digest(&self, limits: JsonLimits) -> Result<Digest<'static>, AgidError> {
        match self {
            Self::CompactedDigest(digest) => Ok(digest.clone()),
            Self::DisclosedBlock(raw) => {
                let compact = MostCompactForm::verify_saidified_map(raw.as_bytes(), limits)?;
                let said = compact.said().ok_or_else(|| {
                    CodecError::from(CompactSaidError::MissingField { label: "d" })
                })?;
                Ok(Digest::from_matter(said.as_matter().clone()))
            }
        }
    }
}

/// Computed or verified ACDC `A` attribute aggregate (`AGID`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeAggregate {
    agid: Digest<'static>,
    element_digests: Vec<Digest<'static>>,
}

impl AttributeAggregate {
    /// Compute an `AGID` under `code` from a non-empty ordered list of [`AgidElement`]s.
    ///
    /// # Errors
    ///
    /// Returns [`AgidError::EmptyElements`] if `elements` is empty, or a codec /
    /// digest error if any disclosed block fails canonical SAID verification.
    pub fn compute(
        code: DigestCode,
        elements: &[AgidElement<'_>],
        limits: JsonLimits,
    ) -> Result<Self, AgidError> {
        if elements.is_empty() {
            return Err(AgidError::EmptyElements);
        }
        let mut element_digests = Vec::with_capacity(elements.len());
        let mut qb64_items = Vec::with_capacity(elements.len());
        for element in elements {
            let digest = element.compact_digest(limits)?;
            qb64_items.push(digest.to_qb64());
            element_digests.push(digest);
        }
        let agid = compute_aggor_digest(code, &qb64_items)?;
        Ok(Self {
            agid,
            element_digests,
        })
    }

    /// Recompute the `AGID` under `claimed_agid`'s digest code and verify
    /// byte-for-byte equality against `claimed_agid`.
    ///
    /// # Errors
    ///
    /// Returns [`AgidError::Mismatch`] if the recomputed AGID differs from
    /// `claimed_agid`, or any [`Self::compute`] error.
    pub fn verify_disclosure(
        claimed_agid: &Digest<'_>,
        elements: &[AgidElement<'_>],
        limits: JsonLimits,
    ) -> Result<Self, AgidError> {
        let code = *claimed_agid.as_matter().code();
        let computed = Self::compute(code, elements, limits)?;
        if &computed.agid != claimed_agid {
            return Err(AgidError::Mismatch {
                expected: claimed_agid.to_qb64(),
                computed: computed.agid.to_qb64(),
            });
        }
        Ok(computed)
    }

    /// Computed or verified top-level `AGID`.
    #[must_use]
    pub const fn agid(&self) -> &Digest<'static> {
        &self.agid
    }

    /// Ordered compacted digests of each element in the aggregate list.
    #[must_use]
    pub const fn element_digests(&self) -> &[Digest<'static>] {
        self.element_digests.as_slice()
    }
}

/// One credential slot in a `ToIP` ACDC §13.5.2 bulk-issuance aggregate list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BulkCredentialSlot<'a> {
    /// Pairwise disclosed ACDC bytes (verified via [`Acdc::deserialize`]).
    Disclosed(&'a [u8]),
    /// Blinded sibling credential represented only by its salted SAID.
    Blinded(Said<'static>),
}

impl BulkCredentialSlot<'_> {
    fn credential_said(&self, limits: JsonLimits) -> Result<Said<'static>, AgidError> {
        match self {
            Self::Blinded(said) => Ok(said.clone()),
            Self::Disclosed(raw) => {
                let credential = Acdc::deserialize(raw, limits)?;
                Ok(credential.said().clone().into_static())
            }
        }
    }
}

/// `ToIP` ACDC §13.5.2 bulk-issuance `AGID` aggregate.
///
/// Binds pairwise private credentials to a single issuer-anchored aggregate
/// digest without disclosing sibling credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkIssuanceAggregate {
    agid: Digest<'static>,
    credential_saids: Vec<Said<'static>>,
}

impl BulkIssuanceAggregate {
    /// Compute a bulk-issuance `AGID` under `code` over a non-empty slot list.
    ///
    /// # Errors
    ///
    /// Returns [`AgidError::EmptyElements`] if `slots` is empty, or [`AgidError::Codec`]
    /// if any disclosed credential fails canonical JSON or SAID verification.
    pub fn compute(
        code: DigestCode,
        slots: &[BulkCredentialSlot<'_>],
        limits: JsonLimits,
    ) -> Result<Self, AgidError> {
        if slots.is_empty() {
            return Err(AgidError::EmptyElements);
        }
        let mut credential_saids = Vec::with_capacity(slots.len());
        let mut qb64_items = Vec::with_capacity(slots.len());
        for slot in slots {
            let said = slot.credential_said(limits)?;
            qb64_items.push(said.to_qb64());
            credential_saids.push(said);
        }
        let agid = compute_aggor_digest(code, &qb64_items)?;
        Ok(Self {
            agid,
            credential_saids,
        })
    }

    /// Verify that `slots` hash to `claimed_agid` under `claimed_agid`'s digest code.
    ///
    /// # Errors
    ///
    /// Returns [`AgidError::Mismatch`] if the recomputed AGID differs from
    /// `claimed_agid`, or any [`Self::compute`] error.
    pub fn verify_disclosure(
        claimed_agid: &Digest<'_>,
        slots: &[BulkCredentialSlot<'_>],
        limits: JsonLimits,
    ) -> Result<Self, AgidError> {
        let code = *claimed_agid.as_matter().code();
        let computed = Self::compute(code, slots, limits)?;
        if &computed.agid != claimed_agid {
            return Err(AgidError::Mismatch {
                expected: claimed_agid.to_qb64(),
                computed: computed.agid.to_qb64(),
            });
        }
        Ok(computed)
    }

    /// Computed or verified bulk-issuance `AGID`.
    #[must_use]
    pub const fn agid(&self) -> &Digest<'static> {
        &self.agid
    }

    /// Ordered credential SAIDs covered by this bulk aggregate.
    #[must_use]
    pub const fn credential_saids(&self) -> &[Said<'static>] {
        self.credential_saids.as_slice()
    }
}

fn compute_aggor_digest(
    code: DigestCode,
    qb64_items: &[String],
) -> Result<Digest<'static>, AgidError> {
    let placeholder = code.placeholder().map_err(MatterBuildError::from)?;
    let mut raw = String::with_capacity(
        placeholder
            .len()
            .saturating_add(4)
            .saturating_add(qb64_items.len().saturating_mul(48)),
    );
    raw.push_str("[\"");
    raw.push_str(&placeholder);
    raw.push('"');
    for item in qb64_items {
        raw.push_str(",\"");
        raw.push_str(item);
        raw.push('"');
    }
    raw.push(']');
    let matter = Saider::digest(code, raw.as_bytes())?;
    Ok(Digest::from_matter(matter))
}
