use crate::SigningThreshold;
use crate::config::ConfigTrait;
use crate::protocol::{ProtocolGenusVersion, RotationRevision};
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{vec, vec::Vec};
use cesr::core::primitives::Number;

use crate::error::RotationError;
use crate::identifier::Identifier;
use crate::member_set::MemberSet;
use crate::message_type::MessageType;
use crate::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
use crate::seal::Seal;
use crate::threshold_form::ThresholdForm;
use crate::toad::Toad;

/// The constituent fields of a [`RotationEvent`], named so the checked
/// constructor [`RotationEvent::new`] takes one value instead of thirteen
/// positional arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationFields<'a> {
    /// Autonomic identifier prefix (`i`).
    pub prefix: Identifier<'a>,
    /// Sequence number (`s`).
    pub sn: Number,
    /// Event SAID (`d`).
    pub said: Said<'a>,
    /// Prior event SAID (`p`).
    pub prior_event_said: Said<'a>,
    /// New signing keys (`k`).
    pub keys: Vec<VerifyingKey<'a>>,
    /// New signing threshold (`kt`).
    pub threshold: SigningThreshold,
    /// Next key digests (`n`).
    pub next_keys: Vec<Digest<'a>>,
    /// Next signing threshold (`nt`).
    pub next_threshold: SigningThreshold,
    /// Witnesses added (`ba`).
    pub witness_additions: Vec<BasicPrefix<'a>>,
    /// Witnesses removed (`br`).
    pub witness_removals: Vec<BasicPrefix<'a>>,
    /// Witness threshold (`bt`).
    pub witness_threshold: Toad,
    /// Anchored seals (`a`).
    pub anchors: Vec<Seal<'a>>,
    /// Numeric-threshold wire form of `kt`/`nt`/`bt`.
    pub threshold_form: ThresholdForm,
}

/// A rotation event that changes keys for an existing KERI identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationEvent<'a> {
    prefix: Identifier<'a>,
    sn: Number,
    said: Said<'a>,
    prior_event_said: Said<'a>,
    keys: Vec<VerifyingKey<'a>>,
    threshold: SigningThreshold,
    next_keys: Vec<Digest<'a>>,
    next_threshold: SigningThreshold,
    witness_additions: Vec<BasicPrefix<'a>>,
    witness_removals: Vec<BasicPrefix<'a>>,
    witness_threshold: Toad,
    anchors: Vec<Seal<'a>>,
    threshold_form: ThresholdForm,
    revision: RotationRevision,
}

impl<'a> RotationEvent<'a> {
    /// Wire tag for the `t` field.
    pub const MESSAGE_TYPE: MessageType = MessageType::Rot;

    /// Creates a rotation event from its constituent fields, enforcing every
    /// structural law that needs no key state or serialization.
    ///
    /// Checked, in order: the signing threshold is well-formed for the keys,
    /// the next threshold for the next keys when any are committed, and the
    /// witness cuts and additions are each distinct, disjoint, and
    /// nontransferable ([`MemberSet::check_witness_deltas`]).
    ///
    /// Stored as given: the `said` (verified over the serialized body by
    /// `keri-codec`), the sequence number, prior digest, and witness
    /// threshold (validated against the prior key state by the `keri-rs`
    /// fold — the event body carries only witness deltas).
    ///
    /// # Errors
    ///
    /// Returns the [`RotationError`] variant naming the first violated law.
    #[cfg_attr(
        not(feature = "test-utils"),
        doc = "",
        doc = " Without the `test-utils` feature the unchecked constructor does not exist:",
        doc = "",
        doc = " ```compile_fail,E0599",
        doc = " let _ = keri_events::RotationEvent::new_unchecked;",
        doc = " ```"
    )]
    pub fn new(fields: RotationFields<'a>) -> Result<Self, RotationError> {
        let event = Self::assemble(fields);
        event.check_structure()?;
        Ok(event)
    }

    /// Creates a rotation event from its constituent fields WITHOUT any
    /// check — test-only, for forging events that violate the laws
    /// [`Self::new`] enforces.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn new_unchecked(fields: RotationFields<'a>) -> Self {
        Self::assemble(fields)
    }

    fn assemble(fields: RotationFields<'a>) -> Self {
        let RotationFields {
            prefix,
            sn,
            said,
            prior_event_said,
            keys,
            threshold,
            next_keys,
            next_threshold,
            witness_additions,
            witness_removals,
            witness_threshold,
            anchors,
            threshold_form,
        } = fields;
        Self {
            prefix,
            sn,
            said,
            prior_event_said,
            keys,
            threshold,
            next_keys,
            next_threshold,
            witness_additions,
            witness_removals,
            witness_threshold,
            anchors,
            threshold_form,
            revision: RotationRevision::Keri10,
        }
    }

    fn check_structure(&self) -> Result<(), RotationError> {
        self.threshold
            .check_well_formed(self.keys.len())
            .map_err(|source| RotationError::SigningThreshold { source })?;
        if !self.next_keys.is_empty() {
            self.next_threshold
                .check_well_formed(self.next_keys.len())
                .map_err(|source| RotationError::NextThreshold { source })?;
        }
        MemberSet::check_witness_deltas(
            &self.witness_removals,
            &self.witness_additions,
            "witness removals",
            "witness additions",
        )?;
        Ok(())
    }

    /// The same event serialized under `revision` (KERI 1.0 by default):
    /// the protocol version and, for KERI 2.00, the configuration traits
    /// (`c`). Both are part of the bytes the SAID commits to.
    #[must_use]
    pub fn with_revision(mut self, revision: RotationRevision) -> Self {
        self.revision = revision;
        self
    }

    /// The protocol version and its version-specific fields.
    #[must_use]
    pub const fn revision(&self) -> &RotationRevision {
        &self.revision
    }

    /// The protocol version the event serializes in.
    #[must_use]
    pub const fn protocol(&self) -> ProtocolGenusVersion {
        self.revision.protocol()
    }

    /// Configuration traits (`c`): empty under KERI 1.0, whose rotation
    /// has no `c` field.
    #[must_use]
    pub fn config(&self) -> &[ConfigTrait] {
        self.revision.config()
    }

    /// Autonomic identifier prefix.
    #[must_use]
    pub const fn prefix(&self) -> &Identifier<'a> {
        &self.prefix
    }

    /// Sequence number (must be > 0).
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// Self-addressing identifier digest.
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        &self.said
    }

    /// Digest of the prior event.
    #[must_use]
    pub const fn prior_event_said(&self) -> &Said<'a> {
        &self.prior_event_said
    }

    /// New signing keys.
    #[must_use]
    pub fn keys(&self) -> &[VerifyingKey<'a>] {
        &self.keys
    }

    /// Signing threshold for new keys.
    #[must_use]
    pub const fn threshold(&self) -> &SigningThreshold {
        &self.threshold
    }

    /// Digests of next rotation key set.
    #[must_use]
    pub fn next_keys(&self) -> &[Digest<'a>] {
        &self.next_keys
    }

    /// Signing threshold for next key set.
    #[must_use]
    pub const fn next_threshold(&self) -> &SigningThreshold {
        &self.next_threshold
    }

    /// Witnesses added in this rotation.
    #[must_use]
    pub fn witness_additions(&self) -> &[BasicPrefix<'a>] {
        &self.witness_additions
    }

    /// Witnesses removed in this rotation.
    #[must_use]
    pub fn witness_removals(&self) -> &[BasicPrefix<'a>] {
        &self.witness_removals
    }

    /// Witness agreement threshold.
    #[must_use]
    pub const fn witness_threshold(&self) -> Toad {
        self.witness_threshold
    }

    /// Anchored seals binding external data.
    #[must_use]
    pub fn anchors(&self) -> &[Seal<'a>] {
        &self.anchors
    }

    /// Wire encoding of the numeric threshold fields (keripy `intive`).
    #[must_use]
    pub const fn threshold_form(&self) -> ThresholdForm {
        self.threshold_form
    }

    /// Detach from the source buffer by owning every contained primitive.
    #[must_use]
    pub fn into_static(self) -> RotationEvent<'static> {
        RotationEvent {
            prefix: self.prefix.into_static(),
            sn: self.sn,
            said: self.said.into_static(),
            prior_event_said: self.prior_event_said.into_static(),
            keys: self
                .keys
                .into_iter()
                .map(VerifyingKey::into_static)
                .collect(),
            threshold: self.threshold,
            next_keys: self
                .next_keys
                .into_iter()
                .map(Digest::into_static)
                .collect(),
            next_threshold: self.next_threshold,
            witness_additions: self
                .witness_additions
                .into_iter()
                .map(BasicPrefix::into_static)
                .collect(),
            witness_removals: self
                .witness_removals
                .into_iter()
                .map(BasicPrefix::into_static)
                .collect(),
            witness_threshold: self.witness_threshold,
            anchors: self.anchors.into_iter().map(Seal::into_static).collect(),
            threshold_form: self.threshold_form,
            revision: self.revision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};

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
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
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

    #[test]
    fn construct_and_access_fields() {
        let event = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![make_prefixer()],
            witness_removals: vec![],
            witness_threshold: Toad::exact(1, 1).unwrap(),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });

        assert_eq!(
            *event.prefix().as_prefixer().unwrap().code(),
            VerKeyCode::Ed25519
        );
        assert_eq!(event.sn().value(), 1);
        assert_eq!(*event.said().code(), DigestCode::Blake3_256);
        assert_eq!(*event.prior_event_said().code(), DigestCode::Blake3_256);
        assert_eq!(event.keys().len(), 1);
        assert_eq!(event.threshold(), &SigningThreshold::Simple(1));
        assert_eq!(event.next_keys().len(), 1);
        assert_eq!(event.next_threshold(), &SigningThreshold::Simple(1));
        assert_eq!(event.witness_additions().len(), 1);
        assert!(event.witness_removals().is_empty());
        assert_eq!(event.witness_threshold().value(), 1);
        assert!(event.anchors().is_empty());
        assert_eq!(event.threshold_form(), ThresholdForm::HexString);
    }

    #[test]
    fn is_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<RotationEvent<'static>>();
    }

    /// Compile-time probe: covariance (see the rung-6 spec amendment).
    #[test]
    fn rotation_event_is_covariant() {
        fn coerce<'short>(e: &'short RotationEvent<'static>) -> &'short RotationEvent<'short> {
            e
        }
        let event = RotationEvent::new_unchecked(RotationFields {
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
            witness_threshold: Toad::exact(0, 0).unwrap(),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let _ = coerce(&event);
    }
}
