//! Rotation event (`rot`) builder with compile-time required field enforcement.

#[cfg(all(feature = "alloc", test))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use core::marker::PhantomData;

use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use keri_events::SigningThreshold;
use keri_events::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
use keri_events::threshold_form::ThresholdForm;
use keri_events::{
    DelegatedRotationEvent, Identifier, RotationEvent, RotationFields, RotationRevision, Seal,
};

use super::establishment::KeyConfiguration;
use super::sealed::Sealed;
use super::witness::WitnessRotation;
use super::{Direct, EventBuilderState, dummy_saider};
use crate::error::{BuilderError, CodecError};
use crate::serialize::SerializedEvent;
use crate::traits::Serialize;

/// Type state: prefix not yet provided.
#[doc(hidden)]
pub struct NeedsPrefix;

impl Sealed for NeedsPrefix {}

/// Type state: prior event SAID not yet provided.
#[doc(hidden)]
pub struct NeedsPriorSaid {
    prefix: Identifier<'static>,
}

impl Sealed for NeedsPriorSaid {}

/// Type state: keys not yet provided.
#[doc(hidden)]
pub struct NeedsKeys {
    prefix: Identifier<'static>,
    prior_event_said: Said<'static>,
}

impl Sealed for NeedsKeys {}

/// Type state: prior witness set not yet provided.
#[doc(hidden)]
pub struct NeedsPriorWitnesses {
    prefix: Identifier<'static>,
    prior_event_said: Said<'static>,
    key_configuration: KeyConfiguration,
}

impl Sealed for NeedsPriorWitnesses {}

/// Type state: all required fields provided, ready to build.
#[doc(hidden)]
pub struct Ready {
    prefix: Identifier<'static>,
    prior_event_said: Said<'static>,
    key_configuration: KeyConfiguration,
    witness_rotation: WitnessRotation,
    sn: u128,
    anchors: Vec<Seal<'static>>,
    said_code: DigestCode,
    revision: RotationRevision,
}

impl Sealed for Ready {}

/// Delegated-kind marker: seals the rotation in a
/// [`DelegatedRotationEvent`], emitting the `drt` tag. A delegated rotation
/// stores no delegator — it is established at inception and resolved from
/// the KEL.
#[doc(hidden)]
pub struct Delegated;

impl Sealed for Delegated {}

/// Which wire tag the finished rotation seals under: `rot` (direct) or
/// `drt` (delegated). Sealed — the two kinds are a closed set. `pub`
/// because it bounds the public builder struct, same pattern as
/// [`EventBuilderState`].
pub trait RotationKind: Sealed {
    /// Event label used in [`BuilderError::SnBelowMinimum`].
    const LABEL: &'static str;

    /// Wrap the validated rotation in its event type and serialize it.
    fn seal(rotation: RotationEvent<'static>) -> Result<SerializedEvent, CodecError>;
}

impl RotationKind for Direct {
    const LABEL: &'static str = "rotation";

    fn seal(rotation: RotationEvent<'static>) -> Result<SerializedEvent, CodecError> {
        rotation.serialize()
    }
}

impl RotationKind for Delegated {
    const LABEL: &'static str = "delegated rotation";

    fn seal(rotation: RotationEvent<'static>) -> Result<SerializedEvent, CodecError> {
        DelegatedRotationEvent::new(rotation)
            .map_err(BuilderError::from)?
            .serialize()
    }
}

/// One type-state chain for both rotation flavors, parameterized over the
/// sealed [`RotationKind`] marker. Construct through the [`RotationBuilder`]
/// (direct, `rot`) or [`DelegatedRotationBuilder`] (delegated, `drt`)
/// aliases — an alias pins `Kind`, which lets inherent-method resolution see
/// a single `new` candidate (two zero-arg inherent `new`s on one nominal are
/// ambiguous, E0034; a defaulted `Kind` on the struct is not applied in
/// expression position, E0283).
#[must_use]
pub struct RotationChain<State = NeedsPrefix, Kind = Direct>
where
    State: EventBuilderState,
    Kind: RotationKind,
{
    state: State,
    kind: PhantomData<Kind>,
}

/// Builder for rotation events with compile-time required field enforcement.
///
/// Required fields: `prefix`, `prior_event_said`, `keys`, `prior_witnesses`.
/// All other fields have smart defaults. [`DelegatedRotationBuilder`] is the
/// same chain sealed under `drt`.
///
/// # Examples
///
/// ```ignore
/// let result = RotationBuilder::new()
///     .prefix(prefixer)
///     .prior_event_said(saider)
///     .keys(vec![verfer])
///     .prior_witnesses(vec![])
///     .build()?;
/// ```
pub type RotationBuilder<State = NeedsPrefix> = RotationChain<State, Direct>;

/// Builder for delegated rotation events (`drt`): the same chain, defaults,
/// and validation as [`RotationBuilder`]; only the final wrap differs.
///
/// # Examples
///
/// ```ignore
/// let result = DelegatedRotationBuilder::new()
///     .prefix(prefixer)
///     .prior_event_said(saider)
///     .keys(vec![verfer])
///     .prior_witnesses(vec![])
///     .build()?;
/// ```
pub type DelegatedRotationBuilder<State = NeedsPrefix> = RotationChain<State, Delegated>;

impl<K: RotationKind> RotationChain<NeedsPrefix, K> {
    /// Create a new rotation builder awaiting the identifier prefix.
    pub const fn new() -> Self {
        Self {
            state: NeedsPrefix,
            kind: PhantomData,
        }
    }

    /// Set the identifier prefix (required). Accepts a basic (`Prefixer`) or self-addressing (`Saider`) prefix, or an `Identifier` directly.
    pub fn prefix(
        self,
        prefix: impl Into<Identifier<'static>>,
    ) -> RotationChain<NeedsPriorSaid, K> {
        let NeedsPrefix = self.state;
        RotationChain {
            state: NeedsPriorSaid {
                prefix: prefix.into(),
            },
            kind: PhantomData,
        }
    }
}

impl<K: RotationKind> Default for RotationChain<NeedsPrefix, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: RotationKind> RotationChain<NeedsPriorSaid, K> {
    /// Set the prior event SAID (required).
    pub fn prior_event_said(self, said: Said<'static>) -> RotationChain<NeedsKeys, K> {
        let NeedsPriorSaid { prefix } = self.state;
        RotationChain {
            state: NeedsKeys {
                prefix,
                prior_event_said: said,
            },
            kind: PhantomData,
        }
    }
}

impl<K: RotationKind> RotationChain<NeedsKeys, K> {
    /// Set the new signing keys (required).
    pub fn keys(self, keys: Vec<VerifyingKey<'static>>) -> RotationChain<NeedsPriorWitnesses, K> {
        let NeedsKeys {
            prefix,
            prior_event_said,
        } = self.state;
        RotationChain {
            state: NeedsPriorWitnesses {
                prefix,
                prior_event_said,
                key_configuration: KeyConfiguration::new(keys),
            },
            kind: PhantomData,
        }
    }
}

impl<K: RotationKind> RotationChain<NeedsPriorWitnesses, K> {
    /// Set the prior witness set the removals/additions rotate (required —
    /// pass an empty `Vec` for an identifier with no current witnesses).
    ///
    /// Validation-only input mirroring keripy `rotate(wits=...)`: the prior
    /// set never appears in the serialized event, but the cut/add set
    /// relations and the default witness threshold are functions of it.
    pub fn prior_witnesses(
        self,
        prior_witnesses: Vec<BasicPrefix<'static>>,
    ) -> RotationChain<Ready, K> {
        let NeedsPriorWitnesses {
            prefix,
            prior_event_said,
            key_configuration,
        } = self.state;
        RotationChain {
            state: Ready {
                prefix,
                prior_event_said,
                key_configuration,
                witness_rotation: WitnessRotation::new(prior_witnesses),
                sn: 1,
                anchors: Vec::new(),
                said_code: DigestCode::Blake3_256,
                revision: RotationRevision::Keri10,
            },
            kind: PhantomData,
        }
    }
}

impl<K: RotationKind> RotationChain<Ready, K> {
    /// Override the sequence number (default: 1, must be >= 1).
    pub const fn sn(mut self, sn: u128) -> Self {
        self.state.sn = sn;
        self
    }

    /// Override the signing threshold (default: majority of keys).
    pub fn threshold(mut self, threshold: SigningThreshold) -> Self {
        self.state.key_configuration.threshold = Some(threshold);
        self
    }

    /// Set the next (pre-rotated) key digests (default: empty).
    pub fn next_keys(mut self, next_keys: Vec<Digest<'static>>) -> Self {
        self.state.key_configuration.next_keys = next_keys;
        self
    }

    /// Override the next key threshold (default: majority of next keys).
    pub fn next_threshold(mut self, next_threshold: SigningThreshold) -> Self {
        self.state.key_configuration.next_threshold = Some(next_threshold);
        self
    }

    /// Set witnesses to remove (default: empty).
    pub fn witness_removals(mut self, witness_removals: Vec<BasicPrefix<'static>>) -> Self {
        self.state.witness_rotation.removals = witness_removals;
        self
    }

    /// Set witnesses to add (default: empty).
    pub fn witness_additions(mut self, witness_additions: Vec<BasicPrefix<'static>>) -> Self {
        self.state.witness_rotation.additions = witness_additions;
        self
    }

    /// Override the witness threshold (default: `Toad::ample` of the post-rotation witness set).
    pub const fn witness_threshold(mut self, witness_threshold: u32) -> Self {
        self.state.witness_rotation.threshold = Some(witness_threshold);
        self
    }

    /// Set anchored seals (default: empty).
    pub fn anchors(mut self, anchors: Vec<Seal<'static>>) -> Self {
        self.state.anchors = anchors;
        self
    }

    /// Override the SAID digest code used for `d` (default: Blake3-256),
    /// mirroring keripy's `rotate(code=...)`.
    pub const fn said_code(mut self, code: DigestCode) -> Self {
        self.state.said_code = code;
        self
    }

    /// Serialize under `revision` (default: KERI 1.0): the protocol
    /// version and, for KERI 2.00, the configuration traits (`c`).
    pub fn revision(mut self, revision: RotationRevision) -> Self {
        self.state.revision = revision;
        self
    }

    /// Render numeric `kt`/`nt`/`bt` as JSON integers (keripy `intive=True`)
    /// instead of hex strings.
    pub const fn threshold_form(mut self, form: ThresholdForm) -> Self {
        self.state.key_configuration.threshold_form = form;
        self
    }

    /// Build the rotation event, applying smart defaults and validating fields.
    ///
    /// # Errors
    ///
    /// Returns [`BuilderError::EmptyKeys`] if `keys` is empty.
    ///
    /// Returns [`BuilderError::SnBelowMinimum`] if `sn` is 0.
    ///
    /// Returns [`BuilderError::SigningThresholdOutOfRange`] if the simple
    /// threshold exceeds the number of keys, or the next threshold exceeds
    /// the number of next keys (when non-empty).
    ///
    /// Returns [`BuilderError::DuplicatePrefixes`] if `prior_witnesses`,
    /// `witness_removals`, or `witness_additions` contain duplicates.
    ///
    /// Returns [`BuilderError::CutNotPriorWitness`] if a removal is not a
    /// prior witness, or [`BuilderError::AddAlreadyWitness`] if an
    /// addition already is one.
    ///
    /// Returns [`BuilderError::Toad`] if the witness threshold is out of
    /// bounds for the post-rotation witness set.
    pub fn build(self) -> Result<SerializedEvent, CodecError> {
        let Ready {
            prefix,
            prior_event_said,
            key_configuration,
            witness_rotation,
            sn,
            anchors,
            said_code,
            revision,
        } = self.state;

        if sn == 0 {
            return Err(BuilderError::SnBelowMinimum(K::LABEL).into());
        }

        let authority = key_configuration.validate()?;
        let witnesses = witness_rotation.validate()?;

        let rotation = RotationEvent::new(RotationFields {
            prefix,
            sn: Number::new(sn),
            said: Said::from_matter(dummy_saider(said_code)?),
            prior_event_said,
            keys: authority.keys,
            threshold: authority.threshold,
            next_keys: authority.next_keys,
            next_threshold: authority.next_threshold,
            witness_additions: witnesses.additions,
            witness_removals: witnesses.removals,
            witness_threshold: witnesses.threshold,
            anchors,
            threshold_form: authority.threshold_form,
        })
        .map_err(BuilderError::from)?
        .with_revision(revision);

        K::seal(rotation)
    }
}

#[cfg(test)]
#[allow(clippy::panic, reason = "panics are expected in test assertions")]
mod tests {
    use alloc::borrow::Cow;

    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use keri_events::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
    use keri_events::toad::ToadError;

    use super::*;
    use crate::traits::Deserialize;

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

    fn make_prefixer() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![3u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_prefixer_tag(tag: u8) -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519N)
                .with_raw(Cow::<[u8]>::Owned(vec![tag; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_saider() -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![4u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    #[test]
    fn build_minimal_rotation() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .build()
            .unwrap();

        assert_eq!(result.message_type(), keri_events::MessageType::Rot);
        let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
        assert_eq!(parsed["t"].as_str().unwrap(), "rot");
        assert_eq!(parsed["s"].as_str().unwrap(), "1");
    }

    #[test]
    fn said_code_selects_digest() {
        // #148: keripy's rotate() computes the SAID under any DigDex code.
        for code in [DigestCode::SHA3_256, DigestCode::Blake2b_256] {
            let result = RotationBuilder::new()
                .prefix(make_prefixer())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .said_code(code)
                .build()
                .unwrap();
            assert_eq!(*result.said().code(), code);
            crate::said::verify_said_raw(result.as_bytes())
                .expect("SAID must verify under the selected code");
            let recovered =
                RotationEvent::deserialize(result.as_bytes(), crate::JsonLimits::new(4096, 64))
                    .unwrap();
            assert_eq!(
                *recovered.said().code(),
                code,
                "read path must infer the selected code"
            );
        }
    }

    #[test]
    fn build_with_all_options() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer(), make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_additions(vec![make_prefixer_tag(6)])
            .witness_removals(vec![make_prefixer_tag(5)])
            .witness_threshold(1)
            .sn(3)
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![make_diger()])
            .next_threshold(SigningThreshold::Simple(1))
            .anchors(vec![])
            .build()
            .unwrap();

        let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
        assert_eq!(parsed["t"].as_str().unwrap(), "rot");
        assert_eq!(parsed["s"].as_str().unwrap(), "3");
        assert_eq!(parsed["kt"].as_str().unwrap(), "1");
    }

    #[test]
    fn threshold_default_majority() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer(), make_verfer(), make_verfer()])
            .prior_witnesses(vec![])
            .build()
            .unwrap();

        let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
        assert_eq!(parsed["kt"].as_str().unwrap(), "2");
    }

    #[test]
    fn roundtrip() {
        let serialized = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .next_keys(vec![make_diger()])
            .build()
            .unwrap();

        let recovered =
            RotationEvent::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert_eq!(recovered.sn().value(), 1);
        assert_eq!(recovered.keys().len(), 1);
        assert_eq!(recovered.next_keys().len(), 1);
    }

    #[test]
    fn sn_zero_rejected() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .sn(0)
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::SnBelowMinimum(
                "rotation"
            )))
        ));
    }

    #[test]
    fn empty_keys_rejected() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![])
            .prior_witnesses(vec![])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::EmptyKeys("keys")))
        ));
    }

    #[test]
    fn build_rotation_with_self_addressing_prefix() {
        let result = RotationBuilder::new()
            .prefix(make_saider())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .build()
            .unwrap();

        assert_eq!(result.message_type(), keri_events::MessageType::Rot);
        let parsed =
            RotationEvent::deserialize(result.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert!(
            parsed.prefix().as_saider().is_some(),
            "rotation prefix must decode as self-addressing"
        );
    }

    #[test]
    fn default_impl() {
        let builder = RotationBuilder::default();
        let result = builder
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .build()
            .unwrap();
        assert_eq!(result.message_type(), keri_events::MessageType::Rot);
    }

    #[test]
    fn duplicate_prior_witnesses_rejected() {
        // keripy rotate(): "Invalid wits = ..., has duplicates" (validation.jsonl rotate/dup_wits_prior)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5), make_prefixer_tag(5)])
            .witness_threshold(2)
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::DuplicatePrefixes(
                "prior witnesses"
            )))
        ));
    }

    #[test]
    fn duplicate_witness_removals_rejected() {
        // keripy rotate(): "Invalid cuts = ..., has duplicates" (rotate/dup_cuts)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_removals(vec![make_prefixer_tag(5), make_prefixer_tag(5)])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::DuplicatePrefixes(
                "witness removals"
            )))
        ));
    }

    #[test]
    fn duplicate_witness_additions_rejected() {
        // keripy rotate(): "Invalid adds = ..., has duplicates" (rotate/dup_adds)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .witness_additions(vec![make_prefixer_tag(6), make_prefixer_tag(6)])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::DuplicatePrefixes(
                "witness additions"
            )))
        ));
    }

    #[test]
    fn removal_not_prior_witness_rejected() {
        // keripy rotate(): "Invalid cuts = ..., not all members in wits" (rotate/cut_not_in_wits)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_removals(vec![make_prefixer_tag(9)])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::CutNotPriorWitness))
        ));
    }

    #[test]
    fn addition_already_prior_witness_rejected() {
        // keripy rotate(): "Intersecting wits and adds" (rotate/add_already_in_wits)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_additions(vec![make_prefixer_tag(5)])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::AddAlreadyWitness))
        ));
    }

    #[test]
    fn overlapping_removal_and_addition_rejected() {
        // keripy rotate(): "Intersecting cuts and adds" (rotate/cut_add_intersect).
        // The overlapping member must be a prior witness (else cuts ⊆ wits fires
        // first), so the adds ∩ wits check rejects it — same terminal Err as keripy.
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_removals(vec![make_prefixer_tag(5)])
            .witness_additions(vec![make_prefixer_tag(5)])
            .build();
        assert!(matches!(
            result,
            Err(CodecError::Builder(BuilderError::AddAlreadyWitness))
        ));
    }

    #[test]
    fn toad_exceeding_new_witness_set_rejected() {
        // keripy rotate(): "Invalid toad ... for wits" against the post-rotation set (rotate/toad_gt_new_wits)
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_removals(vec![make_prefixer_tag(5)])
            .witness_additions(vec![make_prefixer_tag(6)])
            .witness_threshold(2)
            .build();
        let Err(CodecError::Builder(BuilderError::Toad(ToadError::OutOfRange { toad, witnesses }))) =
            result
        else {
            panic!("toad above the post-rotation witness count must be rejected");
        };
        assert_eq!((toad, witnesses), (2, 1));
    }

    #[test]
    fn toad_zero_with_witnesses_rejected() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(5)])
            .witness_threshold(0)
            .build();
        let Err(CodecError::Builder(BuilderError::Toad(ToadError::OutOfRange { toad, witnesses }))) =
            result
        else {
            panic!("zero toad alongside a non-empty witness set must be rejected");
        };
        assert_eq!((toad, witnesses), (0, 1));
    }

    #[test]
    fn toad_nonzero_without_witnesses_rejected() {
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .witness_threshold(1)
            .build();
        let Err(CodecError::Builder(BuilderError::Toad(ToadError::OutOfRange { toad, witnesses }))) =
            result
        else {
            panic!("nonzero toad with no witnesses must be rejected");
        };
        assert_eq!((toad, witnesses), (1, 0));
    }

    #[test]
    fn toad_defaults_to_ample_of_post_rotation_set() {
        // 4 prior − 1 cut + 2 adds = 5 witnesses → ample(5) = 4 (keripy test_ample table).
        let result = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![
                make_prefixer_tag(1),
                make_prefixer_tag(2),
                make_prefixer_tag(3),
                make_prefixer_tag(4),
            ])
            .witness_removals(vec![make_prefixer_tag(1)])
            .witness_additions(vec![make_prefixer_tag(5), make_prefixer_tag(6)])
            .build()
            .unwrap();

        let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
        assert_eq!(parsed["bt"].as_str().unwrap(), "4");
        let br = parsed["br"].as_array().unwrap();
        assert_eq!(br.len(), 1);
        let ba = parsed["ba"].as_array().unwrap();
        assert_eq!(ba.len(), 2);
    }

    #[test]
    fn witness_change_roundtrip() {
        let serialized = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![make_prefixer_tag(1), make_prefixer_tag(2)])
            .witness_removals(vec![make_prefixer_tag(1)])
            .witness_additions(vec![make_prefixer_tag(3)])
            .build()
            .unwrap();

        let recovered =
            RotationEvent::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert_eq!(recovered.witness_removals().len(), 1);
        assert_eq!(recovered.witness_additions().len(), 1);
        assert_eq!(recovered.witness_threshold().value(), 2);
    }

    /// Delegated (`drt`) kind: only what the Delegated seal path can observe —
    /// tag, wrap, label, and the drt read path. Validation invariants are
    /// Kind-independent (one generic `build()`) and tested once above.
    mod delegated {
        use super::*;

        #[test]
        fn build_minimal_delegated_rotation() {
            let result = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .build()
                .unwrap();

            assert_eq!(result.message_type(), keri_events::MessageType::Drt);
            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "drt");
            assert_eq!(parsed["s"].as_str().unwrap(), "1");
        }

        #[test]
        fn said_code_selects_digest() {
            // #148: keripy's deltate() computes the SAID under any DigDex code.
            for code in [DigestCode::SHA3_256, DigestCode::Blake2b_256] {
                let result = DelegatedRotationBuilder::new()
                    .prefix(make_saider())
                    .prior_event_said(make_saider())
                    .keys(vec![make_verfer()])
                    .prior_witnesses(vec![])
                    .said_code(code)
                    .build()
                    .unwrap();
                assert_eq!(*result.said().code(), code);
                crate::said::verify_said_raw(result.as_bytes())
                    .expect("SAID must verify under the selected code");
                let recovered = DelegatedRotationEvent::deserialize(
                    result.as_bytes(),
                    crate::JsonLimits::new(4096, 64),
                )
                .unwrap();
                assert_eq!(
                    *recovered.rotation().said().code(),
                    code,
                    "read path must infer the selected code"
                );
            }
        }

        #[test]
        fn build_delegated_rotation_with_self_addressing_prefix() {
            let result = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .build()
                .unwrap();

            assert_eq!(result.message_type(), keri_events::MessageType::Drt);
            let parsed = DelegatedRotationEvent::deserialize(
                result.as_bytes(),
                crate::JsonLimits::new(4096, 64),
            )
            .unwrap();
            assert!(
                parsed.rotation().prefix().as_saider().is_some(),
                "delegated rotation prefix must decode as self-addressing"
            );
        }

        #[test]
        fn build_with_all_options() {
            let result = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer(), make_verfer()])
                .prior_witnesses(vec![make_prefixer_tag(5)])
                .witness_additions(vec![make_prefixer_tag(6)])
                .witness_removals(vec![make_prefixer_tag(5)])
                .witness_threshold(1)
                .sn(2)
                .threshold(SigningThreshold::Simple(1))
                .next_keys(vec![make_diger()])
                .next_threshold(SigningThreshold::Simple(1))
                .anchors(vec![])
                .build()
                .unwrap();

            let parsed: serde_json::Value = serde_json::from_slice(result.as_bytes()).unwrap();
            assert_eq!(parsed["t"].as_str().unwrap(), "drt");
            assert_eq!(parsed["s"].as_str().unwrap(), "2");
            assert_eq!(parsed["kt"].as_str().unwrap(), "1");
        }

        #[test]
        fn roundtrip() {
            let serialized = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .next_keys(vec![make_diger()])
                .build()
                .unwrap();

            let recovered = DelegatedRotationEvent::deserialize(
                serialized.as_bytes(),
                crate::JsonLimits::new(4096, 64),
            )
            .unwrap();
            assert_eq!(recovered.rotation().sn().value(), 1);
            assert_eq!(recovered.rotation().keys().len(), 1);
            assert_eq!(recovered.rotation().next_keys().len(), 1);
        }

        #[test]
        fn sn_zero_rejected() {
            let result = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .sn(0)
                .build();
            assert!(matches!(
                result,
                Err(CodecError::Builder(BuilderError::SnBelowMinimum(
                    "delegated rotation"
                )))
            ));
        }

        #[test]
        fn default_impl() {
            let builder = DelegatedRotationBuilder::default();
            let result = builder
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![])
                .build()
                .unwrap();
            assert_eq!(result.message_type(), keri_events::MessageType::Drt);
        }

        #[test]
        fn witness_change_roundtrip() {
            let serialized = DelegatedRotationBuilder::new()
                .prefix(make_saider())
                .prior_event_said(make_saider())
                .keys(vec![make_verfer()])
                .prior_witnesses(vec![make_prefixer_tag(1), make_prefixer_tag(2)])
                .witness_removals(vec![make_prefixer_tag(1)])
                .witness_additions(vec![make_prefixer_tag(3)])
                .build()
                .unwrap();

            let recovered = DelegatedRotationEvent::deserialize(
                serialized.as_bytes(),
                crate::JsonLimits::new(4096, 64),
            )
            .unwrap();
            assert_eq!(recovered.rotation().witness_removals().len(), 1);
            assert_eq!(recovered.rotation().witness_additions().len(), 1);
            assert_eq!(recovered.rotation().witness_threshold().value(), 2);
        }
    }
}
