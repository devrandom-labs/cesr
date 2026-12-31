//! Computed key state for a KERI identifier, and the transitions that advance it.
//!
//! [`KeyState`] is the running snapshot of an identifier's cryptographic control,
//! derived by folding its verified KEL. It borrows from the parsed events the
//! caller keeps alive (`'e`): the current keys, next-key commitment, prefix, and
//! config are slice/reference borrows into those events, never re-materialized.
//! Only what a rotation recomputes is owned, and only once it actually changes:
//! the witness set (from cut/add deltas) and the config (when a KERI 2.00
//! rotation declares a trait not already in force).
//!
//! The only way to obtain a first state is [`KeyState::incept`] (the seed); the
//! only way to advance one is [`KeyState::ingest`] (the step). Verification lives
//! inside the step — the keys that verify an event are resolved from the state
//! itself for interactions and from the event for establishment events — so an
//! unverifiable event can never advance the state. The caller drives the
//! transitions over its own iterator or stream; `keri` does no I/O:
//!
//! ```ignore
//! let seed = KeyState::incept(&genesis)?;
//! let latest = rest.iter().try_fold(seed, |state, ev| state.ingest(ev))?;
//! ```
mod encoding;

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::iter::once;

use cesr::core::primitives::{Number, Siger};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, InceptionEvent, InteractionEvent, KeriEvent,
    MessageType, RotationEvent, Said, SigningThreshold, ThresholdBitmask, Toad, VerifyingKey,
};

pub use encoding::{
    SnapshotConsistencyError, SnapshotDecodeError, SnapshotEncodeError, SnapshotField,
};

use crate::authority::{Authority, Commitment, Establishment, Witnessing};
use crate::delegation::DelegationEvidence;
use crate::error::{
    DelegationError, Rejection, StructuralError, TransferabilityError, WitnessSetError,
};

/// Whether an identifier's controlling keys can be rotated.
///
/// Derived state, not a prefix-code echo (keripy `Kever.transferable`,
/// eventing.py:2166): `Transferable` iff the prefix code is transferable AND
/// the current next-key commitment is non-empty. Recomputed at every
/// establishment event — an empty-`n` inception is non-transferable at birth,
/// and an empty-`n` rotation abandons the identifier. A non-transferable
/// state admits no further events (spec: "no more key events").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transferability {
    /// The identifier commits to next keys and can rotate.
    Transferable,
    /// The identifier is ephemeral: it commits to no next keys and cannot rotate.
    NonTransferable,
}

/// `(sn, said)` of the last establishment event (keripy `lastEst`). The SAID
/// borrows the establishment event it points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishmentRef<'e> {
    /// Sequence number of the last establishment event.
    pub sn: Number,
    /// SAID of the last establishment event.
    pub said: &'e Said<'e>,
}

/// An already-parsed KERI event paired with its signed bytes and indexed signatures.
///
/// `keri_codec::EventMessage` closes the event/body association at its parser
/// boundary; the optional `wire` adapter converts it into this type. Other
/// codecs and hosts rehydrating accepted records must use
/// [`Signed::from_host_asserted_parts`] and assert that `event` was parsed from
/// exactly `signed_bytes`. The fold verifies signatures over those bytes but
/// cannot infer whether an independently supplied event has the same content.
///
/// An ordinary caller cannot assemble a pair with unrelated body bytes:
///
/// ```compile_fail
/// # use keri::Signed;
/// # use keri_events::KeriEvent;
/// fn forge<'e>(event: &'e KeriEvent<'e>, bytes: &'e [u8]) -> Signed<'e> {
///     Signed { event, signed_bytes: bytes, sigs: Vec::new(), wigs: Vec::new() }
/// }
/// ```
pub struct Signed<'e> {
    /// The parsed event to fold.
    pub(crate) event: &'e KeriEvent<'e>,
    /// The serialized bytes the signatures are computed over.
    pub(crate) body: &'e [u8],
    /// Indexed controller signatures over `signed_bytes`.
    pub(crate) sigs: Cow<'e, [Siger<'e>]>,
    /// Indexed witness receipts over `signed_bytes`. Verified by the fold
    /// against the event's governing witness set: each index selects the
    /// witness whose non-transferable prefix is the verification key, and at
    /// least TOAD distinct witnesses must have a valid receipt (see
    /// [`Witnessing`](crate::Witnessing)).
    pub(crate) wigs: Cow<'e, [Siger<'e>]>,
}

impl<'e> Signed<'e> {
    /// Construct from parts whose event/body association the host asserts.
    ///
    /// This constructor does not parse or compare the event and bytes. Use it
    /// only when another codec has already parsed `event` from exactly
    /// `signed_bytes`, or when rehydrating a record that the host has already
    /// accepted and bound to those bytes. A signature over unrelated bytes can
    /// verify while the fold applies `event`; the host owns this assertion.
    /// The validating fold still checks signatures and protocol invariants.
    #[must_use]
    pub const fn from_host_asserted_parts(
        event: &'e KeriEvent<'e>,
        signed_bytes: &'e [u8],
        sigs: Vec<Siger<'e>>,
        wigs: Vec<Siger<'e>>,
    ) -> Self {
        Self {
            event,
            body: signed_bytes,
            sigs: Cow::Owned(sigs),
            wigs: Cow::Owned(wigs),
        }
    }

    /// The event the host or wire parser paired with these bytes.
    #[must_use]
    pub const fn event(&self) -> &'e KeriEvent<'e> {
        self.event
    }

    /// Exact bytes presented to signature verification.
    #[must_use]
    pub const fn signed_bytes(&self) -> &'e [u8] {
        self.body
    }

    /// Controller indexed signatures.
    #[must_use]
    pub fn sigs(&self) -> &[Siger<'e>] {
        self.sigs.as_ref()
    }

    /// Witness indexed signatures.
    #[must_use]
    pub fn wigs(&self) -> &[Siger<'e>] {
        self.wigs.as_ref()
    }
}

/// Computed key state, borrowing from the events it was folded from (`'e`).
#[derive(Debug, Clone)]
pub struct KeyState<'e> {
    prefix: &'e Identifier<'e>,
    sn: Number,
    latest_said: &'e Said<'e>,
    latest_message_type: MessageType,
    keys: &'e [VerifyingKey<'e>],
    threshold: &'e SigningThreshold,
    next_keys: &'e [Digest<'e>],
    next_threshold: &'e SigningThreshold,
    witnesses: Cow<'e, [BasicPrefix<'e>]>,
    witness_threshold: Toad,
    config: Cow<'e, [ConfigTrait]>,
    delegator: Option<&'e Identifier<'e>>,
    transferability: Transferability,
    last_est: EstablishmentRef<'e>,
}

impl<'e> KeyState<'e> {
    /// Autonomic identifier prefix.
    #[must_use]
    pub const fn prefix(&self) -> &'e Identifier<'e> {
        self.prefix
    }
    /// Sequence number of the latest applied event.
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }
    /// SAID of the latest applied event.
    #[must_use]
    pub const fn latest_said(&self) -> &'e Said<'e> {
        self.latest_said
    }
    /// Message type of the latest applied event.
    #[must_use]
    pub const fn latest_message_type(&self) -> MessageType {
        self.latest_message_type
    }
    /// Current signing keys.
    #[must_use]
    pub const fn keys(&self) -> &'e [VerifyingKey<'e>] {
        self.keys
    }
    /// Current signing threshold.
    #[must_use]
    pub const fn threshold(&self) -> &'e SigningThreshold {
        self.threshold
    }
    /// Committed next-key digests.
    #[must_use]
    pub const fn next_keys(&self) -> &'e [Digest<'e>] {
        self.next_keys
    }
    /// Threshold for the next key set.
    #[must_use]
    pub const fn next_threshold(&self) -> &'e SigningThreshold {
        self.next_threshold
    }
    /// Current witness prefixes.
    #[must_use]
    pub fn witnesses(&self) -> &[BasicPrefix<'e>] {
        &self.witnesses
    }
    /// Witness agreement threshold.
    #[must_use]
    pub const fn witness_threshold(&self) -> Toad {
        self.witness_threshold
    }
    /// Configuration traits in effect: the inception's, as amended by every
    /// trait a KERI 2.00 rotation has declared since.
    #[must_use]
    pub fn config(&self) -> &[ConfigTrait] {
        &self.config
    }
    /// Delegator identifier, if this identifier is delegated. Widened from
    /// `BasicPrefix` in K4 — the spec's `di` may be self-addressing.
    #[must_use]
    pub const fn delegator(&self) -> Option<&'e Identifier<'e>> {
        self.delegator
    }
    /// The identifier's transferability (rotatability).
    #[must_use]
    pub const fn transferability(&self) -> Transferability {
        self.transferability
    }
    /// `true` if the identifier can be rotated.
    #[must_use]
    pub const fn is_transferable(&self) -> bool {
        matches!(self.transferability, Transferability::Transferable)
    }
    /// `(sn, said)` of the last establishment event.
    #[must_use]
    pub const fn last_establishment(&self) -> &EstablishmentRef<'e> {
        &self.last_est
    }
    /// `true` if this state has the `EstOnly` config trait.
    #[must_use]
    pub fn is_establishment_only(&self) -> bool {
        self.config
            .iter()
            .any(|c| matches!(c, ConfigTrait::EstOnly))
    }

    // ── Lifecycle: the only ways to obtain and advance a KeyState ──────────

    /// Seed the fold from a genesis (inception) event.
    ///
    /// Validates the genesis structural rules, verifies the controller signatures
    /// against the event's own declared keys (a genesis is self-certifying), and
    /// borrows the first [`KeyState`] from the event.
    ///
    /// # Errors
    ///
    /// Returns a [`Rejection`] if the event is not a plain inception, carries a
    /// non-zero sequence number, has an empty or ill-formed key set, violates the
    /// transferability/next-key rule, over-specifies its witness threshold,
    /// fails signature verification, or carries fewer valid witness receipts
    /// than its declared TOAD requires. Delegated events require evidence — use
    /// the delegated entries; here they park as
    /// [`Awaiting(DelegationEvidence)`](crate::Disposition::Awaiting).
    pub fn incept(signed: &Signed<'e>) -> Result<Self, Rejection> {
        let icp = match signed.event {
            KeriEvent::Inception(icp) => icp,
            KeriEvent::DelegatedInception(_) => {
                return Err(DelegationError::EvidenceRequired.into());
            }
            _ => return Err(StructuralError::NotInception.into()),
        };
        let transferability = Self::validate_inception(icp, signed)?;
        Ok(Self::seed(icp, transferability))
    }

    /// The inception rules shared by plain and delegated genesis: zero sn,
    /// self-certifying authority, transferability/next-key agreement,
    /// witness threshold, and TOAD receipting.
    fn validate_inception(
        icp: &'e InceptionEvent<'e>,
        signed: &Signed<'e>,
    ) -> Result<Transferability, Rejection> {
        let sn = icp.sn().value();
        if sn != 0 {
            return Err(StructuralError::NonZeroGenesisSn { sn }.into());
        }
        icp.check_identity()?;
        keri_events::member_set::MemberSet::check_witnesses(icp.witnesses(), "witnesses")
            .map_err(WitnessSetError::from)?;
        // authenticate: a genesis is self-certifying against its own declared authority
        icp.authority().well_formed()?;
        icp.authority().verify(signed.body, &signed.sigs)?;
        // establishment rules: transferability/next-key and witness threshold
        check_next_threshold(icp.next_threshold(), icp.next_keys().len())?;
        let transferability = decide_transferability(icp)?;
        check_witness_threshold(icp.witnesses().len(), icp.witness_threshold().value())?;
        // witnessing: the declared TOAD must be met by valid receipts over the
        // declared witness set (keripy: wits=self.wits from ked["b"],
        // eventing.py:1963/2272)
        Witnessing::new(icp.witnesses(), icp.witness_threshold())
            .receipted_by(signed.body, &signed.wigs)?;
        Ok(transferability)
    }

    /// Seed the fold from a delegated genesis (`dip`), with the delegator's
    /// evidence supplied fat-command style.
    ///
    /// Runs the full inception rules ([`incept`](Self::incept)) on the
    /// wrapped inception, then the delegation acceptance checks
    /// ([`DelegationEvidence::authorizes`]) against the event's declared
    /// delegator (`di`), and seeds a state carrying that delegator.
    ///
    /// # Errors
    ///
    /// Returns a [`Rejection`]: everything [`incept`](Self::incept) rejects,
    /// plus [`DelegationError`] for a missing seal, mismatched delegator, or
    /// a delegator that forbids delegation.
    pub fn incept_delegated(
        signed: &Signed<'e>,
        evidence: &DelegationEvidence<'e>,
    ) -> Result<Self, Rejection> {
        let KeriEvent::DelegatedInception(dip) = signed.event else {
            return Err(StructuralError::NotDelegatedInception.into());
        };
        if !matches!(dip.inception().prefix(), Identifier::SelfAddressing(_)) {
            return Err(StructuralError::DelegatedPrefixNotDigestive.into());
        }
        let transferability = Self::validate_inception(dip.inception(), signed)?;
        evidence.authorizes(signed.event, dip.delegator())?;
        Ok(Self {
            latest_message_type: MessageType::Dip,
            delegator: Some(dip.delegator()),
            ..Self::seed(dip.inception(), transferability)
        })
    }

    /// Fold one delegated rotation (`drt`) onto this state, with the
    /// delegator's evidence supplied fat-command style.
    ///
    /// Runs the full rotation rules (chains-onto, revealed authority,
    /// prior-next commitment exposure, witnessing), then the delegation
    /// acceptance checks against the delegator established at inception
    /// (spec: a drt carries no `di`).
    ///
    /// # Errors
    ///
    /// Returns a [`Rejection`]: everything a plain rotation rejects, plus
    /// [`DelegationError`] — [`DelegatorUnknown`](DelegationError::DelegatorUnknown)
    /// when this state carries no delegator, and the seal/delegator/DND
    /// rules for the supplied evidence.
    pub fn ingest_delegated(
        mut self,
        signed: &Signed<'e>,
        evidence: &DelegationEvidence<'e>,
    ) -> Result<Self, Rejection> {
        self.ingest_delegated_mut(signed, evidence)?;
        Ok(self)
    }

    /// Validate and apply a delegated rotation without giving up the state on
    /// rejection. The host may add delegation evidence and retry this event
    /// against the same retained state.
    ///
    /// # Errors
    ///
    /// Returns the same rejection as [`Self::ingest_delegated`]; no state field
    /// changes on an error.
    pub fn ingest_delegated_mut(
        &mut self,
        signed: &Signed<'e>,
        evidence: &DelegationEvidence<'e>,
    ) -> Result<(), Rejection> {
        if !self.is_transferable() {
            return Err(Rejection::NonTransferableState);
        }
        let KeriEvent::DelegatedRotation(drt) = signed.event else {
            return Err(StructuralError::NotDelegatedRotation.into());
        };
        if !matches!(drt.rotation().prefix(), Identifier::SelfAddressing(_)) {
            return Err(StructuralError::DelegatedPrefixNotDigestive.into());
        }
        let Some(delegator) = self.delegator else {
            return Err(DelegationError::DelegatorUnknown.into());
        };
        let witnesses = self.validate_rotation(drt.rotation(), signed)?;
        evidence.authorizes(signed.event, delegator)?;
        self.apply_rotation(drt.rotation(), witnesses, MessageType::Drt);
        Ok(())
    }

    /// Build the genesis key state from an inception event: it seeds the invariant
    /// fields (`prefix`, `transferability`, `config`, `delegator`) that later
    /// establishment events carry forward.
    fn seed(icp: &'e InceptionEvent<'e>, transferability: Transferability) -> Self {
        Self {
            prefix: icp.prefix(),
            sn: Number::new(0),
            latest_said: icp.said(),
            latest_message_type: MessageType::Icp,
            keys: icp.keys(),
            threshold: icp.threshold(),
            next_keys: icp.next_keys(),
            next_threshold: icp.next_threshold(),
            witnesses: Cow::Borrowed(icp.witnesses()),
            witness_threshold: icp.witness_threshold(),
            config: Cow::Borrowed(icp.config()),
            delegator: None,
            transferability,
            last_est: EstablishmentRef {
                sn: Number::new(0),
                said: icp.said(),
            },
        }
    }

    /// Fold one signed event onto this state, returning the next state.
    ///
    /// Consumes `self`: the carried-over borrows move into the next state, so
    /// nothing is re-materialized. Delegated events require evidence — use the
    /// delegated entries; here they park as
    /// [`Awaiting(DelegationEvidence)`](crate::Disposition::Awaiting). A second
    /// inception is invalid, and compatible rotations and interactions transition.
    ///
    /// # Errors
    ///
    /// Returns a [`Rejection`] describing the first structural, delegation,
    /// threshold, commitment, signature, or witness-receipt rule the event
    /// violates. A plain `rot` cannot advance a delegated identifier, and a
    /// `drt` cannot advance a nondelegated identifier.
    /// Events on a non-transferable or abandoned state are rejected first
    /// ([`Rejection::NonTransferableState`]).
    pub fn ingest(mut self, signed: &Signed<'e>) -> Result<Self, Rejection> {
        self.ingest_mut(signed)?;
        Ok(self)
    }

    /// Validate and apply one KEL event while retaining this state for a
    /// retry when signatures, witness receipts, or prior events are missing.
    /// All fallible checks finish before any field changes.
    ///
    /// # Errors
    ///
    /// Returns the same rejection as [`Self::ingest`], leaving `self`
    /// unchanged on error.
    pub fn ingest_mut(&mut self, signed: &Signed<'e>) -> Result<(), Rejection> {
        if !self.is_transferable() {
            return Err(Rejection::NonTransferableState);
        }
        match signed.event {
            KeriEvent::DelegatedRotation(_) if self.delegator.is_none() => {
                Err(DelegationError::DelegatorUnknown.into())
            }
            KeriEvent::DelegatedInception(_) | KeriEvent::DelegatedRotation(_) => {
                Err(DelegationError::EvidenceRequired.into())
            }
            KeriEvent::Inception(_) => Err(StructuralError::DuplicateInception.into()),
            KeriEvent::Rotation(_) if self.delegator.is_some() => {
                Err(DelegationError::PlainRotationOnDelegatedState.into())
            }
            KeriEvent::Rotation(rot) => self.rotate_mut(rot, signed),
            KeriEvent::Interaction(ixn) => self.interact_mut(ixn, signed),
        }
    }

    /// Transition on a rotation: a rotation is self-certifying against its
    /// revealed authority; once the signatures verify, they must expose a
    /// prior-next-threshold-satisfying subset of the committed next keys.
    /// Then keys, thresholds, commitment, and the rotation's declared config
    /// traits roll forward while the prefix and delegator carry over.
    fn validate_rotation(
        &self,
        rot: &'e RotationEvent<'e>,
        signed: &Signed<'e>,
    ) -> Result<Vec<BasicPrefix<'e>>, Rejection> {
        // authorize succession: chains onto state
        self.check_chains_onto(rot.prefix(), rot.sn().value(), rot.prior_event_said())?;
        // authenticate: a rotation is self-certifying against its revealed authority
        rot.authority().well_formed()?;
        check_next_threshold(rot.next_threshold(), rot.next_keys().len())?;
        check_rotation_traits(rot.config())?;
        // The same authority, bytes, and signatures authenticate this rotation
        // and expose its prior next-key commitment (spec partial-rotation form).
        self.commitment()
            .verify_opening(&rot.authority(), signed.body, &signed.sigs)?;
        // apply
        let witnesses = resolve_witnesses(self, rot)?;
        check_witness_threshold(witnesses.len(), rot.witness_threshold().value())?;
        // witnessing: receipts index into the POST-cut/add resolved set
        // (keripy: wits = list((witset - cutset) | addset), eventing.py:2624,
        // passed into valSigsWigsDel at eventing.py:2390)
        Witnessing::new(&witnesses, rot.witness_threshold())
            .receipted_by(signed.body, &signed.wigs)?;
        Ok(witnesses)
    }

    fn rotate_mut(
        &mut self,
        rot: &'e RotationEvent<'e>,
        signed: &Signed<'e>,
    ) -> Result<(), Rejection> {
        let witnesses = self.validate_rotation(rot, signed)?;
        self.apply_rotation(rot, witnesses, MessageType::Rot);
        Ok(())
    }

    /// Roll the establishment state forward onto a rotation: keys, thresholds, the
    /// next-key commitment, the resolved witness set, and the config traits the
    /// rotation declares advance while the prefix, transferability, and
    /// delegator carry over.
    fn apply_rotation(
        &mut self,
        rot: &'e RotationEvent<'e>,
        witnesses: Vec<BasicPrefix<'e>>,
        message_type: MessageType,
    ) {
        let sn = rot.sn().value();
        self.sn = Number::new(sn);
        self.latest_said = rot.said();
        self.latest_message_type = message_type;
        self.keys = rot.keys();
        self.threshold = rot.threshold();
        self.next_keys = rot.next_keys();
        self.next_threshold = rot.next_threshold();
        self.witnesses = Cow::Owned(witnesses);
        self.witness_threshold = rot.witness_threshold();
        self.last_est = EstablishmentRef {
            sn: Number::new(sn),
            said: rot.said(),
        };
        if rot.next_keys().is_empty() {
            self.transferability = Transferability::NonTransferable;
        }
        if let Some(config) = config_after(&self.config, rot.config()) {
            self.config = Cow::Owned(config);
        }
    }

    /// Transition on an interaction: verify against this state's *current* authority
    /// (the recurrent edge), then advance the pointer without changing keys.
    fn interact_mut(
        &mut self,
        ixn: &'e InteractionEvent<'e>,
        signed: &Signed<'e>,
    ) -> Result<(), Rejection> {
        self.reject_establishment_only()?;
        // authorize succession
        self.check_chains_onto(ixn.prefix(), ixn.sn().value(), ixn.prior_event_said())?;
        // authenticate against the current authority (an interaction establishes nothing)
        self.authority().verify(signed.body, &signed.sigs)?;
        // witnessing: an interaction is receipted against the state's carried
        // witness set and TOAD (keripy: wits=self.wits, toader=self.toader in
        // the ixn branch of Kever.update, eventing.py:2452-2461)
        Witnessing::new(self.witnesses(), self.witness_threshold())
            .receipted_by(signed.body, &signed.wigs)?;
        // apply
        self.sn = Number::new(ixn.sn().value());
        self.latest_said = ixn.said();
        self.latest_message_type = MessageType::Ixn;
        Ok(())
    }

    /// This state's current controlling authority.
    const fn authority(&self) -> Authority<'e> {
        Authority::new(self.keys, self.threshold)
    }

    /// This state's current commitment to the next authority.
    const fn commitment(&self) -> Commitment<'e> {
        Commitment::new(self.next_keys, self.next_threshold)
    }

    /// Reject an interaction when the identifier is configured establishment-only.
    fn reject_establishment_only(&self) -> Result<(), Rejection> {
        if self.is_establishment_only() {
            Err(StructuralError::InteractionOnEstablishmentOnly.into())
        } else {
            Ok(())
        }
    }

    /// A non-genesis event chains onto this state when its identifier matches,
    /// its sequence number is next, and its prior digest matches the latest SAID.
    /// The recurrent edge shared by rotations and interactions.
    fn check_chains_onto(
        &self,
        prefix: &Identifier<'_>,
        sn: u128,
        prior_said: &Said<'_>,
    ) -> Result<(), Rejection> {
        if prefix != self.prefix {
            return Err(StructuralError::IdentifierMismatch.into());
        }
        check_next_sn(self.sn.value(), sn)?;
        if prior_said != self.latest_said {
            return Err(Rejection::PriorDigestMismatch);
        }
        Ok(())
    }

    /// Keep surviving prior members in order, then append new members in order.
    /// KEL and TEL callers validate their own transition laws before collecting;
    /// trusted replay uses the idempotent result on corrupt stored input.
    pub(crate) fn updated_members<'a, 'p>(
        current: &'a [BasicPrefix<'p>],
        cuts: &'a [BasicPrefix<'p>],
        additions: &'a [BasicPrefix<'p>],
    ) -> impl Iterator<Item = &'a BasicPrefix<'p>> + 'a {
        let kept = current.iter().filter(move |member| !cuts.contains(member));
        let added = additions
            .iter()
            .enumerate()
            .filter(move |(index, member)| {
                !current
                    .iter()
                    .filter(|prior| !cuts.contains(prior))
                    .any(|prior| prior == *member)
                    && !additions[..*index].contains(member)
            })
            .map(|(_, member)| member);
        kept.chain(added)
    }
}

/// Owned snapshot of a [`KeyState`]: the storage-facing carrier.
///
/// The `PathBuf` to [`KeyState`]'s `&Path`: [`view`](Self::view) lends the
/// zero-copy working state back, and [`From<&KeyState>`] owns one out of a
/// fold result. `Send + Sync + 'static`, so an event-sourced host can hold it
/// as aggregate state. The trusted fold ([`genesis`](Self::genesis),
/// [`advance`](Self::advance)) rebuilds it from ACCEPTED events without
/// re-verifying — validation happened at decide time, in the K1 fold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStateSnapshot {
    prefix: Identifier<'static>,
    sn: Number,
    latest_said: Said<'static>,
    latest_message_type: MessageType,
    keys: Vec<VerifyingKey<'static>>,
    threshold: SigningThreshold,
    next_keys: Vec<Digest<'static>>,
    next_threshold: SigningThreshold,
    witnesses: Vec<BasicPrefix<'static>>,
    witness_threshold: Toad,
    config: Vec<ConfigTrait>,
    delegator: Option<Identifier<'static>>,
    transferability: Transferability,
    last_est_sn: Number,
    last_est_said: Said<'static>,
}

impl KeyStateSnapshot {
    /// Lend the zero-copy working view: every borrow in the returned
    /// [`KeyState`] points into this snapshot's owned fields.
    #[must_use]
    pub fn view(&self) -> KeyState<'_> {
        KeyState {
            prefix: &self.prefix,
            sn: self.sn,
            latest_said: &self.latest_said,
            latest_message_type: self.latest_message_type,
            keys: &self.keys,
            threshold: &self.threshold,
            next_keys: &self.next_keys,
            next_threshold: &self.next_threshold,
            witnesses: Cow::Borrowed(self.witnesses.as_slice()),
            witness_threshold: self.witness_threshold,
            config: Cow::Borrowed(self.config.as_slice()),
            delegator: self.delegator.as_ref(),
            transferability: self.transferability,
            last_est: EstablishmentRef {
                sn: self.last_est_sn,
                said: &self.last_est_said,
            },
        }
    }

    /// Trusted seed: fold an ACCEPTED inception event. Total and crypto-free —
    /// the K1 validating fold ([`KeyState::incept`]) already authenticated it
    /// at decide time. Transferability is derived from the prefix code and the
    /// next-key commitment; the transferability/next-key agreement rules were
    /// enforced at acceptance.
    #[must_use]
    pub fn genesis(icp: &InceptionEvent<'_>) -> Self {
        let transferability = if icp.prefix().is_transferable() && !icp.next_keys().is_empty() {
            Transferability::Transferable
        } else {
            Transferability::NonTransferable
        };
        Self {
            prefix: icp.prefix().clone().into_static(),
            sn: Number::new(icp.sn().value()),
            latest_said: icp.said().clone().into_static(),
            latest_message_type: MessageType::Icp,
            keys: icp.keys().iter().map(|k| k.clone().into_static()).collect(),
            threshold: icp.threshold().clone(),
            next_keys: icp
                .next_keys()
                .iter()
                .map(|d| d.clone().into_static())
                .collect(),
            next_threshold: icp.next_threshold().clone(),
            witnesses: icp
                .witnesses()
                .iter()
                .map(|w| w.clone().into_static())
                .collect(),
            witness_threshold: icp.witness_threshold(),
            config: icp.config().to_vec(),
            delegator: None,
            transferability,
            last_est_sn: Number::new(icp.sn().value()),
            last_est_said: icp.said().clone().into_static(),
        }
    }

    /// Trusted step: fold one ACCEPTED event. Total and crypto-free — the
    /// validating fold authenticated it at decide time; this fold only
    /// computes. On input no validating fold would ever accept, it stays
    /// deterministic (idempotent witness algebra, no checks) instead of
    /// panicking: garbage in, deterministic garbage out — store integrity is
    /// the hosting layer's invariant, not this fold's.
    #[must_use]
    pub fn advance(self, event: &KeriEvent<'_>) -> Self {
        match event {
            KeriEvent::Inception(icp) => Self::genesis(icp),
            // A dip seeds the delegated genesis: the wrapped inception's
            // establishment data plus the delegator binding (spec: drt has
            // no `di` — the delegator is fixed at inception).
            KeriEvent::DelegatedInception(dip) => {
                let mut next = Self::genesis(dip.inception());
                next.latest_message_type = MessageType::Dip;
                next.delegator = Some(dip.delegator().clone().into_static());
                next
            }
            KeriEvent::Rotation(rot) => self.rolled(rot, MessageType::Rot),
            KeriEvent::DelegatedRotation(drt) => self.rolled(drt.rotation(), MessageType::Drt),
            KeriEvent::Interaction(ixn) => self.stepped(ixn),
        }
    }

    /// Roll establishment state onto a rotation, trusted: keys, thresholds,
    /// commitment, the cut/add-resolved witness set, and the config traits
    /// the rotation declares advance; prefix, transferability, and delegator
    /// carry over.
    fn rolled(self, rot: &RotationEvent<'_>, message_type: MessageType) -> Self {
        Self {
            sn: Number::new(rot.sn().value()),
            latest_said: rot.said().clone().into_static(),
            latest_message_type: message_type,
            keys: rot.keys().iter().map(|k| k.clone().into_static()).collect(),
            threshold: rot.threshold().clone(),
            next_keys: rot
                .next_keys()
                .iter()
                .map(|d| d.clone().into_static())
                .collect(),
            next_threshold: rot.next_threshold().clone(),
            witnesses: KeyState::updated_members(
                &self.witnesses,
                rot.witness_removals(),
                rot.witness_additions(),
            )
            .map(|member| member.clone().into_static())
            .collect(),
            witness_threshold: rot.witness_threshold(),
            config: config_after(&self.config, rot.config()).unwrap_or(self.config),
            last_est_sn: Number::new(rot.sn().value()),
            last_est_said: rot.said().clone().into_static(),
            transferability: if rot.next_keys().is_empty() {
                Transferability::NonTransferable
            } else {
                self.transferability
            },
            ..self
        }
    }

    /// Advance the pointer onto an interaction, trusted: sn, latest SAID, and
    /// message type move; everything else carries over.
    fn stepped(self, ixn: &InteractionEvent<'_>) -> Self {
        Self {
            sn: Number::new(ixn.sn().value()),
            latest_said: ixn.said().clone().into_static(),
            latest_message_type: MessageType::Ixn,
            ..self
        }
    }
}

impl From<&KeyState<'_>> for KeyStateSnapshot {
    fn from(state: &KeyState<'_>) -> Self {
        Self {
            prefix: state.prefix.clone().into_static(),
            sn: state.sn,
            latest_said: state.latest_said.clone().into_static(),
            latest_message_type: state.latest_message_type,
            keys: state.keys.iter().map(|k| k.clone().into_static()).collect(),
            threshold: state.threshold.clone(),
            next_keys: state
                .next_keys
                .iter()
                .map(|d| d.clone().into_static())
                .collect(),
            next_threshold: state.next_threshold.clone(),
            witnesses: state
                .witnesses
                .iter()
                .map(|w| w.clone().into_static())
                .collect(),
            witness_threshold: state.witness_threshold,
            config: state.config.to_vec(),
            delegator: state.delegator.map(|d| d.clone().into_static()),
            transferability: state.transferability,
            last_est_sn: state.last_est.sn,
            last_est_said: state.last_est.said.clone().into_static(),
        }
    }
}

// ── Validation rules ──────────────────────────────────────────────────────
// Private, named for the invariant each enforces, in the order the transitions
// apply them. Nothing outside this module can call them.

/// Resolve a rotation's post-transition witness set from its cut/add deltas: every
/// removal must be a current witness disjoint from the additions, and every addition
/// must be new. This is the one set the state owns, because it is computed from
/// deltas rather than read whole. The witness-threshold check is applied by the
/// caller against the resolved count.
fn resolve_witnesses<'e>(
    prior: &KeyState<'e>,
    rot: &'e RotationEvent<'e>,
) -> Result<Vec<BasicPrefix<'e>>, WitnessSetError> {
    let removals = rot.witness_removals();
    let additions = rot.witness_additions();
    keri_events::member_set::MemberSet::check_witness_deltas(
        removals,
        additions,
        "witness removals",
        "witness additions",
    )?;
    for removal in removals {
        if !prior.witnesses().contains(removal) {
            return Err(WitnessSetError::RemovalNotCurrent);
        }
    }
    for addition in additions {
        if prior.witnesses().contains(addition) {
            return Err(WitnessSetError::AdditionAlreadyPresent);
        }
    }
    Ok(
        KeyState::updated_members(prior.witnesses(), removals, additions)
            .cloned()
            .collect(),
    )
}

/// A rotation may declare only the traits the KERI specification opens to
/// rotations (configuration-traits table, "Inception Only"). keripy reads
/// traits at inception alone (`Kever.config`), so there a rotation's `EO` or
/// `DND` is accepted and has no effect; accepting it here would let an
/// identifier appear to bind itself to a restriction no validator enforces.
fn check_rotation_traits(rotation: &[ConfigTrait]) -> Result<(), StructuralError> {
    rotation
        .iter()
        .find(|declared| declared.is_inception_only())
        .map_or(Ok(()), |declared| {
            Err(StructuralError::InceptionOnlyTraitInRotation {
                declared: *declared,
            })
        })
}

/// The config in force once a rotation's declared traits apply, or `None`
/// when they leave `held` as it was.
///
/// A declared trait joins the config unless it is already in force, and
/// displaces every held trait it supersedes (specification: of conflicting
/// traits the last declared is enforced). Inception-only traits never take
/// effect: the validating fold rejects a rotation declaring one, and the
/// trusted fold must not let a stored event grant what an inception did not.
fn config_after(held: &[ConfigTrait], rotation: &[ConfigTrait]) -> Option<Vec<ConfigTrait>> {
    rotation
        .iter()
        .filter(|declared| !declared.is_inception_only())
        .fold(None, |amended: Option<Vec<ConfigTrait>>, declared| {
            let current = amended.as_deref().unwrap_or(held);
            let in_force = current.contains(declared)
                && !current.iter().any(|earlier| declared.supersedes(*earlier));
            if in_force {
                return amended;
            }
            Some(
                current
                    .iter()
                    .copied()
                    .filter(|earlier| earlier != declared && !declared.supersedes(*earlier))
                    .chain(once(*declared))
                    .collect(),
            )
        })
        .filter(|amended| amended.as_slice() != held)
}

/// A non-genesis event's sequence number must be exactly one past the prior
/// state's.
const fn check_next_sn(prior_sn: u128, actual: u128) -> Result<(), Rejection> {
    let Some(expected) = prior_sn.checked_add(1) else {
        return Err(Rejection::Structural(
            StructuralError::SequenceNumberOverflow,
        ));
    };
    if actual != expected {
        return Err(Rejection::OutOfOrder { expected, actual });
    }
    Ok(())
}

/// Transferability must agree with the pre-rotation commitment: a
/// non-transferable prefix commits to no next keys. A transferable prefix
/// with an empty next-key list is accepted and deemed non-transferable at
/// birth (spec; keripy eventing.py:2166).
fn decide_transferability(icp: &InceptionEvent) -> Result<Transferability, TransferabilityError> {
    let transferable = icp.prefix().is_transferable();
    let next_empty = icp.next_keys().is_empty();
    if !transferable && !next_empty {
        return Err(TransferabilityError::NonTransferableCommitsNextKeys);
    }
    Ok(if transferable && !next_empty {
        Transferability::Transferable
    } else {
        Transferability::NonTransferable
    })
}

/// An empty next-key set abandons transferability; a nonempty commitment must
/// fit a signer set and carry a satisfiable next threshold before the fold
/// stores it. A commitment past the signer capacity could never be opened
/// ([`Commitment::opened_by`]), so it is refused where it is made.
fn check_next_threshold(threshold: &SigningThreshold, key_count: usize) -> Result<(), Rejection> {
    ThresholdBitmask::check_capacity(key_count)?;
    if key_count != 0 {
        threshold.check_well_formed(key_count)?;
    }
    Ok(())
}

/// The TOAD domain law: zero iff the witness set is empty, otherwise positive
/// and no greater than the resolved count. Shared by inception and rotation.
fn check_witness_threshold(witness_count: usize, toad: u32) -> Result<(), Rejection> {
    let _ = u128::try_from(witness_count).map_err(|_err| StructuralError::WitnessCountOverflow)?;
    Toad::exact(toad, witness_count).map_err(|_err| {
        if toad == 0 && witness_count != 0 {
            Rejection::WitnessThresholdZeroWithWitnesses {
                count: witness_count,
            }
        } else {
            Rejection::WitnessThresholdExceeded {
                toad,
                count: witness_count,
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::KeyStateSnapshot;

    /// The snapshot satisfies the owned-aggregate-state shape an event-sourced
    /// host requires (spec §5 constraint 1). Fails to compile if a borrowed
    /// field sneaks in.
    #[test]
    fn snapshot_is_send_sync_static() {
        fn probe<T: Send + Sync + core::fmt::Debug + Clone + 'static>() {}
        probe::<KeyStateSnapshot>();
    }
}
