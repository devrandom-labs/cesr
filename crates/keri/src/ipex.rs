//! Pure `#![no_std]` + `alloc` IPEX conversation and grant judgment.
//!
//! Covers KERI 1.0 and KERI 2.00 routes, direct `/ipex/offer` and `/ipex/grant`
//! openers, V1 graduated-disclosure reveals, blindable-registry grants, and
//! multi-pathed proof binding. Accepted KEL/TEL/schema states and the prior
//! conversation head are supplied by the host.

use alloc::vec::Vec;

use keri_codec::{
    CredentialSchema, Exn, ExnMessage, IpexMessage, IpexOffer, IpexRoute, JsonLimits,
    SchemaDisclosure,
};
use keri_events::acdc::{Acdc, AcdcField};
use keri_events::{BlidAttributeBlock, Identifier, Said};

use crate::blindable_registry::BlindableRegistryState;
use crate::credential_wire::{
    ChainCredential, CredentialProfile, CredentialVerificationError, CredentialVerificationLimits,
    Di2iSupport, EdgePolicy, IssueePolicy, IssueePresence, RegistryRequirement, RulePolicy,
};
use crate::delegation::VerifiedDelegation;
use crate::error::{Disposition, EvidenceKind, ExchangeError};
use crate::registry::{CredentialState, RegistryState};
use crate::state::KeyState;

mod grant;
use grant::{GrantVerificationContext, PriorOffer};

/// Caller-selected JSON and credential-chain work limits.
#[derive(Debug, Clone, Copy)]
pub struct IpexLimits {
    /// EXN and embedded KEL/TEL JSON parser work budget.
    pub json: JsonLimits,
    /// Credential and chain work budget for a grant.
    pub credential: CredentialVerificationLimits,
}

/// Host-accepted facts used for one IPEX message. The exact EXN and embedded
/// ACDC bytes always come from [`ExnMessage`], never a separate host buffer.
pub struct IpexEvidence<'a, 'k> {
    /// Accepted historical KEL state whose keys signed the outer EXN.
    pub sender_state: Option<&'a KeyState<'k>>,
    /// SAID-verified or SAID-pinned schema for the offered or granted credential.
    pub schema: Option<&'a dyn CredentialSchema>,
    /// Accepted registry management state for a grant.
    pub registry: Option<&'a RegistryState>,
    /// Accepted per-credential TEL head for a grant.
    pub credential_state: Option<&'a CredentialState>,
    /// Accepted historical issuer KEL state for the pathed ACDC signature
    /// and the credential status decision.
    pub issuer_state: Option<&'a KeyState<'k>>,
    /// Accepted KEL state at the embedded grant anchor's coordinate.
    pub anchor_state: Option<&'a KeyState<'k>>,
    /// Host-resolved credential chain nodes.
    pub chain: &'a [ChainCredential<'a, 'k>],
}

impl<'a, 'k> IpexEvidence<'a, 'k> {
    /// Supply only the accepted historical EXN signer state for a response
    /// that carries no credential evidence (agree, admit or spurn).
    #[must_use]
    pub const fn sender(state: &'a KeyState<'k>) -> Self {
        Self {
            sender_state: Some(state),
            schema: None,
            registry: None,
            credential_state: None,
            issuer_state: None,
            anchor_state: None,
            chain: &[],
        }
    }

    /// Pair this evidence with the accepted KEL state of the intended recipient
    /// (`a.i`) for issuer-opened direct offers or grants.
    #[must_use]
    pub const fn with_recipient_state(
        self,
        recipient_state: &'a KeyState<'k>,
    ) -> IpexRecipientEvidence<'a, 'k> {
        IpexRecipientEvidence {
            evidence: self,
            recipient_state: Some(recipient_state),
        }
    }
}

/// [`IpexEvidence`] augmented with optional accepted recipient [`KeyState`] for
/// issuer-initiated direct `/ipex/offer` and `/ipex/grant` verification.
pub struct IpexRecipientEvidence<'a, 'k> {
    /// Base IPEX message, schema, status, and chain evidence.
    pub evidence: IpexEvidence<'a, 'k>,
    /// Accepted KEL state of the intended holder / issuee, if available.
    pub recipient_state: Option<&'a KeyState<'k>>,
}

impl<'a, 'k> IpexRecipientEvidence<'a, 'k> {
    /// Accepted KEL state of the intended holder / issuee, if supplied.
    #[must_use]
    pub const fn recipient_state(&self) -> Option<&'a KeyState<'k>> {
        self.recipient_state
    }
}

/// Accepted ACDC v2 blindable-registry state and optional BLID opening for an
/// IPEX `/ipex/grant` governed by a blindable registry.
#[derive(Clone, Copy)]
pub struct BlindableGrantEvidence<'a> {
    /// Accepted blindable registry head state.
    pub registry: &'a BlindableRegistryState,
    /// Optional blinded attribute block opening when the registry head is a
    /// blinded `bup` update.
    pub revealed_block: Option<&'a BlidAttributeBlock<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpexRevisionPolicy {
    V1Only,
    AnyRevision,
}

impl IpexRevisionPolicy {
    fn parse<'a>(
        self,
        exn: &'a Exn<'a>,
        limits: JsonLimits,
    ) -> Result<IpexMessage<'a>, IpexDecisionError> {
        match self {
            Self::V1Only => IpexMessage::parse(exn, limits),
            Self::AnyRevision => IpexMessage::parse_any_revision(exn, limits),
        }
        .map_err(|_err| IpexDecisionError::MalformedRoute)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredDi2i {
    Unsupported,
    Verified {
        delegations: Vec<VerifiedDelegation>,
        max_delegation_depth: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredProfile {
    schema_disclosure: SchemaDisclosure,
    registry_requirement: RegistryRequirement,
    di2i: StoredDi2i,
    edge_policy: EdgePolicy,
    rule_policy: RulePolicy,
    max_edges_per_credential: usize,
    issuee_policy: IssueePolicy,
}

impl StoredProfile {
    fn from_profile(profile: &CredentialProfile<'_>) -> Self {
        let di2i = match profile.di2i() {
            Di2iSupport::Unsupported => StoredDi2i::Unsupported,
            Di2iSupport::Verified {
                delegations,
                max_delegation_depth,
            } => StoredDi2i::Verified {
                delegations: delegations.to_vec(),
                max_delegation_depth,
            },
        };
        Self {
            schema_disclosure: profile.schema_disclosure(),
            registry_requirement: profile.registry_requirement(),
            di2i,
            edge_policy: profile.edge_policy(),
            rule_policy: profile.rule_policy(),
            max_edges_per_credential: profile.max_edges_per_credential(),
            issuee_policy: profile.issuee_policy(),
        }
    }

    fn as_profile(&self) -> CredentialProfile<'_> {
        let di2i = match &self.di2i {
            StoredDi2i::Unsupported => Di2iSupport::Unsupported,
            StoredDi2i::Verified {
                delegations,
                max_delegation_depth,
            } => Di2iSupport::Verified {
                delegations,
                max_delegation_depth: *max_delegation_depth,
            },
        };
        CredentialProfile::strict_v1()
            .with_schema_disclosure(self.schema_disclosure)
            .with_registry_requirement(self.registry_requirement)
            .with_di2i(di2i)
            .with_edge_policy(self.edge_policy)
            .with_rule_policy(self.rule_policy)
            .with_max_edges_per_credential(self.max_edges_per_credential)
            .with_issuee_policy(self.issuee_policy)
    }
}

/// An authenticated, accepted linear IPEX conversation head. The host keys
/// it by `root` and commits it atomically with the message's replay marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpexConversation {
    root: Said<'static>,
    latest: Said<'static>,
    route: IpexRoute,
    applicant: Identifier<'static>,
    issuer: Identifier<'static>,
    schema: Said<'static>,
    offered_credential: Option<Said<'static>>,
    offered_body: Option<Acdc<'static>>,
    last_sender: Identifier<'static>,
    revision_policy: IpexRevisionPolicy,
    profile: StoredProfile,
}

impl IpexConversation {
    /// The opening EXN SAID, used as the host's durable conversation key.
    #[must_use]
    pub const fn root(&self) -> &Said<'static> {
        &self.root
    }

    /// Last accepted EXN SAID, required as the next message's `p`.
    #[must_use]
    pub const fn latest(&self) -> &Said<'static> {
        &self.latest
    }

    /// Last accepted route.
    #[must_use]
    pub const fn route(&self) -> IpexRoute {
        self.route
    }

    /// Applicant / intended holder identifier.
    #[must_use]
    pub const fn applicant(&self) -> &Identifier<'static> {
        &self.applicant
    }

    /// Credential issuer identifier.
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'static> {
        &self.issuer
    }

    /// Governing credential schema SAID.
    #[must_use]
    pub const fn schema(&self) -> &Said<'static> {
        &self.schema
    }

    /// Offered credential SAID (from `/ipex/offer`, or the granted credential
    /// SAID when opened directly via `/ipex/grant`).
    #[must_use]
    pub const fn offered_credential(&self) -> Option<&Said<'static>> {
        self.offered_credential.as_ref()
    }

    /// Sender of the most recently accepted IPEX message.
    #[must_use]
    pub const fn last_sender(&self) -> &Identifier<'static> {
        &self.last_sender
    }

    /// Whether no further response can be accepted.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self.route, IpexRoute::Admit | IpexRoute::Spurn)
    }

    /// Start a KERI 1.0 two-party route with an authenticated `/ipex/apply`
    /// under [`CredentialProfile::strict_v1`].
    ///
    /// # Errors
    ///
    /// Missing signer state awaits KEL evidence. Wrong signatures, sender,
    /// route, prior or recipient are terminal.
    pub fn begin(
        msg: &ExnMessage<'_>,
        sender_state: Option<&KeyState<'_>>,
        limits: JsonLimits,
    ) -> Result<Self, IpexDecisionError> {
        Self::begin_apply(
            msg,
            sender_state,
            &CredentialProfile::strict_v1(),
            limits,
            IpexRevisionPolicy::V1Only,
        )
    }

    /// Start a KERI 1.0 or KERI 2.00 two-party route with an authenticated
    /// `/ipex/apply` governed by `profile`.
    ///
    /// # Errors
    ///
    /// Missing signer state awaits KEL evidence. Wrong signatures, sender,
    /// route, prior or recipient are terminal.
    pub fn begin_with_profile(
        msg: &ExnMessage<'_>,
        sender_state: Option<&KeyState<'_>>,
        profile: &CredentialProfile<'_>,
        limits: JsonLimits,
    ) -> Result<Self, IpexDecisionError> {
        Self::begin_apply(
            msg,
            sender_state,
            profile,
            limits,
            IpexRevisionPolicy::AnyRevision,
        )
    }

    fn begin_apply(
        msg: &ExnMessage<'_>,
        sender_state: Option<&KeyState<'_>>,
        profile: &CredentialProfile<'_>,
        limits: JsonLimits,
        revision_policy: IpexRevisionPolicy,
    ) -> Result<Self, IpexDecisionError> {
        let typed = revision_policy.parse(msg.exn(), limits)?;
        let IpexMessage::Apply(apply) = typed else {
            return if msg.exn().prior().is_some() {
                Err(IpexDecisionError::MissingConversation)
            } else {
                Err(IpexDecisionError::UnsupportedStart)
            };
        };
        if msg.exn().prior().is_some() {
            return Err(IpexDecisionError::WrongPrior);
        }
        if !msg.pathed().is_empty() {
            return Err(IpexDecisionError::InvalidPathedProof);
        }
        authenticate(msg, sender_state)?;
        if profile.issuee_policy() == IssueePolicy::TransferableOnly
            && sender_state.is_some_and(|state| !state.is_transferable())
        {
            return Err(CredentialVerificationError::NonTransferableIssuee.into());
        }
        if msg.exn().issuer() == apply.recipient() {
            return Err(IpexDecisionError::WrongRecipient);
        }
        let said = msg.exn().said().ok_or(IpexDecisionError::MalformedRoute)?;
        Ok(Self {
            root: said.clone().into_static(),
            latest: said.clone().into_static(),
            route: IpexRoute::Apply,
            applicant: msg.exn().issuer().clone().into_static(),
            issuer: apply.recipient().clone().into_static(),
            schema: apply.schema().clone().into_static(),
            offered_credential: None,
            offered_body: None,
            last_sender: msg.exn().issuer().clone().into_static(),
            revision_policy,
            profile: StoredProfile::from_profile(profile),
        })
    }

    /// Start a two-party IPEX conversation directly from an issuer-initiated
    /// `/ipex/offer` or `/ipex/grant` (`prior == None`) bound to
    /// `intended_holder` under `profile`.
    ///
    /// # Errors
    ///
    /// Rejects non-opener routes, non-empty `prior`, self-addressed exchanges,
    /// sender/proof signature failures, recipient mismatches, missing issuance
    /// embeds on registry-governed grants, or credential verification failures.
    pub fn begin_direct(
        msg: &ExnMessage<'_>,
        intended_holder: &Identifier<'_>,
        evidence: &IpexEvidence<'_, '_>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexDecisionError> {
        Self::begin_direct_with_blindable(msg, intended_holder, evidence, None, profile, limits)
    }

    /// Start a two-party IPEX conversation directly from an issuer-initiated
    /// `/ipex/offer` or `/ipex/grant` (`prior == None`) bound to
    /// `intended_holder` under `profile`, optionally supplying ACDC v2
    /// [`BlindableGrantEvidence`] for a blindable-registry grant.
    ///
    /// # Errors
    ///
    /// Rejects non-opener routes, non-empty `prior`, self-addressed exchanges,
    /// sender/proof signature failures, recipient mismatches, missing issuance
    /// embeds on registry-governed grants, or credential verification failures.
    #[allow(
        clippy::too_many_arguments,
        reason = "public direct-opener contract takes message, intended holder, V1 evidence, optional blindable evidence, profile, and limits"
    )]
    pub fn begin_direct_with_blindable(
        msg: &ExnMessage<'_>,
        intended_holder: &Identifier<'_>,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexDecisionError> {
        Self::begin_direct_inner(
            msg,
            intended_holder,
            evidence,
            None,
            blindable,
            profile,
            limits,
        )
    }

    /// Start a two-party IPEX conversation directly from an issuer-initiated
    /// `/ipex/offer` or `/ipex/grant` (`prior == None`) bound to
    /// `intended_holder` under `profile`, validating optional recipient KEL
    /// state from [`IpexRecipientEvidence`].
    ///
    /// # Errors
    ///
    /// Rejects non-opener routes, non-empty `prior`, self-addressed exchanges,
    /// mismatched or non-transferable recipient KEL state under
    /// [`IssueePolicy::TransferableOnly`], or credential verification failures.
    #[allow(
        clippy::too_many_arguments,
        reason = "public direct-opener contract takes message, intended holder, recipient-augmented evidence, optional blindable evidence, profile, and limits"
    )]
    pub fn begin_direct_to_recipient(
        msg: &ExnMessage<'_>,
        intended_holder: &Identifier<'_>,
        evidence: &IpexRecipientEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexDecisionError> {
        Self::begin_direct_inner(
            msg,
            intended_holder,
            &evidence.evidence,
            evidence.recipient_state,
            blindable,
            profile,
            limits,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal direct-opener entry threads optional recipient KEL state and blindable registry evidence"
    )]
    fn begin_direct_inner<'k>(
        msg: &ExnMessage<'_>,
        intended_holder: &Identifier<'_>,
        evidence: &IpexEvidence<'_, 'k>,
        recipient_state: Option<&KeyState<'k>>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexDecisionError> {
        let typed = IpexRevisionPolicy::AnyRevision.parse(msg.exn(), limits.json)?;
        if msg.exn().prior().is_some() {
            return Err(IpexDecisionError::WrongPrior);
        }
        authenticate(msg, evidence.sender_state)?;
        let issuer = msg.exn().issuer();
        if issuer == intended_holder {
            return Err(IpexDecisionError::WrongRecipient);
        }
        if let Some(holder_state) = recipient_state {
            if holder_state.prefix() != intended_holder {
                return Err(CredentialVerificationError::IssueeStateMismatch.into());
            }
            if profile.issuee_policy() == IssueePolicy::TransferableOnly
                && !holder_state.is_transferable()
            {
                return Err(CredentialVerificationError::NonTransferableIssuee.into());
            }
        }
        let said = msg.exn().said().ok_or(IpexDecisionError::MalformedRoute)?;

        match typed {
            IpexMessage::Offer(offer) => Self::open_direct_offer(
                msg,
                &offer,
                said,
                intended_holder,
                evidence,
                profile,
                limits,
            ),
            IpexMessage::Grant(grant) => {
                let credential = GrantVerificationContext {
                    msg,
                    grant: &grant,
                    expected_issuer: issuer,
                    expected_recipient: intended_holder,
                    expected_schema: None,
                    prior_offer: PriorOffer::DirectGrant,
                    evidence,
                    recipient_state,
                    blindable,
                    profile,
                    limits,
                }
                .verify()?;
                let AcdcField::Said(schema_said) = credential.schema() else {
                    return Err(IpexDecisionError::WrongSchema);
                };
                let schema_owned = schema_said.clone().into_static();
                let granted_said = credential.said().clone().into_static();
                Ok(Self {
                    root: said.clone().into_static(),
                    latest: said.clone().into_static(),
                    route: IpexRoute::Grant,
                    applicant: intended_holder.clone().into_static(),
                    issuer: issuer.clone().into_static(),
                    schema: schema_owned,
                    offered_credential: Some(granted_said),
                    offered_body: Some(credential),
                    last_sender: issuer.clone().into_static(),
                    revision_policy: IpexRevisionPolicy::AnyRevision,
                    profile: StoredProfile::from_profile(profile),
                })
            }
            IpexMessage::Apply(_)
            | IpexMessage::Agree(_)
            | IpexMessage::Admit(_)
            | IpexMessage::Spurn(_) => Err(IpexDecisionError::UnsupportedStart),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal direct-offer helper threads parsed EXN, SAID, holder, evidence, profile, and limits"
    )]
    fn open_direct_offer(
        msg: &ExnMessage<'_>,
        offer: &IpexOffer<'_>,
        said: &Said<'_>,
        intended_holder: &Identifier<'_>,
        evidence: &IpexEvidence<'_, '_>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexDecisionError> {
        let issuer = msg.exn().issuer();
        let raw = msg
            .exn()
            .embed("acdc")
            .ok_or(IpexDecisionError::MalformedRoute)?
            .payload();
        let schema = evidence.schema.ok_or(IpexDecisionError::MissingSchema)?;
        let credential = schema
            .validate_credential_with_disclosure(
                raw.as_bytes(),
                profile.schema_disclosure(),
                limits.json,
            )
            .map_err(|_err| IpexDecisionError::InvalidCredential)?;
        if credential.said() != offer.acdc().said() || credential.issuer() != issuer {
            return Err(IpexDecisionError::WrongCredential);
        }
        let AcdcField::Said(schema_said) = credential.schema() else {
            return Err(IpexDecisionError::WrongSchema);
        };
        let schema_owned = schema_said.clone().into_static();
        match IssueePresence::extract(&credential)
            .map_err(|_err| IpexDecisionError::WrongCredential)?
        {
            IssueePresence::Targeted(subject_aid) if &subject_aid == intended_holder => {
                if profile.issuee_policy() == IssueePolicy::TransferableOnly
                    && !subject_aid.is_transferable()
                {
                    return Err(CredentialVerificationError::NonTransferableIssuee.into());
                }
            }
            IssueePresence::Undisclosed
                if is_blinded_compact_offer(&credential, profile.schema_disclosure()) => {}
            _ => return Err(IpexDecisionError::WrongRecipient),
        }
        GrantVerificationContext::verify_pathed_offer(
            msg,
            raw.as_bytes(),
            evidence.issuer_state,
            issuer,
        )?;
        let offered_said = credential.said().clone().into_static();
        Ok(Self {
            root: said.clone().into_static(),
            latest: said.clone().into_static(),
            route: IpexRoute::Offer,
            applicant: intended_holder.clone().into_static(),
            issuer: issuer.clone().into_static(),
            schema: schema_owned,
            offered_credential: Some(offered_said),
            offered_body: Some(credential),
            last_sender: issuer.clone().into_static(),
            revision_policy: IpexRevisionPolicy::AnyRevision,
            profile: StoredProfile::from_profile(profile),
        })
    }

    /// Authenticate and accept the next response. Every check completes
    /// before mutation; a rejection leaves this head byte-for-byte intact.
    ///
    /// # Errors
    ///
    /// Missing accepted facts await retry; cross-bound, replayed, revoked,
    /// unsupported or malformed evidence is terminal.
    pub fn ingest_mut(
        &mut self,
        msg: &ExnMessage<'_>,
        evidence: &IpexEvidence<'_, '_>,
        limits: IpexLimits,
    ) -> Result<(), IpexDecisionError> {
        self.ingest_with_blindable_mut(msg, evidence, None, limits)
    }

    /// Authenticate and accept the next response, optionally supplying ACDC v2
    /// [`BlindableGrantEvidence`] when the message is a blindable-registry
    /// `/ipex/grant`. Every check completes before mutation; a rejection
    /// leaves this head byte-for-byte intact.
    ///
    /// # Errors
    ///
    /// Missing accepted facts await retry; cross-bound, replayed, revoked,
    /// unsupported or malformed evidence is terminal.
    pub fn ingest_with_blindable_mut(
        &mut self,
        msg: &ExnMessage<'_>,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        limits: IpexLimits,
    ) -> Result<(), IpexDecisionError> {
        if self.is_terminal() {
            return Err(IpexDecisionError::Closed);
        }
        let said = msg.exn().said().ok_or(IpexDecisionError::MalformedRoute)?;
        if said == &self.latest {
            return Err(IpexDecisionError::Duplicate);
        }
        if msg.exn().prior() != Some(&self.latest) {
            return Err(IpexDecisionError::WrongPrior);
        }
        authenticate(msg, evidence.sender_state)?;
        let expected_sender = if self.last_sender == self.applicant {
            &self.issuer
        } else {
            &self.applicant
        };
        if msg.exn().issuer() != expected_sender {
            return Err(IpexDecisionError::WrongParticipant);
        }
        let typed = self.revision_policy.parse(msg.exn(), limits.json)?;
        let route = typed.route();
        if !allowed_response(self.route, route) {
            return Err(IpexDecisionError::InvalidTransition);
        }
        if matches!(route, IpexRoute::Agree | IpexRoute::Admit)
            && self.profile.issuee_policy == IssueePolicy::TransferableOnly
            && evidence
                .sender_state
                .is_some_and(|state| !state.is_transferable())
        {
            return Err(CredentialVerificationError::NonTransferableIssuee.into());
        }
        let offered = match typed {
            IpexMessage::Offer(offer) => {
                Some(self.verify_offer_response(msg, &offer, evidence, limits.json)?)
            }
            IpexMessage::Grant(grant) => {
                let active_profile = self.profile.as_profile();
                GrantVerificationContext {
                    msg,
                    grant: &grant,
                    expected_issuer: &self.issuer,
                    expected_recipient: &self.applicant,
                    expected_schema: Some(&self.schema),
                    prior_offer: PriorOffer::Negotiated(self.offered_body.as_ref()),
                    evidence,
                    recipient_state: None,
                    blindable,
                    profile: &active_profile,
                    limits,
                }
                .verify()?;
                None
            }
            IpexMessage::Agree(_) | IpexMessage::Admit(_) | IpexMessage::Spurn(_) => {
                if !msg.pathed().is_empty() {
                    return Err(IpexDecisionError::InvalidPathedProof);
                }
                None
            }
            IpexMessage::Apply(_) => return Err(IpexDecisionError::InvalidTransition),
        };
        self.latest = said.clone().into_static();
        self.route = route;
        self.last_sender = msg.exn().issuer().clone().into_static();
        if let Some(credential) = offered {
            self.offered_credential = Some(credential.said().clone().into_static());
            self.offered_body = Some(credential);
        }
        Ok(())
    }

    fn verify_offer_response(
        &self,
        msg: &ExnMessage<'_>,
        offer: &IpexOffer<'_>,
        evidence: &IpexEvidence<'_, '_>,
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, IpexDecisionError> {
        let raw = msg
            .exn()
            .embed("acdc")
            .ok_or(IpexDecisionError::MalformedRoute)?
            .payload();
        let schema = evidence.schema.ok_or(IpexDecisionError::MissingSchema)?;
        let credential = schema
            .validate_credential_with_disclosure(
                raw.as_bytes(),
                self.profile.schema_disclosure,
                limits,
            )
            .map_err(|_err| IpexDecisionError::InvalidCredential)?;
        bind_offer_credential(
            &credential,
            &self.issuer,
            &self.applicant,
            &self.schema,
            &self.profile,
        )?;
        if credential.said() != offer.acdc().said() {
            return Err(IpexDecisionError::WrongCredential);
        }
        GrantVerificationContext::verify_pathed_offer(
            msg,
            raw.as_bytes(),
            evidence.issuer_state,
            &self.issuer,
        )?;
        Ok(credential)
    }
}

/// A missing or contradicted IPEX acceptance fact.
#[derive(Debug, thiserror::Error)]
pub enum IpexDecisionError {
    /// No prior conversation head was supplied for a response.
    #[error("prior IPEX conversation state is missing")]
    MissingConversation,
    /// No accepted KEL state for the outer EXN sender.
    #[error("IPEX sender KEL state is missing")]
    MissingSenderState,
    /// No verified schema for the offered credential.
    #[error("IPEX credential schema is missing")]
    MissingSchema,
    /// No historical issuer KEL state for the pathed ACDC signature.
    #[error("IPEX ACDC proof issuer state is missing")]
    MissingProofIssuer,
    /// A pathed ACDC proof may still arrive with attachments.
    #[error("IPEX pathed ACDC proof is missing")]
    MissingPathedProof,
    /// No accepted KEL state at the grant anchor coordinate.
    #[error("IPEX grant anchor KEL state is missing")]
    MissingAnchorState,
    /// Credential/schema/TEL evidence for a grant failed.
    #[error(transparent)]
    Credential(#[from] CredentialVerificationError),
    /// The signed EXN sender did not authenticate.
    #[error(transparent)]
    Authentication(#[from] ExchangeError),
    /// The route or signed envelope is malformed.
    #[error("malformed IPEX route")]
    MalformedRoute,
    /// Direct offer/grant starts are outside the selected two-party profile.
    #[error("unsupported IPEX conversation start")]
    UnsupportedStart,
    /// Prior link names another accepted EXN.
    #[error("IPEX prior SAID does not match accepted head")]
    WrongPrior,
    /// Wrong sender for the current half of the two-party exchange.
    #[error("IPEX sender is not the expected participant")]
    WrongParticipant,
    /// The signed recipient is not the intended party.
    #[error("IPEX recipient does not match conversation")]
    WrongRecipient,
    /// The offered or granted body names another schema.
    #[error("IPEX credential schema does not match application")]
    WrongSchema,
    /// Credential body, SAID or issuer/issuee differs across messages.
    #[error("IPEX credential differs from conversation or participant")]
    WrongCredential,
    /// Supplied schema rejects the offered credential.
    #[error("offered credential does not fit supplied schema")]
    InvalidCredential,
    /// Pathed proof is malformed, extra, wrong-path or cryptographically invalid.
    #[error("invalid IPEX pathed ACDC proof")]
    InvalidPathedProof,
    /// Grant lacks its issuance and anchor body embeds.
    #[error("grant needs issuance TEL and KEL anchor embeds")]
    IncompleteGrant,
    /// Embedded TEL does not issue the embedded ACDC under its registry.
    #[error("grant issuance TEL does not bind embedded credential")]
    IssuanceMismatch,
    /// Embedded anchor is not the host-accepted issuer KEL anchor for TEL.
    #[error("grant KEL anchor does not bind embedded issuance TEL")]
    AnchorMismatch,
    /// The route cannot follow the accepted route.
    #[error("invalid IPEX route transition")]
    InvalidTransition,
    /// This EXN SAID was already accepted.
    #[error("duplicate IPEX response")]
    Duplicate,
    /// Admit or spurn closed this conversation.
    #[error("IPEX conversation is closed")]
    Closed,
}

impl IpexDecisionError {
    /// Missing host fact versus terminal contradiction.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::MissingConversation => Disposition::Awaiting(EvidenceKind::IpexPrior),
            Self::MissingSenderState => Disposition::Awaiting(EvidenceKind::IpexSenderState),
            Self::MissingSchema => Disposition::Awaiting(EvidenceKind::CredentialSchema),
            Self::MissingProofIssuer => Disposition::Awaiting(EvidenceKind::IssuerState),
            Self::MissingPathedProof => Disposition::Awaiting(EvidenceKind::IpexPathedProof),
            Self::MissingAnchorState => Disposition::Awaiting(EvidenceKind::IpexAnchorState),
            Self::Credential(error) => error.disposition(),
            Self::Authentication(ExchangeError::Signatures(rejection)) => rejection.disposition(),
            Self::Authentication(ExchangeError::SenderMismatch)
            | Self::MalformedRoute
            | Self::UnsupportedStart
            | Self::WrongPrior
            | Self::WrongParticipant
            | Self::WrongRecipient
            | Self::WrongSchema
            | Self::WrongCredential
            | Self::InvalidCredential
            | Self::InvalidPathedProof
            | Self::IncompleteGrant
            | Self::IssuanceMismatch
            | Self::AnchorMismatch
            | Self::InvalidTransition
            | Self::Duplicate
            | Self::Closed => Disposition::Terminal,
        }
    }
}

fn authenticate(
    msg: &ExnMessage<'_>,
    state: Option<&KeyState<'_>>,
) -> Result<(), IpexDecisionError> {
    let accepted = state.ok_or(IpexDecisionError::MissingSenderState)?;
    accepted.verify_exn(msg)?;
    Ok(())
}

const fn allowed_response(prior: IpexRoute, next: IpexRoute) -> bool {
    matches!(
        (prior, next),
        (IpexRoute::Apply, IpexRoute::Offer | IpexRoute::Spurn)
            | (IpexRoute::Offer, IpexRoute::Agree | IpexRoute::Spurn)
            | (IpexRoute::Agree, IpexRoute::Grant | IpexRoute::Spurn)
            | (IpexRoute::Grant, IpexRoute::Admit | IpexRoute::Spurn)
    )
}

fn is_blinded_compact_offer(credential: &Acdc<'_>, disclosure: SchemaDisclosure) -> bool {
    disclosure == SchemaDisclosure::Graduated
        && credential.aggregate_attributes().is_none()
        && matches!(credential.attributes(), Some(AcdcField::Said(_)))
        && credential.nonce().is_some()
}

fn bind_offer_credential(
    credential: &Acdc<'_>,
    issuer: &Identifier<'_>,
    applicant: &Identifier<'_>,
    schema: &Said<'_>,
    profile: &StoredProfile,
) -> Result<(), IpexDecisionError> {
    if credential.issuer() != issuer {
        return Err(IpexDecisionError::WrongCredential);
    }
    if !matches!(credential.schema(), AcdcField::Said(said) if said == schema) {
        return Err(IpexDecisionError::WrongSchema);
    }
    match IssueePresence::extract(credential).map_err(|_err| IpexDecisionError::WrongCredential)? {
        IssueePresence::Targeted(subject_aid) if &subject_aid == applicant => {
            if profile.issuee_policy == IssueePolicy::TransferableOnly
                && !subject_aid.is_transferable()
            {
                return Err(CredentialVerificationError::NonTransferableIssuee.into());
            }
            Ok(())
        }
        IssueePresence::Undisclosed
            if is_blinded_compact_offer(credential, profile.schema_disclosure) =>
        {
            Ok(())
        }
        _ => Err(IpexDecisionError::WrongCredential),
    }
}
