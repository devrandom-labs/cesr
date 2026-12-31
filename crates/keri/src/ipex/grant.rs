//! IPEX pathed-proof, V1 graduated-disclosure reveal, and grant-embed
//! verification (V1 TEL and ACDC v2 blindable registries).

use cesr::Pather;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::NoncerCode;
use keri_codec::{
    Deserialize, ExnMessage, IpexGrant, JsonLimits, JsonObjectView, PathedAttachment,
    SchemaDisclosure, Serialize,
};
use keri_events::acdc::{Acdc, AcdcAttributes, AcdcField, AcdcFields, SadBlock};
use keri_events::{BlindableTelEvent, Identifier, KeriEvent, Said, Seal, TelEvent};

use super::{BlindableGrantEvidence, IpexDecisionError, IpexEvidence, IpexLimits};
use crate::authority::Authority;
use crate::blindable_registry::BlindableRegistryState;
use crate::credential::{CredentialError, CredentialVerifier};
use crate::credential_wire::{
    CredentialEvidence, CredentialProfile, CredentialVerificationError, IssueePresence,
};
use crate::registry::CredentialState;
use crate::state::KeyState;

pub(super) enum PriorOffer<'a> {
    DirectGrant,
    Negotiated(Option<&'a Acdc<'static>>),
}

pub(super) struct GrantVerificationContext<'a, 'k> {
    pub(super) msg: &'a ExnMessage<'a>,
    pub(super) grant: &'a IpexGrant<'a>,
    pub(super) expected_issuer: &'a Identifier<'a>,
    pub(super) expected_recipient: &'a Identifier<'a>,
    pub(super) expected_schema: Option<&'a Said<'static>>,
    pub(super) prior_offer: PriorOffer<'a>,
    pub(super) evidence: &'a IpexEvidence<'a, 'k>,
    pub(super) recipient_state: Option<&'a KeyState<'k>>,
    pub(super) blindable: Option<BlindableGrantEvidence<'a>>,
    pub(super) profile: &'a CredentialProfile<'a>,
    pub(super) limits: IpexLimits,
}

impl GrantVerificationContext<'_, '_> {
    pub(super) fn verify(&self) -> Result<Acdc<'static>, IpexDecisionError> {
        if self.grant.recipient() != self.expected_recipient {
            return Err(IpexDecisionError::WrongRecipient);
        }
        if self
            .grant
            .acdc()
            .nonce()
            .is_some_and(|n| *n.code() == NoncerCode::Empty)
        {
            return Err(IpexDecisionError::WrongCredential);
        }
        let raw = self
            .msg
            .exn()
            .embed("acdc")
            .ok_or(IpexDecisionError::MalformedRoute)?
            .payload();
        if let PriorOffer::Negotiated(expected_offered) = self.prior_offer {
            let Some(offered) = expected_offered else {
                return Err(IpexDecisionError::WrongCredential);
            };
            if self.grant.acdc().said() != offered.said()
                && self.profile.schema_disclosure() != SchemaDisclosure::Graduated
            {
                return Err(IpexDecisionError::WrongCredential);
            }
        }
        verify_pathed_grant(
            self.msg,
            raw.as_bytes(),
            self.evidence.issuer_state,
            self.expected_issuer,
        )?;
        let base_evidence = CredentialEvidence::from_host_accepted(
            raw.as_bytes(),
            self.evidence.schema,
            self.evidence.registry,
            self.evidence.credential_state,
            self.evidence.issuer_state,
        );
        let with_recipient = self.recipient_state.map_or(base_evidence, |state| {
            base_evidence.with_issuee_key_state(state)
        });
        let credential_evidence = self.blindable.map_or(with_recipient, |blindable_ev| {
            with_recipient
                .with_blindable_registry(blindable_ev.registry, blindable_ev.revealed_block)
        });
        let credential = CredentialVerifier::verify_with_profile(
            &credential_evidence,
            self.evidence.chain,
            self.profile,
            self.limits.credential,
        )?;
        if credential.issuer() != self.expected_issuer
            || credential.said() != self.grant.acdc().said()
        {
            return Err(IpexDecisionError::WrongCredential);
        }
        if let Some(expected_schema) = self.expected_schema
            && !matches!(credential.schema(), AcdcField::Said(s) if s == expected_schema)
        {
            return Err(IpexDecisionError::WrongSchema);
        }
        self.bind_prior_offer(&credential)?;
        self.check_grant_embeds(&credential)?;
        Ok(credential)
    }

    fn bind_prior_offer(&self, credential: &Acdc<'static>) -> Result<(), IpexDecisionError> {
        match self.prior_offer {
            PriorOffer::DirectGrant => check_grant_issuee(credential, self.expected_recipient),
            PriorOffer::Negotiated(None) => Err(IpexDecisionError::WrongCredential),
            PriorOffer::Negotiated(Some(offered)) => {
                if credential.said() == offered.said() {
                    if credential != offered {
                        return Err(IpexDecisionError::WrongCredential);
                    }
                    check_grant_issuee(credential, self.expected_recipient)
                } else {
                    verify_graduated_reveal(
                        offered,
                        credential,
                        self.expected_recipient,
                        self.profile.schema_disclosure(),
                        self.limits.json,
                    )
                }
            }
        }
    }

    fn check_grant_embeds(&self, credential: &Acdc<'_>) -> Result<(), IpexDecisionError> {
        if credential.registry().is_none() {
            if self.grant.iss().is_some()
                || self.grant.blindable_iss().is_some()
                || self.grant.anc().is_some()
            {
                return Err(IpexDecisionError::IssuanceMismatch);
            }
            return Ok(());
        }
        if let Some(blindable_ev) = self.blindable {
            return bind_blindable_grant_anchor(
                self.grant,
                credential,
                blindable_ev.registry,
                self.evidence.anchor_state,
                self.limits.json,
            );
        }
        bind_grant_anchor(
            self.grant,
            credential,
            self.evidence.credential_state,
            self.evidence.anchor_state,
            self.limits.json,
        )
    }

    pub(super) fn verify_pathed_offer(
        msg: &ExnMessage<'_>,
        acdc_raw: &[u8],
        issuer_state: Option<&KeyState<'_>>,
        expected_issuer: &Identifier<'_>,
    ) -> Result<(), IpexDecisionError> {
        let state = issuer_state.ok_or(IpexDecisionError::MissingProofIssuer)?;
        if state.prefix() != expected_issuer {
            return Err(IpexDecisionError::InvalidPathedProof);
        }
        let acdc_path = Pather::from_parts(&["e", "acdc"])
            .map_err(|_err| IpexDecisionError::InvalidPathedProof)?
            .to_qb64();
        let [attachment] = msg.pathed() else {
            return if msg.pathed().is_empty() {
                Err(IpexDecisionError::MissingPathedProof)
            } else {
                Err(IpexDecisionError::InvalidPathedProof)
            };
        };
        if attachment.path_qb64() != acdc_path {
            return Err(IpexDecisionError::InvalidPathedProof);
        }
        verify_pathed_signature(attachment, acdc_raw, state)
    }
}

enum SectionReveal<'a> {
    Unchanged,
    NewlyRevealed(&'a SadBlock<'static>),
}

struct ReconciledSection<'a> {
    compacted: Option<AcdcField<'static, SadBlock<'static>>>,
    reveal: SectionReveal<'a>,
}

fn verify_graduated_reveal(
    offered: &Acdc<'static>,
    granted: &Acdc<'static>,
    expected_recipient: &Identifier<'_>,
    disclosure: SchemaDisclosure,
    limits: JsonLimits,
) -> Result<(), IpexDecisionError> {
    if disclosure != SchemaDisclosure::Graduated {
        return Err(IpexDecisionError::WrongCredential);
    }
    let Some(offered_nonce) = offered.nonce() else {
        return Err(IpexDecisionError::WrongCredential);
    };
    if *offered_nonce.code() == NoncerCode::Empty {
        return Err(IpexDecisionError::WrongCredential);
    }
    let nonce_matches = granted.nonce() == offered.nonce();
    let issuer_matches = granted.issuer() == offered.issuer();
    let registry_matches = granted.registry() == offered.registry();
    let schema_matches = granted.schema() == offered.schema();
    let no_aggregate =
        offered.aggregate_attributes().is_none() && granted.aggregate_attributes().is_none();
    if !(nonce_matches && issuer_matches && registry_matches && schema_matches && no_aggregate) {
        return Err(IpexDecisionError::WrongCredential);
    }

    let attributes = reconcile_section(offered.attributes(), granted.attributes(), limits)?;
    let edges = reconcile_section(offered.edges(), granted.edges(), limits)?;
    let rules = reconcile_section(offered.rules(), granted.rules(), limits)?;

    match attributes.reveal {
        SectionReveal::NewlyRevealed(attr_block) => {
            verify_revealed_attributes(attr_block, granted, expected_recipient, limits)?;
        }
        SectionReveal::Unchanged => {
            check_grant_issuee(granted, expected_recipient)?;
        }
    }

    let reconstructed = Acdc::new(AcdcFields {
        said: offered.said().clone(),
        nonce: granted.nonce().cloned(),
        issuer: granted.issuer().clone(),
        registry: granted.registry().cloned(),
        schema: granted.schema().clone(),
        attributes: attributes.compacted.map(AcdcAttributes::Section),
        edges: edges.compacted,
        rules: rules.compacted,
    });
    let reserialized = reconstructed
        .serialize()
        .map_err(|_err| IpexDecisionError::WrongCredential)?;
    let offered_serialized = offered
        .serialize()
        .map_err(|_err| IpexDecisionError::WrongCredential)?;
    if reserialized.said() != offered.said()
        || reserialized.as_bytes() != offered_serialized.as_bytes()
    {
        return Err(IpexDecisionError::WrongCredential);
    }
    Ok(())
}

fn reconcile_section<'a>(
    offered: Option<&AcdcField<'static, SadBlock<'static>>>,
    granted: Option<&'a AcdcField<'static, SadBlock<'static>>>,
    limits: JsonLimits,
) -> Result<ReconciledSection<'a>, IpexDecisionError> {
    match (offered, granted) {
        (None, None) => Ok(ReconciledSection {
            compacted: None,
            reveal: SectionReveal::Unchanged,
        }),
        (Some(AcdcField::Block(off_b)), Some(AcdcField::Block(gr_b)))
            if off_b.payload() == gr_b.payload() =>
        {
            Ok(ReconciledSection {
                compacted: Some(AcdcField::Block(off_b.clone())),
                reveal: SectionReveal::Unchanged,
            })
        }
        (Some(AcdcField::Said(off_s)), Some(AcdcField::Said(gr_s))) if off_s == gr_s => {
            Ok(ReconciledSection {
                compacted: Some(AcdcField::Said(off_s.clone())),
                reveal: SectionReveal::Unchanged,
            })
        }
        (Some(AcdcField::Said(off_s)), Some(AcdcField::Block(gr_b))) => {
            let view = JsonObjectView::parse(gr_b.payload().as_bytes(), limits)
                .map_err(|_err| IpexDecisionError::WrongCredential)?;
            let block_d = view
                .get_str("d")
                .ok_or(IpexDecisionError::WrongCredential)?;
            if block_d != off_s.to_qb64() {
                return Err(IpexDecisionError::WrongCredential);
            }
            Ok(ReconciledSection {
                compacted: Some(AcdcField::Said(off_s.clone())),
                reveal: SectionReveal::NewlyRevealed(gr_b),
            })
        }
        _ => Err(IpexDecisionError::WrongCredential),
    }
}

fn verify_revealed_attributes(
    attr_block: &SadBlock<'_>,
    granted: &Acdc<'static>,
    expected_recipient: &Identifier<'_>,
    limits: JsonLimits,
) -> Result<(), IpexDecisionError> {
    let view = JsonObjectView::parse(attr_block.payload().as_bytes(), limits)
        .map_err(|_err| IpexDecisionError::WrongCredential)?;
    let u_str = view
        .get_str("u")
        .ok_or(IpexDecisionError::WrongCredential)?;
    let matter = MatterBuilder::new()
        .from_qualified_base64(u_str.as_bytes())
        .map_err(|_err| IpexDecisionError::WrongCredential)?;
    if matter.to_qb64().len() != u_str.len() {
        return Err(IpexDecisionError::WrongCredential);
    }
    let sub_blinder = matter
        .narrow::<NoncerCode>()
        .map_err(|_err| IpexDecisionError::WrongCredential)?;
    if *sub_blinder.code() == NoncerCode::Empty {
        return Err(IpexDecisionError::WrongCredential);
    }
    match IssueePresence::extract(granted).map_err(|_err| IpexDecisionError::WrongCredential)? {
        IssueePresence::Targeted(issuee) if &issuee == expected_recipient => Ok(()),
        _ => Err(IpexDecisionError::WrongCredential),
    }
}

fn check_grant_issuee(
    credential: &Acdc<'_>,
    recipient: &Identifier<'_>,
) -> Result<(), IpexDecisionError> {
    match IssueePresence::extract(credential).map_err(|_err| IpexDecisionError::WrongCredential)? {
        IssueePresence::Targeted(issuee) if &issuee != recipient => {
            Err(IpexDecisionError::WrongCredential)
        }
        IssueePresence::Targeted(_) | IssueePresence::Untargeted | IssueePresence::Undisclosed => {
            Ok(())
        }
    }
}

fn verify_pathed_signature(
    attachment: &PathedAttachment,
    signed_bytes: &[u8],
    state: &KeyState<'_>,
) -> Result<(), IpexDecisionError> {
    let signatures = attachment
        .controller_signatures()
        .map_err(|_err| IpexDecisionError::InvalidPathedProof)?;
    Authority::new(state.keys(), state.threshold())
        .verify(signed_bytes, &signatures)
        .map_err(|_err| IpexDecisionError::InvalidPathedProof)?;
    Ok(())
}

fn verify_pathed_grant(
    msg: &ExnMessage<'_>,
    acdc_raw: &[u8],
    issuer_state: Option<&KeyState<'_>>,
    expected_issuer: &Identifier<'_>,
) -> Result<(), IpexDecisionError> {
    let state = issuer_state.ok_or(IpexDecisionError::MissingProofIssuer)?;
    if state.prefix() != expected_issuer {
        return Err(IpexDecisionError::InvalidPathedProof);
    }
    if msg.pathed().is_empty() {
        return Err(IpexDecisionError::MissingPathedProof);
    }
    let acdc_path = Pather::from_parts(&["e", "acdc"])
        .map_err(|_err| IpexDecisionError::InvalidPathedProof)?
        .to_qb64();
    let iss_path = Pather::from_parts(&["e", "iss"])
        .map_err(|_err| IpexDecisionError::InvalidPathedProof)?
        .to_qb64();

    let mut acdc_attachment: Option<&PathedAttachment> = None;
    let mut iss_attachment: Option<&PathedAttachment> = None;
    for attachment in msg.pathed() {
        if attachment.path_qb64() == acdc_path {
            if acdc_attachment.is_some() {
                return Err(IpexDecisionError::InvalidPathedProof);
            }
            acdc_attachment = Some(attachment);
        } else if attachment.path_qb64() == iss_path {
            if iss_attachment.is_some() || msg.exn().embed("iss").is_none() {
                return Err(IpexDecisionError::InvalidPathedProof);
            }
            iss_attachment = Some(attachment);
        } else {
            return Err(IpexDecisionError::InvalidPathedProof);
        }
    }

    let Some(acdc_proof) = acdc_attachment else {
        return Err(IpexDecisionError::MissingPathedProof);
    };
    verify_pathed_signature(acdc_proof, acdc_raw, state)?;

    if let Some(iss_proof) = iss_attachment {
        let iss_raw = msg
            .exn()
            .embed("iss")
            .ok_or(IpexDecisionError::InvalidPathedProof)?
            .payload()
            .as_bytes();
        verify_pathed_signature(iss_proof, iss_raw, state)?;
    }
    Ok(())
}

fn bind_blindable_grant_anchor(
    grant: &IpexGrant<'_>,
    credential: &Acdc<'_>,
    registry: &BlindableRegistryState,
    accepted_anchor: Option<&KeyState<'_>>,
    limits: JsonLimits,
) -> Result<(), IpexDecisionError> {
    if grant.iss().is_some() {
        return Err(IpexDecisionError::IssuanceMismatch);
    }
    let blindable_iss = grant
        .blindable_iss()
        .ok_or(IpexDecisionError::IncompleteGrant)?;
    let anchor_raw = grant.anc().ok_or(IpexDecisionError::IncompleteGrant)?;
    let is_inception = matches!(blindable_iss, BlindableTelEvent::Inception(_));
    let registry_matches = blindable_iss.registry() == registry.id();
    let head_matches = blindable_iss.said() == registry.latest();
    let sn_matches = blindable_iss.sn().value() == registry.sn().value();
    if is_inception || !(registry_matches && head_matches && sn_matches) {
        return Err(IpexDecisionError::IssuanceMismatch);
    }
    let anchor = KeriEvent::deserialize(anchor_raw.payload().as_bytes(), limits)
        .map_err(|_err| IpexDecisionError::AnchorMismatch)?;
    let accepted = accepted_anchor.ok_or(IpexDecisionError::MissingAnchorState)?;
    let anchor_is_issuer = anchor.prefix() == credential.issuer();
    let anchor_is_accepted = anchor.prefix() == accepted.prefix();
    let coordinate_matches = anchor.sn().value() == accepted.sn().value();
    let digest_matches = anchor.said() == accepted.latest_said();
    if !(anchor_is_issuer && anchor_is_accepted && coordinate_matches && digest_matches) {
        return Err(IpexDecisionError::AnchorMismatch);
    }
    let sealed = anchor.anchors().iter().any(|seal| {
        matches!(
            seal,
            Seal::Event {
                i: Identifier::SelfAddressing(i),
                s,
                d,
            } if i == registry.id()
                && s.value() == blindable_iss.sn().value()
                && d == blindable_iss.said()
        )
    });
    if !sealed {
        return Err(IpexDecisionError::AnchorMismatch);
    }
    Ok(())
}

fn bind_grant_anchor(
    grant: &IpexGrant<'_>,
    credential: &Acdc<'_>,
    accepted_tel: Option<&CredentialState>,
    accepted_anchor: Option<&KeyState<'_>>,
    limits: JsonLimits,
) -> Result<(), IpexDecisionError> {
    if grant.blindable_iss().is_some() {
        return Err(IpexDecisionError::IssuanceMismatch);
    }
    let issue = grant.iss().ok_or(IpexDecisionError::IncompleteGrant)?;
    let Some(AcdcField::Said(registry)) = credential.registry() else {
        return Err(IpexDecisionError::IssuanceMismatch);
    };
    let (issued, governed) = match issue {
        TelEvent::Issue(event) => (event.credential_said(), event.registry_said()),
        TelEvent::BackedIssue(event) => (event.credential_said(), event.registry_said()),
        _ => return Err(IpexDecisionError::IssuanceMismatch),
    };
    if issued != credential.said() || governed != registry {
        return Err(IpexDecisionError::IssuanceMismatch);
    }
    let tel_state = accepted_tel.ok_or(IpexDecisionError::Credential(
        CredentialVerificationError::Status(CredentialError::MissingCredentialState),
    ))?;
    let tel_head_matches = issue.said() == tel_state.head();
    let tel_sn_matches = issue.sn() == tel_state.sn();
    if !(tel_head_matches && tel_sn_matches) {
        return Err(IpexDecisionError::IssuanceMismatch);
    }
    let anchor_raw = grant.anc().ok_or(IpexDecisionError::IncompleteGrant)?;
    let anchor = KeriEvent::deserialize(anchor_raw.payload().as_bytes(), limits)
        .map_err(|_err| IpexDecisionError::AnchorMismatch)?;
    let accepted = accepted_anchor.ok_or(IpexDecisionError::MissingAnchorState)?;
    let anchor_is_issuer = anchor.prefix() == credential.issuer();
    let anchor_is_accepted = anchor.prefix() == accepted.prefix();
    let coordinate_matches = anchor.sn() == accepted.sn();
    let digest_matches = anchor.said() == accepted.latest_said();
    if !(anchor_is_issuer && anchor_is_accepted && coordinate_matches && digest_matches) {
        return Err(IpexDecisionError::AnchorMismatch);
    }
    let [Seal::Event { i, s, d }] = anchor.anchors() else {
        return Err(IpexDecisionError::AnchorMismatch);
    };
    if i != &Identifier::SelfAddressing(credential.said().clone())
        || *s != issue.sn()
        || d != issue.said()
    {
        return Err(IpexDecisionError::AnchorMismatch);
    }
    Ok(())
}
