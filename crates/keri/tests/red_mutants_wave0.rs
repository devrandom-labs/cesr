//! Targeted diff-mutant closure suite for `cesr` Wave 0 (`keri-rs 0.4.0`).
//!
//! Covers public accessor invariants, direct `CaveatCore::verify_attenuation`
//! axes, same-party frozen-delegator evidence across all three operator forms,
//! multi-branch `DI2I` delegation depth bounds, `did:webs` metadata
//! `canonicalId` and weighted `keriThreshold` verification, IPEX offer and
//! direct-grant issuee/nonce/proof binding, and KEL `toad` witness-threshold
//! laws on rotation.
#![cfg(feature = "wire")]

use std::borrow::Cow;
use std::error::Error;

use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number, Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair};
use cesr_stream::FrameLimits;
use cesr_stream::group::ControllerIdxSigs;
use keri::{
    AnchoredDelegation, AttenuationViolation, AudienceScope, BlindableRegistryState, CaveatCore,
    CaveatSet, CeilingSet, CeilingSpend, ChainCredential, CredentialEvidence, CredentialProfile,
    CredentialVerificationError, CredentialVerificationLimits, CredentialVerifier,
    DelegationEvidence, Di2iSupport, DidLifecycleStatus, DidWebsError, DidWebsLimits,
    DidWebsProjector, DidWebsResolver, DidWebsUri, IpexConversation, IpexDecisionError,
    IpexEvidence, IpexLimits, IssueePolicy, KeyState, KeyStateSnapshot, NumericCeiling, OpBitmask,
    RegistryRequirement, Rejection, ResourceScope, Signed, StoredBlindableRegistry,
    Transferability, VerifiedDelegation,
};
use keri_codec::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, DelegatedInceptionBuilder,
    Deserialize, EdgeOperator, EdgeRule, Exn, ExnMessage, InceptionBuilder, InteractionBuilder,
    JsonLimits, MessageLimits, RotationBuilder, SaidPinnedSchema, SchemaDisclosure,
    SectionDisclosure, Serialize, SerializedEvent,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BasicPrefix, BlindableTelEvent, Digest, Identifier, InceptionEvent, InceptionFields, KeriEvent,
    Said, Seal, SigningThreshold, ThresholdForm, Toad, VerifyingKey, Weight, WeightedThreshold,
};

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
const DT: &str = "2026-10-01T00:00:00.000000+00:00";

const fn message_limits() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 8192,
            max_attachment_bytes: 8192,
            max_attachment_groups: 16,
            max_group_elements: 16,
            max_signatures: 16,
            max_nested_groups: 16,
            max_nesting_depth: 4,
        },
        JSON,
    )
}

const fn ipex_limits() -> IpexLimits {
    IpexLimits {
        json: JSON,
        credential: CredentialVerificationLimits {
            json: JSON,
            max_document_bytes: 16_384,
            max_nodes: 8,
            max_chain_depth: 4,
        },
    }
}

struct Actor {
    seed: u8,
    next_seed: u8,
    aid: Identifier<'static>,
    head: KeriEvent<'static>,
    snapshot: KeyStateSnapshot,
}

impl Actor {
    fn incept(seed: u8) -> Fallible<Self> {
        let next_seed = seed.wrapping_add(90);
        let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
        let next_pair = KeyPair::<Ed25519>::from_seed_bytes(&[next_seed; 32]);
        let key = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_key =
            VerifyingKey::from_matter(next_pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_digest = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next_key.to_qb64().as_bytes(),
        )?);
        let built = InceptionBuilder::new()
            .keys(vec![key])
            .threshold(SigningThreshold::Simple(1))
            .next_threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next_digest])
            .build()?;
        let (parsed, raw) = parse_event(&built)?;
        let sig = sign_bytes(&pair, &raw, 0)?;
        let signed = Signed::from_host_asserted_parts(&parsed, &raw, vec![sig], vec![]);
        let snapshot = KeyStateSnapshot::from(&KeyState::incept(&signed)?);
        Ok(Self {
            seed,
            next_seed,
            aid: parsed.prefix().clone(),
            head: parsed,
            snapshot,
        })
    }

    fn pair(&self) -> KeyPair<Ed25519> {
        KeyPair::<Ed25519>::from_seed_bytes(&[self.seed; 32])
    }

    fn next_sn(&self) -> Fallible<u128> {
        Ok(self.head.sn().value().checked_add(1).ok_or("sn overflow")?)
    }

    fn anchor(&mut self, seal: Seal<'static>) -> Fallible<KeriEvent<'static>> {
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.said().clone())
            .sn(self.next_sn()?)
            .anchors(vec![seal])
            .build()?;
        let (parsed, raw) = parse_event(&built)?;
        let sig = sign_bytes(&self.pair(), &raw, 0)?;
        let signed = Signed::from_host_asserted_parts(&parsed, &raw, vec![sig], vec![]);
        let mut live = self.snapshot.view();
        live.ingest_mut(&signed)?;
        self.snapshot = KeyStateSnapshot::from(&live);
        self.head = parsed.clone();
        Ok(parsed)
    }

    fn abandon(&mut self) -> Fallible<()> {
        let next_pair = KeyPair::<Ed25519>::from_seed_bytes(&[self.next_seed; 32]);
        let next_key =
            VerifyingKey::from_matter(next_pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let built = RotationBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.said().clone())
            .keys(vec![next_key])
            .prior_witnesses(Vec::new())
            .sn(self.next_sn()?)
            .threshold(SigningThreshold::Simple(1))
            .next_keys(Vec::new())
            .next_threshold(SigningThreshold::Simple(0))
            .build()?;
        let (parsed, raw) = parse_event(&built)?;
        let sig = sign_bytes(&next_pair, &raw, 0)?;
        let signed = Signed::from_host_asserted_parts(&parsed, &raw, vec![sig], vec![]);
        let mut live = self.snapshot.view();
        live.ingest_mut(&signed)?;
        self.snapshot = KeyStateSnapshot::from(&live);
        self.seed = self.next_seed;
        self.head = parsed;
        Ok(())
    }

    fn delegate(&mut self, child_seed: u8) -> Fallible<(Self, VerifiedDelegation)> {
        let child_next_seed = child_seed.wrapping_add(90);
        let child_pair = KeyPair::<Ed25519>::from_seed_bytes(&[child_seed; 32]);
        let child_next = KeyPair::<Ed25519>::from_seed_bytes(&[child_next_seed; 32]);
        let key = VerifyingKey::from_matter(child_pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_key =
            VerifyingKey::from_matter(child_next.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_digest = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next_key.to_qb64().as_bytes(),
        )?);
        let dip_built = DelegatedInceptionBuilder::new(self.aid.clone())
            .keys(vec![key])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let (dip_parsed, dip_raw) = parse_event(&dip_built)?;
        let anchoring = self.anchor(Seal::Event {
            i: dip_parsed.prefix().clone(),
            s: dip_parsed.sn(),
            d: dip_parsed.said().clone(),
        })?;
        let dip_sig = sign_bytes(&child_pair, &dip_raw, 0)?;
        let dip_signed =
            Signed::from_host_asserted_parts(&dip_parsed, &dip_raw, vec![dip_sig], vec![]);
        let (child_snapshot, link) = {
            let delegator_view = self.snapshot.view();
            let anchor = AnchoredDelegation {
                delegator: &delegator_view,
                delegating_event: &anchoring,
            };
            let child_state =
                KeyState::incept_delegated(&dip_signed, &DelegationEvidence::Anchored(anchor))?;
            let verified = VerifiedDelegation::from_anchored(
                &child_state,
                &AnchoredDelegation {
                    delegator: &delegator_view,
                    delegating_event: &anchoring,
                },
            )?;
            (KeyStateSnapshot::from(&child_state), verified)
        };
        let child = Self {
            seed: child_seed,
            next_seed: child_next_seed,
            aid: dip_parsed.prefix().clone(),
            head: dip_parsed,
            snapshot: child_snapshot,
        };
        Ok((child, link))
    }
}

fn parse_event(built: &SerializedEvent) -> Fallible<(KeriEvent<'static>, Vec<u8>)> {
    Ok((
        KeriEvent::deserialize(built.as_bytes(), JSON)?.into_static(),
        built.as_bytes().to_vec(),
    ))
}

fn sign_bytes(pair: &KeyPair<Ed25519>, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
    let sig = pair.sign(bytes)?;
    let indexer = IndexerBuilder::new()
        .with_code(IndexedSigCode::Ed25519)
        .with_index(index)?
        .with_raw(sig.raw().to_vec())?;
    Ok(Siger::new(indexer))
}

fn fixed_said(fill: u8) -> Fallible<Said<'static>> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![fill; 32])?
            .build()?
            .into_static(),
    ))
}

fn salt_nonce(fill: u8) -> Fallible<Noncer<'static>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt_128)
        .with_raw(vec![fill; 16])?
        .build()?
        .into_static())
}

fn frame_exn(exn: &Exn<'_>, signer: &Actor, pathed_acdc: Option<&[u8]>) -> Fallible<Vec<u8>> {
    let body = exn.serialize()?;
    let signer_pair = signer.pair();
    let signatures = ControllerIdxSigs::from_indexed_signatures(&[sign_bytes(
        &signer_pair,
        body.as_bytes(),
        0,
    )?])?;
    let path = Pather::from_parts(&["e", "acdc"])?;
    let proof_material = match pathed_acdc {
        Some(acdc_bytes) => Some(format!(
            "-AAB{}",
            sign_bytes(&signer_pair, acdc_bytes, 0)?.to_qb64()
        )),
        None => None,
    };
    let attachments: Vec<(&Pather, &[u8])> = proof_material
        .iter()
        .map(|material| (&path, material.as_bytes()))
        .collect();
    Ok(body.frame_v1_with_pathed(&signatures, &attachments)?)
}

#[test]
fn caveat_accessors_and_core_attenuation_axes_are_exact() -> TestResult {
    let ops = OpBitmask::new(0b1010);
    assert_eq!(ops.bits(), 0b1010);
    assert_eq!(OpBitmask::none().bits(), 0);
    assert_eq!(OpBitmask::all().bits(), u64::MAX);

    let spend = CeilingSpend::new("usd", 42)?;
    assert_eq!(spend.dimension_name(), Some("usd"));

    assert!(CeilingSet::empty().is_empty());
    let non_empty = CeilingSet::new(vec![NumericCeiling::new("usd", 100)?])?;
    assert!(!non_empty.is_empty());

    let core = CaveatCore {
        allowed_ops: OpBitmask::new(0b0110),
        not_before_unix_s: 150,
        expires_at_unix_s: 450,
        remaining_delegation_depth: 3,
    };
    let set = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::empty(),
        core,
    )?;
    assert_eq!(set.not_before_unix_s(), 150);
    assert_eq!(set.expires_at_unix_s(), 450);
    assert_eq!(set.allowed_ops().bits(), 0b0110);
    let wire = set.encode_json_value()?;
    assert!(!wire.contains("\"ceilings\""));

    let widened_ops = CaveatCore {
        allowed_ops: OpBitmask::new(0b1110),
        remaining_delegation_depth: 2,
        ..core
    };
    assert_eq!(
        core.verify_attenuation(widened_ops),
        Err(AttenuationViolation::AuthorityWidened)
    );

    let widened_not_before = CaveatCore {
        not_before_unix_s: 149,
        remaining_delegation_depth: 2,
        ..core
    };
    assert_eq!(
        core.verify_attenuation(widened_not_before),
        Err(AttenuationViolation::AuthorityWidened)
    );

    let widened_expires = CaveatCore {
        expires_at_unix_s: 451,
        remaining_delegation_depth: 2,
        ..core
    };
    assert_eq!(
        core.verify_attenuation(widened_expires),
        Err(AttenuationViolation::AuthorityWidened)
    );

    let narrowed = CaveatCore {
        allowed_ops: OpBitmask::new(0b0010),
        not_before_unix_s: 160,
        expires_at_unix_s: 440,
        remaining_delegation_depth: 2,
    };
    assert_eq!(core.verify_attenuation(narrowed), Ok(narrowed));
    Ok(())
}

#[test]
fn stored_blindable_as_ref_and_issuee_key_state_getter_preserve_values() -> TestResult {
    let mut issuer = Actor::incept(0x21)?;
    let rip = BlindableRegistryInceptionBuilder::new(issuer.aid.clone(), salt_nonce(0x33)?, DT)
        .build()?;
    let event = BlindableTelEvent::deserialize(rip.as_bytes(), JSON)?.into_static();
    let anchoring = issuer.anchor(Seal::Event {
        i: Identifier::SelfAddressing(event.said().clone()),
        s: event.sn(),
        d: event.said().clone(),
    })?;
    let state = BlindableRegistryState::incept(&event, Some(&anchoring))?;
    let stored: StoredBlindableRegistry = state.to_stored();
    let as_slice: &[u8] = stored.as_ref();
    assert!(!as_slice.is_empty());
    assert_eq!(as_slice, stored.as_bytes());

    let schema = SaidPinnedSchema::from_said(fixed_said(0x41)?);
    let issuer_view = issuer.snapshot.view();
    let raw_ev = CredentialEvidence::from_host_accepted(b"{}", Some(&schema), None, None, None);
    assert!(raw_ev.issuee_key_state().is_none());
    let bound_ev = raw_ev.with_issuee_key_state(&issuer_view);
    assert_eq!(
        bound_ev.issuee_key_state().map(KeyState::prefix),
        Some(&issuer.aid)
    );
    Ok(())
}

fn build_frozen_delegation(middle: &mut Actor, child_seed: u8) -> Fallible<VerifiedDelegation> {
    let child_pair = KeyPair::<Ed25519>::from_seed_bytes(&[child_seed; 32]);
    let child_next = KeyPair::<Ed25519>::from_seed_bytes(&[child_seed.wrapping_add(90); 32]);
    let key = VerifyingKey::from_matter(child_pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_key = VerifyingKey::from_matter(child_next.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        next_key.to_qb64().as_bytes(),
    )?);
    let dip_built = DelegatedInceptionBuilder::new(middle.aid.clone())
        .keys(vec![key])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let (dip_parsed, dip_raw) = parse_event(&dip_built)?;
    let anchoring = middle.anchor(Seal::Event {
        i: dip_parsed.prefix().clone(),
        s: dip_parsed.sn(),
        d: dip_parsed.said().clone(),
    })?;
    let dip_sig = sign_bytes(&child_pair, &dip_raw, 0)?;
    let dip_signed = Signed::from_host_asserted_parts(&dip_parsed, &dip_raw, vec![dip_sig], vec![]);
    let child_snapshot = {
        let mid_view = middle.snapshot.view();
        let child_state = KeyState::incept_delegated(
            &dip_signed,
            &DelegationEvidence::Anchored(AnchoredDelegation {
                delegator: &mid_view,
                delegating_event: &anchoring,
            }),
        )?;
        KeyStateSnapshot::from(&child_state)
    };
    middle.abandon()?;
    let abandoned_view = middle.snapshot.view();
    let child_view = child_snapshot.view();
    Ok(VerifiedDelegation::from_anchored(
        &child_view,
        &AnchoredDelegation {
            delegator: &abandoned_view,
            delegating_event: &anchoring,
        },
    )?)
}

#[test]
fn same_party_delegating_edges_refuse_pre_freeze_state_when_delegation_evidence_is_frozen()
-> TestResult {
    let root_issuer = Actor::incept(0x31)?;
    let mut middle = Actor::incept(0x32)?;
    let leaf_holder = Actor::incept(0x33)?;
    let pre_freeze_middle = middle.snapshot.clone();
    let frozen_link = build_frozen_delegation(&mut middle, 0x34)?;
    assert_eq!(
        frozen_link.delegator_transferability(),
        Transferability::NonTransferable
    );

    let schema_said = fixed_said(0x44)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());
    let parent_acdc = AcdcBuilder::with_schema_said(root_issuer.aid.clone(), schema_said.clone())
        .targeted_attributes(middle.aid.clone(), None)?
        .build()?;

    let links = [frozen_link];
    let profile = CredentialProfile::gleif_vlei()
        .with_registry_requirement(RegistryRequirement::Optional)
        .with_di2i(Di2iSupport::Verified {
            delegations: &links,
            max_delegation_depth: 2,
        });
    let limits = CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 16_384,
        max_nodes: 8,
        max_chain_depth: 4,
    };

    for operator in [None, Some(EdgeOperator::I2I), Some(EdgeOperator::Di2I)] {
        let mut rule = EdgeRule::new("up", parent_acdc.said().clone());
        if let Some(op) = operator {
            rule = rule.with_operator(op);
        }
        let child_acdc = AcdcBuilder::with_schema_said(middle.aid.clone(), schema_said.clone())
            .targeted_attributes(leaf_holder.aid.clone(), None)?
            .edges(None, &[rule])?
            .build()?;
        let root_view = root_issuer.snapshot.view();
        let stale_middle_view = pre_freeze_middle.view();
        let chain = [ChainCredential {
            said: &parent_acdc.said().to_qb64(),
            evidence: CredentialEvidence::from_host_accepted(
                parent_acdc.as_bytes(),
                Some(&schema),
                None,
                None,
                Some(&root_view),
            ),
        }];
        let root_ev = CredentialEvidence::from_host_accepted(
            child_acdc.as_bytes(),
            Some(&schema),
            None,
            None,
            Some(&stale_middle_view),
        );
        let outcome =
            CredentialVerifier::verify_graph_with_profile(&root_ev, &chain, &profile, limits);
        assert!(
            matches!(
                outcome,
                Err(CredentialVerificationError::NonTransferableIssuee)
            ),
            "same-party {operator:?} accepted despite frozen delegation evidence: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn di2i_exact_depth_boundary_with_unrelated_branches_is_enforced() -> TestResult {
    let root_issuer = Actor::incept(0x51)?;
    let mut top = Actor::incept(0x52)?;
    let (mut mid, link_mid_top) = top.delegate(0x53)?;
    let (bottom, link_bot_mid) = mid.delegate(0x54)?;
    let mut side = Actor::incept(0x55)?;
    let (_side_child, link_side) = side.delegate(0x56)?;
    let holder = Actor::incept(0x57)?;

    let schema_said = fixed_said(0x45)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());
    let parent_acdc = AcdcBuilder::with_schema_said(root_issuer.aid.clone(), schema_said.clone())
        .targeted_attributes(top.aid.clone(), None)?
        .build()?;
    let child_acdc = AcdcBuilder::with_schema_said(bottom.aid.clone(), schema_said)
        .targeted_attributes(holder.aid, None)?
        .edges(
            None,
            &[EdgeRule::new("up", parent_acdc.said().clone()).with_operator(EdgeOperator::Di2I)],
        )?
        .build()?;

    let links = [link_side, link_bot_mid, link_mid_top];
    let root_view = root_issuer.snapshot.view();
    let bot_view = bottom.snapshot.view();
    let limits = CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 16_384,
        max_nodes: 8,
        max_chain_depth: 4,
    };

    for (depth, should_pass) in [(1_usize, false), (2_usize, true)] {
        let profile = CredentialProfile::gleif_vlei()
            .with_registry_requirement(RegistryRequirement::Optional)
            .with_di2i(Di2iSupport::Verified {
                delegations: &links,
                max_delegation_depth: depth,
            });
        let chain = [ChainCredential {
            said: &parent_acdc.said().to_qb64(),
            evidence: CredentialEvidence::from_host_accepted(
                parent_acdc.as_bytes(),
                Some(&schema),
                None,
                None,
                Some(&root_view),
            ),
        }];
        let root_ev = CredentialEvidence::from_host_accepted(
            child_acdc.as_bytes(),
            Some(&schema),
            None,
            None,
            Some(&bot_view),
        );
        let outcome =
            CredentialVerifier::verify_graph_with_profile(&root_ev, &chain, &profile, limits);
        assert_eq!(outcome.is_ok(), should_pass, "depth={depth}: {outcome:?}");
    }
    Ok(())
}

#[test]
fn did_webs_metadata_canonical_id_and_fractional_threshold_are_checked() -> TestResult {
    let pair_a = KeyPair::<Ed25519>::from_seed_bytes(&[0x61; 32]);
    let pair_b = KeyPair::<Ed25519>::from_seed_bytes(&[0x62; 32]);
    let next = KeyPair::<Ed25519>::from_seed_bytes(&[0x63; 32]);
    let key_a = VerifyingKey::from_matter(pair_a.verfer(VerKeyCode::Ed25519)?.into_static());
    let key_b = VerifyingKey::from_matter(pair_b.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_key = VerifyingKey::from_matter(next.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        next_key.to_qb64().as_bytes(),
    )?);
    let weighted = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        Weight::new(1, 2)?,
        Weight::new(1, 2)?,
    ]])?);
    let built = InceptionBuilder::new()
        .keys(vec![key_a, key_b])
        .threshold(weighted)
        .next_threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_digest])
        .build()?;
    let (parsed, raw) = parse_event(&built)?;
    let sig_a = sign_bytes(&pair_a, &raw, 0)?;
    let sig_b = sign_bytes(&pair_b, &raw, 1)?;
    let signed = Signed::from_host_asserted_parts(&parsed, &raw, vec![sig_a, sig_b], vec![]);
    let state = KeyState::incept(&signed)?;

    let Identifier::SelfAddressing(ref said) = *state.prefix() else {
        return Err("expected self-addressing".into());
    };
    let did = DidWebsUri::parse(&format!("did:webs:example.com:orgs:{}", said.to_qb64()))?;
    let canonical_alias = format!("did:keri:{}", said.to_qb64());
    let aliases = vec![String::from(did.as_str()), canonical_alias.clone()];
    let doc = DidWebsProjector::project_document(&did, &state, &aliases)?;
    let bounds = DidWebsLimits::new(16_384, JSON);

    let valid_envelope = format!(
        "{{\"didDocument\":{doc},\"didDocumentMetadata\":{{\"canonicalId\":\"{canonical_alias}\",\"keriThreshold\":[[\"1/2\",\"1/2\"]]}}}}"
    );
    let verified = DidWebsResolver::verify_document_with_aliases(
        &did,
        &state,
        &aliases,
        valid_envelope.as_bytes(),
        bounds,
    )?;
    assert_eq!(verified.lifecycle, DidLifecycleStatus::Active);

    let bad_canonical = format!(
        "{{\"didDocument\":{doc},\"didDocumentMetadata\":{{\"canonicalId\":\"did:keri:evil\"}}}}"
    );
    let mismatch = DidWebsResolver::verify_document_with_aliases(
        &did,
        &state,
        &aliases,
        bad_canonical.as_bytes(),
        bounds,
    );
    assert!(matches!(mismatch, Err(DidWebsError::DocumentStateMismatch)));

    let bad_threshold = format!(
        "{{\"didDocument\":{doc},\"didDocumentMetadata\":{{\"keriThreshold\":[[\"1$2\",\"1/2\"]]}}}}"
    );
    let bad_thold_res = DidWebsResolver::verify_document_with_aliases(
        &did,
        &state,
        &aliases,
        bad_threshold.as_bytes(),
        bounds,
    );
    assert!(matches!(
        bad_thold_res,
        Err(DidWebsError::DocumentStateMismatch)
    ));
    Ok(())
}

fn sad_from_bytes(bytes: &[u8]) -> Fallible<SadBlock<'static>> {
    Ok(SadBlock::verbatim(Cow::Owned(String::from_utf8(
        bytes.to_vec(),
    )?)))
}

fn open_apply_wire(applicant: &Actor, issuer: &Actor, schema: &Said<'_>) -> Fallible<Vec<u8>> {
    frame_exn(
        &Exn::ipex_apply(
            &applicant.aid,
            DT,
            "apply",
            schema,
            &SadBlock::verbatim(Cow::Borrowed("{}")),
            &issuer.aid,
        )?,
        applicant,
        None,
    )
}

#[test]
fn ipex_negotiated_offer_enforces_issuee_and_schema_binding() -> TestResult {
    let issuer = Actor::incept(0x71)?;
    let applicant = Actor::incept(0x72)?;
    let bystander = Actor::incept(0x73)?;
    let schema_said = fixed_said(0x74)?;
    let wrong_schema = fixed_said(0x75)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());

    let apply_wire = open_apply_wire(&applicant, &issuer, &schema_said)?;
    let (apply_msg, _) = ExnMessage::parse(&apply_wire, message_limits())?;
    let issuer_view = issuer.snapshot.view();
    let applicant_view = applicant.snapshot.view();
    let evidence = IpexEvidence {
        sender_state: Some(&issuer_view),
        schema: Some(&schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_view),
        anchor_state: None,
        chain: &[],
    };
    let optional_profile =
        CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);

    let wrong_issuee_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said)
        .targeted_attributes(bystander.aid, None)?
        .build()?;
    let wrong_issuee_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(wrong_issuee_acdc.as_bytes())?,
            apply_msg.exn().said(),
            JSON,
        )?,
        &issuer,
        Some(wrong_issuee_acdc.as_bytes()),
    )?;
    let (wrong_issuee_msg, _) = ExnMessage::parse(&wrong_issuee_wire, message_limits())?;
    let mut conv1 = IpexConversation::begin_with_profile(
        &apply_msg,
        Some(&applicant_view),
        &optional_profile,
        JSON,
    )?;
    assert!(matches!(
        conv1.ingest_mut(&wrong_issuee_msg, &evidence, ipex_limits()),
        Err(IpexDecisionError::WrongCredential)
    ));

    let wrong_schema_pinned = SaidPinnedSchema::from_said(wrong_schema.clone());
    let wrong_schema_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), wrong_schema)
        .targeted_attributes(applicant.aid, None)?
        .build()?;
    let wrong_schema_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(wrong_schema_acdc.as_bytes())?,
            apply_msg.exn().said(),
            JSON,
        )?,
        &issuer,
        Some(wrong_schema_acdc.as_bytes()),
    )?;
    let (wrong_schema_msg, _) = ExnMessage::parse(&wrong_schema_wire, message_limits())?;
    let mut conv2 = IpexConversation::begin_with_profile(
        &apply_msg,
        Some(&applicant_view),
        &optional_profile,
        JSON,
    )?;
    let wrong_schema_evidence = IpexEvidence {
        schema: Some(&wrong_schema_pinned),
        ..evidence
    };
    assert!(matches!(
        conv2.ingest_mut(&wrong_schema_msg, &wrong_schema_evidence, ipex_limits()),
        Err(IpexDecisionError::WrongSchema)
    ));
    Ok(())
}

fn incept_non_transferable_basic(
    seed: u8,
) -> Fallible<(KeyPair<Ed25519>, Identifier<'static>, KeyStateSnapshot)> {
    let basic_pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
    let basic_key =
        VerifyingKey::from_matter(basic_pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    let basic_prefix =
        BasicPrefix::from_matter(basic_pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    let basic_icp = InceptionEvent::new(InceptionFields {
        prefix: Identifier::Basic(basic_prefix),
        sn: Number::new(0),
        said: fixed_said(0x6B)?,
        keys: vec![basic_key],
        threshold: SigningThreshold::Simple(1),
        next_keys: Vec::new(),
        next_threshold: SigningThreshold::Simple(0),
        witnesses: Vec::new(),
        witness_threshold: Toad::exact(0, 0)?,
        config: Vec::new(),
        anchors: Vec::new(),
        threshold_form: ThresholdForm::HexString,
    })?
    .serialize()?;
    let (basic_parsed, basic_raw) = parse_event(&basic_icp)?;
    let basic_sig = sign_bytes(&basic_pair, &basic_raw, 0)?;
    let basic_signed =
        Signed::from_host_asserted_parts(&basic_parsed, &basic_raw, vec![basic_sig], vec![]);
    let snapshot = KeyStateSnapshot::from(&KeyState::incept(&basic_signed)?);
    Ok((basic_pair, basic_parsed.prefix().clone(), snapshot))
}

#[test]
fn ipex_negotiated_offer_accepts_non_transferable_basic_applicant_when_allowed() -> TestResult {
    let issuer = Actor::incept(0x68)?;
    let (basic_pair, basic_aid, basic_snapshot) = incept_non_transferable_basic(0x69)?;
    let basic_state = basic_snapshot.view();
    assert!(!basic_aid.is_transferable());

    let schema_said = fixed_said(0x6A)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());
    let apply_body = Exn::ipex_apply(
        &basic_aid,
        DT,
        "apply",
        &schema_said,
        &SadBlock::verbatim(Cow::Borrowed("{}")),
        &issuer.aid,
    )?
    .serialize()?;
    let apply_sigs = ControllerIdxSigs::from_indexed_signatures(&[sign_bytes(
        &basic_pair,
        apply_body.as_bytes(),
        0,
    )?])?;
    let apply_wire = apply_body.frame_v1_with_pathed(&apply_sigs, &[])?;
    let (apply_msg, _) = ExnMessage::parse(&apply_wire, message_limits())?;

    let optional_profile =
        CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);
    let mut conv = IpexConversation::begin_with_profile(
        &apply_msg,
        Some(&basic_state),
        &optional_profile,
        JSON,
    )?;

    let offered_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said)
        .targeted_attributes(basic_aid, None)?
        .build()?;
    let offer_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(offered_acdc.as_bytes())?,
            apply_msg.exn().said(),
            JSON,
        )?,
        &issuer,
        Some(offered_acdc.as_bytes()),
    )?;
    let (offer_msg, _) = ExnMessage::parse(&offer_wire, message_limits())?;
    let issuer_view = issuer.snapshot.view();
    let evidence = IpexEvidence {
        sender_state: Some(&issuer_view),
        schema: Some(&schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_view),
        anchor_state: None,
        chain: &[],
    };
    conv.ingest_mut(&offer_msg, &evidence, ipex_limits())?;
    Ok(())
}

#[test]
fn ipex_compacted_offer_requires_top_level_blinding_nonce() -> TestResult {
    let issuer = Actor::incept(0x77)?;
    let applicant = Actor::incept(0x78)?;
    let schema_said = fixed_said(0x79)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());

    let apply_wire = open_apply_wire(&applicant, &issuer, &schema_said)?;
    let (apply_msg, _) = ExnMessage::parse(&apply_wire, message_limits())?;
    let issuer_view = issuer.snapshot.view();
    let applicant_view = applicant.snapshot.view();
    let evidence = IpexEvidence {
        sender_state: Some(&issuer_view),
        schema: Some(&schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_view),
        anchor_state: None,
        chain: &[],
    };
    let graduated_profile = CredentialProfile::standard()
        .with_registry_requirement(RegistryRequirement::Optional)
        .with_schema_disclosure(SchemaDisclosure::Graduated);
    let compact_disclosure = AcdcDisclosure::Selective {
        attributes: SectionDisclosure::CompactSaid,
        edges: SectionDisclosure::Expanded,
        rules: SectionDisclosure::Expanded,
    };

    let unnonced = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
        .subject_nonce(salt_nonce(0x54)?)
        .targeted_attributes(applicant.aid.clone(), None)?
        .disclosure(compact_disclosure)
        .build()?;
    let unnonced_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(unnonced.as_bytes())?,
            apply_msg.exn().said(),
            JSON,
        )?,
        &issuer,
        Some(unnonced.as_bytes()),
    )?;
    let (unnonced_msg, _) = ExnMessage::parse(&unnonced_wire, message_limits())?;
    let mut conv_unnonced = IpexConversation::begin_with_profile(
        &apply_msg,
        Some(&applicant_view),
        &graduated_profile,
        JSON,
    )?;
    assert!(matches!(
        conv_unnonced.ingest_mut(&unnonced_msg, &evidence, ipex_limits()),
        Err(IpexDecisionError::WrongCredential)
    ));

    let nonced = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said)
        .nonce(salt_nonce(0x55)?)
        .subject_nonce(salt_nonce(0x56)?)
        .targeted_attributes(applicant.aid, None)?
        .disclosure(compact_disclosure)
        .build()?;
    let nonced_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(nonced.as_bytes())?,
            apply_msg.exn().said(),
            JSON,
        )?,
        &issuer,
        Some(nonced.as_bytes()),
    )?;
    let (nonced_msg, _) = ExnMessage::parse(&nonced_wire, message_limits())?;
    let mut conv_nonced = IpexConversation::begin_with_profile(
        &apply_msg,
        Some(&applicant_view),
        &graduated_profile,
        JSON,
    )?;
    conv_nonced.ingest_mut(&nonced_msg, &evidence, ipex_limits())?;
    Ok(())
}

#[test]
fn ipex_direct_offer_enforces_transferability_and_pathed_proof() -> TestResult {
    let issuer = Actor::incept(0x7A)?;
    let applicant = Actor::incept(0x7B)?;
    let schema_said = fixed_said(0x7D)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());
    let issuer_view = issuer.snapshot.view();
    let evidence = IpexEvidence {
        sender_state: Some(&issuer_view),
        schema: Some(&schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_view),
        anchor_state: None,
        chain: &[],
    };
    let optional_profile =
        CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);

    let basic_pair = KeyPair::<Ed25519>::from_seed_bytes(&[0x76; 32]);
    let basic_aid = Identifier::Basic(BasicPrefix::from_matter(
        basic_pair.verfer(VerKeyCode::Ed25519N)?.into_static(),
    ));
    let basic_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said.clone())
        .targeted_attributes(basic_aid.clone(), None)?
        .build()?;
    let basic_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(basic_acdc.as_bytes())?,
            None,
            JSON,
        )?,
        &issuer,
        Some(basic_acdc.as_bytes()),
    )?;
    let (basic_msg, _) = ExnMessage::parse(&basic_wire, message_limits())?;
    let gleif_optional = CredentialProfile::gleif_vlei()
        .with_registry_requirement(RegistryRequirement::Optional)
        .with_issuee_policy(IssueePolicy::TransferableOnly);
    assert!(matches!(
        IpexConversation::begin_direct(
            &basic_msg,
            &basic_aid,
            &evidence,
            &gleif_optional,
            ipex_limits(),
        ),
        Err(IpexDecisionError::Credential(
            CredentialVerificationError::NonTransferableIssuee
        ))
    ));

    let honest_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said)
        .targeted_attributes(applicant.aid.clone(), None)?
        .build()?;
    let unpathed_wire = frame_exn(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad_from_bytes(honest_acdc.as_bytes())?,
            None,
            JSON,
        )?,
        &issuer,
        None,
    )?;
    let (unpathed_msg, _) = ExnMessage::parse(&unpathed_wire, message_limits())?;
    assert!(matches!(
        IpexConversation::begin_direct(
            &unpathed_msg,
            &applicant.aid,
            &evidence,
            &optional_profile,
            ipex_limits(),
        ),
        Err(IpexDecisionError::MissingPathedProof)
    ));
    Ok(())
}

#[test]
fn ipex_direct_grant_enforces_credential_issuee() -> TestResult {
    let issuer = Actor::incept(0x7A)?;
    let applicant = Actor::incept(0x7B)?;
    let bystander = Actor::incept(0x7C)?;
    let schema_said = fixed_said(0x7D)?;
    let schema = SaidPinnedSchema::from_said(schema_said.clone());
    let issuer_view = issuer.snapshot.view();
    let evidence = IpexEvidence {
        sender_state: Some(&issuer_view),
        schema: Some(&schema),
        registry: None,
        credential_state: None,
        issuer_state: Some(&issuer_view),
        anchor_state: None,
        chain: &[],
    };
    let optional_profile =
        CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);
    let honest_acdc = AcdcBuilder::with_schema_said(issuer.aid.clone(), schema_said)
        .targeted_attributes(applicant.aid, None)?
        .build()?;
    let bad_grant_wire = frame_exn(
        &Exn::ipex_grant(
            &issuer.aid,
            DT,
            "grant",
            &bystander.aid,
            &sad_from_bytes(honest_acdc.as_bytes())?,
            None,
            None,
            None,
            JSON,
        )?,
        &issuer,
        Some(honest_acdc.as_bytes()),
    )?;
    let (bad_grant_msg, _) = ExnMessage::parse(&bad_grant_wire, message_limits())?;
    assert!(matches!(
        IpexConversation::begin_direct(
            &bad_grant_msg,
            &bystander.aid,
            &evidence,
            &optional_profile,
            ipex_limits(),
        ),
        Err(IpexDecisionError::WrongCredential)
    ));
    Ok(())
}

fn verifying_key_and_digest(
    seed: u8,
) -> Fallible<(KeyPair<Ed25519>, VerifyingKey<'static>, Digest<'static>)> {
    let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
    let key = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let digest = Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        key.to_qb64().as_bytes(),
    )?);
    Ok((pair, key, digest))
}

#[test]
fn kel_rotation_rejects_zero_or_excess_toad_against_resolved_witness_set() -> TestResult {
    let (k0, key0, _digest0) = verifying_key_and_digest(0x81)?;
    let (k1, key1, next1) = verifying_key_and_digest(0x82)?;
    let (_k2, _key2, next2) = verifying_key_and_digest(0x83)?;
    let w0_pair = KeyPair::<Ed25519>::from_seed_bytes(&[0x84; 32]);
    let w1_pair = KeyPair::<Ed25519>::from_seed_bytes(&[0x85; 32]);
    let w0 = BasicPrefix::from_matter(w0_pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    let w1 = BasicPrefix::from_matter(w1_pair.verfer(VerKeyCode::Ed25519N)?.into_static());

    let icp_built = InceptionBuilder::new()
        .keys(vec![key0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next1])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0.clone()])
        .witness_threshold(1)
        .build()?;
    let (icp_parsed, icp_raw) = parse_event(&icp_built)?;
    let icp_sig = sign_bytes(&k0, &icp_raw, 0)?;
    let icp_receipt = sign_bytes(&w0_pair, &icp_raw, 0)?;
    let icp_signed =
        Signed::from_host_asserted_parts(&icp_parsed, &icp_raw, vec![icp_sig], vec![icp_receipt]);
    let state = KeyState::incept(&icp_signed)?;

    let rot_zero = RotationBuilder::new()
        .prefix(icp_parsed.prefix().clone())
        .prior_event_said(icp_parsed.said().clone())
        .keys(vec![key1.clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next2.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_threshold(0)
        .build()?;
    let (rot_zero_parsed, rot_zero_raw) = parse_event(&rot_zero)?;
    let rot_zero_sig = sign_bytes(&k1, &rot_zero_raw, 0)?;
    let rot_zero_receipt = sign_bytes(&w0_pair, &rot_zero_raw, 0)?;
    let rot_zero_signed = Signed::from_host_asserted_parts(
        &rot_zero_parsed,
        &rot_zero_raw,
        vec![rot_zero_sig],
        vec![rot_zero_receipt],
    );
    assert!(matches!(
        state.clone().ingest(&rot_zero_signed),
        Err(Rejection::WitnessThresholdZeroWithWitnesses { count: 1 })
    ));

    let rot_excess = RotationBuilder::new()
        .prefix(icp_parsed.prefix().clone())
        .prior_event_said(icp_parsed.said().clone())
        .keys(vec![key1])
        .prior_witnesses(vec![w0, w1])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next2])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_threshold(2)
        .build()?;
    let (rot_excess_parsed, rot_excess_raw) = parse_event(&rot_excess)?;
    let rot_excess_sig = sign_bytes(&k1, &rot_excess_raw, 0)?;
    let rot_excess_receipt = sign_bytes(&w0_pair, &rot_excess_raw, 0)?;
    let rot_excess_signed = Signed::from_host_asserted_parts(
        &rot_excess_parsed,
        &rot_excess_raw,
        vec![rot_excess_sig],
        vec![rot_excess_receipt],
    );
    assert!(matches!(
        state.ingest(&rot_excess_signed),
        Err(Rejection::WitnessThresholdExceeded { toad: 2, count: 1 })
    ));
    Ok(())
}
