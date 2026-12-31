//! Focused Wave-0 baseline contract tests for `keri-rs` `0.4.0`:
//! - `W0-3`: `StoredBlindableRegistry` format-1 round-trips and `is_replay_of_head` (no `wire`)
//! - `W0-1` & `W0-2`: typed edge authority, `CaveatSet` semilattice, and `effective_caveats`
//! - `W0-4`: `EndpointAuthorizationJudge` two-record BADA verification & freshness bounds
//! - `W0-5a` & `W0-5b`: `IssueePolicy` / `gleif_vlei()`, `AGID` (`Aggor`), and `did:webs`

use std::borrow::Cow;
use std::error::Error;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, NumberCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number};
use keri::{
    BlindableRegistryRejection, BlindableRegistryState, RegistryHeadState, StoredBlindableField,
    StoredBlindableRegistry, StoredStateError,
};
use keri_events::{
    BasicPrefix, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate, Identifier,
    InteractionEvent, KeriEvent, RegistryUpdateHeader, Said, Seal, StateUpdate,
    TransactionDisclosure, TransactionState,
};

type TestResult = Result<(), Box<dyn Error>>;

fn fixed_said(seed: u8) -> Result<Said<'static>, Box<dyn Error>> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![seed; 32])?
            .build()?
            .into_static(),
    ))
}

fn fixed_nonce(seed: u8) -> Result<Noncer<'static>, Box<dyn Error>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(vec![seed; 16])?
        .build()?
        .into_static())
}

fn basic_aid(seed: u8, transferable: bool) -> Result<Identifier<'static>, Box<dyn Error>> {
    let code = if transferable {
        VerKeyCode::Ed25519
    } else {
        VerKeyCode::Ed25519N
    };
    Ok(Identifier::Basic(BasicPrefix::from_matter(
        MatterBuilder::new()
            .with_code(code)
            .with_raw(vec![seed; 32])?
            .build()?
            .into_static(),
    )))
}

fn anchor_for(
    issuer: &Identifier<'static>,
    registry: &Said<'static>,
    sn: u128,
    event_said: &Said<'static>,
) -> Result<KeriEvent<'static>, Box<dyn Error>> {
    let seal = Seal::Event {
        i: Identifier::SelfAddressing(registry.clone()),
        s: Number::new(sn),
        d: event_said.clone(),
    };
    Ok(KeriEvent::Interaction(InteractionEvent::new(
        issuer.clone(),
        Number::new(sn.saturating_add(1)),
        fixed_said(0xE1)?,
        fixed_said(0xE0)?,
        vec![seal],
    )))
}

#[test]
fn stored_blindable_registry_roundtrips_all_head_variants_and_replays() -> TestResult {
    let issuer = Identifier::SelfAddressing(fixed_said(0x10)?);
    let reg_id = fixed_said(0x20)?;
    let rip = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        reg_id.clone(),
        fixed_nonce(0x21)?,
        issuer.clone(),
        Cow::Borrowed("2026-12-31T00:00:00.000000+00:00"),
    ));
    let rip_anchor = anchor_for(&issuer, &reg_id, 0, &reg_id)?;
    let state0 = BlindableRegistryState::incept(&rip, Some(&rip_anchor))?;
    let stored0 = state0.to_stored();
    assert_eq!(BlindableRegistryState::from_stored(&stored0)?, state0);
    assert_eq!(
        BlindableRegistryState::from_stored(&stored0)?.to_stored(),
        stored0
    );

    let dup = state0.ingest(&rip, Some(&rip_anchor)).unwrap_err();
    assert!(dup.is_replay_of_head(&state0, &rip));

    let bup_said = fixed_said(0x22)?;
    let blid = fixed_said(0x23)?;
    let bup = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
        RegistryUpdateHeader {
            said: bup_said.clone(),
            registry: reg_id.clone(),
            sn: Number::new(1),
            prior: reg_id.clone(),
            datetime: Cow::Borrowed("2026-12-31T00:00:01.000000+00:00"),
        },
        blid.clone(),
    )?);
    let bup_anchor = anchor_for(&issuer, &reg_id, 1, &bup_said)?;
    let state1 = state0.ingest(&bup, Some(&bup_anchor))?;
    assert_eq!(state1.head(), &RegistryHeadState::Blinded { blid });
    let stored1 = state1.to_stored();
    assert_eq!(BlindableRegistryState::from_stored(&stored1)?, state1);

    let stale_replay = state1.ingest(&bup, Some(&bup_anchor)).unwrap_err();
    assert!(stale_replay.is_replay_of_head(&state1, &bup));
    assert!(!stale_replay.is_replay_of_head(&state1, &rip));

    let upd_said = fixed_said(0x24)?;
    let upd = BlindableTelEvent::Update(StateUpdate::new(
        RegistryUpdateHeader {
            said: upd_said.clone(),
            registry: reg_id.clone(),
            sn: Number::new(2),
            prior: bup_said,
            datetime: Cow::Borrowed("2026-12-31T00:00:02.000000+00:00"),
        },
        TransactionDisclosure {
            acdc: Some(fixed_said(0x25)?),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
    )?);
    let upd_anchor = anchor_for(&issuer, &reg_id, 2, &upd_said)?;
    let state2 = state1.ingest(&upd, Some(&upd_anchor))?;
    let stored2 = state2.to_stored();
    assert_eq!(BlindableRegistryState::from_stored(&stored2)?, state2);
    let upd_replay = state2.ingest(&upd, Some(&upd_anchor)).unwrap_err();
    assert!(upd_replay.is_replay_of_head(&state2, &upd));
    Ok(())
}

#[test]
fn stored_blindable_registry_rejects_unreachable_and_corrupted_bytes() -> TestResult {
    let issuer = basic_aid(0x31, true)?;
    let reg_id = fixed_said(0x32)?;
    let rip = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        reg_id.clone(),
        fixed_nonce(0x33)?,
        issuer.clone(),
        Cow::Borrowed("2026-12-31T00:00:00.000000+00:00"),
    ));
    let rip_anchor = anchor_for(&issuer, &reg_id, 0, &reg_id)?;
    let state0 = BlindableRegistryState::incept(&rip, Some(&rip_anchor))?;
    let valid = state0.to_stored().into_bytes();

    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"MAAA");
    assert_eq!(
        BlindableRegistryState::from_stored(&StoredBlindableRegistry::from_bytes(trailing)),
        Err(StoredStateError::TrailingBytes { count: 4 })
    );

    let truncated = StoredBlindableRegistry::from_bytes(valid[..6].to_vec());
    assert!(matches!(
        BlindableRegistryState::from_stored(&truncated),
        Err(StoredStateError::Truncated {
            field: StoredBlindableField::Id,
            ..
        })
    ));

    let non_minimal_format = Number::with_code(NumberCode::Long, 1).to_matter()?;
    let mut bad_format = non_minimal_format.to_qb64b();
    bad_format.extend_from_slice(&valid[4..]);
    assert_eq!(
        BlindableRegistryState::from_stored(&StoredBlindableRegistry::from_bytes(bad_format)),
        Err(StoredStateError::NonMinimalNumber {
            field: StoredBlindableField::Format,
            value: 1,
        })
    );
    assert!(!BlindableRegistryRejection::MissingAnchor.is_replay_of_head(&state0, &rip));
    Ok(())
}

#[cfg(feature = "wire")]
mod wire_tests {
    use std::error::Error;

    use cesr::core::matter::code::{CesrCode as _, DigestCode, VerKeyCode};
    use cesr::core::primitives::Saider;
    use cesr::crypto::{Ed25519, KeyPair};
    use cesr_stream::FrameLimits;
    use keri::{
        AgidElement, AgidError, AttenuationViolation, AttributeAggregate, AudienceScope,
        AudienceSet, BulkCredentialSlot, BulkIssuanceAggregate, CaveatCore, CaveatDenial,
        CaveatError, CaveatRequest, CaveatSet, CaveatVerdict, CeilingSet, CeilingSpend,
        ChainCredential, CredentialEvidence, CredentialProfile, CredentialVerificationError,
        CredentialVerificationLimits, CredentialVerifier, DidLifecycleStatus, DidWebsError,
        DidWebsLimits, DidWebsPathPolicy, DidWebsProjector, DidWebsResolver, DidWebsUri,
        EdgeAuthority, EndpointAuthorizationError, EndpointAuthorizationEvidence,
        EndpointAuthorizationJudge, EndpointAuthorizationPolicy, IssueePolicy, KeyStateSnapshot,
        NumericCeiling, OpBitmask, OperatorSource, PrefixRelation, PrefixSet, RegistryRequirement,
        ResolvedEdgeOperator, ResourcePrefix, ResourceScope, UtcTimestamp, VerifiedCredentialGraph,
    };
    use keri_codec::{
        AcdcBuilder, Deserialize, EdgeOperator, EdgeRule, InceptionBuilder, JsonLimits,
        JsonObjectView, MessageLimits, RotationBuilder, RoutedBody, RoutedDraft, RoutedMessage,
        RoutedRevision, SaidPinnedSchema,
    };
    use keri_events::threshold::{Weight, WeightedThreshold};
    use keri_events::{BasicPrefix, Digest, Identifier, KeriEvent, SigningThreshold, VerifyingKey};

    use super::{TestResult, basic_aid, fixed_nonce, fixed_said};

    const JSON: JsonLimits = JsonLimits::new(4096, 64);

    const fn msg_limits() -> MessageLimits {
        MessageLimits::new(
            FrameLimits {
                max_body_bytes: 8192,
                max_attachment_bytes: 4096,
                max_attachment_groups: 8,
                max_group_elements: 8,
                max_signatures: 8,
                max_nested_groups: 8,
                max_nesting_depth: 4,
            },
            JSON,
        )
    }

    const fn cred_limits() -> CredentialVerificationLimits {
        CredentialVerificationLimits {
            json: JSON,
            max_document_bytes: 16_384,
            max_nodes: 16,
            max_chain_depth: 8,
        }
    }

    struct SignerParty {
        aid: Identifier<'static>,
        snapshot: KeyStateSnapshot,
    }

    impl SignerParty {
        fn incept_transferable(seed_byte: u8, next_byte: u8) -> Result<Self, Box<dyn Error>> {
            let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed_byte; 32]);
            let next_pair = KeyPair::<Ed25519>::from_seed_bytes(&[next_byte; 32]);
            let verkey = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
            let next_verkey = next_pair.verfer(VerKeyCode::Ed25519)?;
            let next_digest = Digest::from_matter(Saider::digest(
                DigestCode::Blake3_256,
                next_verkey.to_qb64().as_bytes(),
            )?);
            let icp = InceptionBuilder::new()
                .keys(vec![verkey])
                .threshold(SigningThreshold::Simple(1))
                .next_keys(vec![next_digest])
                .next_threshold(SigningThreshold::Simple(1))
                .build()?;
            let event = KeriEvent::deserialize(icp.as_bytes(), JSON)?;
            let KeriEvent::Inception(ref icp_ev) = event else {
                return Err("expected icp".into());
            };
            let snapshot = KeyStateSnapshot::genesis(icp_ev);
            let aid = snapshot.view().prefix().clone().into_static();
            Ok(Self { aid, snapshot })
        }
    }

    #[test]
    fn caveat_semilattice_roundtrip_attenuation_and_permits() -> TestResult {
        let aud1 = basic_aid(0x41, true)?;
        let aud2 = basic_aid(0x42, true)?;
        let parent = CaveatSet::new(
            AudienceScope::Restricted(AudienceSet::new(vec![aud1.clone(), aud2.clone()])?),
            ResourceScope::Prefixes(PrefixSet::new(vec![
                ResourcePrefix::parse("/vault")?,
                ResourcePrefix::parse("/vault/keys")?,
            ])?),
            CeilingSet::new(vec![NumericCeiling::new("usd", 500)?])?,
            CaveatCore {
                allowed_ops: OpBitmask::new(0b0111),
                not_before_unix_s: 100,
                expires_at_unix_s: 1_000,
                remaining_delegation_depth: 3,
            },
        )?;
        assert_eq!(
            ResourcePrefix::parse("/vault")?.compare_prefix("/vault/keys"),
            PrefixRelation::Dominates
        );
        assert_eq!(
            ResourcePrefix::parse("/vault")?.compare_prefix("/vault2"),
            PrefixRelation::Disjoint
        );

        let json_val = parent.encode_json_value()?;
        let wrapped = format!("{{\"caveats\":{json_val}}}");
        let parsed_view = JsonObjectView::parse(wrapped.as_bytes(), JSON)?;
        let decoded = CaveatSet::from_attributes_view(&parsed_view)?.ok_or("missing caveats")?;
        assert_eq!(decoded, parent);
        assert_eq!(parent.meet(&parent), parent);
        assert_eq!(parent.meet(&CaveatSet::unrestricted()), parent);
        assert_eq!(parent.meet(&CaveatSet::nothing()), CaveatSet::nothing());

        let child = CaveatSet::new(
            AudienceScope::Restricted(AudienceSet::new(vec![aud1.clone()])?),
            ResourceScope::Prefixes(PrefixSet::new(vec![ResourcePrefix::parse("/vault/keys")?])?),
            CeilingSet::new(vec![NumericCeiling::new("usd", 200)?])?,
            CaveatCore {
                allowed_ops: OpBitmask::new(0b0011),
                not_before_unix_s: 200,
                expires_at_unix_s: 800,
                remaining_delegation_depth: 2,
            },
        )?;
        assert_eq!(parent.meet(&child), child.meet(&parent));
        assert_eq!(parent.verify_attenuation(&child)?, child);
        assert_eq!(
            child.verify_attenuation(&parent),
            Err(AttenuationViolation::DepthNotDecreased)
        );

        let spends = [
            CeilingSpend::new("usd", 120)?,
            CeilingSpend::new("usd", 80)?,
        ];
        let req = CaveatRequest {
            target_audience: &aud1,
            target_resource_path: "/vault/keys/signing",
            required_ops: OpBitmask::new(0b0001),
            requested_spends: &spends,
            eval_unix_s: 500,
        };
        assert_eq!(child.permits(&req), CaveatVerdict::Permitted);

        let over_spends = [
            CeilingSpend::new("usd", 120)?,
            CeilingSpend::new("usd", 81)?,
        ];
        let denied_req = CaveatRequest {
            requested_spends: &over_spends,
            ..req
        };
        assert_eq!(
            child.permits(&denied_req),
            CaveatVerdict::Denied(CaveatDenial::CeilingExceeded)
        );
        Ok(())
    }

    fn build_delegated_with_evidence_graph(
        root_issuer: &SignerParty,
        delegate: &SignerParty,
        evidence_issuer: &SignerParty,
        parent_caveats: &CaveatSet,
    ) -> Result<VerifiedCredentialGraph, Box<dyn Error>> {
        let schema_said = fixed_said(0x57)?;
        let schema = SaidPinnedSchema::from_said(schema_said.clone());
        let delegating_parent =
            AcdcBuilder::with_schema_said(root_issuer.aid.clone(), schema_said.clone())
                .targeted_attributes(
                    delegate.aid.clone(),
                    Some(&format!(
                        "{{\"caveats\":{}}}",
                        parent_caveats.encode_json_value()?
                    )),
                )?
                .build()?;
        let untargeted_evidence =
            AcdcBuilder::with_schema_said(evidence_issuer.aid.clone(), schema_said.clone())
                .untargeted_attributes("{\"note\":\"dossier\"}")?
                .build()?;
        let leaf = AcdcBuilder::with_schema_said(delegate.aid.clone(), schema_said)
            .targeted_attributes(root_issuer.aid.clone(), None)?
            .edges(
                None,
                &[
                    EdgeRule::new("auth", delegating_parent.said().clone()),
                    EdgeRule::new("ref", untargeted_evidence.said().clone()),
                ],
            )?
            .build()?;

        let s_root = root_issuer.snapshot.view();
        let s_del = delegate.snapshot.view();
        let s_ev = evidence_issuer.snapshot.view();
        let profile = CredentialProfile::gleif_vlei()
            .with_registry_requirement(RegistryRequirement::Optional);
        let root_ev = CredentialEvidence::from_host_accepted(
            leaf.as_bytes(),
            Some(&schema),
            None,
            None,
            Some(&s_del),
        );
        let p1_said = delegating_parent.said().to_qb64();
        let p2_said = untargeted_evidence.said().to_qb64();
        let chain = [
            ChainCredential {
                said: &p1_said,
                evidence: CredentialEvidence::from_host_accepted(
                    delegating_parent.as_bytes(),
                    Some(&schema),
                    None,
                    None,
                    Some(&s_root),
                ),
            },
            ChainCredential {
                said: &p2_said,
                evidence: CredentialEvidence::from_host_accepted(
                    untargeted_evidence.as_bytes(),
                    Some(&schema),
                    None,
                    None,
                    Some(&s_ev),
                ),
            },
        ];
        Ok(CredentialVerifier::verify_graph_with_profile(
            &root_ev,
            &chain,
            &profile,
            cred_limits(),
        )?)
    }

    #[test]
    fn edge_authority_and_effective_caveats_ignore_evidence_only_edges() -> TestResult {
        let root_issuer = SignerParty::incept_transferable(0x51, 0x52)?;
        let delegate = SignerParty::incept_transferable(0x53, 0x54)?;
        let evidence_issuer = SignerParty::incept_transferable(0x55, 0x56)?;
        let parent_caveats = CaveatSet::new(
            AudienceScope::Any,
            ResourceScope::Prefixes(PrefixSet::new(vec![ResourcePrefix::parse("/orders")?])?),
            CeilingSet::empty(),
            CaveatCore {
                allowed_ops: OpBitmask::new(0b11),
                not_before_unix_s: 10,
                expires_at_unix_s: 900,
                remaining_delegation_depth: 2,
            },
        )?;

        let graph = build_delegated_with_evidence_graph(
            &root_issuer,
            &delegate,
            &evidence_issuer,
            &parent_caveats,
        )?;
        let leaf_node = graph.nodes().last().ok_or("missing leaf")?;
        let auth_edge = leaf_node
            .edges()
            .iter()
            .find(|e| e.label() == "auth")
            .ok_or("auth")?;
        assert_eq!(auth_edge.operator(), ResolvedEdgeOperator::I2I);
        assert_eq!(
            auth_edge.operator_source(),
            OperatorSource::DefaultedTargeted
        );
        assert_eq!(auth_edge.authority(), EdgeAuthority::Delegating);

        let ref_edge = leaf_node
            .edges()
            .iter()
            .find(|e| e.label() == "ref")
            .ok_or("ref")?;
        assert_eq!(ref_edge.operator(), ResolvedEdgeOperator::Ni2I);
        assert_eq!(
            ref_edge.operator_source(),
            OperatorSource::DefaultedUntargeted
        );
        assert_eq!(ref_edge.authority(), EdgeAuthority::EvidenceOnly);

        let effective = graph.effective_caveats(JSON)?;
        assert_eq!(effective.remaining_delegation_depth(), 1);
        assert_eq!(effective.allowed_ops(), OpBitmask::new(0b11));
        Ok(())
    }

    #[test]
    fn gleif_vlei_issuee_policy_rejects_non_transferable_issuee() -> TestResult {
        let delegate = SignerParty::incept_transferable(0x53, 0x54)?;
        let schema_said = fixed_said(0x57)?;
        let schema = SaidPinnedSchema::from_said(schema_said.clone());
        let s_del = delegate.snapshot.view();
        let profile = CredentialProfile::gleif_vlei()
            .with_registry_requirement(RegistryRequirement::Optional);
        let basic_leaf_aid = basic_aid(0x59, false)?;
        let basic_cred = AcdcBuilder::with_schema_said(delegate.aid.clone(), schema_said)
            .targeted_attributes(basic_leaf_aid, None)?
            .build()?;
        let basic_ev = CredentialEvidence::from_host_accepted(
            basic_cred.as_bytes(),
            Some(&schema),
            None,
            None,
            Some(&s_del),
        );
        assert!(matches!(
            CredentialVerifier::verify_with_profile(&basic_ev, &[], &profile, cred_limits()),
            Err(CredentialVerificationError::NonTransferableIssuee)
        ));
        let permissive = profile.with_issuee_policy(IssueePolicy::BasicLeafAllowed);
        assert!(
            CredentialVerifier::verify_with_profile(&basic_ev, &[], &permissive, cred_limits())
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn untargeted_default_edge_grants_nothing_without_own_caveats() -> TestResult {
        let issuer_a = SignerParty::incept_transferable(0x61, 0x62)?;
        let issuer_b = SignerParty::incept_transferable(0x63, 0x64)?;
        let schema_said = fixed_said(0x65)?;
        let schema = SaidPinnedSchema::from_said(schema_said.clone());

        let broad = CaveatSet::unrestricted();
        let parent = AcdcBuilder::with_schema_said(issuer_a.aid.clone(), schema_said.clone())
            .untargeted_attributes(&format!("{{\"caveats\":{}}}", broad.encode_json_value()?))?
            .build()?;
        let child = AcdcBuilder::with_schema_said(issuer_b.aid.clone(), schema_said)
            .targeted_attributes(issuer_a.aid.clone(), None)?
            .edges(
                None,
                &[EdgeRule::new("evidence", parent.said().clone())
                    .with_operator(EdgeOperator::Ni2I)],
            )?
            .build()?;

        let s_a = issuer_a.snapshot.view();
        let s_b = issuer_b.snapshot.view();
        let profile =
            CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);
        let p_said = parent.said().to_qb64();
        let graph = CredentialVerifier::verify_graph_with_profile(
            &CredentialEvidence::from_host_accepted(
                child.as_bytes(),
                Some(&schema),
                None,
                None,
                Some(&s_b),
            ),
            &[ChainCredential {
                said: &p_said,
                evidence: CredentialEvidence::from_host_accepted(
                    parent.as_bytes(),
                    Some(&schema),
                    None,
                    None,
                    Some(&s_a),
                ),
            }],
            &profile,
            cred_limits(),
        )?;
        assert_eq!(graph.effective_caveats(JSON)?, CaveatSet::nothing());
        assert_eq!(
            CaveatSet::from_acdc(
                &AcdcBuilder::with_schema_said(issuer_b.aid, fixed_said(0x66)?)
                    .aggregate_attributes(Digest::from_matter(
                        fixed_said(0x67)?.as_matter().clone()
                    ))
                    .build()?
                    .into_acdc(JSON)?,
                JSON,
            ),
            Err(CaveatError::UndisclosedAttributes)
        );
        Ok(())
    }

    trait IntoAcdcExt {
        fn into_acdc(
            self,
            limits: JsonLimits,
        ) -> Result<keri_events::Acdc<'static>, Box<dyn Error>>;
    }

    impl IntoAcdcExt for keri_codec::SerializedAcdc {
        fn into_acdc(
            self,
            limits: JsonLimits,
        ) -> Result<keri_events::Acdc<'static>, Box<dyn Error>> {
            Ok(keri_events::Acdc::deserialize(self.as_bytes(), limits)?)
        }
    }

    fn sign_nontransferable_rpy(
        pair: &KeyPair<Ed25519>,
        prefix: &BasicPrefix<'static>,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let cigar = pair.sign(&body)?;
        let mut frame = body;
        frame.extend_from_slice(b"-CAB");
        frame.extend_from_slice(prefix.to_qb64().as_bytes());
        frame.extend_from_slice(cigar.to_qb64().as_bytes());
        Ok(frame)
    }

    #[test]
    fn endpoint_authorization_judge_verifies_pair_and_age_boundaries() -> TestResult {
        let wit_pair = KeyPair::<Ed25519>::from_seed_bytes(&[0x71; 32]);
        let node_pair = KeyPair::<Ed25519>::from_seed_bytes(&[0x72; 32]);
        let wit_prefix =
            BasicPrefix::from_matter(wit_pair.verfer(VerKeyCode::Ed25519N)?.into_static());
        let node_prefix =
            BasicPrefix::from_matter(node_pair.verfer(VerKeyCode::Ed25519N)?.into_static());
        let dt = "2026-12-31T12:00:00.000000+00:00";
        let dt_nanos = UtcTimestamp::parse(dt)?.unix_nanos();
        let role_payload = format!(
            "{{\"cid\":\"{}\",\"role\":\"agent\",\"eid\":\"{}\"}}",
            wit_prefix.to_qb64(),
            node_prefix.to_qb64()
        );
        let role_body = RoutedBody::write_reply(
            &RoutedDraft {
                revision: RoutedRevision::Keri10,
                datetime: dt,
                route: "/end/role/add",
                payload: &role_payload,
            },
            JSON,
        )?;
        let role_wire = sign_nontransferable_rpy(&wit_pair, &wit_prefix, role_body)?;

        let loc_payload = format!(
            "{{\"eid\":\"{}\",\"scheme\":\"selo-tls\",\"url\":\"selo-tls://witness.example:7443\"}}",
            node_prefix.to_qb64()
        );
        let loc_body = RoutedBody::write_reply(
            &RoutedDraft {
                revision: RoutedRevision::Keri10,
                datetime: dt,
                route: "/loc/scheme",
                payload: &loc_payload,
            },
            JSON,
        )?;
        let loc_wire = sign_nontransferable_rpy(&node_pair, &node_prefix, loc_body)?;

        let (end_role, rem1) = RoutedMessage::parse(&role_wire, msg_limits())?;
        let (location, rem2) = RoutedMessage::parse(&loc_wire, msg_limits())?;
        assert!(rem1.is_empty() && rem2.is_empty());

        let policy = EndpointAuthorizationPolicy {
            role: "agent",
            scheme: "selo-tls",
            max_age_nanos: 1_000,
        };
        let exact_evidence = EndpointAuthorizationEvidence {
            authorizer_state: None,
            endpoint_state: None,
            previous_end_role: None,
            previous_location: None,
            now_utc_nanos: dt_nanos + 1_000,
        };
        let verified =
            EndpointAuthorizationJudge::verify(&end_role, &location, &exact_evidence, &policy)?;
        assert_eq!(verified.authorizer, Identifier::Basic(wit_prefix));
        assert_eq!(verified.endpoint, Identifier::Basic(node_prefix));
        assert_eq!(verified.location, "selo-tls://witness.example:7443");

        let expired_evidence = EndpointAuthorizationEvidence {
            now_utc_nanos: dt_nanos + 1_001,
            ..exact_evidence
        };
        assert_eq!(
            EndpointAuthorizationJudge::verify(&end_role, &location, &expired_evidence, &policy),
            Err(EndpointAuthorizationError::Expired)
        );

        let future_evidence = EndpointAuthorizationEvidence {
            now_utc_nanos: dt_nanos - 1,
            ..exact_evidence
        };
        assert_eq!(
            EndpointAuthorizationJudge::verify(&end_role, &location, &future_evidence, &policy),
            Err(EndpointAuthorizationError::FutureTimestamp)
        );
        Ok(())
    }

    #[test]
    fn agid_matches_keripy_aggor_and_verifies_bulk_issuance() -> TestResult {
        let placeholder = DigestCode::Blake3_256.placeholder()?;
        let block1 = seal_map_helper(&format!(
            "{{\"d\":\"{placeholder}\",\"email\":\"alice@example.com\"}}"
        ))?;
        let block2 = seal_map_helper(&format!(
            "{{\"d\":\"{placeholder}\",\"phone\":\"+15551234567\"}}"
        ))?;

        let full = AttributeAggregate::compute(
            DigestCode::Blake3_256,
            &[
                AgidElement::DisclosedBlock(&block1),
                AgidElement::DisclosedBlock(&block2),
            ],
            JSON,
        )?;
        let expected_ael = format!(
            "[\"{placeholder}\",\"{}\",\"{}\"]",
            full.element_digests()[0].to_qb64(),
            full.element_digests()[1].to_qb64(),
        );
        let expected_agid = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            expected_ael.as_bytes(),
        )?);
        assert_eq!(full.agid(), &expected_agid);

        let selective = AttributeAggregate::verify_disclosure(
            full.agid(),
            &[
                AgidElement::DisclosedBlock(&block1),
                AgidElement::CompactedDigest(full.element_digests()[1].clone()),
            ],
            JSON,
        )?;
        assert_eq!(selective, full);

        let issuer = basic_aid(0x81, true)?;
        let schema = fixed_said(0x82)?;
        let c1 = AcdcBuilder::with_schema_said(issuer.clone(), schema.clone())
            .nonce(fixed_nonce(0x83)?)
            .targeted_attributes(basic_aid(0x84, true)?, None)?
            .build()?;
        let c2 = AcdcBuilder::with_schema_said(issuer, schema)
            .nonce(fixed_nonce(0x85)?)
            .targeted_attributes(basic_aid(0x86, true)?, None)?
            .build()?;

        let bulk = BulkIssuanceAggregate::compute(
            DigestCode::Blake3_256,
            &[
                BulkCredentialSlot::Disclosed(c1.as_bytes()),
                BulkCredentialSlot::Disclosed(c2.as_bytes()),
            ],
            JSON,
        )?;
        let holder1_view = BulkIssuanceAggregate::verify_disclosure(
            bulk.agid(),
            &[
                BulkCredentialSlot::Disclosed(c1.as_bytes()),
                BulkCredentialSlot::Blinded(c2.said().clone()),
            ],
            JSON,
        )?;
        assert_eq!(holder1_view, bulk);
        assert!(matches!(
            AttributeAggregate::compute(DigestCode::Blake3_256, &[], JSON),
            Err(AgidError::EmptyElements)
        ));
        Ok(())
    }

    fn seal_map_helper(template: &str) -> Result<String, Box<dyn Error>> {
        let mut raw = template.as_bytes().to_vec();
        keri_codec::SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)])?.saidify(&mut raw)?;
        Ok(String::from_utf8(raw)?)
    }

    fn verkey_from_seed(seed: u8) -> Result<VerifyingKey<'static>, Box<dyn Error>> {
        let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
        Ok(VerifyingKey::from_matter(
            pair.verfer(VerKeyCode::Ed25519)?.into_static(),
        ))
    }

    #[test]
    fn did_webs_projector_and_resolver_roundtrip_active_weighted() -> TestResult {
        let vk0 = verkey_from_seed(0x91)?;
        let vk1 = verkey_from_seed(0x92)?;
        let next_verkey = verkey_from_seed(0x93)?;
        let next_digest = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next_verkey.to_qb64().as_bytes(),
        )?);
        let weighted = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
            Weight::new(1, 2)?,
            Weight::new(1, 2)?,
        ]])?);

        let icp = InceptionBuilder::new()
            .keys(vec![vk0, vk1])
            .threshold(weighted)
            .next_keys(vec![next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let KeriEvent::Inception(icp_ev) = KeriEvent::deserialize(icp.as_bytes(), JSON)? else {
            return Err("expected icp".into());
        };
        let snapshot = KeyStateSnapshot::genesis(&icp_ev);
        let aid = snapshot.view().prefix().clone().into_static();
        let Identifier::SelfAddressing(ref aid_said) = aid else {
            return Err("expected self-addressing".into());
        };
        let did = DidWebsUri::parse(&format!(
            "did:webs:example.com%3A8443:orgs:acme:{}",
            aid_said.to_qb64()
        ))?;
        assert_eq!(did.port(), Some(8443));
        assert!(matches!(
            DidWebsUri::parse(&format!("did:webs:example.com:{}", aid_said.to_qb64())),
            Err(DidWebsError::MissingRequiredPath)
        ));
        assert!(
            DidWebsUri::parse_with_policy(
                &format!("did:webs:example.com:{}", aid_said.to_qb64()),
                DidWebsPathPolicy::AllowOriginAidPath,
            )
            .is_ok()
        );

        let aliases = vec![
            String::from(did.as_str()),
            String::from("https://acme.example"),
        ];
        let alias_acdc = AcdcBuilder::with_schema_said(aid, fixed_said(0x95)?)
            .untargeted_attributes(&format!(
                "{{\"ids\":[\"{}\",\"https://acme.example\"]}}",
                did.as_str()
            ))?
            .build()?
            .into_acdc(JSON)?;

        let projected = DidWebsProjector::project_document(&did, &snapshot.view(), &aliases)?;
        let verified = DidWebsResolver::verify_designated_document(
            &did,
            &snapshot.view(),
            &alias_acdc,
            projected.as_bytes(),
            DidWebsLimits::new(16_384, JSON),
        )?;
        assert_eq!(verified.lifecycle, DidLifecycleStatus::Active);
        assert_eq!(verified.version_sn, 0);
        assert_eq!(verified.authorized_aliases, aliases);
        Ok(())
    }

    #[test]
    fn did_webs_projector_and_resolver_roundtrip_deactivated() -> TestResult {
        let vk0 = verkey_from_seed(0x91)?;
        let next_verkey = verkey_from_seed(0x93)?;
        let next_digest = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next_verkey.to_qb64().as_bytes(),
        )?);
        let icp = InceptionBuilder::new()
            .keys(vec![vk0])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let KeriEvent::Inception(icp_ev) = KeriEvent::deserialize(icp.as_bytes(), JSON)? else {
            return Err("expected icp".into());
        };
        let snapshot = KeyStateSnapshot::genesis(&icp_ev);
        let aid = snapshot.view().prefix().clone().into_static();
        let Identifier::SelfAddressing(ref aid_said) = aid else {
            return Err("expected self-addressing".into());
        };
        let did = DidWebsUri::parse(&format!(
            "did:webs:example.com:orgs:acme:{}",
            aid_said.to_qb64()
        ))?;

        let rot = RotationBuilder::new()
            .prefix(aid)
            .prior_event_said(icp.said().clone())
            .keys(vec![next_verkey])
            .prior_witnesses(Vec::new())
            .sn(1)
            .threshold(SigningThreshold::Simple(1))
            .next_keys(Vec::new())
            .next_threshold(SigningThreshold::Simple(0))
            .build()?;
        let rot_ev = KeriEvent::deserialize(rot.as_bytes(), JSON)?;
        let deactivated_snapshot = snapshot.advance(&rot_ev);
        assert_eq!(
            DidLifecycleStatus::from_key_state(&deactivated_snapshot.view()),
            DidLifecycleStatus::Deactivated
        );
        let deactivated_doc =
            DidWebsProjector::project_document(&did, &deactivated_snapshot.view(), &[])?;
        let deactivated_ver = DidWebsResolver::verify_document(
            &did,
            &deactivated_snapshot.view(),
            None,
            deactivated_doc.as_bytes(),
            16_384,
            JSON,
        )?;
        assert_eq!(deactivated_ver.lifecycle, DidLifecycleStatus::Deactivated);
        assert_eq!(deactivated_ver.version_sn, 1);
        Ok(())
    }
}
