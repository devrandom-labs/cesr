//! Adversarial & round-trip tests for CESR write-spine attachment group constructors
//! (`SealSourceCouples`, `SealSourceTriples`, `BlindedStateQuadruples`,
//! `BoundStateSextuples`, `TypedMediaQuadruples`, `PathedMaterialCouples`,
//! `AttachmentGroup`) and `> 4095`-quadlet big-counter auto-promotion.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — assertions document exact wire invariants"
)]

use std::slice::from_ref;

use bytes::{Bytes, BytesMut};
use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{
    DigestCode, MatterCode, NoncerCode, SignatureCode, TexterCode, VerKeyCode,
};
use cesr::core::primitives::{
    Diger, Labeler, Noncer, Number, NumberError, Prefixer, Saider, Seqner, Siger, Texter,
};
use cesr::core::version::CesrVersion;
use cesr_stream::error::ParseError;
use cesr_stream::group::{
    AttachmentGroup, BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple,
    BoundStateSextuples, CesrGroup, ControllerIdxSigs, GenericGroup, NonTransReceiptCouples,
    PathedMaterialCouples, SealSourceCouples, SealSourceTriples, TransIdxSigGroups,
    TypedMediaQuadruple, TypedMediaQuadruples, WitnessIdxSigs,
};
use cesr_stream::version::{CesrEncode, V1, V2};

fn sample_digest(byte: u8) -> Diger<'static> {
    MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(vec![byte; 32])
        .unwrap()
        .build()
        .unwrap()
        .into_static()
}

fn sample_saider(byte: u8) -> Saider<'static> {
    sample_digest(byte)
}

fn sample_noncer(byte: u8) -> Noncer<'static> {
    MatterBuilder::new()
        .with_code(NoncerCode::Salt_128)
        .with_raw(vec![byte; 16])
        .unwrap()
        .build()
        .unwrap()
        .into_static()
}

fn sample_prefixer(byte: u8) -> Prefixer<'static> {
    MatterBuilder::new()
        .with_code(VerKeyCode::Ed25519)
        .with_raw(vec![byte; 32])
        .unwrap()
        .build()
        .unwrap()
        .into_static()
}

fn sample_texter(payload: &[u8]) -> Texter<'static> {
    // Use Bytes_L0 for 3-byte aligned raw bytes
    assert_eq!(payload.len() % 3, 0);
    MatterBuilder::new()
        .with_code(TexterCode::Bytes_L0)
        .with_raw(payload.to_vec())
        .unwrap()
        .build()
        .unwrap()
        .into_static()
}

fn sample_siger(index: u32) -> Siger<'static> {
    Siger::new(
        IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)
            .unwrap()
            .with_raw(vec![0x5C; 64])
            .unwrap(),
    )
}

fn wire_v1<G: CesrEncode<V1>>(group: &G) -> Result<BytesMut, ParseError> {
    let mut wire = BytesMut::new();
    let outcome = group.encode_cesr(&mut wire);
    assert_eq!(
        outcome.is_err(),
        wire.is_empty(),
        "a refused group writes nothing"
    );
    outcome.map(|()| wire)
}

fn wire_v2<G: CesrEncode<V2>>(group: &G) -> Result<BytesMut, ParseError> {
    let mut wire = BytesMut::new();
    let outcome = group.encode_cesr(&mut wire);
    assert_eq!(
        outcome.is_err(),
        wire.is_empty(),
        "a refused group writes nothing"
    );
    outcome.map(|()| wire)
}

const fn mismatch(group: &'static str, from: CesrVersion, to: CesrVersion) -> ParseError {
    ParseError::VersionMismatch {
        group,
        group_version: from,
        target_version: to,
    }
}

#[test]
fn seal_source_couples_and_triples_preserve_v1_seqner_vs_v2_number() {
    let saider = sample_saider(0xAA);
    let prefix = sample_prefixer(0x11);

    // V1 (`-G`) MUST emit 24-char `0A...` Salt_128 Seqner (`keripy` `eventing.py:1530-1540`)!
    let v1_couples =
        SealSourceCouples::from_v1_couples(&[(Seqner::new(5), saider.clone())]).unwrap();
    let mut v1_wire = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&v1_couples, &mut v1_wire).unwrap();
    assert!(v1_wire.starts_with(b"-GAB0AAAAAAAAAAAAAAAAAAAAAAF"));

    let (parsed_v1, rest_v1) = CesrGroup::parse(&v1_wire).unwrap();
    assert!(rest_v1.is_empty());
    let CesrGroup::SealSourceCouples(decoded_v1) = parsed_v1 else {
        panic!("expected SealSourceCouples");
    };
    let items_v1 = decoded_v1.into_vec().unwrap();
    assert_eq!(items_v1.len(), 1);
    assert_eq!(Seqner::from_matter(&items_v1[0].0).unwrap(), Seqner::new(5));
    assert_eq!(items_v1[0].1, saider);

    // V2 (`-S`) emits compact `Number` (`MAAG` for sn=6)!
    let v2_couples =
        SealSourceCouples::from_v2_couples(&[(Number::new(6), saider.clone())]).unwrap();
    let mut v2_wire = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&v2_couples, &mut v2_wire).unwrap();
    assert!(v2_wire.starts_with(b"-SAMMAAG"));

    let (parsed_v2, rest_v2) = CesrGroup::parse_v2(&v2_wire).unwrap();
    assert!(rest_v2.is_empty());
    let CesrGroup::SealSourceCouples(decoded_v2) = parsed_v2 else {
        panic!("expected V2 SealSourceCouples");
    };
    let items_v2 = decoded_v2.into_vec().unwrap();
    assert_eq!(items_v2.len(), 1);
    assert_eq!(Seqner::from_matter(&items_v2[0].0).unwrap(), Seqner::new(6));
    assert_eq!(items_v2[0].1, saider);

    // SealSourceTriples V1 (`-I`) & V2 (`-T`)
    let v1_triples =
        SealSourceTriples::from_v1_triples(&[(prefix.clone(), Seqner::new(2), saider.clone())])
            .unwrap();
    let mut v1_t_wire = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&v1_triples, &mut v1_t_wire).unwrap();
    assert!(v1_t_wire.starts_with(b"-IAB"));
    let (CesrGroup::SealSourceTriples(dec_t1), _) = CesrGroup::parse(&v1_t_wire).unwrap() else {
        panic!("expected SealSourceTriples");
    };
    let items_t1 = dec_t1.into_vec().unwrap();
    assert_eq!(items_t1.len(), 1);
    assert_eq!(items_t1[0].0, prefix.to_wide());
    assert_eq!(
        items_t1[0].1,
        Seqner::new(2).to_v1_matter().unwrap().to_wide()
    );
    assert_eq!(items_t1[0].2, saider);

    let v2_triples =
        SealSourceTriples::from_v2_triples(&[(prefix.clone(), Number::new(2), saider.clone())])
            .unwrap();
    let mut v2_t_wire = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&v2_triples, &mut v2_t_wire).unwrap();
    assert!(v2_t_wire.starts_with(b"-T"));
    let (CesrGroup::SealSourceTriples(dec_t2), _) = CesrGroup::parse_v2(&v2_t_wire).unwrap() else {
        panic!("expected V2 SealSourceTriples");
    };
    let items_t2 = dec_t2.into_vec().unwrap();
    assert_eq!(items_t2.len(), 1);
    assert_eq!(items_t2[0].0, prefix.to_wide());
    assert_eq!(items_t2[0].1, Number::new(2).to_matter().unwrap().to_wide());
    assert_eq!(items_t2[0].2, saider);
}

/// keripy reads the prefix of `-I`/`-T` with `Prefixer`, whose `PreDex` holds digest codes too
/// (`parsing.py:2295`).
#[test]
fn seal_source_triples_carry_basic_and_self_addressing_prefixes() {
    let saider = sample_saider(0xAA);
    let basic = sample_prefixer(0x11);
    let self_addressing = sample_digest(0x22);
    assert!(self_addressing.to_qb64().starts_with('E'));
    let seqner = Seqner::new(7);
    let number = Number::new(7);

    let v1_groups = [
        SealSourceTriples::from_v1_triples(&[(basic.clone(), seqner.clone(), saider.clone())]),
        SealSourceTriples::from_v1_triples(&[(
            self_addressing.clone(),
            seqner.clone(),
            saider.clone(),
        )]),
    ];
    let v2_groups = [
        SealSourceTriples::from_v2_triples(&[(basic.clone(), number, saider.clone())]),
        SealSourceTriples::from_v2_triples(&[(self_addressing.clone(), number, saider.clone())]),
    ];
    let prefixes = [basic.to_wide(), self_addressing.to_wide()];
    for ((prefix, v1), v2) in prefixes.iter().zip(v1_groups).zip(v2_groups) {
        let v1_wire = wire_v1(&v1.unwrap()).unwrap();
        let (CesrGroup::SealSourceTriples(parsed), _) = CesrGroup::parse(&v1_wire).unwrap() else {
            panic!("expected SealSourceTriples");
        };
        let v1_sn = seqner.to_v1_matter().unwrap().to_wide().into_static();
        assert_eq!(
            parsed.into_vec().unwrap(),
            [(prefix.clone().into_static(), v1_sn, saider.clone())]
        );

        let v2_wire = wire_v2(&v2.unwrap()).unwrap();
        let (CesrGroup::SealSourceTriples(parsed_v2), _) = CesrGroup::parse_v2(&v2_wire).unwrap()
        else {
            panic!("expected SealSourceTriples");
        };
        let v2_sn = number.to_matter().unwrap().to_wide().into_static();
        assert_eq!(
            parsed_v2.into_vec().unwrap(),
            [(prefix.clone().into_static(), v2_sn, saider.clone())]
        );
    }

    // One group of both classes through wide prefixes.
    let sn = seqner.to_v1_matter().unwrap();
    let mixed = SealSourceTriples::from_triples(
        &prefixes.map(|prefix| (prefix, sn.to_wide(), saider.clone())),
    )
    .unwrap();
    assert_eq!((mixed.count(), mixed.version()), (2, CesrVersion::V1));

    // Neither a key nor a digest.
    let salt = sample_noncer(0x33);
    for refused in [
        SealSourceTriples::from_v1_triples(&[(salt.clone(), seqner, saider.clone())]),
        SealSourceTriples::from_v2_triples(&[(salt.clone(), number, saider.clone())]),
        SealSourceTriples::from_triples(&[(salt, sn.to_wide(), saider)]),
    ] {
        assert!(matches!(
            refused,
            Err(ParseError::UnexpectedCodeType {
                expected: "VerKeyCode or DigestCode",
                ..
            })
        ));
    }
}

#[test]
fn sequence_number_codes_decide_one_version_per_group() {
    let saider = sample_saider(0xAA);
    let prefix = sample_prefixer(0x11);
    let v1 = Seqner::new(3).to_v1_matter().unwrap();
    let v2 = Number::new(3).to_matter().unwrap();
    let couples = |numbers: &[Matter<'_, MatterCode>]| {
        let couples: Vec<_> = numbers
            .iter()
            .map(|number| (number.clone(), saider.clone()))
            .collect();
        SealSourceCouples::from_couples(&couples)
    };
    let triples = |numbers: &[Matter<'_, MatterCode>]| {
        let triples: Vec<_> = numbers
            .iter()
            .map(|number| (prefix.clone(), number.clone(), saider.clone()))
            .collect();
        SealSourceTriples::from_triples(&triples)
    };

    for (numbers, version) in [
        (vec![], CesrVersion::V1),
        (vec![v1.to_wide(), v1.to_wide()], CesrVersion::V1),
        (vec![v2.to_wide(), v2.to_wide()], CesrVersion::V2),
    ] {
        assert_eq!(couples(&numbers).unwrap().version(), version);
        assert_eq!(triples(&numbers).unwrap().version(), version);
    }
    for (numbers, from, to) in [
        (
            [v1.to_wide(), v2.to_wide()],
            CesrVersion::V1,
            CesrVersion::V2,
        ),
        (
            [v2.to_wide(), v1.to_wide()],
            CesrVersion::V2,
            CesrVersion::V1,
        ),
    ] {
        assert_eq!(
            couples(&numbers).unwrap_err(),
            mismatch("SealSourceCouples", from, to)
        );
        assert_eq!(
            triples(&numbers).unwrap_err(),
            mismatch("SealSourceTriples", from, to)
        );
    }

    let not_a_number = [saider.to_wide()];
    for refused in [
        couples(&not_a_number).unwrap_err(),
        triples(&not_a_number).unwrap_err(),
    ] {
        let ParseError::Number(source) = refused else {
            panic!("expected a number error, got {refused:?}");
        };
        assert!(matches!(*source, NumberError::Code(_)));
    }
}

#[test]
fn version_sensitive_groups_refuse_the_other_versions_counters() {
    let saider = sample_saider(0xAA);
    let prefix = sample_prefixer(0x11);
    let (one, two) = (CesrVersion::V1, CesrVersion::V2);

    let couples_v1 =
        SealSourceCouples::from_v1_couples(&[(Seqner::new(0), saider.clone())]).unwrap();
    let couples_v2 =
        SealSourceCouples::from_v2_couples(&[(Number::new(0), saider.clone())]).unwrap();
    assert_eq!(
        wire_v2(&couples_v1),
        Err(mismatch("SealSourceCouples", one, two))
    );
    assert_eq!(
        wire_v1(&couples_v2),
        Err(mismatch("SealSourceCouples", two, one))
    );

    let triples_v1 =
        SealSourceTriples::from_v1_triples(&[(prefix.clone(), Seqner::new(0), saider.clone())])
            .unwrap();
    let triples_v2 =
        SealSourceTriples::from_v2_triples(&[(prefix, Number::new(0), saider.clone())]).unwrap();
    assert_eq!(
        wire_v2(&triples_v1),
        Err(mismatch("SealSourceTriples", one, two))
    );
    assert_eq!(
        wire_v1(&triples_v2),
        Err(mismatch("SealSourceTriples", two, one))
    );

    // The version survives parsing, through the version-independent sum too.
    let parsed_v1 = CesrGroup::parse(&wire_v1(&couples_v1).unwrap()).unwrap().0;
    let parsed_v2 = CesrGroup::parse_v2(&wire_v2(&couples_v2).unwrap())
        .unwrap()
        .0;
    assert_eq!(
        wire_v2(&parsed_v1),
        Err(mismatch("SealSourceCouples", one, two))
    );
    assert_eq!(
        wire_v1(&parsed_v2),
        Err(mismatch("SealSourceCouples", two, one))
    );
    assert_eq!(wire_v1(&parsed_v1), wire_v1(&couples_v1));
    assert_eq!(wire_v2(&parsed_v2), wire_v2(&couples_v2));

    // Nested `-A` counters are written in the group's own version.
    let sigs = ControllerIdxSigs::from_indexed_signatures(&[sample_siger(0)]).unwrap();
    let endorsement = TransIdxSigGroups::from_groups(&[(
        sample_digest(0x10).to_wide(),
        Seqner::new(0).to_v1_matter().unwrap().to_wide(),
        saider,
        sigs,
    )])
    .unwrap();
    assert_eq!(
        wire_v2(&endorsement),
        Err(mismatch("TransIdxSigGroups", one, two))
    );

    // V2-only families have no V1 encoding but through the sum.
    let quadruples = BlindedStateQuadruples::from_quadruples(&[]).unwrap();
    assert_eq!(
        wire_v1(&CesrGroup::BlindedStateQuadruples(quadruples)),
        Err(mismatch("V2-only group type", two, one))
    );
}

#[test]
fn frames_refuse_the_other_versions_counters() {
    let material = |version| {
        let sigs = ControllerIdxSigs::from_indexed_signatures(&[sample_siger(0)]).unwrap();
        match version {
            CesrVersion::V1 => wire_v1(&sigs).unwrap().freeze(),
            CesrVersion::V2 => wire_v2(&sigs).unwrap().freeze(),
        }
    };
    let pather = Pather::from_parts(&["e", "acdc"]).unwrap();
    for (version, other) in [
        (CesrVersion::V1, CesrVersion::V2),
        (CesrVersion::V2, CesrVersion::V1),
    ] {
        let pathed =
            PathedMaterialCouples::from_pathed_material(&pather, &material(version), version)
                .unwrap();
        let attachment = AttachmentGroup::from_raw_bytes(material(version), version).unwrap();
        let generic = GenericGroup::from_raw_bytes(material(version), version).unwrap();
        assert_eq!(attachment.version(), version);
        let (accepted, refused) = match version {
            CesrVersion::V1 => (
                [wire_v1(&pathed), wire_v1(&attachment), wire_v1(&generic)],
                [wire_v2(&pathed), wire_v2(&attachment), wire_v2(&generic)],
            ),
            CesrVersion::V2 => (
                [wire_v2(&pathed), wire_v2(&attachment), wire_v2(&generic)],
                [wire_v1(&pathed), wire_v1(&attachment), wire_v1(&generic)],
            ),
        };
        let names = ["PathedMaterialCouples", "AttachmentGroup", "GenericGroup"];
        for ((matching, crossed), name) in accepted.into_iter().zip(refused).zip(names) {
            assert_eq!(crossed, Err(mismatch(name, version, other)));
            let wire = matching.unwrap();
            let (parsed, _) = match version {
                CesrVersion::V1 => CesrGroup::parse(&wire).unwrap(),
                CesrVersion::V2 => CesrGroup::parse_v2(&wire).unwrap(),
            };
            let recrossed = match version {
                CesrVersion::V1 => wire_v2(&parsed),
                CesrVersion::V2 => wire_v1(&parsed),
            };
            assert_eq!(recrossed, Err(mismatch(name, version, other)));
        }
    }
}

#[test]
fn version_neutral_groups_transcode_losslessly() {
    let sigers = [sample_siger(0), sample_siger(1)];
    let cigar = MatterBuilder::new()
        .with_code(SignatureCode::Ed25519Sig)
        .with_raw(vec![0x44; 64])
        .unwrap()
        .build()
        .unwrap();
    for group in [
        CesrGroup::ControllerIdxSigs(ControllerIdxSigs::from_indexed_signatures(&sigers).unwrap()),
        CesrGroup::WitnessIdxSigs(WitnessIdxSigs::from_indexed_signatures(&sigers).unwrap()),
        CesrGroup::NonTransReceiptCouples(
            NonTransReceiptCouples::from_couples(&[(sample_prefixer(0x11), cigar)]).unwrap(),
        ),
    ] {
        let v1 = wire_v1(&group).unwrap();
        let v2 = wire_v2(&CesrGroup::parse(&v1).unwrap().0).unwrap();
        assert_eq!(v1[4..], v2[4..]);
        assert_eq!(wire_v1(&CesrGroup::parse_v2(&v2).unwrap().0).unwrap(), v1);
    }
}

#[test]
fn blindable_state_quadruples_bound_sextuples_and_typed_media_roundtrip_v2() {
    let blind_d = sample_digest(0x21);
    let uuid = sample_noncer(0x22);
    let acdc_nonce = sample_noncer(0x23);
    let state_label = Labeler::from_text("issued").unwrap();

    let quadruple = BlindedStateQuadruple {
        blid: blind_d.clone(),
        uuid: uuid.clone(),
        acdc: acdc_nonce.clone(),
        state: state_label.clone(),
    };
    let quads = BlindedStateQuadruples::from_quadruples(from_ref(&quadruple)).unwrap();
    let mut quad_wire = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&quads, &mut quad_wire).unwrap();
    assert!(quad_wire.starts_with(b"-a"));
    let (CesrGroup::BlindedStateQuadruples(parsed_quads), rest) =
        CesrGroup::parse_v2(&quad_wire).unwrap()
    else {
        panic!("expected BlindedStateQuadruples");
    };
    assert!(rest.is_empty());
    assert_eq!(parsed_quads.into_vec().unwrap(), [quadruple]);

    let sextuple = BoundStateSextuple {
        blid: blind_d.clone(),
        uuid: uuid.clone(),
        acdc: acdc_nonce,
        state: state_label,
        bound_sn: Number::new(4),
        bound_said: sample_noncer(0x24),
    };
    let sexts = BoundStateSextuples::from_sextuples(from_ref(&sextuple)).unwrap();
    let mut sext_wire = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&sexts, &mut sext_wire).unwrap();
    assert!(sext_wire.starts_with(b"-b"));
    let (CesrGroup::BoundStateSextuples(parsed_sexts), rest2) =
        CesrGroup::parse_v2(&sext_wire).unwrap()
    else {
        panic!("expected BoundStateSextuples");
    };
    assert!(rest2.is_empty());
    assert_eq!(parsed_sexts.into_vec().unwrap(), [sextuple]);

    let typed_media = TypedMediaQuadruple {
        blid: blind_d,
        uuid,
        mt: Labeler::from_text("application/cesr").unwrap(),
        mv: sample_texter(b"abc123"),
    };
    let media = TypedMediaQuadruples::from_quadruples(from_ref(&typed_media)).unwrap();
    let mut media_wire = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&media, &mut media_wire).unwrap();
    assert!(media_wire.starts_with(b"-c"));
    let (CesrGroup::TypedMediaQuadruples(parsed_media), rest3) =
        CesrGroup::parse_v2(&media_wire).unwrap()
    else {
        panic!("expected TypedMediaQuadruples");
    };
    assert!(rest3.is_empty());
    let media_elements = parsed_media.into_vec().unwrap();
    assert_eq!(media_elements[0].mt.text().unwrap(), "application/cesr");
    assert_eq!(media_elements, [typed_media]);
}

#[test]
fn pathed_material_and_attachment_frames_validate_alignment_and_nest() {
    // Non-quadlet-aligned raw bytes MUST fail at construction time (`ParseError::Misaligned`)!
    assert!(matches!(
        AttachmentGroup::from_raw_bytes(Bytes::from_static(b"ABC"), CesrVersion::V1),
        Err(ParseError::Misaligned { len: 3, unit: 4 })
    ));

    let sig_group = ControllerIdxSigs::from_indexed_signatures(&[sample_siger(0)]).unwrap();
    let mut sig_group_v1 = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&sig_group, &mut sig_group_v1).unwrap();

    let pather = Pather::from_parts(&["e", "acdc"]).unwrap();
    let pathed_v1 =
        PathedMaterialCouples::from_pathed_material(&pather, &sig_group_v1, CesrVersion::V1)
            .unwrap();
    let mut pathed_v1_wire = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&pathed_v1, &mut pathed_v1_wire).unwrap();
    assert!(pathed_v1_wire.starts_with(b"-L"));
    assert!(pathed_v1.raw_bytes().starts_with(b"4AACA-e-acdc-AAB"));

    let outer_v1 =
        AttachmentGroup::from_raw_bytes(pathed_v1_wire.freeze(), CesrVersion::V1).unwrap();
    let outer_wire = wire_v1(&outer_v1).unwrap();
    assert!(outer_wire.starts_with(b"-V"));

    // The couple reads back out of the envelope: its path, then the material at that path.
    let (CesrGroup::AttachmentGroup(outer), rest) = CesrGroup::parse(&outer_wire).unwrap() else {
        panic!("expected AttachmentGroup");
    };
    assert!(rest.is_empty());
    let inner: Vec<CesrGroup> = outer.into_iter().collect::<Result<_, _>>().unwrap();
    let [CesrGroup::PathedMaterialCouples(couple)] = inner.as_slice() else {
        panic!("expected one PathedMaterialCouples, got {inner:?}");
    };
    let path: Pather<'_> = MatterBuilder::new()
        .from_qualified_base64(couple.raw_bytes())
        .unwrap()
        .narrow()
        .unwrap();
    assert_eq!(path.path().unwrap(), "/e/acdc");
    let material = &couple.raw_bytes()[path.to_qb64().len()..];
    let (CesrGroup::ControllerIdxSigs(sigs), after_material) = CesrGroup::parse(material).unwrap()
    else {
        panic!("expected ControllerIdxSigs");
    };
    assert!(after_material.is_empty());
    assert_eq!(sigs.into_vec().unwrap(), [sample_siger(0)]);
}

/// Multi-signature post-quantum ML-DSA-65 IPEX grants and dossiers exceed the small counters.
#[test]
fn frames_promote_to_big_counters_past_4095_quadlets() {
    for (quadlets, big) in [(4095_usize, false), (4096, true)] {
        let payload = Bytes::from(vec![b'A'; quadlets * 4]);
        let (one, two) = (CesrVersion::V1, CesrVersion::V2);
        let pathed =
            |version| PathedMaterialCouples::from_raw_bytes(payload.clone(), version).unwrap();
        let attachment =
            |version| AttachmentGroup::from_raw_bytes(payload.clone(), version).unwrap();
        for (encoded, letter, version) in [
            (wire_v1(&pathed(one)), 'L', one),
            (wire_v1(&attachment(one)), 'V', one),
            (wire_v2(&pathed(two)), 'P', two),
            (wire_v2(&attachment(two)), 'C', two),
        ] {
            let wire = encoded.unwrap();
            let head = if big {
                format!("--{letter}AABAA")
            } else {
                format!("-{letter}__")
            };
            assert_eq!(&wire[..head.len()], head.as_bytes());
            let (parsed, rest) = match version {
                CesrVersion::V1 => CesrGroup::parse(&wire).unwrap(),
                CesrVersion::V2 => CesrGroup::parse_v2(&wire).unwrap(),
            };
            assert!(rest.is_empty());
            let parsed_payload = match (&parsed, letter) {
                (CesrGroup::PathedMaterialCouples(frame), 'L' | 'P') => frame.raw_bytes(),
                (CesrGroup::AttachmentGroup(frame), 'V' | 'C') => frame.raw_bytes(),
                _ => panic!("unexpected {parsed:?} for {letter}"),
            };
            assert_eq!(parsed_payload, payload);
        }
    }
}

#[test]
fn trans_idx_sig_groups_rejects_v2_number_and_read_number_rejects_vast_overflow() {
    let prefix_diger = sample_digest(0x41);
    let prefix = prefix_diger.to_wide();
    let v2_matter = Number::new(0).to_matter().unwrap();
    let v2_sn = v2_matter.to_wide();
    let said = sample_saider(0x42);
    let sigs = ControllerIdxSigs::from_indexed_signatures(&[sample_siger(0)]).unwrap();
    let err = TransIdxSigGroups::from_groups(&[(prefix, v2_sn, said, sigs)]).unwrap_err();
    assert!(matches!(
        err,
        ParseError::VersionMismatch {
            group: "TransIdxSigGroups",
            group_version: CesrVersion::V1,
            target_version: CesrVersion::V2,
        }
    ));

    // Untrusted V2 `-b` (`BoundStateSextuples`) carrying a 17-byte `Vast` number `UBAA...`
    // (`2^132 > u128::MAX`) in `bound_sn` must fail cleanly with `ParseError::Number(ExceedsU128)`
    // rather than silently wrapping `<< 8`.
    let blid = sample_digest(0x43).to_qb64();
    let uuid = sample_noncer(0x44).to_qb64();
    let acdc = sample_noncer(0x45).to_qb64();
    let state = Labeler::from_text("issued").unwrap().to_qb64();
    let vast_overflow = "UBAAAAAAAAAAAAAAAAAAAAAA";
    let bound_said = sample_noncer(0x46).to_qb64();
    let payload = format!("{blid}{uuid}{acdc}{state}{vast_overflow}{bound_said}");
    assert_eq!(payload.len() % 4, 0);
    let quadlets = payload.len() / 4;
    let b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let c0 = char::from(b64[(quadlets >> 6) & 0x3f]);
    let c1 = char::from(b64[quadlets & 0x3f]);
    let wire = format!("-b{c0}{c1}{payload}");
    let (CesrGroup::BoundStateSextuples(parsed), rest) =
        CesrGroup::parse_v2(wire.as_bytes()).unwrap()
    else {
        panic!("expected V2 BoundStateSextuples frame");
    };
    assert!(rest.is_empty());
    let iter_err = parsed.into_vec().unwrap_err();
    assert!(matches!(iter_err, ParseError::Number(_)));
    let source = std::error::Error::source(&iter_err)
        .and_then(|inner| inner.downcast_ref::<NumberError>())
        .expect("unboxed NumberError source");
    assert_eq!(*source, NumberError::ExceedsU128);
}
