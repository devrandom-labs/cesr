//! Red-team suite for the qb64 text writers: `Matter::to_qb64` and
//! `Indexer::to_qb64` build their `String` without the byte writer, so the
//! two must spell every primitive alike and the reader must take it back.

use std::error::Error;

use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::indexer::{Indexer, IndexerBuilder};
use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
use cesr::core::primitives::{Labeler, Number};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

/// The text and byte writers agree, and the reader restores the primitive.
fn assert_one_spelling<C: CesrCode>(matter: &Matter<'_, C>) -> TestResult {
    let text = matter.to_qb64();
    assert_eq!(text.as_bytes(), matter.to_qb64b());
    let read = MatterBuilder::new().from_qualified_base64(text.as_bytes())?;
    assert_eq!(read.raw(), matter.raw(), "{text}");
    assert_eq!(read.soft(), matter.soft(), "{text}");
    assert_eq!(read.to_qb64(), text);
    Ok(())
}

/// Raw bytes that differ at every position, leading with a set high bit.
fn ramp(width: usize) -> Vec<u8> {
    (0..width)
        .map(|index| u8::try_from((index * 37 + 0xF1) % 256).unwrap_or_default())
        .collect()
}

#[test]
fn fixed_size_primitives_have_one_spelling() -> TestResult {
    for (code, width) in [
        (VerKeyCode::Ed25519, 32),
        (VerKeyCode::Ed25519N, 32),
        (VerKeyCode::ECDSA256k1, 33),
        (VerKeyCode::ECDSA256r1N, 33),
        (VerKeyCode::Ed448, 57),
        (VerKeyCode::MlDsa44, 1312),
        (VerKeyCode::MlDsa65N, 1952),
        (VerKeyCode::MlDsa87, 2592),
        (VerKeyCode::SlhDsaShake192s, 48),
        (VerKeyCode::SlhDsaShake256sN, 64),
    ] {
        for raw in [vec![0; width], vec![0xFF; width], ramp(width)] {
            assert_one_spelling(
                &MatterBuilder::new()
                    .with_code(code)
                    .with_raw(raw)?
                    .build()?,
            )?;
        }
    }
    for (code, width) in [(DigestCode::Blake3_256, 32), (DigestCode::SHA3_512, 64)] {
        assert_one_spelling(
            &MatterBuilder::new()
                .with_code(code)
                .with_raw(ramp(width))?
                .build()?,
        )?;
    }
    for value in [0, 1, 0xFFFF, 0x1_0000, u128::from(u64::MAX), u128::MAX] {
        assert_one_spelling(&Number::new(value).to_matter()?)?;
    }
    Ok(())
}

/// Lead bytes, the 192-byte encoder block and the small-to-big promotion all
/// fall at length boundaries.
#[test]
fn labels_have_one_spelling_at_every_block_boundary() -> TestResult {
    let lengths = (0..=20)
        .chain(188..=200)
        .chain(380..=388)
        .chain(12_280..=12_292)
        .chain(16_376..=16_388);
    for length in lengths {
        for unit in ["z", "A", "~"] {
            let text = unit.repeat(length);
            let label = Labeler::from_text(&text)?;
            assert_one_spelling(&label)?;
            assert_eq!(label.text()?, text);
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn any_label_text_has_one_spelling(text in "\\PC{0,300}") {
        let label = Labeler::from_text(&text).map_err(|e| TestCaseError::fail(e.to_string()))?;
        assert_one_spelling(&label).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }

    #[test]
    fn any_indexed_signature_has_one_spelling(
        raw in proptest::collection::vec(any::<u8>(), 64),
        index in prop_oneof![Just(0_u32), Just(1), Just(62), Just(63), 0_u32..64],
    ) {
        let built = || -> Fallible<Indexer<'static>> {
            Ok(IndexerBuilder::new()
                .with_code(IndexedSigCode::Ed25519)
                .with_index(index)?
                .with_raw(raw.clone())?)
        };
        let signature = built().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut bytes = Vec::new();
        signature.append_qb64(&mut bytes);
        prop_assert_eq!(signature.to_qb64().into_bytes(), bytes);
    }
}
