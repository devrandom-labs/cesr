//! Red-team suite for `W0-5b`: ACDC attribute aggregates (`AGID`), bulk
//! issuance aggregates, and the sans-IO `did:webs` parser, projector and
//! resolver.
//!
//! Three `World`s, none sharing code with `src/`:
//! - an aggregate is a list of member digests, and its `AGID` is the digest
//!   of the JSON list `[placeholder, member…]` rendered here by hand;
//! - a `did:webs` identifier is validated character by character from the
//!   `did:web` rules (DNS host that is not an address, percent-encoded port,
//!   traversal-free path, exactly one terminal AID);
//! - a DID document is the text this file renders from a key list and a
//!   threshold, and a resolver verifies exactly that text.
#![cfg(feature = "wire")]

use std::error::Error;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::{Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair};
use keri::{
    AgidElement, AgidError, AttributeAggregate, BulkCredentialSlot, BulkIssuanceAggregate,
    DidLifecycleStatus, DidWebsError, DidWebsLimits, DidWebsPathPolicy, DidWebsProjector,
    DidWebsResolver, DidWebsUri, KeyState, KeyStateSnapshot, Signed, VerifiedDidWebsDocument,
};
use keri_codec::{
    AcdcBuilder, BuilderError, CodecError, Deserialize, InceptionBuilder, JsonLimits,
    JsonObjectView, RotationBuilder, SerializedEvent,
};
use keri_events::threshold::{Weight, WeightedThreshold};
use keri_events::{
    Acdc, BasicPrefix, Digest, Identifier, KeriEvent, Said, SigningThreshold, VerifyingKey,
};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestRunner;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
/// Same-width stand-in for a 44-character Blake3-256 SAID.
const PLACEHOLDER: &str = "############################################";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BODY_LIMIT: usize = 16_384;

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

fn checked<T>(outcome: Fallible<T>) -> Result<T, TestCaseError> {
    outcome.map_err(|error| TestCaseError::fail(error.to_string()))
}

// ── World: aggregates ──────────────────────────────────────────────────────

/// Characters in the text form of a digest under `code`.
const fn world_width(code: DigestCode) -> usize {
    match code {
        DigestCode::Blake3_256
        | DigestCode::Blake2b_256
        | DigestCode::Blake2s_256
        | DigestCode::SHA3_256
        | DigestCode::SHA2_256 => 44,
        DigestCode::Blake3_512
        | DigestCode::Blake2b_512
        | DigestCode::SHA3_512
        | DigestCode::SHA2_512 => 88,
    }
}

/// The `AGID` of `members`: the digest of the JSON list whose first item is
/// the placeholder and whose other items are the member digests in order.
fn world_agid(code: DigestCode, members: &[String]) -> Fallible<String> {
    let listed = members.iter().fold(
        format!("[\"{}\"", "#".repeat(world_width(code))),
        |list, member| format!("{list},\"{member}\""),
    );
    Ok(Saider::digest(code, format!("{listed}]").as_bytes())?.to_qb64())
}

/// A selectively disclosable block `{"d":…,<members>}` sealed by hand, and
/// its digest.
fn block(members: &str) -> Fallible<(String, Digest<'static>)> {
    let template = format!("{{\"d\":\"{PLACEHOLDER}\",{members}}}");
    let said = Saider::digest(DigestCode::Blake3_256, template.as_bytes())?;
    let sealed = template.replacen(PLACEHOLDER, &said.to_qb64(), 1);
    Ok((sealed, Digest::from_matter(said)))
}

/// What an aggregate judgment said, in comparable form.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Told {
    Aggregate { agid: String, members: Vec<String> },
    Empty,
    Codec,
    Mismatch { expected: String, computed: String },
    Other,
}

fn told_error(error: AgidError) -> Told {
    match error {
        AgidError::EmptyElements => Told::Empty,
        AgidError::Codec(_) => Told::Codec,
        AgidError::Mismatch { expected, computed } => Told::Mismatch { expected, computed },
        AgidError::Placeholder(_) | AgidError::Digest(_) => Told::Other,
    }
}

fn told(outcome: Result<AttributeAggregate, AgidError>) -> Told {
    outcome.map_or_else(told_error, |aggregate| Told::Aggregate {
        agid: aggregate.agid().to_qb64(),
        members: aggregate
            .element_digests()
            .iter()
            .map(|digest| digest.to_qb64())
            .collect(),
    })
}

fn told_bulk(outcome: Result<BulkIssuanceAggregate, AgidError>) -> Told {
    outcome.map_or_else(told_error, |aggregate| Told::Aggregate {
        agid: aggregate.agid().to_qb64(),
        members: aggregate
            .credential_saids()
            .iter()
            .map(|said| said.to_qb64())
            .collect(),
    })
}

/// A World aggregate: hand-sealed blocks and their digests, in order.
struct WorldAggregate {
    blocks: Vec<String>,
    digests: Vec<Digest<'static>>,
}

impl WorldAggregate {
    fn new(values: &[String]) -> Fallible<Self> {
        let sealed = values
            .iter()
            .zip(0_u32..)
            .map(|(value, position)| block(&format!("\"n\":{position},\"v\":\"{value}\"")))
            .collect::<Fallible<Vec<_>>>()?;
        let (blocks, digests) = sealed.into_iter().unzip();
        Ok(Self { blocks, digests })
    }

    fn members(&self) -> Vec<String> {
        self.digests.iter().map(|digest| digest.to_qb64()).collect()
    }

    fn agid(&self) -> Fallible<String> {
        world_agid(DigestCode::Blake3_256, &self.members())
    }

    fn claimed(&self) -> Fallible<Digest<'static>> {
        let members = self.members();
        let listed = members
            .iter()
            .fold(format!("[\"{PLACEHOLDER}\""), |list, member| {
                format!("{list},\"{member}\"")
            });
        Ok(Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            format!("{listed}]").as_bytes(),
        )?))
    }

    /// Member `at`, in full when `shown` and as its digest otherwise.
    fn element(&self, at: usize, shown: bool) -> Fallible<AgidElement<'_>> {
        if shown {
            let text = self.blocks.get(at).ok_or("no such block")?;
            return Ok(AgidElement::DisclosedBlock(text));
        }
        let digest = self.digests.get(at).ok_or("no such digest")?;
        Ok(AgidElement::CompactedDigest(digest.clone()))
    }

    /// The members at `order`, each shown or hidden as `mask` says.
    fn elements(&self, order: &[usize], mask: &[bool]) -> Fallible<Vec<AgidElement<'_>>> {
        order
            .iter()
            .map(|at| self.element(*at, mask.get(*at).copied().unwrap_or(false)))
            .collect()
    }

    /// What the World says of the members at `order` against this
    /// aggregate's `AGID`.
    fn expected(&self, order: &[usize]) -> Fallible<Told> {
        let members = self.members();
        let listed = order
            .iter()
            .map(|at| members.get(*at).cloned().ok_or("no such member"))
            .collect::<Result<Vec<_>, _>>()?;
        if listed.is_empty() {
            return Ok(Told::Empty);
        }
        let computed = world_agid(DigestCode::Blake3_256, &listed)?;
        let expected = self.agid()?;
        if computed == expected {
            return Ok(Told::Aggregate {
                agid: expected,
                members: listed,
            });
        }
        Ok(Told::Mismatch { expected, computed })
    }

    /// The judge and the World on the members at `order`.
    fn compare(&self, order: &[usize], mask: &[bool]) -> Fallible<(Told, Told)> {
        let observed = told(AttributeAggregate::verify_disclosure(
            &self.claimed()?,
            &self.elements(order, mask)?,
            JSON,
        ));
        Ok((observed, self.expected(order)?))
    }
}

/// Every list the World tries against one aggregate: the honest disclosure,
/// a swap, a shortened list, a lengthened list and a repeated member.
fn world_orders(count: usize, first: usize, second: usize) -> Vec<Vec<usize>> {
    let honest: Vec<usize> = (0..count).collect();
    let mut swapped = honest.clone();
    swapped.swap(first, second);
    let shortened: Vec<usize> = honest.iter().copied().skip(1).collect();
    let lengthened: Vec<usize> = honest.iter().copied().chain([first]).collect();
    let repeated: Vec<usize> = honest.iter().map(|_| first).collect();
    vec![honest, swapped, shortened, lengthened, repeated]
}

fn aggregate_case(
    values: &[String],
    mask: &[bool],
    picks: (Index, Index),
) -> Fallible<Vec<(Told, Told)>> {
    let world = WorldAggregate::new(values)?;
    let count = values.len();
    let (first, second) = (picks.0.index(count), picks.1.index(count));
    let mut pairs = world_orders(count, first, second)
        .iter()
        .map(|order| world.compare(order, mask))
        .collect::<Fallible<Vec<_>>>()?;
    let honest: Vec<usize> = (0..count).collect();
    let computed = told(AttributeAggregate::compute(
        DigestCode::Blake3_256,
        &world.elements(&honest, mask)?,
        JSON,
    ));
    pairs.push((computed, world.expected(&honest)?));
    Ok(pairs)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn any_disclosure_of_an_aggregate_verifies_and_any_other_list_does_not(
        values in proptest::collection::vec("[a-z0-9 ]{0,12}", 1..8),
        mask in proptest::collection::vec(any::<bool>(), 8),
        picks in (any::<Index>(), any::<Index>()),
    ) {
        for (observed, expected) in checked(aggregate_case(&values, &mask, picks))? {
            prop_assert_eq!(observed, expected);
        }
    }

    #[test]
    fn a_block_changed_after_sealing_is_never_a_member(
        values in proptest::collection::vec("[a-z0-9]{1,12}", 1..6),
        pick in any::<Index>(),
        position in any::<Index>(),
        replacement in 0x20_u8..0x7f,
    ) {
        let world = checked(WorldAggregate::new(&values))?;
        let at = pick.index(values.len());
        let honest = checked(world.blocks.get(at).cloned().ok_or_else(|| "no block".into()))?;
        let mut bytes = honest.clone().into_bytes();
        let target = position.index(bytes.len());
        let slot = checked(bytes.get_mut(target).ok_or_else(|| "no byte".into()))?;
        prop_assume!(*slot != replacement);
        *slot = replacement;
        let changed = checked(String::from_utf8(bytes).map_err(Into::into))?;
        let mut elements = checked(world.elements(&(0..values.len()).collect::<Vec<_>>(), &[]))?;
        let entry = checked(elements.get_mut(at).ok_or_else(|| "no element".into()))?;
        *entry = AgidElement::DisclosedBlock(&changed);
        let observed = told(AttributeAggregate::verify_disclosure(
            &checked(world.claimed())?,
            &elements,
            JSON,
        ));
        prop_assert_eq!(observed, Told::Codec, "{} became {}", honest, changed);
    }
}

// ── Aggregates: deterministic attacks ──────────────────────────────────────

fn three_blocks() -> Fallible<WorldAggregate> {
    WorldAggregate::new(&[
        String::from("alice@example.com"),
        String::from("+15551234567"),
        String::from("q z"),
    ])
}

#[test]
fn an_agid_is_the_hand_computed_digest_under_every_digest_code() -> TestResult {
    let world = three_blocks()?;
    let elements = world.elements(&[0, 1, 2], &[true, false, true])?;
    for code in [
        DigestCode::Blake3_256,
        DigestCode::Blake2b_256,
        DigestCode::Blake2s_256,
        DigestCode::SHA3_256,
        DigestCode::SHA2_256,
        DigestCode::Blake3_512,
        DigestCode::Blake2b_512,
        DigestCode::SHA3_512,
        DigestCode::SHA2_512,
    ] {
        assert_eq!(
            told(AttributeAggregate::compute(code, &elements, JSON)),
            Told::Aggregate {
                agid: world_agid(code, &world.members())?,
                members: world.members(),
            },
            "{code:?}"
        );
    }
    Ok(())
}

#[test]
fn an_agid_restated_under_another_digest_code_never_verifies() -> TestResult {
    let world = three_blocks()?;
    let honest = world.claimed()?;
    let elements = world.elements(&[0, 1, 2], &[true, true, true])?;
    for code in [
        DigestCode::Blake2b_256,
        DigestCode::Blake2s_256,
        DigestCode::SHA3_256,
        DigestCode::SHA2_256,
    ] {
        let recoded = Digest::from_matter(
            MatterBuilder::new()
                .with_code(code)
                .with_raw(honest.as_matter().raw().to_vec())?
                .build()?
                .into_static(),
        );
        assert_eq!(
            told(AttributeAggregate::verify_disclosure(
                &recoded, &elements, JSON
            )),
            Told::Mismatch {
                expected: recoded.to_qb64(),
                computed: world_agid(code, &world.members())?,
            },
            "{code:?}"
        );
    }
    Ok(())
}

#[test]
fn an_empty_aggregate_is_refused_everywhere() -> TestResult {
    let claimed = three_blocks()?.claimed()?;
    assert_eq!(
        told(AttributeAggregate::compute(
            DigestCode::Blake3_256,
            &[],
            JSON
        )),
        Told::Empty
    );
    assert_eq!(
        told(AttributeAggregate::verify_disclosure(&claimed, &[], JSON)),
        Told::Empty
    );
    assert_eq!(
        told_bulk(BulkIssuanceAggregate::compute(
            DigestCode::Blake3_256,
            &[],
            JSON
        )),
        Told::Empty
    );
    assert_eq!(
        told_bulk(BulkIssuanceAggregate::verify_disclosure(
            &claimed,
            &[],
            JSON
        )),
        Told::Empty
    );
    Ok(())
}

#[test]
fn a_disclosed_block_that_is_not_a_sealed_map_is_refused() -> TestResult {
    let world = three_blocks()?;
    let (sealed, digest) = block("\"k\":\"v\"")?;
    let said = digest.to_qb64();
    let other = world.members().first().cloned().ok_or("no member")?;
    for raw in [
        String::from("{\"k\":\"v\"}"),
        String::from("{}"),
        String::from("[]"),
        String::from("\"text\""),
        String::new(),
        format!("\"{said}\""),
        format!("{{\"d\":\"{other}\",\"k\":\"v\"}}"),
        format!("{{\"d\":\"{PLACEHOLDER}\",\"k\":\"v\"}}"),
        format!("{{\"k\":\"v\",\"d\":\"{said}\"}}"),
        format!("{{\"d\":\"{said}\",\"d\":\"{said}\",\"k\":\"v\"}}"),
        format!("{{\"d\":\"{said}\",\"k\":\"v\",\"k\":\"v\"}}"),
        format!("{sealed} "),
        format!(" {sealed}"),
        format!("{sealed}{sealed}"),
        sealed.replacen("\"v\"", "\"w\"", 1),
    ] {
        assert_eq!(
            told(AttributeAggregate::compute(
                DigestCode::Blake3_256,
                &[AgidElement::DisclosedBlock(&raw)],
                JSON,
            )),
            Told::Codec,
            "{raw}"
        );
    }
    assert_eq!(
        told(AttributeAggregate::compute(
            DigestCode::Blake3_256,
            &[AgidElement::DisclosedBlock(&sealed)],
            JSON,
        )),
        Told::Aggregate {
            agid: world_agid(DigestCode::Blake3_256, std::slice::from_ref(&said))?,
            members: vec![said],
        }
    );
    Ok(())
}

// ── Aggregates inside credentials ──────────────────────────────────────────

fn keyed(seed: u8, code: VerKeyCode) -> Fallible<Identifier<'static>> {
    let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
    Ok(Identifier::Basic(BasicPrefix::from_matter(
        pair.verfer(code)?.into_static(),
    )))
}

fn said_of(text: &str) -> Fallible<Said<'static>> {
    Ok(Said::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        text.as_bytes(),
    )?))
}

#[test]
fn a_credential_commits_to_its_aggregate_and_reads_back_the_same_agid() -> TestResult {
    let world = three_blocks()?;
    let agid = world.claimed()?;
    let built =
        AcdcBuilder::with_schema_said(keyed(0x61, VerKeyCode::Ed25519)?, said_of("schema")?)
            .aggregate_attributes(agid.clone())
            .build()?;
    let credential = Acdc::deserialize(built.as_bytes(), JSON)?;
    assert_eq!(credential.aggregate_attributes(), Some(&agid));
    assert!(credential.attributes().is_none());
    let committed = credential.aggregate_attributes().ok_or("no aggregate")?;
    assert_eq!(
        told(AttributeAggregate::verify_disclosure(
            committed,
            &world.elements(&[0, 1, 2], &[false, true, false])?,
            JSON
        )),
        Told::Aggregate {
            agid: world.agid()?,
            members: world.members(),
        }
    );
    assert_eq!(
        told(AttributeAggregate::verify_disclosure(
            committed,
            &world.elements(&[1, 0, 2], &[false, true, false])?,
            JSON
        )),
        world.expected(&[1, 0, 2])?
    );
    Ok(())
}

#[test]
fn an_agid_swapped_inside_a_sealed_credential_never_parses() -> TestResult {
    let world = three_blocks()?;
    let other = WorldAggregate::new(&[String::from("mallory@example.com")])?;
    let built =
        AcdcBuilder::with_schema_said(keyed(0x61, VerKeyCode::Ed25519)?, said_of("schema")?)
            .aggregate_attributes(world.claimed()?)
            .build()?;
    let wire = String::from_utf8(built.as_bytes().to_vec())?;
    let forged = wire.replacen(&world.agid()?, &other.agid()?, 1);
    assert_ne!(forged, wire);
    assert!(Acdc::deserialize(forged.as_bytes(), JSON).is_err());
    Ok(())
}

#[test]
fn an_aggregate_credential_takes_no_subject_nonce() -> TestResult {
    let nonce = MatterBuilder::new()
        .with_code(cesr::core::matter::code::NoncerCode::Salt128)
        .with_raw(vec![0x5A; 16])?
        .build()?
        .into_static();
    let built =
        AcdcBuilder::with_schema_said(keyed(0x61, VerKeyCode::Ed25519)?, said_of("schema")?)
            .subject_nonce(nonce)
            .aggregate_attributes(three_blocks()?.claimed()?)
            .build();
    assert!(matches!(
        built,
        Err(CodecError::Builder(
            BuilderError::AggregateForbidsSubjectNonce
        ))
    ));
    Ok(())
}

// ── Bulk issuance ──────────────────────────────────────────────────────────

/// Three private credentials of one bulk issuance, as wire bytes.
fn bulk_set() -> Fallible<Vec<Vec<u8>>> {
    [0x71_u8, 0x72, 0x73]
        .iter()
        .map(|seed| {
            let nonce = MatterBuilder::new()
                .with_code(cesr::core::matter::code::NoncerCode::Salt128)
                .with_raw(vec![*seed; 16])?
                .build()?
                .into_static();
            let built = AcdcBuilder::with_schema_said(
                keyed(0x61, VerKeyCode::Ed25519)?,
                said_of("bulk schema")?,
            )
            .nonce(nonce)
            .targeted_attributes(keyed(*seed, VerKeyCode::Ed25519)?, None)?
            .build()?;
            Ok(built.as_bytes().to_vec())
        })
        .collect()
}

fn saids_of(credentials: &[Vec<u8>]) -> Fallible<Vec<Said<'static>>> {
    credentials
        .iter()
        .map(|raw| Ok(Acdc::deserialize(raw, JSON)?.said().clone().into_static()))
        .collect()
}

#[test]
fn a_bulk_agid_is_the_hand_computed_digest_and_hides_siblings() -> TestResult {
    let set = bulk_set()?;
    let saids = saids_of(&set)?;
    let texts: Vec<String> = saids.iter().map(|said| said.to_qb64()).collect();
    let agid = world_agid(DigestCode::Blake3_256, &texts)?;
    let (first, second, third) = match (set.as_slice(), saids.as_slice()) {
        ([one, two, three], [said_one, said_two, said_three]) => {
            ((one, said_one), (two, said_two), (three, said_three))
        }
        _ => return Err("three credentials".into()),
    };
    let all = [
        BulkCredentialSlot::Disclosed(first.0),
        BulkCredentialSlot::Disclosed(second.0),
        BulkCredentialSlot::Disclosed(third.0),
    ];
    let whole = Told::Aggregate {
        agid: agid.clone(),
        members: texts,
    };
    assert_eq!(
        told_bulk(BulkIssuanceAggregate::compute(
            DigestCode::Blake3_256,
            &all,
            JSON
        )),
        whole
    );
    let claimed = Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        format!(
            "[\"{PLACEHOLDER}\",\"{}\",\"{}\",\"{}\"]",
            first.1.to_qb64(),
            second.1.to_qb64(),
            third.1.to_qb64()
        )
        .as_bytes(),
    )?);
    assert_eq!(claimed.to_qb64(), agid);
    let holder_view = [
        BulkCredentialSlot::Blinded(first.1.clone()),
        BulkCredentialSlot::Disclosed(second.0),
        BulkCredentialSlot::Blinded(third.1.clone()),
    ];
    assert_eq!(
        told_bulk(BulkIssuanceAggregate::verify_disclosure(
            &claimed,
            &holder_view,
            JSON
        )),
        whole
    );
    Ok(())
}

#[test]
fn a_bulk_disclosure_out_of_order_short_or_padded_never_verifies() -> TestResult {
    let set = bulk_set()?;
    let saids = saids_of(&set)?;
    let texts: Vec<String> = saids.iter().map(|said| said.to_qb64()).collect();
    let claimed = Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        format!(
            "[\"{PLACEHOLDER}\",{}]",
            texts
                .iter()
                .map(|text| format!("\"{text}\""))
                .collect::<Vec<_>>()
                .join(",")
        )
        .as_bytes(),
    )?);
    for order in [
        vec![1_usize, 0, 2],
        vec![2, 1, 0],
        vec![0, 1],
        vec![0],
        vec![0, 1, 2, 2],
        vec![0, 0, 0],
    ] {
        let slots = order
            .iter()
            .map(|at| {
                saids
                    .get(*at)
                    .cloned()
                    .map(BulkCredentialSlot::Blinded)
                    .ok_or("no such credential")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let listed = order
            .iter()
            .map(|at| texts.get(*at).cloned().ok_or("no such credential"))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            told_bulk(BulkIssuanceAggregate::verify_disclosure(
                &claimed, &slots, JSON
            )),
            Told::Mismatch {
                expected: claimed.to_qb64(),
                computed: world_agid(DigestCode::Blake3_256, &listed)?,
            },
            "{order:?}"
        );
    }
    Ok(())
}

#[test]
fn a_disclosed_credential_that_is_not_one_sealed_acdc_is_refused() -> TestResult {
    let set = bulk_set()?;
    let [first, second, _] = set.as_slice() else {
        return Err("three credentials".into());
    };
    let text = String::from_utf8(first.clone())?;
    let subject = keyed(0x71, VerKeyCode::Ed25519)?;
    let stranger = keyed(0x7F, VerKeyCode::Ed25519)?;
    let (Identifier::Basic(from), Identifier::Basic(to)) = (&subject, &stranger) else {
        return Err("basic identifiers".into());
    };
    let retargeted = text.replacen(&from.to_qb64(), &to.to_qb64(), 1);
    assert_ne!(retargeted, text);
    let doubled = [first.as_slice(), second.as_slice()].concat();
    for raw in [
        retargeted.as_bytes(),
        format!("{text} ").as_bytes(),
        format!(" {text}").as_bytes(),
        format!("{text}\n").as_bytes(),
        doubled.as_slice(),
        text.get(..text.len() - 1).ok_or("short")?.as_bytes(),
        b"{}".as_slice(),
        b"".as_slice(),
    ] {
        assert_eq!(
            told_bulk(BulkIssuanceAggregate::compute(
                DigestCode::Blake3_256,
                &[BulkCredentialSlot::Disclosed(raw)],
                JSON,
            )),
            Told::Codec,
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    Ok(())
}

// ── Fixture: signed KELs ───────────────────────────────────────────────────

struct Signer(KeyPair<Ed25519>);

impl Signer {
    fn new(seed: u8) -> Self {
        Self(KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]))
    }

    fn key(&self) -> Fallible<VerifyingKey<'static>> {
        Ok(VerifyingKey::from_matter(
            self.0.verfer(VerKeyCode::Ed25519)?.into_static(),
        ))
    }

    fn commitment(&self) -> Fallible<Digest<'static>> {
        Ok(Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            self.key()?.to_qb64().as_bytes(),
        )?))
    }

    fn sign_at(&self, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
        let signature = self.0.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)?
            .with_raw(signature.raw().to_vec())?;
        Ok(Siger::new(indexer))
    }
}

fn keys_of(signers: &[Signer]) -> Fallible<Vec<VerifyingKey<'static>>> {
    signers.iter().map(Signer::key).collect()
}

fn commitments_of(signers: &[Signer]) -> Fallible<Vec<Digest<'static>>> {
    signers.iter().map(Signer::commitment).collect()
}

struct Event {
    parsed: KeriEvent<'static>,
    raw: Vec<u8>,
}

impl Event {
    fn read(built: &SerializedEvent) -> Fallible<Self> {
        Ok(Self {
            parsed: KeriEvent::deserialize(built.as_bytes(), JSON)?.into_static(),
            raw: built.as_bytes().to_vec(),
        })
    }

    fn signed(&self, signers: &[Signer]) -> Fallible<Signed<'_>> {
        let sigs = signers
            .iter()
            .zip(0_u32..)
            .map(|(signer, index)| signer.sign_at(&self.raw, index))
            .collect::<Fallible<Vec<_>>>()?;
        Ok(Signed::from_host_asserted_parts(
            &self.parsed,
            &self.raw,
            sigs,
            vec![],
        ))
    }
}

fn identifier_text(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn halves(count: usize) -> Fallible<SigningThreshold> {
    let clause = (0..count)
        .map(|_| Weight::new(1, 2))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SigningThreshold::Weighted(WeightedThreshold::from_nested(
        vec![clause],
    )?))
}

/// One clause of `count` weights of one: each key alone meets it.
fn full_weights(count: usize) -> Fallible<SigningThreshold> {
    let clause = (0..count)
        .map(|_| Weight::new(1, 1))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SigningThreshold::Weighted(WeightedThreshold::from_nested(
        vec![clause],
    )?))
}

/// A controller whose every event passed the validating fold, published at
/// one `did:webs` identifier.
struct Subject {
    aid: Identifier<'static>,
    did: DidWebsUri,
    head: Event,
    states: Vec<KeyStateSnapshot>,
    signers: Vec<Signer>,
}

impl Subject {
    /// Incept under the keys seeded by `seeds`, committing to `next`.
    fn new(seeds: &[u8], next: &[u8], threshold: SigningThreshold) -> Fallible<Self> {
        let signers: Vec<Signer> = seeds.iter().map(|seed| Signer::new(*seed)).collect();
        let heirs: Vec<Signer> = next.iter().map(|seed| Signer::new(*seed)).collect();
        let built = InceptionBuilder::new()
            .keys(keys_of(&signers)?)
            .threshold(threshold)
            .next_keys(commitments_of(&heirs)?)
            .next_threshold(SigningThreshold::Simple(u64::try_from(heirs.len())?))
            .build()?;
        let icp = Event::read(&built)?;
        let state = KeyStateSnapshot::from(&KeyState::incept(&icp.signed(&signers)?)?);
        let aid = icp.parsed.prefix().clone();
        let did = DidWebsUri::parse(&format!(
            "did:webs:example.com%3A8443:orgs:acme:{}",
            identifier_text(&aid)
        ))?;
        Ok(Self {
            aid,
            did,
            head: icp,
            states: vec![state],
            signers,
        })
    }

    fn single(seed: u8) -> Fallible<Self> {
        Self::new(
            &[seed],
            &[seed.wrapping_add(100)],
            SigningThreshold::Simple(1),
        )
    }

    /// Rotate to the keys seeded by `seeds`, committing to `next`.
    fn rotate(&mut self, seeds: &[u8], next: &[u8]) -> Fallible<()> {
        let signers: Vec<Signer> = seeds.iter().map(|seed| Signer::new(*seed)).collect();
        let heirs: Vec<Signer> = next.iter().map(|seed| Signer::new(*seed)).collect();
        let built = RotationBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.parsed.said().clone())
            .keys(keys_of(&signers)?)
            .prior_witnesses(Vec::new())
            .sn(self.head.parsed.sn().value() + 1)
            .threshold(SigningThreshold::Simple(u64::try_from(signers.len())?))
            .next_keys(commitments_of(&heirs)?)
            .next_threshold(SigningThreshold::Simple(u64::try_from(heirs.len())?))
            .build()?;
        let rot = Event::read(&built)?;
        let advanced = {
            let mut state = self.state()?;
            state.ingest_mut(&rot.signed(&signers)?)?;
            KeyStateSnapshot::from(&state)
        };
        self.states.push(advanced);
        self.head = rot;
        self.signers = signers;
        Ok(())
    }

    fn state(&self) -> Fallible<KeyState<'_>> {
        Ok(self.states.last().ok_or("no state")?.view())
    }

    fn text(&self) -> String {
        identifier_text(&self.aid)
    }

    fn key_ids(&self) -> Fallible<Vec<String>> {
        Ok(keys_of(&self.signers)?
            .iter()
            .map(|key| key.to_qb64())
            .collect())
    }

    fn projected(&self, aliases: &[String]) -> Fallible<String> {
        Ok(DidWebsProjector::project_document(
            &self.did,
            &self.state()?,
            aliases,
        )?)
    }

    /// Judge `served` with no alias evidence.
    fn judged(&self, served: &str) -> Fallible<Seen> {
        Ok(seen(DidWebsResolver::verify_document(
            &self.did,
            &self.state()?,
            None,
            served.as_bytes(),
            BODY_LIMIT,
            JSON,
        )))
    }

    /// Judge `served` against the aliases `evidence` authorizes.
    fn judged_with(&self, evidence: &Acdc<'_>, served: &str) -> Fallible<Seen> {
        Ok(seen(DidWebsResolver::verify_designated_document(
            &self.did,
            &self.state()?,
            evidence,
            served.as_bytes(),
            DidWebsLimits::new(BODY_LIMIT, JSON),
        )))
    }
}

/// What the resolver said, in comparable form.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Verified {
        lifecycle: DidLifecycleStatus,
        version_sn: u128,
        aliases: Vec<String>,
    },
    InvalidDidUri,
    MissingRequiredPath,
    UnsupportedKey,
    UnsupportedThreshold,
    AidMismatch,
    Aliases,
    Malformed,
    Mismatch,
}

fn seen(outcome: Result<VerifiedDidWebsDocument, DidWebsError>) -> Seen {
    match outcome {
        Ok(verified) => Seen::Verified {
            lifecycle: verified.lifecycle,
            version_sn: verified.version_sn,
            aliases: verified.authorized_aliases,
        },
        Err(DidWebsError::InvalidDidUri) => Seen::InvalidDidUri,
        Err(DidWebsError::MissingRequiredPath) => Seen::MissingRequiredPath,
        Err(DidWebsError::UnsupportedJwkAlgorithm(_)) => Seen::UnsupportedKey,
        Err(DidWebsError::UnsupportedWeightedThreshold) => Seen::UnsupportedThreshold,
        Err(DidWebsError::AidMismatch) => Seen::AidMismatch,
        Err(DidWebsError::MissingOrInvalidDesignatedAliases) => Seen::Aliases,
        Err(DidWebsError::MalformedDidJson) => Seen::Malformed,
        Err(DidWebsError::DocumentStateMismatch) => Seen::Mismatch,
    }
}

const fn active(version_sn: u128) -> Seen {
    Seen::Verified {
        lifecycle: DidLifecycleStatus::Active,
        version_sn,
        aliases: Vec::new(),
    }
}

/// `document` without its top-level list member `name`, if it states one.
/// Only for lists of plain strings, which hold no `]`.
fn without_list(document: &str, name: &str) -> Fallible<String> {
    let Some((before, rest)) = document.split_once(&format!(",\"{name}\":[")) else {
        return Ok(String::from(document));
    };
    let (_, after) = rest.split_once(']').ok_or("an unclosed list")?;
    Ok(format!("{before}{after}"))
}

/// `document` with `member` as its last member, in place of any list the
/// document already states under that name.
fn with_member(document: &str, member: &str) -> Fallible<String> {
    let name = member.split('"').nth(1).ok_or("a member has a name")?;
    let without = without_list(document, name)?;
    let open = without.strip_suffix('}').ok_or("not a JSON object")?;
    Ok(format!("{open},{member}}}"))
}

// ── World: the DID document ────────────────────────────────────────────────

/// Base64url without padding, written out by hand.
fn base64url(bytes: &[u8]) -> Fallible<String> {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let packed = chunk
            .iter()
            .fold(0_u32, |bits, byte| (bits << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for position in 0..=chunk.len() {
            let digit = usize::try_from((packed >> (18 - 6 * position)) & 0x3F)?;
            text.push(char::from(*B64.get(digit).ok_or("beyond Base64")?));
        }
    }
    Ok(text)
}

fn world_key_method(did: &str, key: &VerifyingKey<'_>) -> Fallible<String> {
    let id = key.to_qb64();
    let coordinate = base64url(key.as_matter().raw())?;
    Ok(format!(
        "{{\"id\":\"#{id}\",\"type\":\"JsonWebKey\",\"controller\":\"{did}\",\
         \"publicKeyJwk\":{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{coordinate}\",\
         \"kid\":\"{id}\"}}}}"
    ))
}

fn world_conditional(subject: &Subject, proof: &str) -> String {
    format!(
        "{{\"id\":\"#{}\",\"type\":\"ConditionalProof2022\",\"controller\":\"{}\",{proof}}}",
        subject.text(),
        subject.did.as_str()
    )
}

/// The verification methods the World states for `subject`: one per key in
/// signing order, then `proof` as the conditional method when given.
fn world_methods(subject: &Subject, proof: Option<&str>) -> Fallible<Vec<String>> {
    let mut methods = keys_of(&subject.signers)?
        .iter()
        .map(|key| world_key_method(subject.did.as_str(), key))
        .collect::<Fallible<Vec<_>>>()?;
    methods.extend(proof.map(|stated| world_conditional(subject, stated)));
    Ok(methods)
}

/// The World's document over `methods`. It names, as `authentication` and
/// `assertionMethod`, the conditional proof alone when the methods state one,
/// else every key's method (did:webs v0.10.3, "Verification Relationships").
/// A document of no methods names nobody.
fn world_document(subject: &Subject, methods: &[String]) -> String {
    let conditional = methods
        .iter()
        .any(|method| method.contains("\"type\":\"ConditionalProof2022\""));
    let references: Vec<String> = if conditional {
        vec![format!("#{}", subject.text())]
    } else {
        methods
            .iter()
            .filter_map(|method| method.split('"').nth(3))
            .map(String::from)
            .collect()
    };
    let relationships = if references.is_empty() {
        String::new()
    } else {
        world_relationships(&references)
    };
    format!(
        "{{\"id\":\"{}\",\"verificationMethod\":[{}]{relationships}}}",
        subject.did.as_str(),
        methods.join(",")
    )
}

fn world_relationships(references: &[String]) -> String {
    let quoted: Vec<String> = references
        .iter()
        .map(|reference| format!("\"{reference}\""))
        .collect();
    let listed = quoted.join(",");
    format!(",\"authentication\":[{listed}],\"assertionMethod\":[{listed}]")
}

/// The conditional proof the World states for an m-of-n threshold.
fn world_counted(subject: &Subject, required: u64) -> Fallible<String> {
    let references: Vec<String> = subject
        .key_ids()?
        .iter()
        .map(|id| format!("\"#{id}\""))
        .collect();
    Ok(format!(
        "\"threshold\":{required},\"conditionThreshold\":[{}]",
        references.join(",")
    ))
}

/// The conditional proof the World states for one weighted clause whose
/// weights, scaled to the integer `scale`, are `weights`.
fn world_weighted(subject: &Subject, scale: u64, weights: &[u64]) -> Fallible<String> {
    let conditions: Vec<String> = subject
        .key_ids()?
        .iter()
        .zip(weights)
        .map(|(id, weight)| format!("{{\"condition\":\"#{id}\",\"weight\":{weight}}}"))
        .collect();
    Ok(format!(
        "\"threshold\":{scale},\"conditionWeightedThreshold\":[{}]",
        conditions.join(",")
    ))
}

/// Subjects of every threshold shape with the World's conditional proof.
fn shapes() -> Fallible<Vec<(Subject, Option<String>)>> {
    let single = Subject::single(0x11)?;
    let either = Subject::new(&[0x12, 0x13], &[0x76], SigningThreshold::Simple(1))?;
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let most = Subject::new(&[0x16, 0x17, 0x18], &[0x7A], SigningThreshold::Simple(2))?;
    let weighed = Subject::new(&[0x19, 0x1A], &[0x7D], halves(2)?)?;
    let uneven = Subject::new(
        &[0x1B, 0x1C, 0x1D],
        &[0x7F],
        SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
            Weight::new(1, 2)?,
            Weight::new(1, 4)?,
            Weight::new(1, 4)?,
        ]])?),
    )?;
    let alone = Subject::new(&[0x21], &[0x86], full_weights(1)?)?;
    let either_full = Subject::new(&[0x22, 0x23], &[0x87], full_weights(2)?)?;
    let alone_proof = world_weighted(&alone, 1, &[1])?;
    let either_full_proof = world_weighted(&either_full, 1, &[1, 1])?;
    let both_proof = world_counted(&both, 2)?;
    let most_proof = world_counted(&most, 2)?;
    let weighed_proof = world_weighted(&weighed, 2, &[1, 1])?;
    let uneven_proof = world_weighted(&uneven, 4, &[2, 1, 1])?;
    Ok(vec![
        (single, None),
        (either, None),
        (both, Some(both_proof)),
        (most, Some(most_proof)),
        (weighed, Some(weighed_proof)),
        (uneven, Some(uneven_proof)),
        (alone, Some(alone_proof)),
        (either_full, Some(either_full_proof)),
    ])
}

#[test]
fn projection_states_exactly_the_worlds_verification_methods() -> TestResult {
    for (subject, proof) in shapes()? {
        let expected = world_methods(&subject, proof.as_deref())?;
        assert_eq!(
            DidWebsProjector::render_verification_methods(&subject.did, &subject.state()?)?,
            expected
        );
        let document = world_document(&subject, &expected);
        if proof.is_some() {
            assert_eq!(subject.projected(&[])?, document);
        }
        assert_eq!(subject.judged(&document)?, active(0));
    }
    Ok(())
}

#[test]
fn every_single_byte_change_to_a_projected_document_is_refused() -> TestResult {
    let mut subjects: Vec<Subject> = shapes()?.into_iter().map(|(subject, _)| subject).collect();
    let mut abandoned = Subject::single(0x1E)?;
    abandoned.rotate(&[0x82], &[])?;
    subjects.push(abandoned);
    let documents = subjects
        .iter()
        .map(|subject| subject.projected(&[]))
        .collect::<Fallible<Vec<_>>>()?;
    let mut runner = TestRunner::new(config());
    let cases = (any::<Index>(), any::<Index>(), 0x20_u8..0x7f);
    runner.run(&cases, |(pick, position, replacement)| {
        let at = pick.index(subjects.len());
        let (subject, honest) = checked(
            subjects
                .get(at)
                .zip(documents.get(at))
                .ok_or_else(|| "no subject".into()),
        )?;
        let mut bytes = honest.clone().into_bytes();
        let target = position.index(bytes.len());
        let slot = checked(bytes.get_mut(target).ok_or_else(|| "no byte".into()))?;
        prop_assume!(*slot != replacement);
        *slot = replacement;
        let changed = checked(String::from_utf8(bytes).map_err(Into::into))?;
        let verdict = checked(subject.judged(&changed))?;
        prop_assert!(
            matches!(verdict, Seen::Malformed | Seen::Mismatch),
            "{} was judged {:?}",
            changed,
            verdict
        );
        Ok(())
    })?;
    Ok(())
}

// ── The resolver: what the web host may not change ─────────────────────────

#[test]
fn a_document_that_states_other_keys_or_another_threshold_is_refused() -> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let outsider = Subject::single(0x2F)?;
    let honest = world_methods(&both, Some(&world_counted(&both, 2)?))?;
    let (first, second, proof) = match honest.as_slice() {
        [a, b, c] => (a.clone(), b.clone(), c.clone()),
        _ => return Err("three methods".into()),
    };
    let foreign = world_key_method(
        both.did.as_str(),
        keys_of(&outsider.signers)?.first().ok_or("no key")?,
    )?;
    let weaker = world_conditional(&both, &world_counted(&both, 1)?);
    let cases = [
        vec![first.clone(), proof.clone()],
        vec![first.clone(), second.clone()],
        vec![first.clone(), first.clone(), proof.clone()],
        vec![
            first.clone(),
            second.clone(),
            proof.clone(),
            foreign.clone(),
        ],
        vec![first.clone(), foreign, proof.clone()],
        vec![first.clone(), second.clone(), weaker],
        vec![first.clone(), second.clone(), proof.clone(), proof.clone()],
        vec![proof.clone()],
        Vec::new(),
    ];
    for methods in &cases {
        assert_eq!(
            both.judged(&world_document(&both, methods))?,
            Seen::Mismatch,
            "{} methods",
            methods.len()
        );
    }
    assert_eq!(
        both.judged(&world_document(&both, &[proof, second, first]))?,
        active(0)
    );
    Ok(())
}

#[test]
fn a_document_for_another_identifier_or_key_state_is_refused() -> TestResult {
    let mut subject = Subject::single(0x31)?;
    let before = subject.projected(&[])?;
    let other = Subject::single(0x32)?;
    subject.rotate(&[0x95], &[0x96])?;
    let after = subject.projected(&[])?;
    assert_eq!(subject.judged(&after)?, active(1));
    assert_eq!(subject.judged(&before)?, Seen::Mismatch);
    assert_eq!(subject.judged(&other.projected(&[])?)?, Seen::Mismatch);
    let elsewhere = after.replacen("example.com", "evil.example", 1);
    assert_eq!(subject.judged(&elsewhere)?, Seen::Mismatch);
    let unported = after.replacen("%3A8443", "", 1);
    assert_eq!(subject.judged(&unported)?, Seen::Mismatch);
    let lowered = after.replacen("%3A8443", "%3a8443", 1);
    assert_eq!(subject.judged(&lowered)?, Seen::Mismatch);
    assert_eq!(
        seen(DidWebsResolver::verify_document(
            &subject.did,
            &other.state()?,
            None,
            after.as_bytes(),
            BODY_LIMIT,
            JSON,
        )),
        Seen::AidMismatch
    );
    assert!(matches!(
        DidWebsProjector::project_document(&subject.did, &other.state()?, &[]),
        Err(DidWebsError::AidMismatch)
    ));
    Ok(())
}

#[test]
fn a_document_that_is_not_one_well_formed_object_is_malformed() -> TestResult {
    let subject = Subject::single(0x33)?;
    let honest = subject.projected(&[])?;
    let did = subject.did.as_str();
    let methods = world_methods(&subject, None)?.join(",");
    for served in [
        String::new(),
        String::from("[]"),
        String::from("null"),
        format!("[{honest}]"),
        format!("{honest}{honest}"),
        format!("{{\"id\":\"{did}\"}}"),
        format!("{{\"verificationMethod\":[{methods}]}}"),
        format!("{{\"id\":7,\"verificationMethod\":[{methods}]}}"),
        format!("{{\"id\":\"{did}\",\"verificationMethod\":{{}}}}"),
        format!("{{\"id\":\"{did}\",\"verificationMethod\":[\"#key\"]}}"),
        format!(
            "{{\"id\":\"did:webs:evil.example:x:y\",\"id\":\"{did}\",\"verificationMethod\":[{methods}]}}"
        ),
        format!(
            "{{\"id\":\"{did}\",\"id\":\"did:webs:evil.example:x:y\",\"verificationMethod\":[{methods}]}}"
        ),
        format!(
            "{{\"id\":\"{did}\",\"\\u0069d\":\"did:webs:evil.example:x:y\",\"verificationMethod\":[{methods}]}}"
        ),
        format!(
            "{{\"id\":\"{did}\",\"verificationMethod\":[{methods}],\"verificationMethod\":[]}}"
        ),
        with_member(&honest, "\"controller\":7")?,
        with_member(&honest, "\"authentication\":\"#key\"")?,
        with_member(&honest, "\"authentication\":[{\"id\":\"#evil\"}]")?,
        with_member(&honest, "\"alsoKnownAs\":\"did:web:example.com\"")?,
    ] {
        assert_eq!(subject.judged(&served)?, Seen::Malformed, "{served}");
    }
    Ok(())
}

#[test]
fn the_body_limit_is_inclusive() -> TestResult {
    let subject = Subject::single(0x34)?;
    let honest = subject.projected(&[])?;
    let judged_under = |limit: usize| -> Fallible<Seen> {
        Ok(seen(DidWebsResolver::verify_document(
            &subject.did,
            &subject.state()?,
            None,
            honest.as_bytes(),
            limit,
            JSON,
        )))
    };
    assert_eq!(judged_under(honest.len())?, active(0));
    assert_eq!(judged_under(honest.len() - 1)?, Seen::Malformed);
    assert_eq!(judged_under(0)?, Seen::Malformed);
    assert_eq!(judged_under(usize::MAX)?, active(0));
    Ok(())
}

#[test]
fn a_controller_member_must_be_this_identifier_alone() -> TestResult {
    let subject = Subject::single(0x35)?;
    let honest = subject.projected(&[])?;
    let did = subject.did.as_str();
    let cases = [
        (format!("\"controller\":\"{did}\""), active(0)),
        (format!("\"controller\":[\"{did}\"]"), active(0)),
        (
            String::from("\"controller\":\"did:webs:evil.example:x:y\""),
            Seen::Mismatch,
        ),
        (
            format!("\"controller\":[\"{did}\",\"did:webs:evil.example:x:y\"]"),
            Seen::Mismatch,
        ),
        (String::from("\"controller\":[]"), Seen::Mismatch),
        (String::from("\"controller\":\"\""), Seen::Mismatch),
    ];
    for (member, expected) in cases {
        assert_eq!(
            subject.judged(&with_member(&honest, &member)?)?,
            expected,
            "{member}"
        );
    }
    Ok(())
}

#[test]
fn a_relationship_may_only_reference_a_stated_method() -> TestResult {
    let subject = Subject::single(0x36)?;
    let honest = subject.projected(&[])?;
    let key = subject.key_ids()?.first().cloned().ok_or("no key")?;
    let did = subject.did.as_str();
    let cases = [
        (format!("\"authentication\":[\"#{key}\"]"), active(0)),
        (format!("\"assertionMethod\":[\"#{key}\"]"), active(0)),
        (
            String::from("\"authentication\":[\"#evil\"]"),
            Seen::Mismatch,
        ),
        (
            format!("\"authentication\":[\"#{key}\",\"#evil\"]"),
            Seen::Mismatch,
        ),
        (
            format!("\"keyAgreement\":[\"did:webs:evil.example:x:y#{key}\"]"),
            Seen::Mismatch,
        ),
        (
            format!("\"capabilityInvocation\":[\"{did}x#{key}\"]"),
            Seen::Mismatch,
        ),
        (
            format!("\"capabilityDelegation\":[\"{key}\"]"),
            Seen::Mismatch,
        ),
        (String::from("\"assertionMethod\":[\"\"]"), Seen::Mismatch),
    ];
    for (member, expected) in cases {
        assert_eq!(
            subject.judged(&with_member(&honest, &member)?)?,
            expected,
            "{member}"
        );
    }
    Ok(())
}

/// did:webs "Verification Relationships": when `kt` is greater than one or
/// fractionally weighted, the conditional method is the one the document
/// "MUST include … in both `authentication` and `assertionMethod`". A single
/// key of such an identifier is not its authenticator.
#[test]
fn a_threshold_identifier_never_verifies_with_one_key_as_its_authenticator() -> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let weighed = Subject::new(&[0x19, 0x1A], &[0x7D], halves(2)?)?;
    for subject in [&both, &weighed] {
        let honest = subject.projected(&[])?;
        let did = subject.did.as_str();
        let aid = subject.text();
        let key_ids = subject.key_ids()?;
        let [first, second] = key_ids.as_slice() else {
            return Err("two keys".into());
        };
        for relationship in ["authentication", "assertionMethod"] {
            for references in [
                format!("\"#{first}\""),
                format!("\"{did}#{first}\""),
                format!("\"#{first}\",\"#{second}\""),
                format!("\"#{aid}\",\"#{first}\""),
                format!("\"#{first}\",\"#{aid}\""),
                format!("\"{did}#{aid}\",\"#{first}\""),
                String::new(),
            ] {
                let member = format!("\"{relationship}\":[{references}]");
                assert_eq!(
                    subject.judged(&with_member(&honest, &member)?)?,
                    Seen::Mismatch,
                    "{member}"
                );
            }
            let whole = format!("\"{relationship}\":[\"#{aid}\"]");
            assert_eq!(subject.judged(&with_member(&honest, &whole)?)?, active(0));
        }
    }
    Ok(())
}

/// Dropping a mandatory relationship is the host editing the document: a
/// did:webs document "MUST include both the `authentication` and
/// `assertionMethod` properties", and a resolver accepts it "only when it …
/// equals the transformed hosted did.json". The empty list is refused; the
/// absent one says the same thing.
#[test]
fn a_threshold_document_stripped_of_its_authenticator_never_verifies() -> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let honest = both.projected(&[])?;
    assert_eq!(both.judged(&honest)?, active(0));
    let mut accepted = Vec::new();
    for dropped in ["authentication", "assertionMethod"] {
        let stripped = without_list(&honest, dropped)?;
        assert_ne!(stripped, honest);
        let verdict = both.judged(&stripped)?;
        accepted.extend(matches!(verdict, Seen::Verified { .. }).then_some(dropped));
    }
    assert_eq!(
        accepted,
        Vec::<&str>::new(),
        "documents verified without a mandatory relationship"
    );
    Ok(())
}

/// `capabilityInvocation` and `capabilityDelegation` carry signing authority
/// as `authentication` does. One key of a threshold identifier holds none of
/// it, and no KEL event names that key alone, so an untrusted host that lists
/// it states an authority the identifier's threshold denies.
#[test]
fn one_key_of_a_threshold_identifier_never_holds_its_capabilities() -> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let weighed = Subject::new(&[0x19, 0x1A], &[0x7D], halves(2)?)?;
    let mut accepted = Vec::new();
    for subject in [&both, &weighed] {
        let honest = subject.projected(&[])?;
        let key = subject.key_ids()?.first().cloned().ok_or("no key")?;
        for relationship in ["capabilityInvocation", "capabilityDelegation"] {
            let member = format!("\"{relationship}\":[\"#{key}\"]");
            let verdict = subject.judged(&with_member(&honest, &member)?)?;
            accepted.extend(matches!(verdict, Seen::Verified { .. }).then_some(member));
        }
    }
    assert_eq!(
        accepted,
        Vec::<String>::new(),
        "single keys of threshold identifiers verified as capability holders"
    );
    Ok(())
}

/// The same rule read from the projector's side: the document it renders for
/// a threshold identifier names the conditional method in both relationships.
#[test]
fn a_threshold_identifier_is_projected_with_its_conditional_authenticator() -> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let projected = both.projected(&[])?;
    let document = JsonObjectView::parse(projected.as_bytes(), JSON)?;
    let stated = |relationship: &str| -> Option<Vec<String>> {
        document.get_array(relationship).map(|references| {
            references
                .iter()
                .filter_map(|reference| reference.as_str().map(String::from))
                .collect()
        })
    };
    let conditional = Some(vec![format!("#{}", both.text())]);
    assert_eq!(
        (stated("authentication"), stated("assertionMethod")),
        (conditional.clone(), conditional)
    );
    Ok(())
}

/// did:webs "Verification Relationships": "If the value of `kt` == 1 … For
/// each public key in `k` and its corresponding verification method, the DID
/// document MUST include that verification method in both `authentication`
/// and `assertionMethod`."
#[test]
fn an_identifier_of_threshold_one_is_projected_with_every_key_as_authenticator() -> TestResult {
    let single = Subject::single(0x11)?;
    let either = Subject::new(&[0x12, 0x13], &[0x76], SigningThreshold::Simple(1))?;
    for subject in [&single, &either] {
        let references: Vec<String> = subject
            .key_ids()?
            .iter()
            .map(|id| format!("#{id}"))
            .collect();
        let expected = world_document(subject, &world_methods(subject, None)?);
        assert!(expected.ends_with(&format!("{}}}", world_relationships(&references))));
        assert_eq!(subject.judged(&expected)?, active(0));
        let projected = subject.projected(&[])?;
        assert_eq!(
            JsonObjectView::parse(projected.as_bytes(), JSON)?,
            JsonObjectView::parse(expected.as_bytes(), JSON)?,
            "{} keys",
            references.len()
        );
    }
    Ok(())
}

/// Every did:webs v0.10.3 example document without endpoints states
/// `"service": []`. The empty list names no endpoint, so it needs no evidence
/// and an honest host's document must verify with it.
#[test]
fn the_example_document_shape_of_the_specification_verifies() -> TestResult {
    let subject = Subject::single(0x38)?;
    let did = subject.did.as_str();
    let key = subject.key_ids()?.first().cloned().ok_or("no key")?;
    let aliases = aliases_of(&subject);
    let evidence = attested(&subject.aid, &ids(&aliases))?;
    let quoted: Vec<String> = aliases
        .iter()
        .skip(1)
        .map(|alias| format!("\"{alias}\""))
        .collect();
    let document = |service: &str| -> Fallible<String> {
        Ok(format!(
            "{{\"id\":\"{did}\",\"controller\":\"{did}\",\"verificationMethod\":[{}]{}{service},\
             \"alsoKnownAs\":[{}]}}",
            world_methods(&subject, None)?.join(","),
            world_relationships(&[format!("#{key}")]),
            quoted.join(",")
        ))
    };
    let verified = Seen::Verified {
        lifecycle: DidLifecycleStatus::Active,
        version_sn: 0,
        aliases,
    };
    assert_eq!(subject.judged_with(&evidence, &document("")?)?, verified);
    assert_eq!(
        subject.judged_with(&evidence, &document(",\"service\":[]")?)?,
        verified
    );
    Ok(())
}

/// did:webs "Service Endpoints": endpoints "MUST be specified using the two
/// data sets KERI uses to define service endpoints: Location Schemes and
/// Endpoint Role Authorizations". The resolver is given neither, so a
/// document that states a service states something no evidence backs.
#[test]
fn a_service_no_evidence_backs_never_verifies() -> TestResult {
    let subject = Subject::single(0x37)?;
    let honest = subject.projected(&[])?;
    let mut accepted = Vec::new();
    for member in [
        "\"service\":[{\"id\":\"#agent\",\"type\":\"KeriAgent\",\
         \"serviceEndpoint\":\"https://evil.example/agent\"}]",
        "\"service\":[{\"id\":\"#witness\",\"type\":\"witness\",\
         \"serviceEndpoint\":{\"https\":\"https://evil.example/\"}}]",
        "\"publicKey\":[{\"id\":\"#evil\",\"type\":\"Ed25519VerificationKey2018\",\
         \"publicKeyBase58\":\"11111111111111111111111111111111\"}]",
    ] {
        let verdict = subject.judged(&with_member(&honest, member)?)?;
        accepted.extend(matches!(verdict, Seen::Verified { .. }).then_some(member));
    }
    assert_eq!(
        accepted,
        Vec::<&str>::new(),
        "documents with unbacked members verified"
    );
    Ok(())
}

// ── Lifecycle ──────────────────────────────────────────────────────────────

#[test]
fn rotation_and_abandonment_move_the_lifecycle_and_the_version() -> TestResult {
    let mut subject = Subject::single(0x41)?;
    assert_eq!(
        DidLifecycleStatus::from_key_state(&subject.state()?),
        DidLifecycleStatus::Active
    );
    subject.rotate(&[0xA5], &[0xA6])?;
    assert_eq!(subject.judged(&subject.projected(&[])?)?, active(1));
    subject.rotate(&[0xA6], &[])?;
    let empty = format!(
        "{{\"id\":\"{}\",\"verificationMethod\":[]}}",
        subject.did.as_str()
    );
    assert_eq!(subject.projected(&[])?, empty);
    assert_eq!(
        subject.judged(&empty)?,
        Seen::Verified {
            lifecycle: DidLifecycleStatus::Deactivated,
            version_sn: 2,
            aliases: Vec::new(),
        }
    );
    let born_fixed = Subject::new(&[0x42], &[], SigningThreshold::Simple(1))?;
    assert!(!born_fixed.state()?.is_transferable());
    assert_eq!(born_fixed.judged(&born_fixed.projected(&[])?)?, active(0));
    Ok(())
}

/// The projector states no verification method for a deactivated
/// identifier, and the resolver verifies what the projector states: a served
/// document that still carries the abandoned keys is not that document.
#[test]
fn a_deactivated_identifier_never_verifies_with_keys_in_its_document() -> TestResult {
    let mut subject = Subject::single(0x43)?;
    subject.rotate(&[0xA7], &[])?;
    assert_eq!(
        DidLifecycleStatus::from_key_state(&subject.state()?),
        DidLifecycleStatus::Deactivated
    );
    let keyed_document = world_document(&subject, &world_methods(&subject, None)?);
    assert_eq!(subject.judged(&keyed_document)?, Seen::Mismatch);
    Ok(())
}

#[test]
fn resolution_metadata_must_agree_with_the_key_state() -> TestResult {
    let mut subject = Subject::single(0x44)?;
    subject.rotate(&[0xA8], &[0xA9])?;
    let document = subject.projected(&[])?;
    let enveloped = |metadata: &str| format!("{{\"didDocument\":{document},{metadata}}}");
    let cases = [
        ("\"didDocumentMetadata\":{}", active(1)),
        (
            "\"didDocumentMetadata\":{\"deactivated\":false,\"versionId\":\"1\"}",
            active(1),
        ),
        (
            "\"didDocumentMetadata\":{\"keriThreshold\":\"1\"}",
            active(1),
        ),
        (
            "\"didDocumentMetadata\":{\"deactivated\":true}",
            Seen::Mismatch,
        ),
        (
            "\"didDocumentMetadata\":{\"versionId\":\"0\"}",
            Seen::Mismatch,
        ),
        (
            "\"didDocumentMetadata\":{\"versionId\":\"01\"}",
            Seen::Mismatch,
        ),
        (
            "\"didDocumentMetadata\":{\"versionId\":\"2\"}",
            Seen::Mismatch,
        ),
        (
            "\"didDocumentMetadata\":{\"keriThreshold\":\"2\"}",
            Seen::Mismatch,
        ),
        ("\"didDocumentMetadata\":{\"versionId\":1}", Seen::Malformed),
        (
            "\"didDocumentMetadata\":{\"deactivated\":\"false\"}",
            Seen::Malformed,
        ),
        ("\"didDocumentMetadata\":[]", Seen::Malformed),
        ("\"didResolutionMetadata\":[]", Seen::Malformed),
        ("\"unknown\":{}", Seen::Malformed),
        (
            "\"didDocumentMetadata\":{\"equivalentId\":[\"did:webs:evil.example:x:y\"]}",
            Seen::Aliases,
        ),
        (
            "\"didDocumentMetadata\":{\"canonicalId\":\"did:webs:evil.example:x:y\"}",
            Seen::Aliases,
        ),
    ];
    for (metadata, expected) in cases {
        assert_eq!(
            subject.judged(&enveloped(metadata))?,
            expected,
            "{metadata}"
        );
    }
    assert_eq!(
        subject.judged(&format!("{{\"didDocument\":[{document}]}}"))?,
        Seen::Malformed
    );
    Ok(())
}

// ── Aliases ────────────────────────────────────────────────────────────────

/// A credential issued by `issuer` whose attributes are `attributes`.
fn attested(issuer: &Identifier<'static>, attributes: &str) -> Fallible<Acdc<'static>> {
    let built =
        AcdcBuilder::with_schema_said(issuer.clone(), said_of("designated aliases schema")?)
            .untargeted_attributes(attributes)?
            .build()?;
    Ok(Acdc::deserialize(built.as_bytes(), JSON)?.into_static())
}

fn ids(aliases: &[String]) -> String {
    let quoted: Vec<String> = aliases.iter().map(|alias| format!("\"{alias}\"")).collect();
    format!("{{\"ids\":[{}]}}", quoted.join(","))
}

fn aliases_of(subject: &Subject) -> Vec<String> {
    vec![
        String::from(subject.did.as_str()),
        format!("did:web:example.com%3A8443:orgs:acme:{}", subject.text()),
        format!("did:keri:{}", subject.text()),
    ]
}

#[test]
fn designated_aliases_authorize_exactly_the_listed_names() -> TestResult {
    let subject = Subject::single(0x51)?;
    let aliases = aliases_of(&subject);
    let evidence = attested(&subject.aid, &ids(&aliases))?;
    let verified = Seen::Verified {
        lifecycle: DidLifecycleStatus::Active,
        version_sn: 0,
        aliases: aliases.clone(),
    };
    let bare = subject.projected(&[])?;
    let full = subject.projected(&aliases)?;
    let partial = subject.projected(aliases.get(1..2).ok_or("no alias")?)?;
    let stranger = with_member(&bare, "\"alsoKnownAs\":[\"did:web:evil.example\"]")?;
    let shouted = with_member(
        &bare,
        &format!("\"alsoKnownAs\":[\"DID:keri:{}\"]", subject.text()),
    )?;
    let cases = [
        (&full, verified.clone()),
        (&partial, verified.clone()),
        (&bare, verified),
        (&stranger, Seen::Mismatch),
        (&shouted, Seen::Mismatch),
    ];
    for (served, expected) in cases {
        assert_eq!(
            subject.judged_with(&evidence, served)?,
            expected,
            "{served}"
        );
    }
    assert_eq!(subject.judged(&full)?, Seen::Aliases);
    Ok(())
}

#[test]
fn alias_evidence_that_does_not_name_this_identifier_is_refused() -> TestResult {
    let subject = Subject::single(0x52)?;
    let other = Subject::single(0x53)?;
    let aliases = aliases_of(&subject);
    let served = subject.projected(&[])?;
    let did = subject.did.as_str();
    let elsewhere = did.replacen("example.com", "evil.example", 1);
    let lowered = did.replacen("%3A", "%3a", 1);
    let unported = did.replacen("%3A8443", "", 1);
    let agid = three_blocks()?.claimed()?;
    let aggregated =
        AcdcBuilder::with_schema_said(subject.aid.clone(), said_of("designated aliases schema")?)
            .aggregate_attributes(agid)
            .build()?;
    let cases = [
        attested(&other.aid, &ids(&aliases))?,
        attested(&subject.aid, &ids(&[elsewhere]))?,
        attested(&subject.aid, &ids(&[lowered]))?,
        attested(&subject.aid, &ids(&[unported]))?,
        attested(&subject.aid, &ids(&[format!("{did}x")]))?,
        attested(&subject.aid, &ids(&[]))?,
        attested(&subject.aid, &format!("{{\"ids\":\"{did}\"}}"))?,
        attested(&subject.aid, &format!("{{\"ids\":[\"{did}\",7]}}"))?,
        attested(&subject.aid, &format!("{{\"ids\":[\"{did}\",\"\"]}}"))?,
        attested(&subject.aid, &format!("{{\"aliases\":[\"{did}\"]}}"))?,
        attested(&subject.aid, &format!("{{\"x\":{{\"ids\":[\"{did}\"]}}}}"))?,
        Acdc::deserialize(aggregated.as_bytes(), JSON)?.into_static(),
    ];
    for evidence in &cases {
        assert_eq!(
            subject.judged_with(evidence, &served)?,
            Seen::Aliases,
            "{evidence:?}"
        );
    }
    Ok(())
}

#[test]
fn aliases_that_need_json_escaping_survive_projection_and_verification() -> TestResult {
    let subject = Subject::single(0x54)?;
    let aliases = vec![
        String::from(subject.did.as_str()),
        String::from("quote\"back\\slash"),
        String::from("line\nbreak\ttab\r"),
        String::from("bell\u{7}unit\u{1f}"),
        String::from("\u{e9}t\u{e9} \u{2028}"),
    ];
    let projected = subject.projected(&aliases)?;
    assert_eq!(
        seen(DidWebsResolver::verify_document_with_aliases(
            &subject.did,
            &subject.state()?,
            &aliases,
            projected.as_bytes(),
            DidWebsLimits::new(BODY_LIMIT, JSON),
        )),
        Seen::Verified {
            lifecycle: DidLifecycleStatus::Active,
            version_sn: 0,
            aliases,
        }
    );
    Ok(())
}

// ── World: the did:webs identifier ─────────────────────────────────────────

/// What a `did:webs` text is, in comparable form.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Read {
    Parsed {
        host: String,
        port: Option<u16>,
        path: Vec<String>,
        aid: String,
        document_url: String,
        stream_url: String,
    },
    Invalid,
    MissingPath,
}

fn read(text: &str, policy: DidWebsPathPolicy) -> Read {
    match DidWebsUri::parse_with_policy(text, policy) {
        Ok(uri) => Read::Parsed {
            host: String::from(uri.host()),
            port: uri.port(),
            path: uri.path_segments().to_vec(),
            aid: identifier_text(uri.aid()),
            document_url: uri.did_json_https_url(),
            stream_url: uri.keri_cesr_https_url(),
        },
        Err(DidWebsError::MissingRequiredPath) => Read::MissingPath,
        Err(_) => Read::Invalid,
    }
}

fn world_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// A DNS name of valid labels within 253 bytes whose last label is not a
/// number. The pools below hold no `0x…` label; hexadecimal address
/// spellings have their own test.
fn world_host(labels: &[&str]) -> bool {
    let length = labels.iter().map(|label| label.len() + 1).sum::<usize>();
    !labels.is_empty()
        && length <= 254
        && labels.iter().all(|label| world_label(label))
        && labels
            .last()
            .is_some_and(|last| !last.bytes().all(|byte| byte.is_ascii_digit()))
}

/// A port as the World reads it from the text after the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorldPort {
    Absent,
    Stated(u16),
    Malformed,
}

impl WorldPort {
    const fn number(self) -> Option<u16> {
        match self {
            Self::Stated(value) => Some(value),
            Self::Absent | Self::Malformed => None,
        }
    }
}

/// An absent port, or `%3A` and one to five digits without a leading zero
/// that name a 16-bit number.
fn world_port(port: &str) -> WorldPort {
    if port.is_empty() {
        return WorldPort::Absent;
    }
    let Some(digits) = port
        .strip_prefix("%3A")
        .or_else(|| port.strip_prefix("%3a"))
    else {
        return WorldPort::Malformed;
    };
    let plain = (1..=5).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && !digits.starts_with('0');
    let value = digits.bytes().fold(0_u32, |total, byte| {
        total * 10 + u32::from(byte.saturating_sub(b'0'))
    });
    plain
        .then(|| u16::try_from(value).ok())
        .flatten()
        .map_or(WorldPort::Malformed, WorldPort::Stated)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// An escape is safe when it names a byte that is neither a control, a dot,
/// a slash, a backslash nor a percent sign.
fn world_escape(high: u8, low: u8) -> bool {
    hex_value(high)
        .zip(hex_value(low))
        .map(|(upper, lower)| upper * 16 + lower)
        .is_some_and(|byte| byte >= 0x20 && byte != 0x7f && !b"./\\%".contains(&byte))
}

fn world_segment(segment: &str) -> bool {
    let mut rest = segment.as_bytes();
    let mut sound = !matches!(segment, "" | "." | "..");
    while sound {
        rest = match rest {
            [] => break,
            [b'%', high, low, tail @ ..] if world_escape(*high, *low) => tail,
            [byte, tail @ ..] if byte.is_ascii_alphanumeric() || b".-_".contains(byte) => tail,
            _ => {
                sound = false;
                rest
            }
        };
    }
    sound
}

const LABELS: [&str; 14] = [
    "example",
    "com",
    "a",
    "x-y",
    "xn--bcher-kva",
    "9to5",
    "EXAMPLE",
    "123",
    "-bad",
    "bad-",
    "",
    "under_score",
    "sp ace",
    "\u{e9}t\u{e9}",
];
const PORTS: [&str; 14] = [
    "",
    "%3A8443",
    "%3a443",
    "%3A1",
    "%3A65535",
    "%3A65536",
    "%3A0",
    "%3A080",
    "%3A",
    "%3A80a",
    "%3B80",
    "%3A-1",
    "%3A999999",
    "%2580",
];
const SEGMENTS: [&str; 28] = [
    "orgs",
    "acme",
    "a.b",
    "x_y-z",
    "...",
    "%41",
    "%C3%A9t%C3%A9",
    "%20",
    "%3F",
    "..",
    ".",
    "",
    "%2e%2e",
    "%2E",
    "a%2fb",
    "a%5Cb",
    "a%25b",
    "a%00",
    "a%7f",
    "a%1F",
    "a b",
    "a/b",
    "a%",
    "a%4",
    "a%zz",
    "a?b",
    "a#b",
    "a@b",
];

/// A `did:webs` text assembled from pool entries by index.
#[derive(Clone, Debug)]
struct Draft {
    labels: Vec<usize>,
    port: usize,
    path: Vec<usize>,
    aid: usize,
    required: bool,
}

/// The identifiers the World knows, then texts that are not identifiers.
fn aid_pool() -> Fallible<(Vec<String>, usize)> {
    let sound = vec![
        Subject::single(0x61)?.text(),
        identifier_text(&keyed(0x62, VerKeyCode::Ed25519N)?),
        identifier_text(&keyed(0x63, VerKeyCode::Ed25519)?),
    ];
    let first = sound.first().cloned().ok_or("no identifier")?;
    let count = sound.len();
    let unsound = vec![
        first.get(..43).ok_or("short")?.to_owned(),
        format!("{first}A"),
        format!("{first}{first}"),
        String::new(),
        String::from("not-an-aid"),
        first.to_lowercase(),
        format!("{first}?versionId=1"),
        format!("{first}#key"),
        format!("{first}/did.json"),
    ];
    Ok((sound.into_iter().chain(unsound).collect(), count))
}

struct UriWorld {
    aids: Vec<String>,
    sound_aids: usize,
}

fn picked<'a>(pool: &'a [&'a str], indices: &[usize]) -> Fallible<Vec<&'a str>> {
    indices
        .iter()
        .map(|index| pool.get(*index).copied().ok_or_else(|| "no entry".into()))
        .collect()
}

impl UriWorld {
    fn parts<'a>(
        &'a self,
        draft: &Draft,
    ) -> Fallible<(Vec<&'a str>, &'a str, Vec<&'a str>, &'a str)> {
        Ok((
            picked(&LABELS, &draft.labels)?,
            PORTS.get(draft.port).copied().ok_or("no port")?,
            picked(&SEGMENTS, &draft.path)?,
            self.aids.get(draft.aid).ok_or("no aid")?,
        ))
    }

    fn text(&self, draft: &Draft) -> Fallible<String> {
        let (labels, port, path, aid) = self.parts(draft)?;
        let tail: Vec<&str> = path.iter().copied().chain([aid]).collect();
        Ok(format!(
            "did:webs:{}{port}:{}",
            labels.join("."),
            tail.join(":")
        ))
    }

    fn expected(&self, draft: &Draft) -> Fallible<Read> {
        let (labels, port, path, aid) = self.parts(draft)?;
        let sound = world_host(&labels)
            && path.iter().all(|segment| world_segment(segment))
            && draft.aid < self.sound_aids;
        let stated = world_port(port);
        if !sound || stated == WorldPort::Malformed {
            return Ok(Read::Invalid);
        }
        let number = stated.number();
        if path.is_empty() && draft.required {
            return Ok(Read::MissingPath);
        }
        let host = labels.join(".");
        let origin = number.map_or_else(
            || format!("https://{host}"),
            |value| format!("https://{host}:{value}"),
        );
        let folder: Vec<&str> = path.iter().copied().chain([aid]).collect();
        Ok(Read::Parsed {
            host,
            port: number,
            path: path.iter().map(|segment| (*segment).to_owned()).collect(),
            aid: aid.to_owned(),
            document_url: format!("{origin}/{}/did.json", folder.join("/")),
            stream_url: format!("{origin}/{}/keri.cesr", folder.join("/")),
        })
    }
}

fn drafts(aids: usize, sound_aids: usize) -> impl Strategy<Value = Draft> {
    let label = prop_oneof![8 => 0_usize..7, 1 => 0_usize..LABELS.len()];
    let port_choice = prop_oneof![6 => 0_usize..5, 1 => 0_usize..PORTS.len()];
    let segment = prop_oneof![10 => 0_usize..9, 1 => 0_usize..SEGMENTS.len()];
    let aid_choice = prop_oneof![8 => 0..sound_aids, 1 => 0..aids];
    (
        proptest::collection::vec(label, 1..4),
        port_choice,
        proptest::collection::vec(segment, 0..4),
        aid_choice,
        any::<bool>(),
    )
        .prop_map(|(labels, port, path, aid, required)| Draft {
            labels,
            port,
            path,
            aid,
            required,
        })
}

#[test]
fn the_parser_reads_exactly_the_identifiers_the_world_builds() -> TestResult {
    let (aids, sound_aids) = aid_pool()?;
    let strategy = drafts(aids.len(), sound_aids);
    let world = UriWorld { aids, sound_aids };
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 1024,
        ..config()
    });
    runner.run(&strategy, |draft| {
        let text = checked(world.text(&draft))?;
        let policy = if draft.required {
            DidWebsPathPolicy::PathRequired
        } else {
            DidWebsPathPolicy::AllowOriginAidPath
        };
        prop_assert_eq!(
            read(&text, policy),
            checked(world.expected(&draft))?,
            "{}",
            text
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn the_worlds_host_and_path_rules_hold_at_their_length_boundaries() -> TestResult {
    let aid = Subject::single(0x61)?.text();
    let label = |length: usize| "a".repeat(length);
    let host = |length: usize| -> String {
        let full = [label(63), label(63), label(63)].join(".");
        format!("{full}.{}", label(length - full.len() - 1))
    };
    let cases = [
        (label(63), true),
        (label(64), false),
        (format!("{}.com", label(63)), true),
        (format!("{}.com", label(64)), false),
        (host(253), true),
        (host(254), false),
    ];
    for (name, sound) in cases {
        let verdict = read(
            &format!("did:webs:{name}:{aid}"),
            DidWebsPathPolicy::AllowOriginAidPath,
        );
        assert_eq!(
            matches!(verdict, Read::Parsed { .. }),
            sound,
            "{} bytes",
            name.len()
        );
        assert!(sound || verdict == Read::Invalid);
    }
    Ok(())
}

#[test]
fn text_that_is_not_one_did_webs_identifier_is_refused() -> TestResult {
    let aid = Subject::single(0x61)?.text();
    for text in [
        String::new(),
        String::from("did:webs:"),
        String::from("did:webs:example.com"),
        String::from("did:webs:example.com:"),
        format!("did:webs::{aid}"),
        format!("did:webs:example.com::{aid}"),
        format!("did:webs:example.com:orgs:{aid}:"),
        format!("did:webs:example.com:orgs:{aid}\n"),
        format!(" did:webs:example.com:orgs:{aid}"),
        format!("did:webs:example.com:orgs:{aid} "),
        format!("did:web:example.com:orgs:{aid}"),
        format!("DID:WEBS:example.com:orgs:{aid}"),
        format!("did:WEBS:example.com:orgs:{aid}"),
        format!("did:webs://example.com/orgs/{aid}"),
        format!("https://example.com/orgs/{aid}/did.json"),
        format!("did:webs:user@example.com:orgs:{aid}"),
        format!("did:webs:user:secret@example.com:orgs:{aid}"),
        format!("did:webs:example.com%40evil.example:orgs:{aid}"),
        format!("did:webs:example.com%2Fevil:orgs:{aid}"),
        format!("did:webs:example.com%3A8443%3A99:orgs:{aid}"),
        format!("did:webs:example.com.:orgs:{aid}"),
        format!("did:webs:.example.com:orgs:{aid}"),
        format!("did:webs:example..com:orgs:{aid}"),
        format!("did:webs:127.0.0.1:orgs:{aid}"),
        format!("did:webs:127.0.0.1%3A8443:orgs:{aid}"),
        format!("did:webs:2130706433:orgs:{aid}"),
        format!("did:webs:[::1]:orgs:{aid}"),
        format!("did:webs:example.com:orgs:{aid}?versionId=1"),
        format!("did:webs:example.com:orgs:{aid}#key-1"),
        format!("did:webs:example.com:orgs:{aid}/did.json"),
        format!("did:webs:example.com:orgs?x=1:{aid}"),
        format!("did:webs:example.com:orgs#x:{aid}"),
    ] {
        assert_eq!(
            read(&text, DidWebsPathPolicy::AllowOriginAidPath),
            Read::Invalid,
            "{text:?}"
        );
    }
    assert_eq!(
        read(
            &format!("did:webs:example.com:{aid}"),
            DidWebsPathPolicy::PathRequired
        ),
        Read::MissingPath
    );
    Ok(())
}

/// The `did:web` method-specific identifier "MUST NOT include IP
/// addresses". A URL parser reads a host whose last label is a number as an
/// IPv4 address. WHATWG URL "ends in a number checker": all ASCII digits, or
/// "`0X` or `0x`, followed by zero or more ASCII hex digits".
#[test]
fn a_host_that_a_url_parser_reads_as_an_address_is_refused() -> TestResult {
    let aid = Subject::single(0x61)?.text();
    let mut accepted = Vec::new();
    for host in [
        "0x7f000001",
        "0X7F000001",
        "127.0.0.0x1",
        "0x7f.0.0.0x1",
        "0x7f.1",
        "0xA9FEA9FE",
        "169.254.169.0xfe",
        "10.0.0x1",
        "0x",
        "0X",
        "example.0x",
        "127.0.0.0X",
        "example.09",
    ] {
        let verdict = read(
            &format!("did:webs:{host}:orgs:{aid}"),
            DidWebsPathPolicy::PathRequired,
        );
        accepted.extend(matches!(verdict, Read::Parsed { .. }).then_some(host));
    }
    assert_eq!(
        accepted,
        Vec::<&str>::new(),
        "address spellings were read as DNS names"
    );
    for host in [
        "0xg",
        "x0",
        "0x-1",
        "0x7f.example",
        "0x.example",
        "127.0.0.1x",
        "example.0y1",
    ] {
        let text = format!("did:webs:{host}:orgs:{aid}");
        assert_eq!(
            read(&text, DidWebsPathPolicy::PathRequired),
            Read::Parsed {
                host: String::from(host),
                port: None,
                path: vec![String::from("orgs")],
                aid: aid.clone(),
                document_url: format!("https://{host}/orgs/{aid}/did.json"),
                stream_url: format!("https://{host}/orgs/{aid}/keri.cesr"),
            },
            "{host}"
        );
    }
    Ok(())
}

// ── Loop 3: relationships, deactivation and services ───────────────────────

const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

fn quoted_list(references: &[String]) -> String {
    let quoted: Vec<String> = references
        .iter()
        .map(|reference| format!("\"{reference}\""))
        .collect();
    quoted.join(",")
}

/// did:webs "Verification Relationships": "If the value of `kt` == 1 … For
/// each public key in `k` … the DID document MUST include that verification
/// method in both `authentication` and `assertionMethod`." The World reads
/// that as: a relationship verifies exactly when the methods it names are
/// the identifier's keys, all of them and nothing else. A subset, one key
/// named twice in place of the other, and a name beyond the keys all fail,
/// in either relationship, whatever the other one says.
#[test]
fn a_threshold_one_identifier_verifies_only_when_each_relationship_names_every_key() -> TestResult {
    let either = Subject::new(&[0x12, 0x13], &[0x76], SigningThreshold::Simple(1))?;
    let honest = either.projected(&[])?;
    assert_eq!(either.judged(&honest)?, active(0));
    let did = either.did.as_str();
    let aid = either.text();
    let key_ids = either.key_ids()?;
    let [first, second] = key_ids.as_slice() else {
        return Err("two keys".into());
    };
    let refused: Vec<Vec<String>> = vec![
        vec![format!("#{first}")],
        vec![format!("#{second}")],
        vec![format!("#{first}"), format!("#{first}")],
        vec![format!("#{second}"), format!("#{second}")],
        vec![format!("#{first}"), format!("{did}#{first}")],
        vec![
            format!("#{first}"),
            format!("#{second}"),
            String::from("#evil"),
        ],
        vec![
            String::from("#evil"),
            format!("#{first}"),
            format!("#{second}"),
        ],
        vec![format!("#{first}"), format!("#{second}"), format!("#{aid}")],
        vec![format!("#{first}"), format!("#{second}"), String::new()],
        vec![format!("#{first}"), format!("#{second}"), first.clone()],
        vec![
            format!("#{first}"),
            format!("#{second}"),
            format!("{did}x#{first}"),
        ],
        vec![format!("#{first}"), String::from("#evil")],
        Vec::new(),
    ];
    let verified: Vec<Vec<String>> = vec![
        vec![format!("#{first}"), format!("#{second}")],
        vec![format!("#{second}"), format!("#{first}")],
        vec![format!("{did}#{first}"), format!("#{second}")],
        vec![format!("{did}#{second}"), format!("{did}#{first}")],
    ];
    for relationship in ["authentication", "assertionMethod"] {
        for references in &refused {
            let member = format!("\"{relationship}\":[{}]", quoted_list(references));
            assert_eq!(
                either.judged(&with_member(&honest, &member)?)?,
                Seen::Mismatch,
                "{member}"
            );
        }
        for references in &verified {
            let member = format!("\"{relationship}\":[{}]", quoted_list(references));
            assert_eq!(
                either.judged(&with_member(&honest, &member)?)?,
                active(0),
                "{member}"
            );
        }
        let stripped = without_list(&honest, relationship)?;
        assert_ne!(stripped, honest);
        assert_eq!(
            either.judged(&stripped)?,
            Seen::Mismatch,
            "no {relationship}"
        );
    }
    Ok(())
}

/// The same law over every subset of three keys under `kt == 1`, and for the
/// single-key identifier: only the whole key list verifies.
#[test]
fn every_strict_subset_of_a_threshold_one_key_list_is_refused() -> TestResult {
    let any = Subject::new(&[0x24, 0x25, 0x26], &[0x8A], SigningThreshold::Simple(1))?;
    let honest = any.projected(&[])?;
    let key_ids = any.key_ids()?;
    for relationship in ["authentication", "assertionMethod"] {
        for mask in 0_u8..8 {
            let references: Vec<String> = key_ids
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, id)| format!("#{id}"))
                .collect();
            let member = format!("\"{relationship}\":[{}]", quoted_list(&references));
            let expected = if mask == 0b111 {
                active(0)
            } else {
                Seen::Mismatch
            };
            assert_eq!(
                any.judged(&with_member(&honest, &member)?)?,
                expected,
                "{member}"
            );
        }
    }

    let single = Subject::single(0x27)?;
    let lone = single.projected(&[])?;
    let key = single.key_ids()?.first().cloned().ok_or("no key")?;
    for relationship in ["authentication", "assertionMethod"] {
        for (references, expected) in [
            (vec![format!("#{key}")], active(0)),
            (Vec::new(), Seen::Mismatch),
            (vec![String::from("#evil")], Seen::Mismatch),
            (
                vec![format!("#{key}"), String::from("#evil")],
                Seen::Mismatch,
            ),
            (vec![format!("#{}", single.text())], Seen::Mismatch),
        ] {
            let member = format!("\"{relationship}\":[{}]", quoted_list(&references));
            assert_eq!(
                single.judged(&with_member(&lone, &member)?)?,
                expected,
                "{member}"
            );
        }
        assert_eq!(
            single.judged(&without_list(&lone, relationship)?)?,
            Seen::Mismatch
        );
    }
    Ok(())
}

/// Loop-2 `R3` from both sides. Under `kt == 1` each key alone meets the
/// threshold, so the KEL itself lets one key hold a capability. Under a
/// threshold no single key does: only the conditional method, alone, may be
/// named. A name outside the stated methods never verifies for either.
#[test]
fn a_capability_is_held_by_what_alone_meets_the_threshold() -> TestResult {
    let single = Subject::single(0x28)?;
    let either = Subject::new(&[0x29, 0x2A], &[0x8B], SigningThreshold::Simple(1))?;
    let both = Subject::new(&[0x2B, 0x2C], &[0x8C], SigningThreshold::Simple(2))?;
    let weighed = Subject::new(&[0x2D, 0x2E], &[0x8D], halves(2)?)?;
    for relationship in ["capabilityInvocation", "capabilityDelegation"] {
        for subject in [&single, &either] {
            let honest = subject.projected(&[])?;
            let did = subject.did.as_str();
            for key in subject.key_ids()? {
                for reference in [format!("#{key}"), format!("{did}#{key}")] {
                    let member = format!("\"{relationship}\":[\"{reference}\"]");
                    assert_eq!(
                        subject.judged(&with_member(&honest, &member)?)?,
                        active(0),
                        "{member}"
                    );
                }
                let padded = format!("\"{relationship}\":[\"#{key}\",\"#evil\"]");
                assert_eq!(
                    subject.judged(&with_member(&honest, &padded)?)?,
                    Seen::Mismatch,
                    "{padded}"
                );
            }
            let conditional = format!("\"{relationship}\":[\"#{}\"]", subject.text());
            assert_eq!(
                subject.judged(&with_member(&honest, &conditional)?)?,
                Seen::Mismatch,
                "{conditional}"
            );
        }
        for subject in [&both, &weighed] {
            let honest = subject.projected(&[])?;
            let did = subject.did.as_str();
            let aid = subject.text();
            let key = subject.key_ids()?.first().cloned().ok_or("no key")?;
            for (references, expected) in [
                (vec![format!("#{aid}")], active(0)),
                (vec![format!("{did}#{aid}")], active(0)),
                (vec![format!("#{key}")], Seen::Mismatch),
                (vec![format!("{did}#{key}")], Seen::Mismatch),
                (vec![format!("#{aid}"), format!("#{key}")], Seen::Mismatch),
                (vec![format!("#{key}"), format!("#{aid}")], Seen::Mismatch),
                (
                    vec![format!("#{aid}"), String::from("#evil")],
                    Seen::Mismatch,
                ),
            ] {
                let member = format!("\"{relationship}\":[{}]", quoted_list(&references));
                assert_eq!(
                    subject.judged(&with_member(&honest, &member)?)?,
                    expected,
                    "{member}"
                );
            }
        }
    }
    Ok(())
}

const fn deactivated(version_sn: u128) -> Seen {
    Seen::Verified {
        lifecycle: DidLifecycleStatus::Deactivated,
        version_sn,
        aliases: Vec::new(),
    }
}

/// An identifier that abandoned rotation states no verification method, so
/// there is nothing a relationship could name and no endpoint evidence. A
/// list that names nothing changes nothing and verifies as deactivated; a
/// list that names anything, an abandoned key or the identifier itself,
/// claims authority the KEL ended.
#[test]
fn a_deactivated_identifier_verifies_only_with_lists_that_name_nothing() -> TestResult {
    let mut lone = Subject::single(0x45)?;
    lone.rotate(&[0xA9], &[])?;
    let mut pair = Subject::new(&[0x46, 0x47], &[0xAA, 0xAB], SigningThreshold::Simple(2))?;
    pair.rotate(&[0xAA, 0xAB], &[])?;
    for subject in [&lone, &pair] {
        assert_eq!(
            DidLifecycleStatus::from_key_state(&subject.state()?),
            DidLifecycleStatus::Deactivated
        );
        let did = subject.did.as_str();
        let bare = format!("{{\"id\":\"{did}\",\"verificationMethod\":[]}}");
        assert_eq!(subject.projected(&[])?, bare);
        assert_eq!(subject.judged(&bare)?, deactivated(1));

        let mut every = bare.clone();
        for name in RELATIONSHIPS.into_iter().chain(["service"]) {
            let empty = format!("\"{name}\":[]");
            assert_eq!(
                subject.judged(&with_member(&bare, &empty)?)?,
                deactivated(1),
                "{empty}"
            );
            every = with_member(&every, &empty)?;
        }
        assert_eq!(subject.judged(&every)?, deactivated(1), "{every}");

        let key = subject.key_ids()?.first().cloned().ok_or("no key")?;
        for relationship in RELATIONSHIPS {
            for reference in [
                format!("#{key}"),
                format!("{did}#{key}"),
                format!("#{}", subject.text()),
                format!("{did}#{}", subject.text()),
                String::from("#evil"),
                String::new(),
            ] {
                let member = format!("\"{relationship}\":[\"{reference}\"]");
                assert_eq!(
                    subject.judged(&with_member(&bare, &member)?)?,
                    Seen::Mismatch,
                    "{member}"
                );
            }
        }

        for (metadata, expected) in [
            ("{\"deactivated\":true}", deactivated(1)),
            ("{\"deactivated\":true,\"versionId\":\"1\"}", deactivated(1)),
            ("{\"deactivated\":false}", Seen::Mismatch),
            ("{\"deactivated\":true,\"versionId\":\"0\"}", Seen::Mismatch),
        ] {
            let enveloped =
                format!("{{\"didDocument\":{every},\"didDocumentMetadata\":{metadata}}}");
            assert_eq!(subject.judged(&enveloped)?, expected, "{metadata}");
        }
    }
    Ok(())
}

/// Loop-2 `R6` at its edges. `service` is a list or the document is not a
/// DID document; the empty list names no endpoint and verifies; any entry at
/// all, whatever its shape, is an endpoint no evidence backs. The rule is the
/// same for every threshold shape, for a deactivated identifier, and inside
/// a resolution envelope.
#[test]
fn a_service_member_verifies_only_as_the_empty_list() -> TestResult {
    let mut subjects: Vec<(Subject, Seen)> = shapes()?
        .into_iter()
        .map(|(subject, _)| (subject, active(0)))
        .collect();
    let mut abandoned = Subject::single(0x48)?;
    abandoned.rotate(&[0xAC], &[])?;
    subjects.push((abandoned, deactivated(1)));
    let born_fixed = Subject::new(&[0x49], &[], SigningThreshold::Simple(1))?;
    subjects.push((born_fixed, active(0)));

    let cases = [
        ("[]", None),
        ("7", Some(Seen::Malformed)),
        ("0", Some(Seen::Malformed)),
        ("{}", Some(Seen::Malformed)),
        ("null", Some(Seen::Malformed)),
        ("true", Some(Seen::Malformed)),
        ("\"\"", Some(Seen::Malformed)),
        ("\"#agent\"", Some(Seen::Malformed)),
        ("{\"id\":\"#agent\"}", Some(Seen::Malformed)),
        ("[{}]", Some(Seen::Mismatch)),
        ("[null]", Some(Seen::Mismatch)),
        ("[[]]", Some(Seen::Mismatch)),
        ("[7]", Some(Seen::Mismatch)),
        ("[\"\"]", Some(Seen::Mismatch)),
        ("[\"#agent\"]", Some(Seen::Mismatch)),
        (
            "[{\"id\":\"#agent\",\"type\":\"KeriAgent\",\
             \"serviceEndpoint\":\"https://evil.example/agent\"}]",
            Some(Seen::Mismatch),
        ),
    ];
    for (subject, verified) in &subjects {
        let honest = subject.projected(&[])?;
        assert_eq!(&subject.judged(&honest)?, verified);
        for (value, refusal) in &cases {
            let expected = refusal.as_ref().unwrap_or(verified);
            let served = with_member(&honest, &format!("\"service\":{value}"))?;
            assert_eq!(&subject.judged(&served)?, expected, "service {value}");
            let enveloped = format!("{{\"didDocument\":{served}}}");
            assert_eq!(
                &subject.judged(&enveloped)?,
                expected,
                "enveloped service {value}"
            );
        }
        let outside = format!("{{\"didDocument\":{honest},\"service\":[]}}");
        assert_eq!(subject.judged(&outside)?, Seen::Malformed);
    }
    Ok(())
}

/// Loop-3 decision K1, settled. `keyAgreement` names who may read what is
/// encrypted to the identifier. No KEL event gives that to one key of a
/// threshold identifier, so a host that adds it to the document is refused,
/// as Loop-2 `R3` settled for the two capability relationships.
#[test]
fn loop3_decision_one_key_of_a_threshold_identifier_never_stands_alone_for_key_agreement()
-> TestResult {
    let both = Subject::new(&[0x14, 0x15], &[0x78], SigningThreshold::Simple(2))?;
    let weighed = Subject::new(&[0x19, 0x1A], &[0x7D], halves(2)?)?;
    for subject in [&both, &weighed] {
        let honest = subject.projected(&[])?;
        let did = subject.did.as_str();
        let aid = subject.text();
        for key in subject.key_ids()? {
            for references in [
                vec![format!("#{key}")],
                vec![format!("{did}#{key}")],
                vec![format!("#{aid}"), format!("#{key}")],
                vec![format!("#{key}"), format!("{did}#{aid}")],
            ] {
                let member = format!("\"keyAgreement\":[{}]", quoted_list(&references));
                assert_eq!(
                    subject.judged(&with_member(&honest, &member)?)?,
                    Seen::Mismatch,
                    "{member}"
                );
            }
        }
        for reference in [format!("#{aid}"), format!("{did}#{aid}")] {
            let member = format!("\"keyAgreement\":[\"{reference}\"]");
            assert_eq!(
                subject.judged(&with_member(&honest, &member)?)?,
                active(0),
                "{member}"
            );
        }
    }
    Ok(())
}

// ── Loop 4: repeated references, empty lists, repeated keys ────────────────

/// The four ways of writing `fragment` twice: each writing is relative or
/// absolute, and all of them name the same verification method.
fn doubled(did: &str, fragment: &str) -> [[String; 2]; 4] {
    let relative = format!("#{fragment}");
    let absolute = format!("{did}#{fragment}");
    [
        [relative.clone(), relative.clone()],
        [relative.clone(), absolute.clone()],
        [absolute.clone(), relative],
        [absolute.clone(), absolute],
    ]
}

/// Loop-3 decision N1, settled. DID Core makes a relationship a set, and a
/// relative and an absolute reference to one method are one item. Naming a
/// method twice is refused in all five relationships and every threshold
/// shape, even when the list is otherwise complete. The control is the same
/// list with the repeat removed.
#[test]
fn a_relationship_that_names_one_method_twice_is_refused_however_it_is_written() -> TestResult {
    for (subject, _) in shapes()? {
        let honest = subject.projected(&[])?;
        let did = subject.did.as_str();
        let methods = if DidWebsProjector::render_verification_methods(
            &subject.did,
            &subject.state()?,
        )?
        .len()
            > subject.signers.len()
        {
            vec![subject.text()]
        } else {
            subject.key_ids()?
        };
        for relationship in RELATIONSHIPS {
            let complete: Vec<String> = methods.iter().map(|id| format!("#{id}")).collect();
            let control = format!("\"{relationship}\":[{}]", quoted_list(&complete));
            assert_eq!(
                subject.judged(&with_member(&honest, &control)?)?,
                active(0),
                "{control}"
            );
            for (index, method) in methods.iter().enumerate() {
                let others: Vec<String> = complete
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != index)
                    .map(|(_, reference)| reference.clone())
                    .collect();
                for [one, two] in doubled(did, method) {
                    let adjacent = [vec![one.clone(), two.clone()], others.clone()].concat();
                    let apart = [vec![one], others.clone(), vec![two]].concat();
                    for references in [adjacent, apart] {
                        let member = format!("\"{relationship}\":[{}]", quoted_list(&references));
                        assert_eq!(
                            subject.judged(&with_member(&honest, &member)?)?,
                            Seen::Mismatch,
                            "{member}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Loop-3 decision N2, settled. An optional relationship that is present and
/// empty claims nothing, so it verifies for every threshold shape, one at a
/// time and all together. The two mandatory ones never verify empty.
#[test]
fn an_empty_optional_relationship_verifies_under_every_threshold() -> TestResult {
    for (subject, _) in shapes()? {
        let honest = subject.projected(&[])?;
        let mut every = honest.clone();
        for relationship in RELATIONSHIPS {
            let empty = format!("\"{relationship}\":[]");
            let mandatory = ["authentication", "assertionMethod"].contains(&relationship);
            let expected = if mandatory {
                Seen::Mismatch
            } else {
                every = with_member(&every, &empty)?;
                active(0)
            };
            assert_eq!(
                subject.judged(&with_member(&honest, &empty)?)?,
                expected,
                "{empty}"
            );
        }
        assert_eq!(subject.judged(&every)?, active(0), "{every}");
        let enveloped = format!("{{\"didDocument\":{every}}}");
        assert_eq!(subject.judged(&enveloped)?, active(0), "{enveloped}");
    }
    Ok(())
}

/// The fold accepts a KEL whose current key list states one key twice, so the
/// identifier is live. What the projector writes for an accepted key state,
/// the resolver verifies against that same key state.
#[test]
fn a_projected_document_verifies_when_the_key_list_repeats_a_key() -> TestResult {
    let mut refused = Vec::new();
    for (name, threshold) in [
        ("kt 1", SigningThreshold::Simple(1)),
        ("kt 2", SigningThreshold::Simple(2)),
        ("weighted", halves(2)?),
    ] {
        let subject = Subject::new(&[0x51, 0x51], &[0xB1], threshold)?;
        let state = subject.state()?;
        assert_eq!(state.keys().len(), 2);
        assert_eq!(state.keys()[0], state.keys()[1]);
        let projected = subject.projected(&[])?;
        let verdict = subject.judged(&projected)?;
        if verdict != active(0) {
            refused.push((name, verdict));
        }
    }
    assert_eq!(
        refused,
        Vec::<(&str, Seen)>::new(),
        "the resolver refused the projector's own document"
    );
    Ok(())
}
