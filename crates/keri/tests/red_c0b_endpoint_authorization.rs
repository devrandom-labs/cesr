//! Red-team suite for `W0-4`: the two-record BADA-RUN endpoint authorization
//! judged by `EndpointAuthorizationJudge::verify`.
//!
//! Every reply body is rendered and sealed here by hand (Blake3-256 over the
//! placeholder form) and every attachment is spelled out as text, so the
//! judge is fed wire bytes the production writers never touched.
//!
//! The `World` is BADA written from first principles: a `BTreeMap` from
//! `(cid, role, eid)` to the newest accepted instant and whether that record
//! authorizes, and a `BTreeMap` from `(eid, scheme)` to the newest accepted
//! location instant. A record is accepted only when its controller signed it
//! and it is strictly later than what the map already holds.
#![cfg(feature = "wire")]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::{Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair};
use cesr_stream::FrameLimits;
use keri::{
    DiscoveryError, DiscoveryJudge, DiscoveryReply, DiscoverySigner, DiscoveryVerdict, Disposition,
    EndpointAuthorizationError, EndpointAuthorizationEvidence, EndpointAuthorizationJudge,
    EndpointAuthorizationPolicy, EvidenceKind, KeyState, KeyStateSnapshot, ReplyVersion, Signed,
    UtcTimestamp, VerifiedEndpointAuthorization,
};
use keri_codec::{
    Deserialize, InceptionBuilder, InteractionBuilder, JsonLimits, MessageLimits,
    ReceiptMessageError, RotationBuilder, RoutedBody, RoutedDraft, RoutedMessage, RoutedRevision,
    SerializedEvent,
};
use keri_events::{BasicPrefix, Digest, Identifier, KeriEvent, SigningThreshold, VerifyingKey};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;
type Verdict = Result<VerifiedEndpointAuthorization, EndpointAuthorizationError>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
/// Same-width stand-in for a 44-character Blake3-256 SAID.
const PLACEHOLDER: &str = "############################################";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 2026-12-31T12:00:00Z in nanoseconds since the Unix epoch, counted by hand:
/// 56 years of 365 days, the 14 leap days of 1972..=2024 and 364 days into
/// 2026 are 20,818 days; then 12 hours.
const BASE_NANOS: i128 = (20_818 * 86_400 + 12 * 3_600) * 1_000_000_000;
const URL: &str = "selo-tls://witness.example:7443";
const POLICY: EndpointAuthorizationPolicy<'static> = EndpointAuthorizationPolicy {
    role: "agent",
    scheme: "selo-tls",
    max_age_nanos: 1_000,
};

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

fn checked<T>(outcome: Fallible<T>) -> Result<T, TestCaseError> {
    outcome.map_err(|error| TestCaseError::fail(error.to_string()))
}

const fn limits() -> MessageLimits {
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

// ── Instants ───────────────────────────────────────────────────────────────

/// The timestamp text `offset` nanoseconds after the base instant.
fn stamp(offset: u32) -> String {
    format!("2026-12-31T12:00:00.{offset:09}+00:00")
}

fn instant(offset: u32) -> i128 {
    BASE_NANOS + i128::from(offset)
}

const fn version(establishment_sn: u128, utc_nanos: i128) -> ReplyVersion {
    ReplyVersion {
        establishment_sn,
        utc_nanos,
    }
}

// ── Hand sealing ───────────────────────────────────────────────────────────

/// Size the version string, then replace the placeholder with the digest of
/// the placeholder form.
fn seal(template: &str) -> Fallible<Vec<u8>> {
    let sized = template.replacen("000000_", &format!("{:06x}_", template.len()), 1);
    let said = Saider::digest(DigestCode::Blake3_256, sized.as_bytes())?.to_qb64();
    Ok(sized.replacen(PLACEHOLDER, &said, 1).into_bytes())
}

fn reply(route: &str, dt: &str, payload: &str) -> Fallible<Vec<u8>> {
    seal(&format!(
        "{{\"v\":\"KERI10JSON000000_\",\"t\":\"rpy\",\"d\":\"{PLACEHOLDER}\",\"dt\":\"{dt}\",\
         \"r\":\"{route}\",\"a\":{payload}}}"
    ))
}

fn role_payload(cid: &str, role: &str, eid: &str) -> String {
    format!("{{\"cid\":\"{cid}\",\"role\":\"{role}\",\"eid\":\"{eid}\"}}")
}

fn loc_payload(eid: &str, scheme: &str, url: &str) -> String {
    format!("{{\"eid\":\"{eid}\",\"scheme\":\"{scheme}\",\"url\":\"{url}\"}}")
}

fn framed(mut body: Vec<u8>, attachments: &str) -> Vec<u8> {
    body.extend_from_slice(attachments.as_bytes());
    body
}

fn parsed(wire: &[u8]) -> Fallible<RoutedMessage<'_>> {
    let (message, rest) = RoutedMessage::parse(wire, limits())?;
    if rest.is_empty() {
        Ok(message)
    } else {
        Err("bytes after the routed message".into())
    }
}

fn judge(
    role_wire: &[u8],
    loc_wire: &[u8],
    evidence: &EndpointAuthorizationEvidence<'_, '_>,
    policy: &EndpointAuthorizationPolicy<'_>,
) -> Fallible<Verdict> {
    let end_role = parsed(role_wire)?;
    let location = parsed(loc_wire)?;
    Ok(EndpointAuthorizationJudge::verify(
        &end_role, &location, evidence, policy,
    ))
}

/// Evidence of a first-contact verifier whose clock reads `now`.
const fn clock<'a, 'k>(now: i128) -> EndpointAuthorizationEvidence<'a, 'k> {
    EndpointAuthorizationEvidence {
        authorizer_state: None,
        endpoint_state: None,
        previous_end_role: None,
        previous_location: None,
        now_utc_nanos: now,
    }
}

const fn discovery(error: DiscoveryError) -> Verdict {
    Err(EndpointAuthorizationError::Discovery(error))
}

// ── Keyless parties ────────────────────────────────────────────────────────

/// A non-transferable party: its prefix is its only key.
struct Keyless {
    pair: KeyPair<Ed25519>,
    prefix: BasicPrefix<'static>,
}

impl Keyless {
    fn coded(seed: u8, code: VerKeyCode) -> Fallible<Self> {
        let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
        let prefix = BasicPrefix::from_matter(pair.verfer(code)?.into_static());
        Ok(Self { pair, prefix })
    }

    fn new(seed: u8) -> Fallible<Self> {
        Self::coded(seed, VerKeyCode::Ed25519N)
    }

    fn text(&self) -> String {
        self.prefix.to_qb64()
    }

    fn identifier(&self) -> Identifier<'static> {
        Identifier::Basic(self.prefix.clone())
    }

    /// `prefix ‖ signature` over `body`, without its group counter.
    fn couple(&self, body: &[u8]) -> Fallible<String> {
        Ok(format!(
            "{}{}",
            self.text(),
            self.pair.sign(body)?.to_qb64()
        ))
    }

    /// `body` followed by this party's one receipt couple.
    fn signs(&self, body: Vec<u8>) -> Fallible<Vec<u8>> {
        let attachment = format!("-CAB{}", self.couple(&body)?);
        Ok(framed(body, &attachment))
    }
}

/// The parties of the Selo pairing: notary `W`, its transport node `T`, a
/// second node and an outsider.
struct Cast {
    notary: Keyless,
    node: Keyless,
    spare: Keyless,
    stranger: Keyless,
}

impl Cast {
    fn new() -> Fallible<Self> {
        Ok(Self {
            notary: Keyless::new(0x71)?,
            node: Keyless::new(0x72)?,
            spare: Keyless::new(0x73)?,
            stranger: Keyless::new(0x74)?,
        })
    }

    fn role_body(&self, route: &str, offset: u32) -> Fallible<Vec<u8>> {
        reply(
            route,
            &stamp(offset),
            &role_payload(&self.notary.text(), "agent", &self.node.text()),
        )
    }

    fn loc_body(&self, offset: u32) -> Fallible<Vec<u8>> {
        reply(
            "/loc/scheme",
            &stamp(offset),
            &loc_payload(&self.node.text(), "selo-tls", URL),
        )
    }

    /// `W`'s `/end/role/add` for `T`, stamped `offset` nanoseconds in.
    fn add(&self, offset: u32) -> Fallible<Vec<u8>> {
        self.notary.signs(self.role_body("/end/role/add", offset)?)
    }

    /// `T`'s `/loc/scheme`, stamped `offset` nanoseconds in.
    fn locate(&self, offset: u32) -> Fallible<Vec<u8>> {
        self.node.signs(self.loc_body(offset)?)
    }

    /// `W` signs a role reply holding `payload`, stamped 5 nanoseconds in.
    fn role_with(&self, payload: &str) -> Fallible<Vec<u8>> {
        self.notary
            .signs(reply("/end/role/add", &stamp(5), payload)?)
    }

    /// `signer` signs a location reply holding `payload`, stamped 7
    /// nanoseconds in.
    fn loc_with(signer: &Keyless, payload: &str) -> Fallible<Vec<u8>> {
        signer.signs(reply("/loc/scheme", &stamp(7), payload)?)
    }

    fn verified(&self, role_offset: u32, loc_offset: u32) -> VerifiedEndpointAuthorization {
        VerifiedEndpointAuthorization {
            authorizer: self.notary.identifier(),
            endpoint: self.node.identifier(),
            location: String::from(URL),
            authorized: version(0, instant(role_offset)),
            located: version(0, instant(loc_offset)),
        }
    }
}

// ── World: BADA over two maps ──────────────────────────────────────────────

const ROLES: [&str; 2] = ["agent", "watcher"];
const SCHEMES: [&str; 2] = ["selo-tls", "https"];

/// `(cid, role, eid)` by index.
type Slot = (usize, usize, usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fault {
    WrongSigner,
    WrongRole,
    WrongScheme,
    EndpointMismatch,
    Stale,
    Future,
    Expired,
}

/// Who signs a record: the party the record makes authoritative, the other
/// party of the pairing, or an outsider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hand {
    Owner,
    Counterpart,
    Stranger,
}

#[derive(Clone, Debug)]
struct Step {
    add: bool,
    slot: Slot,
    role_offset: u32,
    role_hand: Hand,
    /// The endpoint the location record names.
    located: usize,
    scheme: usize,
    loc_offset: u32,
    loc_hand: Hand,
    /// The verifier's clock, in nanoseconds after the base instant.
    now: i128,
    max_age: i128,
    wanted_role: usize,
    wanted_scheme: usize,
}

#[derive(Default)]
struct World {
    /// Newest accepted instant per `(cid, role, eid)` and whether it allows.
    roles: BTreeMap<Slot, (i128, bool)>,
    /// Newest accepted location instant per `(eid, scheme)`.
    locations: BTreeMap<(usize, usize), i128>,
    /// Every add the World accepted, in order.
    accepted: Vec<Step>,
}

fn broken(checks: &[(bool, Fault)]) -> BTreeSet<Fault> {
    checks
        .iter()
        .filter(|(fails, _)| *fails)
        .map(|(_, fault)| *fault)
        .collect()
}

impl World {
    fn role_seen(&self, step: &Step) -> Option<i128> {
        self.roles.get(&step.slot).map(|(seen, _)| *seen)
    }

    fn location_seen(&self, step: &Step) -> Option<i128> {
        self.locations.get(&(step.located, step.scheme)).copied()
    }

    /// Faults of the role record alone: authentic and strictly later.
    fn role_faults(&self, step: &Step) -> BTreeSet<Fault> {
        let stamped = instant(step.role_offset);
        broken(&[
            (step.role_hand != Hand::Owner, Fault::WrongSigner),
            (
                self.role_seen(step).is_some_and(|seen| stamped <= seen),
                Fault::Stale,
            ),
        ])
    }

    /// Faults of the paired authorization.
    fn add_faults(&self, step: &Step) -> BTreeSet<Fault> {
        let stamped = instant(step.role_offset);
        let located = instant(step.loc_offset);
        let now = BASE_NANOS + step.now;
        let mut faults = self.role_faults(step);
        faults.extend(broken(&[
            (step.slot.1 != step.wanted_role, Fault::WrongRole),
            (step.located != step.slot.2, Fault::EndpointMismatch),
            (step.scheme != step.wanted_scheme, Fault::WrongScheme),
            (step.loc_hand != Hand::Owner, Fault::WrongSigner),
            (
                self.location_seen(step).is_some_and(|seen| located <= seen),
                Fault::Stale,
            ),
            (stamped > now, Fault::Future),
            (
                stamped <= now && now - stamped > step.max_age,
                Fault::Expired,
            ),
        ]));
        faults
    }
}

const fn fault_of(error: &EndpointAuthorizationError) -> Option<Fault> {
    match error {
        EndpointAuthorizationError::Discovery(inner) => discovery_fault(inner),
        EndpointAuthorizationError::WrongRole => Some(Fault::WrongRole),
        EndpointAuthorizationError::WrongScheme => Some(Fault::WrongScheme),
        EndpointAuthorizationError::EndpointMismatch => Some(Fault::EndpointMismatch),
        EndpointAuthorizationError::FutureTimestamp => Some(Fault::Future),
        EndpointAuthorizationError::Expired => Some(Fault::Expired),
        EndpointAuthorizationError::NotAnAdd | EndpointAuthorizationError::InvalidPolicyAge => None,
    }
}

const fn discovery_fault(error: &DiscoveryError) -> Option<Fault> {
    match error {
        DiscoveryError::WrongSigner => Some(Fault::WrongSigner),
        DiscoveryError::Stale => Some(Fault::Stale),
        _ => None,
    }
}

/// The parties of the World: two notaries, three nodes and an outsider.
struct Troupe {
    notaries: Vec<Keyless>,
    nodes: Vec<Keyless>,
    stranger: Keyless,
}

impl Troupe {
    fn new() -> Fallible<Self> {
        Ok(Self {
            notaries: vec![Keyless::new(0x11)?, Keyless::new(0x12)?],
            nodes: vec![
                Keyless::new(0x21)?,
                Keyless::new(0x22)?,
                Keyless::new(0x23)?,
            ],
            stranger: Keyless::new(0x31)?,
        })
    }

    fn notary(&self, index: usize) -> Fallible<&Keyless> {
        self.notaries.get(index).ok_or_else(|| "no notary".into())
    }

    fn node(&self, index: usize) -> Fallible<&Keyless> {
        self.nodes.get(index).ok_or_else(|| "no node".into())
    }

    const fn hand<'a>(
        &'a self,
        hand: Hand,
        owner: &'a Keyless,
        counterpart: &'a Keyless,
    ) -> &'a Keyless {
        match hand {
            Hand::Owner => owner,
            Hand::Counterpart => counterpart,
            Hand::Stranger => &self.stranger,
        }
    }

    fn role_wire(&self, step: &Step) -> Fallible<Vec<u8>> {
        let (cid, role, eid) = step.slot;
        let (notary, node) = (self.notary(cid)?, self.node(eid)?);
        let route = if step.add {
            "/end/role/add"
        } else {
            "/end/role/cut"
        };
        let payload = role_payload(
            &notary.text(),
            ROLES.get(role).ok_or("no role")?,
            &node.text(),
        );
        self.hand(step.role_hand, notary, node).signs(reply(
            route,
            &stamp(step.role_offset),
            &payload,
        )?)
    }

    fn loc_wire(&self, step: &Step) -> Fallible<Vec<u8>> {
        let named = self.node(step.located)?;
        let payload = loc_payload(
            &named.text(),
            SCHEMES.get(step.scheme).ok_or("no scheme")?,
            URL,
        );
        self.hand(step.loc_hand, named, self.notary(step.slot.0)?)
            .signs(reply("/loc/scheme", &stamp(step.loc_offset), &payload)?)
    }

    fn expected(&self, step: &Step) -> Fallible<VerifiedEndpointAuthorization> {
        Ok(VerifiedEndpointAuthorization {
            authorizer: self.notary(step.slot.0)?.identifier(),
            endpoint: self.node(step.slot.2)?.identifier(),
            location: String::from(URL),
            authorized: version(0, instant(step.role_offset)),
            located: version(0, instant(step.loc_offset)),
        })
    }
}

fn policy_of(step: &Step) -> Fallible<EndpointAuthorizationPolicy<'static>> {
    Ok(EndpointAuthorizationPolicy {
        role: ROLES.get(step.wanted_role).ok_or("no role")?,
        scheme: SCHEMES.get(step.wanted_scheme).ok_or("no scheme")?,
        max_age_nanos: step.max_age,
    })
}

impl World {
    fn evidence(&self, step: &Step) -> EndpointAuthorizationEvidence<'static, 'static> {
        EndpointAuthorizationEvidence {
            previous_end_role: self.role_seen(step).map(|seen| version(0, seen)),
            previous_location: self.location_seen(step).map(|seen| version(0, seen)),
            ..clock(BASE_NANOS + step.now)
        }
    }

    /// Compare the judge with the World on one add, then record it.
    fn settle_add(
        &mut self,
        step: &Step,
        expected: &VerifiedEndpointAuthorization,
        verdict: Verdict,
    ) -> Result<(), String> {
        let faults = self.add_faults(step);
        match verdict {
            Ok(verified) if faults.is_empty() && &verified == expected => {
                self.roles
                    .insert(step.slot, (instant(step.role_offset), true));
                self.locations
                    .insert((step.located, step.scheme), instant(step.loc_offset));
                self.accepted.push(step.clone());
                Ok(())
            }
            Ok(verified) => Err(format!("verified {verified:?} despite {faults:?}")),
            Err(error) => fault_of(&error)
                .filter(|fault| faults.contains(fault))
                .map(|_| ())
                .ok_or_else(|| format!("{error:?} is not among {faults:?}")),
        }
    }

    /// Compare the single-reply judge with the World on one cut, then
    /// record it.
    fn settle_cut(
        &mut self,
        step: &Step,
        verdict: Result<DiscoveryVerdict, DiscoveryError>,
    ) -> Result<(), String> {
        let faults = self.role_faults(step);
        let stamped = instant(step.role_offset);
        match verdict {
            Ok(DiscoveryVerdict::Authenticated(seen))
                if faults.is_empty() && seen == version(0, stamped) =>
            {
                self.roles.insert(step.slot, (stamped, false));
                Ok(())
            }
            Ok(other) => Err(format!("cut judged {other:?} despite {faults:?}")),
            Err(error) => discovery_fault(&error)
                .filter(|fault| faults.contains(fault))
                .map(|_| ())
                .ok_or_else(|| format!("{error:?} is not among {faults:?}")),
        }
    }
}

/// Run `step` through the judge and the World and compare them.
fn play(troupe: &Troupe, world: &mut World, step: &Step) -> Fallible<Result<(), String>> {
    let (role_wire, loc_wire) = (troupe.role_wire(step)?, troupe.loc_wire(step)?);
    let (end_role, location) = (parsed(&role_wire)?, parsed(&loc_wire)?);
    let evidence = world.evidence(step);
    let verdict =
        EndpointAuthorizationJudge::verify(&end_role, &location, &evidence, &policy_of(step)?);
    if step.add {
        return Ok(world.settle_add(step, &troupe.expected(step)?, verdict));
    }
    if verdict != Err(EndpointAuthorizationError::NotAnAdd) {
        return Ok(Err(format!("a cut was judged {verdict:?}")));
    }
    let alone = DiscoveryJudge::reply(&end_role, None, None, evidence.previous_end_role);
    Ok(world.settle_cut(step, alone))
}

/// Every add the World accepted, offered again to a verifier holding the
/// final records, at a clock that makes it perfectly fresh.
fn replays(troupe: &Troupe, world: &World) -> Fallible<Vec<Verdict>> {
    world
        .accepted
        .iter()
        .map(|step| {
            let evidence = EndpointAuthorizationEvidence {
                now_utc_nanos: instant(step.role_offset),
                ..world.evidence(step)
            };
            judge(
                &troupe.role_wire(step)?,
                &troupe.loc_wire(step)?,
                &evidence,
                &policy_of(step)?,
            )
        })
        .collect()
}

fn hands() -> impl Strategy<Value = Hand> {
    prop_oneof![
        10 => Just(Hand::Owner),
        1 => Just(Hand::Counterpart),
        1 => Just(Hand::Stranger),
    ]
}

/// `true` one time in ten.
fn rarely() -> impl Strategy<Value = bool> {
    prop::bool::weighted(0.1)
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let record = (
        prop::bool::weighted(0.75),
        (0_usize..2, 0_usize..2, 0_usize..3),
        0_u32..8,
        hands(),
    );
    let location = (
        proptest::option::weighted(0.1, 0_usize..3),
        0_usize..2,
        0_u32..8,
        hands(),
    );
    let judgment = (-1_i128..7, 0_i128..6, rarely(), rarely());
    let step = (record, location, judgment).prop_map(
        |(
            (add, slot, role_offset, role_hand),
            (stray, scheme, loc_offset, loc_hand),
            (age, max_age, other_role, other_scheme),
        )| Step {
            add,
            slot,
            role_offset,
            role_hand,
            located: stray.unwrap_or(slot.2),
            scheme,
            loc_offset,
            loc_hand,
            now: i128::from(role_offset) + age,
            max_age,
            wanted_role: if other_role { 1 - slot.1 } else { slot.1 },
            wanted_scheme: if other_scheme { 1 - scheme } else { scheme },
        },
    );
    proptest::collection::vec(step, 1..16)
}

#[test]
fn judge_agrees_with_the_bada_world_and_never_replays_an_accepted_add() -> TestResult {
    let troupe = Troupe::new()?;
    let mut runner = TestRunner::new(config());
    runner.run(&steps(), |sequence| {
        let mut world = World::default();
        for step in &sequence {
            let outcome = checked(play(&troupe, &mut world, step))?;
            prop_assert_eq!(outcome, Ok(()), "{:?}", step);
        }
        let stale: Vec<Verdict> = world
            .accepted
            .iter()
            .map(|_| discovery(DiscoveryError::Stale))
            .collect();
        prop_assert_eq!(checked(replays(&troupe, &world))?, stale);
        Ok(())
    })?;
    Ok(())
}

// ── The honest pair and the fixture itself ─────────────────────────────────

#[test]
fn hand_sealed_replies_are_the_writers_bytes_and_instants_are_counted_right() -> TestResult {
    let cast = Cast::new()?;
    let payload = role_payload(&cast.notary.text(), "agent", &cast.node.text());
    let written = RoutedBody::write_reply(
        &RoutedDraft {
            revision: RoutedRevision::Keri10,
            datetime: &stamp(5),
            route: "/end/role/add",
            payload: &payload,
        },
        JSON,
    )?;
    assert_eq!(reply("/end/role/add", &stamp(5), &payload)?, written);
    for offset in [0, 1, 999_999_999] {
        assert_eq!(
            UtcTimestamp::parse(&stamp(offset))?.unix_nanos(),
            instant(offset)
        );
    }
    Ok(())
}

#[test]
fn an_honest_pair_verifies_and_reports_exactly_what_was_signed() -> TestResult {
    let cast = Cast::new()?;
    assert_eq!(
        judge(&cast.add(5)?, &cast.locate(7)?, &clock(instant(5)), &POLICY)?,
        Ok(cast.verified(5, 7))
    );
    Ok(())
}

#[test]
fn a_notary_may_be_its_own_endpoint() -> TestResult {
    let cast = Cast::new()?;
    let own = cast.notary.text();
    let verdict = judge(
        &cast.role_with(&role_payload(&own, "agent", &own))?,
        &Cast::loc_with(&cast.notary, &loc_payload(&own, "selo-tls", URL))?,
        &clock(instant(5)),
        &POLICY,
    )?;
    assert_eq!(
        verdict,
        Ok(VerifiedEndpointAuthorization {
            authorizer: cast.notary.identifier(),
            endpoint: cast.notary.identifier(),
            location: String::from(URL),
            authorized: version(0, instant(5)),
            located: version(0, instant(7)),
        })
    );
    Ok(())
}

// ── Freshness boundaries ───────────────────────────────────────────────────

#[test]
fn freshness_is_inclusive_at_the_age_limit_and_exclusive_one_nanosecond_past() -> TestResult {
    let cast = Cast::new()?;
    let (role_wire, loc_wire) = (cast.add(500)?, cast.locate(7)?);
    let stamped = instant(500);
    let cases: [(i128, i128, Result<(), EndpointAuthorizationError>); 12] = [
        (stamped, 0, Ok(())),
        (stamped + 1, 0, Err(EndpointAuthorizationError::Expired)),
        (stamped + 1, 1, Ok(())),
        (stamped + 1_000, 1_000, Ok(())),
        (
            stamped + 1_001,
            1_000,
            Err(EndpointAuthorizationError::Expired),
        ),
        (stamped + 999, 1_000, Ok(())),
        (
            stamped - 1,
            1_000,
            Err(EndpointAuthorizationError::FutureTimestamp),
        ),
        (
            stamped - 1,
            i128::MAX,
            Err(EndpointAuthorizationError::FutureTimestamp),
        ),
        (
            i128::MIN,
            i128::MAX,
            Err(EndpointAuthorizationError::FutureTimestamp),
        ),
        (i128::MAX, i128::MAX, Ok(())),
        (
            i128::MAX,
            i128::MAX - stamped - 1,
            Err(EndpointAuthorizationError::Expired),
        ),
        (i128::MAX, i128::MAX - stamped, Ok(())),
    ];
    for (now, max_age_nanos, expected) in cases {
        let policy = EndpointAuthorizationPolicy {
            max_age_nanos,
            ..POLICY
        };
        let verdict = judge(&role_wire, &loc_wire, &clock(now), &policy)?;
        assert_eq!(
            verdict.map(|_| ()),
            expected,
            "now {now} age {max_age_nanos}"
        );
    }
    Ok(())
}

#[test]
fn a_negative_age_limit_is_a_policy_error_before_any_reply_is_read() -> TestResult {
    let cast = Cast::new()?;
    let cut = cast.notary.signs(cast.role_body("/end/role/cut", 5)?)?;
    for max_age_nanos in [-1, i128::MIN] {
        let policy = EndpointAuthorizationPolicy {
            max_age_nanos,
            ..POLICY
        };
        for role_wire in [cast.add(5)?, cut.clone(), cast.locate(7)?] {
            assert_eq!(
                judge(&role_wire, &cast.locate(7)?, &clock(instant(5)), &policy)?,
                Err(EndpointAuthorizationError::InvalidPolicyAge)
            );
        }
    }
    Ok(())
}

#[test]
fn an_age_too_large_to_represent_is_expired_never_wrapped_into_freshness() -> TestResult {
    let cast = Cast::new()?;
    let ancient = cast.notary.signs(reply(
        "/end/role/add",
        "0001-01-01T00:00:00+00:00",
        &role_payload(&cast.notary.text(), "agent", &cast.node.text()),
    )?)?;
    let policy = EndpointAuthorizationPolicy {
        max_age_nanos: i128::MAX,
        ..POLICY
    };
    assert_eq!(
        judge(&ancient, &cast.locate(7)?, &clock(i128::MAX), &policy)?,
        Err(EndpointAuthorizationError::Expired)
    );
    Ok(())
}

#[test]
fn only_the_role_record_is_aged_and_a_stale_dated_location_still_locates() -> TestResult {
    let cast = Cast::new()?;
    let old_location = cast.node.signs(reply(
        "/loc/scheme",
        "2020-01-01T00:00:00+00:00",
        &loc_payload(&cast.node.text(), "selo-tls", URL),
    )?)?;
    let verdict = judge(&cast.add(5)?, &old_location, &clock(instant(5)), &POLICY)?;
    assert_eq!(
        verdict.map(|verified| verified.authorized),
        Ok(version(0, instant(5)))
    );
    Ok(())
}

// ── Signers ────────────────────────────────────────────────────────────────

#[test]
fn a_record_signed_by_anyone_but_its_owner_is_refused() -> TestResult {
    let cast = Cast::new()?;
    let role_body = cast.role_body("/end/role/add", 5)?;
    let loc_body = cast.loc_body(7)?;
    let cases = [
        (cast.node.signs(role_body.clone())?, cast.locate(7)?),
        (cast.spare.signs(role_body.clone())?, cast.locate(7)?),
        (cast.stranger.signs(role_body)?, cast.locate(7)?),
        (cast.add(5)?, cast.notary.signs(loc_body.clone())?),
        (cast.add(5)?, cast.spare.signs(loc_body.clone())?),
        (cast.add(5)?, cast.stranger.signs(loc_body)?),
    ];
    for (role_wire, loc_wire) in &cases {
        assert_eq!(
            judge(role_wire, loc_wire, &clock(instant(5)), &POLICY)?,
            discovery(DiscoveryError::WrongSigner)
        );
    }
    Ok(())
}

#[test]
fn an_owner_signature_over_other_bytes_is_refused() -> TestResult {
    let cast = Cast::new()?;
    let role_body = cast.role_body("/end/role/add", 5)?;
    let loc_body = cast.loc_body(7)?;
    let lifted_role = format!(
        "-CAB{}",
        cast.notary.couple(&cast.role_body("/end/role/cut", 5)?)?
    );
    let lifted_loc = format!("-CAB{}", cast.node.couple(&cast.loc_body(8)?)?);
    let cases = [
        (framed(role_body, &lifted_role), cast.locate(7)?),
        (cast.add(5)?, framed(loc_body, &lifted_loc)),
    ];
    for (role_wire, loc_wire) in &cases {
        assert_eq!(
            judge(role_wire, loc_wire, &clock(instant(5)), &POLICY)?,
            discovery(DiscoveryError::BadSignature)
        );
    }
    Ok(())
}

#[test]
fn an_unsigned_record_awaits_signatures() -> TestResult {
    let cast = Cast::new()?;
    let cases = [
        (cast.role_body("/end/role/add", 5)?, cast.locate(7)?),
        (cast.add(5)?, cast.loc_body(7)?),
    ];
    for (role_wire, loc_wire) in &cases {
        let verdict = judge(role_wire, loc_wire, &clock(instant(5)), &POLICY)?;
        assert_eq!(verdict, discovery(DiscoveryError::MissingSigner));
        assert_eq!(
            verdict.map_err(|error| error.disposition()),
            Err(Disposition::Awaiting(EvidenceKind::Signatures))
        );
    }
    Ok(())
}

#[test]
fn two_signer_groups_on_one_reply_are_ambiguous_even_when_one_is_the_owner() -> TestResult {
    let cast = Cast::new()?;
    let role_body = cast.role_body("/end/role/add", 5)?;
    let owner = cast.notary.couple(&role_body)?;
    let outsider = cast.stranger.couple(&role_body)?;
    let endpoint = cast.node.couple(&role_body)?;
    for attachment in [
        format!("-CAC{owner}{outsider}"),
        format!("-CAC{outsider}{owner}"),
        format!("-CAC{owner}{owner}"),
        format!("-CAC{owner}{endpoint}"),
        format!("-CAB{owner}-CAB{outsider}"),
        format!("-CAD{owner}{outsider}{endpoint}"),
    ] {
        let verdict = judge(
            &framed(role_body.clone(), &attachment),
            &cast.locate(7)?,
            &clock(instant(5)),
            &POLICY,
        )?;
        assert_eq!(
            verdict,
            discovery(DiscoveryError::AmbiguousSigner),
            "{attachment}"
        );
        assert_eq!(
            verdict.map_err(|error| error.disposition()),
            Err(Disposition::Terminal)
        );
    }
    Ok(())
}

#[test]
fn a_transferable_prefix_in_a_receipt_couple_never_parses() -> TestResult {
    let rotatable = Keyless::coded(0x75, VerKeyCode::Ed25519)?;
    let node = Keyless::new(0x72)?;
    let wire = rotatable.signs(reply(
        "/end/role/add",
        &stamp(5),
        &role_payload(&rotatable.text(), "agent", &node.text()),
    )?)?;
    assert!(matches!(
        RoutedMessage::parse(&wire, limits()),
        Err(ReceiptMessageError::TransferableCouple { .. })
    ));
    Ok(())
}

/// A `D…` prefix names a transferable identifier: its authority is its KEL
/// key state, never its inception key alone (keripy `Revery.acceptReply`
/// skips every cigar whose verfer is transferable).
#[test]
fn the_core_never_authenticates_a_transferable_prefix_by_a_bare_signature() -> TestResult {
    let rotatable = Keyless::coded(0x75, VerKeyCode::Ed25519)?;
    let node = Keyless::new(0x72)?;
    let body = reply(
        "/end/role/add",
        &stamp(5),
        &role_payload(&rotatable.text(), "agent", &node.text()),
    )?;
    let signature = rotatable.pair.sign(&body)?;
    let owner = rotatable.identifier();
    let datetime = stamp(5);
    let judged = DiscoveryReply {
        owner: &owner,
        sender: None,
        body: &body,
        datetime: &datetime,
        signer: DiscoverySigner::Nontransferable {
            prefix: &rotatable.prefix,
            signature: &signature,
        },
    }
    .judge(None, None);
    assert!(
        judged.is_err(),
        "a transferable prefix was authenticated without key state: {judged:?}"
    );
    Ok(())
}

/// The rule is about the prefix code, not about Ed25519: every transferable
/// key code is refused before its signature is read, and every
/// non-transferable one reaches the signature check.
#[test]
fn the_core_reads_transferability_from_every_key_code() -> TestResult {
    let signature = Keyless::new(0x76)?.pair.sign(b"another body")?;
    let datetime = stamp(5);
    for (transferable, keyless, width) in [
        (VerKeyCode::Ed25519, VerKeyCode::Ed25519N, 32_usize),
        (VerKeyCode::ECDSA256k1, VerKeyCode::ECDSA256k1N, 33),
        (VerKeyCode::ECDSA256r1, VerKeyCode::ECDSA256r1N, 33),
        (VerKeyCode::Ed448, VerKeyCode::Ed448N, 57),
        (VerKeyCode::MlDsa44, VerKeyCode::MlDsa44N, 1312),
        (VerKeyCode::MlDsa65, VerKeyCode::MlDsa65N, 1952),
        (VerKeyCode::MlDsa87, VerKeyCode::MlDsa87N, 2592),
        (
            VerKeyCode::SlhDsaShake128s,
            VerKeyCode::SlhDsaShake128sN,
            32,
        ),
        (
            VerKeyCode::SlhDsaShake192s,
            VerKeyCode::SlhDsaShake192sN,
            48,
        ),
        (
            VerKeyCode::SlhDsaShake256s,
            VerKeyCode::SlhDsaShake256sN,
            64,
        ),
    ] {
        for (code, expected) in [
            (transferable, DiscoveryError::WrongSigner),
            (keyless, DiscoveryError::BadSignature),
        ] {
            let prefix = BasicPrefix::from_matter(
                MatterBuilder::new()
                    .with_code(code)
                    .with_raw(vec![0x42; width])?
                    .build()?
                    .into_static(),
            );
            let owner = Identifier::Basic(prefix.clone());
            let judged = DiscoveryReply {
                owner: &owner,
                sender: None,
                body: b"a body",
                datetime: &datetime,
                signer: DiscoverySigner::Nontransferable {
                    prefix: &prefix,
                    signature: &signature,
                },
            }
            .judge(None, None);
            assert_eq!(judged, Err(expected), "{code:?}");
        }
    }
    Ok(())
}

// ── Routes ─────────────────────────────────────────────────────────────────

#[test]
fn a_cut_is_never_an_authorization() -> TestResult {
    let cast = Cast::new()?;
    let cut_body = cast.role_body("/end/role/cut", 5)?;
    for role_wire in [
        cast.notary.signs(cut_body.clone())?,
        cast.node.signs(cut_body.clone())?,
        cut_body,
    ] {
        assert_eq!(
            judge(&role_wire, &cast.locate(7)?, &clock(instant(5)), &POLICY)?,
            Err(EndpointAuthorizationError::NotAnAdd)
        );
    }
    Ok(())
}

#[test]
fn records_in_the_wrong_seat_are_unsupported() -> TestResult {
    let cast = Cast::new()?;
    let cases = [
        (cast.locate(7)?, cast.add(5)?),
        (cast.add(5)?, cast.add(5)?),
        (cast.locate(7)?, cast.locate(7)?),
        (
            cast.add(5)?,
            cast.notary.signs(cast.role_body("/end/role/cut", 5)?)?,
        ),
    ];
    for (role_wire, loc_wire) in &cases {
        assert_eq!(
            judge(role_wire, loc_wire, &clock(instant(5)), &POLICY)?,
            discovery(DiscoveryError::UnsupportedRoute)
        );
    }
    Ok(())
}

#[test]
fn near_miss_routes_are_unsupported() -> TestResult {
    let cast = Cast::new()?;
    for route in [
        "/end/role/added",
        "/END/ROLE/ADD",
        "/end/role/add/",
        "end/role/add",
        "/end/role",
        "/end/role/add ",
        "/oobi/witness",
        "/loc/scheme",
        "",
    ] {
        let role_wire = cast.notary.signs(cast.role_body(route, 5)?)?;
        assert_eq!(
            judge(&role_wire, &cast.locate(7)?, &clock(instant(5)), &POLICY)?,
            discovery(if route == "/loc/scheme" {
                DiscoveryError::MalformedRoute
            } else {
                DiscoveryError::UnsupportedRoute
            }),
            "{route:?}"
        );
    }
    Ok(())
}

#[test]
fn a_query_on_the_add_route_is_not_a_reply() -> TestResult {
    let cast = Cast::new()?;
    let query = seal(&format!(
        "{{\"v\":\"KERI10JSON000000_\",\"t\":\"qry\",\"d\":\"{PLACEHOLDER}\",\"dt\":\"{}\",\
         \"r\":\"/end/role/add\",\"rr\":\"\",\"q\":{}}}",
        stamp(5),
        role_payload(&cast.notary.text(), "agent", &cast.node.text())
    ))?;
    assert_eq!(
        judge(
            &cast.notary.signs(query)?,
            &cast.locate(7)?,
            &clock(instant(5)),
            &POLICY
        )?,
        discovery(DiscoveryError::UnsupportedRoute)
    );
    Ok(())
}

// ── Role, scheme and endpoint binding ──────────────────────────────────────

#[test]
fn a_role_that_is_not_exactly_the_policy_role_is_refused() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid) = (cast.notary.text(), cast.node.text());
    for role in [
        "witness", "Agent", "agent ", " agent", "agen", "agents", "a",
    ] {
        assert_eq!(
            judge(
                &cast.role_with(&role_payload(&cid, role, &eid))?,
                &cast.locate(7)?,
                &clock(instant(5)),
                &POLICY
            )?,
            Err(EndpointAuthorizationError::WrongRole),
            "{role:?}"
        );
    }
    Ok(())
}

#[test]
fn a_scheme_that_is_not_exactly_the_policy_scheme_is_refused() -> TestResult {
    let cast = Cast::new()?;
    let eid = cast.node.text();
    for scheme in ["https", "SELO-TLS", "selo-tls ", "selo", "selo-tlss", "tcp"] {
        assert_eq!(
            judge(
                &cast.add(5)?,
                &Cast::loc_with(&cast.node, &loc_payload(&eid, scheme, URL))?,
                &clock(instant(5)),
                &POLICY
            )?,
            Err(EndpointAuthorizationError::WrongScheme),
            "{scheme:?}"
        );
    }
    Ok(())
}

#[test]
fn a_location_for_another_endpoint_never_joins_the_role_record() -> TestResult {
    let cast = Cast::new()?;
    let same_key_other_code = Keyless::coded(0x72, VerKeyCode::Ed25519)?;
    let cases = [
        // Another node locates itself.
        Cast::loc_with(
            &cast.spare,
            &loc_payload(&cast.spare.text(), "selo-tls", URL),
        )?,
        // The authorized node signs a location that names another node.
        Cast::loc_with(
            &cast.node,
            &loc_payload(&cast.spare.text(), "selo-tls", URL),
        )?,
        // The notary locates itself.
        Cast::loc_with(
            &cast.notary,
            &loc_payload(&cast.notary.text(), "selo-tls", URL),
        )?,
        // The authorized node's own key under the transferable code.
        Cast::loc_with(
            &cast.node,
            &loc_payload(&same_key_other_code.text(), "selo-tls", URL),
        )?,
    ];
    for loc_wire in &cases {
        assert_eq!(
            judge(&cast.add(5)?, loc_wire, &clock(instant(5)), &POLICY)?,
            Err(EndpointAuthorizationError::EndpointMismatch)
        );
    }
    Ok(())
}

// ── Payload shape ──────────────────────────────────────────────────────────

#[test]
fn a_role_payload_missing_or_mistyping_a_member_is_malformed() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid) = (cast.notary.text(), cast.node.text());
    for payload in [
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\"}}"),
        format!("{{\"role\":\"agent\",\"eid\":\"{eid}\"}}"),
        format!("{{\"cid\":\"{cid}\",\"eid\":\"{eid}\"}}"),
        String::from("{}"),
        role_payload(&cid, "", &eid),
        role_payload(&cid, "agent", ""),
        role_payload("", "agent", &eid),
        role_payload(&cid, "agent", "not-an-aid"),
        role_payload(&cid, "agent", eid.get(..43).ok_or("short")?),
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":7}}"),
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":[\"{eid}\"]}}"),
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":null}}"),
        format!("{{\"cid\":\"{cid}\",\"role\":7,\"eid\":\"{eid}\"}}"),
    ] {
        assert_eq!(
            judge(
                &cast.role_with(&payload)?,
                &cast.locate(7)?,
                &clock(instant(5)),
                &POLICY
            )?,
            discovery(DiscoveryError::MalformedRoute),
            "{payload}"
        );
    }
    Ok(())
}

#[test]
fn a_location_payload_missing_or_mistyping_a_member_is_malformed() -> TestResult {
    let cast = Cast::new()?;
    let eid = cast.node.text();
    for payload in [
        format!("{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\"}}"),
        format!("{{\"eid\":\"{eid}\",\"url\":\"{URL}\"}}"),
        format!("{{\"scheme\":\"selo-tls\",\"url\":\"{URL}\"}}"),
        String::from("{}"),
        loc_payload(&eid, "", URL),
        loc_payload(&eid, "selo-tls", ""),
        loc_payload("", "selo-tls", URL),
        loc_payload("not-an-aid", "selo-tls", URL),
        format!("{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\",\"url\":7}}"),
        format!("{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\",\"url\":[\"{URL}\"]}}"),
    ] {
        assert_eq!(
            judge(
                &cast.add(5)?,
                &Cast::loc_with(&cast.node, &payload)?,
                &clock(instant(5)),
                &POLICY
            )?,
            discovery(DiscoveryError::MalformedRoute),
            "{payload}"
        );
    }
    Ok(())
}

/// A field that holds an identifier holds exactly one primitive: text that
/// continues past it is not that identifier, and is not the text a
/// string-keyed BADA store (keripy keys `(cid, role, eid)` by the raw
/// strings) files the record under.
#[test]
fn an_identifier_followed_by_stray_characters_is_not_that_identifier() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid, other) = (cast.notary.text(), cast.node.text(), cast.spare.text());
    let honest_location = loc_payload(&eid, "selo-tls", URL);
    let cases = [
        (
            role_payload(&cid, "agent", &format!("{eid}A")),
            honest_location.clone(),
        ),
        (
            role_payload(&cid, "agent", &format!("{eid}AAAA")),
            honest_location.clone(),
        ),
        (
            role_payload(&cid, "agent", &format!("{eid}{other}")),
            honest_location.clone(),
        ),
        (
            role_payload(&format!("{cid}A"), "agent", &eid),
            honest_location,
        ),
        (
            role_payload(&cid, "agent", &eid),
            loc_payload(&format!("{eid}A"), "selo-tls", URL),
        ),
        (
            role_payload(&cid, "agent", &eid),
            loc_payload(&format!("{eid}{other}"), "selo-tls", URL),
        ),
    ];
    let mut accepted = Vec::new();
    for (role, location) in cases {
        let verdict = judge(
            &cast.role_with(&role)?,
            &Cast::loc_with(&cast.node, &location)?,
            &clock(instant(5)),
            &POLICY,
        )?;
        accepted.extend(verdict.ok().map(|_| (role, location)));
    }
    assert_eq!(
        accepted,
        Vec::new(),
        "identifiers with trailing characters were read as the identifier"
    );
    Ok(())
}

/// Text that is not exactly one identifier is a malformed payload, whatever
/// surrounds, shortens or splits it, and is never a panic. The replies are
/// otherwise honest: sealed over this text and signed by the notary.
#[test]
fn an_identifier_padded_cut_or_spliced_with_other_text_is_malformed() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid) = (cast.notary.text(), cast.node.text());
    let mut spellings = vec![
        String::new(),
        String::from(" "),
        String::from("="),
        String::from("\u{e9}"),
        format!(" {eid}"),
        format!("{eid} "),
        format!("{eid}="),
        format!("{eid}\u{e9}"),
        format!("\u{e9}{eid}"),
        format!("{eid}\u{1f600}"),
        format!("{}\u{e9}", &eid[..eid.len() - 1]),
        format!("{}\u{e9}", &eid[..eid.len() - 2]),
        format!("{}\u{20ac}", &eid[..eid.len() - 3]),
        format!("{eid}{eid}"),
    ];
    spellings.extend((1..eid.len()).map(|kept| String::from(&eid[..kept])));
    for spelling in &spellings {
        for payload in [
            role_payload(&cid, "agent", spelling),
            role_payload(spelling, "agent", &eid),
        ] {
            assert_eq!(
                judge(
                    &cast.role_with(&payload)?,
                    &cast.locate(7)?,
                    &clock(instant(5)),
                    &POLICY
                )?,
                discovery(DiscoveryError::MalformedRoute),
                "{payload}"
            );
        }
    }
    assert!(
        judge(
            &cast.role_with(&role_payload(&cid, "agent", &eid))?,
            &cast.locate(7)?,
            &clock(instant(5)),
            &POLICY
        )?
        .is_ok()
    );
    Ok(())
}

/// The endpoints a role reply holding `payload` authorizes, tried against a
/// location from each node. A payload that never parses authorizes none.
fn authorized_by(cast: &Cast, payload: &str) -> Fallible<Vec<String>> {
    let role_wire = cast.role_with(payload)?;
    let Ok((end_role, _)) = RoutedMessage::parse(&role_wire, limits()) else {
        return Ok(Vec::new());
    };
    let mut endpoints = Vec::new();
    for node in [&cast.node, &cast.spare] {
        let loc_wire = Cast::loc_with(node, &loc_payload(&node.text(), "selo-tls", URL))?;
        let location = parsed(&loc_wire)?;
        let verdict =
            EndpointAuthorizationJudge::verify(&end_role, &location, &clock(instant(5)), &POLICY);
        endpoints.extend(verdict.ok().map(|_| node.text()));
    }
    Ok(endpoints)
}

/// JSON gives a repeated member no single meaning (keripy's `json.loads`
/// keeps the last, a first-match scanner keeps the first), so a record that
/// names a member twice must authorize nothing.
#[test]
fn a_role_reply_naming_a_member_twice_authorizes_nothing() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid, other) = (cast.notary.text(), cast.node.text(), cast.spare.text());
    let outsider = cast.stranger.text();
    for payload in [
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":\"{eid}\",\"eid\":\"{other}\"}}"),
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":\"{other}\",\"eid\":\"{eid}\"}}"),
        format!(
            "{{\"cid\":\"{cid}\",\"cid\":\"{outsider}\",\"role\":\"agent\",\"eid\":\"{eid}\"}}"
        ),
        format!("{{\"cid\":\"{cid}\",\"role\":\"agent\",\"role\":\"watcher\",\"eid\":\"{eid}\"}}"),
        format!(
            "{{\"cid\":\"{cid}\",\"role\":\"agent\",\"eid\":\"{eid}\",\"\\u0065id\":\"{other}\"}}"
        ),
    ] {
        assert_eq!(
            authorized_by(&cast, &payload)?,
            Vec::<String>::new(),
            "{payload}"
        );
    }
    Ok(())
}

#[test]
fn a_location_reply_naming_a_member_twice_locates_nothing() -> TestResult {
    let cast = Cast::new()?;
    let (eid, other) = (cast.node.text(), cast.spare.text());
    for payload in [
        format!(
            "{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\",\"url\":\"{URL}\",\
             \"url\":\"selo-tls://evil.example:1\"}}"
        ),
        format!(
            "{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\",\"scheme\":\"https\",\"url\":\"{URL}\"}}"
        ),
        format!(
            "{{\"eid\":\"{eid}\",\"eid\":\"{other}\",\"scheme\":\"selo-tls\",\"url\":\"{URL}\"}}"
        ),
        format!(
            "{{\"eid\":\"{eid}\",\"scheme\":\"selo-tls\",\"url\":\"{URL}\",\
             \"\\u0075rl\":\"selo-tls://evil.example:1\"}}"
        ),
    ] {
        let loc_wire = Cast::loc_with(&cast.node, &payload)?;
        let located = RoutedMessage::parse(&loc_wire, limits())
            .ok()
            .map(|_| judge(&cast.add(5)?, &loc_wire, &clock(instant(5)), &POLICY))
            .transpose()?
            .and_then(Result::ok)
            .map(|verified| verified.location);
        assert_eq!(located, None, "{payload}");
    }
    Ok(())
}

#[test]
fn members_nested_or_quoted_inside_other_values_are_never_read_as_the_claim() -> TestResult {
    let cast = Cast::new()?;
    let (cid, eid, other) = (cast.notary.text(), cast.node.text(), cast.spare.text());
    for payload in [
        format!(
            "{{\"cid\":\"{cid}\",\"role\":\"agent\",\"x\":{{\"eid\":\"{other}\"}},\"eid\":\"{eid}\"}}"
        ),
        format!(
            "{{\"x\":[{{\"cid\":\"{other}\",\"eid\":\"{other}\"}}],\"cid\":\"{cid}\",\
             \"role\":\"agent\",\"eid\":\"{eid}\"}}"
        ),
        format!(
            "{{\"cid\":\"{cid}\",\"role\":\"agent\",\"note\":\"\\\"eid\\\":\\\"{other}\\\"\",\
             \"eid\":\"{eid}\"}}"
        ),
    ] {
        assert_eq!(
            authorized_by(&cast, &payload)?,
            vec![eid.clone()],
            "{payload}"
        );
    }
    Ok(())
}

/// The reported location is the JSON string the endpoint signed, so an
/// escaped spelling either is refused or decodes to the same text.
#[test]
fn an_escaped_location_is_refused_or_reported_decoded() -> TestResult {
    let cast = Cast::new()?;
    let eid = cast.node.text();
    for url in [
        "selo-tls:\\/\\/witness.example:7443",
        "\\u0073elo-tls://witness.example:7443",
        "selo-tls://witness.example:7443\\u0000",
    ] {
        let loc_wire = Cast::loc_with(&cast.node, &loc_payload(&eid, "selo-tls", url))?;
        let located = RoutedMessage::parse(&loc_wire, limits())
            .ok()
            .map(|_| judge(&cast.add(5)?, &loc_wire, &clock(instant(5)), &POLICY))
            .transpose()?
            .and_then(Result::ok)
            .map(|verified| verified.location);
        assert!(
            located.is_none() || located.as_deref() == Some(URL),
            "{url} was reported as {located:?}"
        );
    }
    Ok(())
}

#[test]
fn a_body_changed_after_sealing_never_parses() -> TestResult {
    let cast = Cast::new()?;
    let sealed = String::from_utf8(cast.role_body("/end/role/add", 5)?)?;
    for (from, to) in [
        ("\"agent\"", "\"agenu\""),
        ("/end/role/add", "/end/role/cut"),
        ("00:00.000000005", "00:00.000000006"),
        (cast.node.text().as_str(), cast.spare.text().as_str()),
    ] {
        let changed = sealed.replacen(from, to, 1);
        assert_ne!(changed, sealed, "{from}");
        let wire = framed(
            changed.clone().into_bytes(),
            &format!("-CAB{}", cast.notary.couple(changed.as_bytes())?),
        );
        assert!(RoutedMessage::parse(&wire, limits()).is_err(), "{from}");
    }
    Ok(())
}

// ── BADA records held by the verifier ──────────────────────────────────────

#[test]
fn a_held_record_at_or_after_the_reply_makes_it_stale() -> TestResult {
    let cast = Cast::new()?;
    let (role_wire, loc_wire) = (cast.add(5)?, cast.locate(7)?);
    let stale = discovery(DiscoveryError::Stale);
    let fresh = Ok(cast.verified(5, 7));
    let cases: [(Option<ReplyVersion>, Option<ReplyVersion>, &Verdict); 13] = [
        (Some(version(0, instant(5))), None, &stale),
        (Some(version(0, instant(6))), None, &stale),
        (Some(version(0, i128::MAX)), None, &stale),
        (Some(version(1, i128::MIN)), None, &stale),
        (Some(version(u128::MAX, instant(0))), None, &stale),
        (Some(version(0, instant(4))), None, &fresh),
        (Some(version(0, i128::MIN)), None, &fresh),
        (None, Some(version(0, instant(7))), &stale),
        (None, Some(version(0, instant(8))), &stale),
        (None, Some(version(1, instant(0))), &stale),
        (None, Some(version(0, instant(6))), &fresh),
        (
            Some(version(0, instant(4))),
            Some(version(0, instant(6))),
            &fresh,
        ),
        (
            Some(version(0, instant(4))),
            Some(version(0, instant(7))),
            &stale,
        ),
    ];
    for (previous_end_role, previous_location, expected) in cases {
        let evidence = EndpointAuthorizationEvidence {
            previous_end_role,
            previous_location,
            ..clock(instant(5))
        };
        assert_eq!(
            &judge(&role_wire, &loc_wire, &evidence, &POLICY)?,
            expected,
            "{previous_end_role:?} {previous_location:?}"
        );
    }
    Ok(())
}

#[test]
fn a_cut_at_or_after_an_add_blocks_it_and_an_older_cut_does_not() -> TestResult {
    let cast = Cast::new()?;
    let cases = [
        (5, discovery(DiscoveryError::Stale)),
        (6, discovery(DiscoveryError::Stale)),
        (4, Ok(cast.verified(5, 7))),
    ];
    for (cut_offset, expected) in cases {
        let cut_wire = cast
            .notary
            .signs(cast.role_body("/end/role/cut", cut_offset)?)?;
        let cut = parsed(&cut_wire)?;
        let DiscoveryVerdict::Authenticated(held) = DiscoveryJudge::reply(&cut, None, None, None)?
        else {
            return Err("a signed cut was only a hint".into());
        };
        assert_eq!(held, version(0, instant(cut_offset)));
        let evidence = EndpointAuthorizationEvidence {
            previous_end_role: Some(held),
            ..clock(instant(5))
        };
        assert_eq!(
            judge(&cast.add(5)?, &cast.locate(7)?, &evidence, &POLICY)?,
            expected,
            "cut at {cut_offset}"
        );
    }
    Ok(())
}

#[test]
fn replies_are_ordered_by_instant_not_by_timestamp_text() -> TestResult {
    let cast = Cast::new()?;
    let payload = role_payload(&cast.notary.text(), "agent", &cast.node.text());
    for respelled in [
        "2026-12-31T13:00:00.000000005+01:00",
        "2026-12-31T06:30:00.000000005-05:30",
        "2026-12-31T12:00:00.000000005Z",
        "2026-12-31T12:00:00.000000005-00:00",
        "2027-01-01T11:59:00.000000005+23:59",
    ] {
        let role_wire = cast
            .notary
            .signs(reply("/end/role/add", respelled, &payload)?)?;
        assert_eq!(
            judge(&role_wire, &cast.locate(7)?, &clock(instant(5)), &POLICY)?,
            Ok(cast.verified(5, 7)),
            "{respelled}"
        );
        let evidence = EndpointAuthorizationEvidence {
            previous_end_role: Some(version(0, instant(5))),
            ..clock(instant(5))
        };
        assert_eq!(
            judge(&role_wire, &cast.locate(7)?, &evidence, &POLICY)?,
            discovery(DiscoveryError::Stale),
            "{respelled}"
        );
    }
    Ok(())
}

#[test]
fn a_timestamp_outside_the_strict_grammar_is_refused_on_either_record() -> TestResult {
    let cast = Cast::new()?;
    let role = role_payload(&cast.notary.text(), "agent", &cast.node.text());
    let location = loc_payload(&cast.node.text(), "selo-tls", URL);
    for malformed in [
        "",
        "2026-12-31",
        "2026-12-31T12:00:00",
        "2026-12-31 12:00:00+00:00",
        "2026-12-31t12:00:00+00:00",
        "2026-12-31T12:00:00z",
        "2026-02-30T12:00:00+00:00",
        "2027-02-29T12:00:00+00:00",
        "1900-02-29T12:00:00+00:00",
        "2026-13-01T12:00:00+00:00",
        "2026-00-10T12:00:00+00:00",
        "2026-12-00T12:00:00+00:00",
        "2026-12-31T24:00:00+00:00",
        "2026-12-31T12:60:00+00:00",
        "2026-12-31T12:00:60+00:00",
        "2026-12-31T12:00:00.+00:00",
        "2026-12-31T12:00:00.0000000001+00:00",
        "2026-12-31T12:00:00+24:00",
        "2026-12-31T12:00:00+00:60",
        "2026-12-31T12:00:00+0000",
        "2026-12-31T12:00:00+00",
        " 2026-12-31T12:00:00+00:00",
        "2026-12-31T12:00:00+00:00 ",
        "+2026-12-31T12:00:00+00:00",
        "1798718400",
    ] {
        let cases = [
            (
                cast.notary
                    .signs(reply("/end/role/add", malformed, &role)?)?,
                cast.locate(7)?,
            ),
            (
                cast.add(5)?,
                cast.node
                    .signs(reply("/loc/scheme", malformed, &location)?)?,
            ),
        ];
        for (role_wire, loc_wire) in &cases {
            let verdict = judge(role_wire, loc_wire, &clock(instant(5)), &POLICY)?;
            assert!(
                matches!(
                    verdict,
                    Err(EndpointAuthorizationError::Discovery(
                        DiscoveryError::InvalidTimestamp(_)
                    ))
                ),
                "{malformed:?} was judged {verdict:?}"
            );
        }
    }
    Ok(())
}

// ── Transferable authorizers ───────────────────────────────────────────────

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

/// Each signer signs at its position in the key list.
fn indexed(signers: &[&Signer], bytes: &[u8]) -> Fallible<Vec<Siger<'static>>> {
    signers
        .iter()
        .zip(0_u32..)
        .map(|(signer, index)| signer.sign_at(bytes, index))
        .collect()
}

fn keys_of(signers: &[&Signer]) -> Fallible<Vec<VerifyingKey<'static>>> {
    signers.iter().map(|signer| signer.key()).collect()
}

fn commitments_of(signers: &[&Signer]) -> Fallible<Vec<Digest<'static>>> {
    signers.iter().map(|signer| signer.commitment()).collect()
}

fn all_of(signers: &[&Signer]) -> Fallible<SigningThreshold> {
    Ok(SigningThreshold::Simple(u64::try_from(signers.len())?))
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

    fn signed(&self, signers: &[&Signer]) -> Fallible<Signed<'_>> {
        Ok(Signed::from_host_asserted_parts(
            &self.parsed,
            &self.raw,
            indexed(signers, &self.raw)?,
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

/// A transferable controller: a real signed KEL with the key state after
/// every accepted event.
struct Controller {
    aid: Identifier<'static>,
    events: Vec<Event>,
    states: Vec<KeyStateSnapshot>,
}

impl Controller {
    fn incept(keys: &[&Signer], next: &[&Signer]) -> Fallible<Self> {
        let built = InceptionBuilder::new()
            .keys(keys_of(keys)?)
            .threshold(all_of(keys)?)
            .next_keys(commitments_of(next)?)
            .next_threshold(all_of(next)?)
            .build()?;
        let icp = Event::read(&built)?;
        let state = KeyStateSnapshot::from(&KeyState::incept(&icp.signed(keys)?)?);
        Ok(Self {
            aid: icp.parsed.prefix().clone(),
            events: vec![icp],
            states: vec![state],
        })
    }

    fn head(&self) -> Fallible<(&Event, &KeyStateSnapshot)> {
        self.events
            .last()
            .zip(self.states.last())
            .ok_or_else(|| "empty KEL".into())
    }

    /// Fold `event`, signed by `keys`, onto the head state.
    fn accept(&mut self, event: Event, keys: &[&Signer]) -> Fallible<()> {
        let advanced = {
            let mut state = self.head()?.1.view();
            state.ingest_mut(&event.signed(keys)?)?;
            KeyStateSnapshot::from(&state)
        };
        self.states.push(advanced);
        self.events.push(event);
        Ok(())
    }

    fn rotate(&mut self, keys: &[&Signer], next: &[&Signer]) -> Fallible<()> {
        let prior = &self.head()?.0.parsed;
        let built = RotationBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(prior.said().clone())
            .keys(keys_of(keys)?)
            .prior_witnesses(Vec::new())
            .sn(prior.sn().value() + 1)
            .threshold(all_of(keys)?)
            .next_keys(commitments_of(next)?)
            .next_threshold(all_of(next)?)
            .build()?;
        self.accept(Event::read(&built)?, keys)
    }

    fn interact(&mut self, keys: &[&Signer]) -> Fallible<()> {
        let prior = &self.head()?.0.parsed;
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(prior.said().clone())
            .sn(prior.sn().value() + 1)
            .anchors(Vec::new())
            .build()?;
        self.accept(Event::read(&built)?, keys)
    }

    fn text(&self) -> String {
        identifier_text(&self.aid)
    }

    fn state(&self, at: usize) -> Fallible<KeyState<'_>> {
        Ok(self.states.get(at).ok_or("no such state")?.view())
    }

    /// One `-F` group claiming the establishment event at index `at`,
    /// carrying `sigs`.
    fn group(&self, at: usize, sigs: &[Siger<'static>]) -> Fallible<String> {
        let event = &self.events.get(at).ok_or("no such event")?.parsed;
        seal_group(
            &self.text(),
            event.sn().value(),
            &event.said().to_qb64(),
            sigs,
        )
    }
}

fn b64_digit(value: usize) -> Fallible<char> {
    Ok(char::from(
        *B64.get(value).ok_or("beyond one Base64 digit")?,
    ))
}

/// `-F` counter, signer prefix, `0A` sequence number, establishment SAID and
/// a nested `-A` group of indexed signatures, as text.
fn seal_group(aid: &str, sn: u128, said: &str, sigs: &[Siger<'static>]) -> Fallible<String> {
    let seqner = format!("0A{}{}", "A".repeat(21), b64_digit(usize::try_from(sn)?)?);
    let signatures: String = sigs.iter().map(Siger::to_qb64).collect();
    Ok(format!(
        "-FAB{aid}{seqner}{said}-AA{}{signatures}",
        b64_digit(sigs.len())?
    ))
}

/// A rotated controller `A` (inception, rotation, interaction), its three
/// generations of keys, and the node it authorizes.
struct Rotated {
    controller: Controller,
    first: Signer,
    second: Signer,
    node: Keyless,
}

impl Rotated {
    fn new() -> Fallible<Self> {
        let (first, second, third) = (Signer::new(0x41), Signer::new(0x42), Signer::new(0x43));
        let mut controller = Controller::incept(&[&first], &[&second])?;
        controller.rotate(&[&second], &[&third])?;
        controller.interact(&[&second])?;
        Ok(Self {
            controller,
            first,
            second,
            node: Keyless::new(0x72)?,
        })
    }

    fn role_body(&self) -> Fallible<Vec<u8>> {
        reply(
            "/end/role/add",
            &stamp(5),
            &role_payload(&self.controller.text(), "agent", &self.node.text()),
        )
    }

    fn locate(&self) -> Fallible<Vec<u8>> {
        self.node.signs(reply(
            "/loc/scheme",
            &stamp(7),
            &loc_payload(&self.node.text(), "selo-tls", URL),
        )?)
    }

    /// The role reply signed by `signer`, claiming the establishment event
    /// at index `claimed`.
    fn add(&self, claimed: usize, signer: &Signer) -> Fallible<Vec<u8>> {
        let body = self.role_body()?;
        let group = self
            .controller
            .group(claimed, &[signer.sign_at(&body, 0)?])?;
        Ok(framed(body, &group))
    }

    /// Judge `role_wire` with the controller's state after event `supplied`.
    fn judged(
        &self,
        role_wire: &[u8],
        supplied: Option<usize>,
        previous_end_role: Option<ReplyVersion>,
    ) -> Fallible<Verdict> {
        let state = supplied.map(|at| self.controller.state(at)).transpose()?;
        let evidence = EndpointAuthorizationEvidence {
            authorizer_state: state.as_ref(),
            previous_end_role,
            ..clock(instant(5))
        };
        judge(role_wire, &self.locate()?, &evidence, &POLICY)
    }

    fn verified(&self, establishment_sn: u128) -> VerifiedEndpointAuthorization {
        VerifiedEndpointAuthorization {
            authorizer: self.controller.aid.clone(),
            endpoint: self.node.identifier(),
            location: String::from(URL),
            authorized: version(establishment_sn, instant(5)),
            located: version(0, instant(7)),
        }
    }
}

#[test]
fn a_transferable_authorizer_signs_through_its_establishment_key_state() -> TestResult {
    let rotated = Rotated::new()?;
    let current = rotated.add(1, &rotated.second)?;
    assert_eq!(
        rotated.judged(&current, Some(1), None)?,
        Ok(rotated.verified(1))
    );
    let awaiting = rotated.judged(&current, None, None)?;
    assert_eq!(awaiting, discovery(DiscoveryError::MissingSignerState));
    assert_eq!(
        awaiting.map_err(|error| error.disposition()),
        Err(Disposition::Awaiting(EvidenceKind::DiscoverySignerState))
    );
    Ok(())
}

#[test]
fn a_newer_establishment_outranks_any_instant_and_an_older_one_never_returns() -> TestResult {
    let rotated = Rotated::new()?;
    let current = rotated.add(1, &rotated.second)?;
    let superseded = rotated.add(0, &rotated.first)?;
    let stale = discovery(DiscoveryError::Stale);
    let cases: [(&[u8], usize, ReplyVersion, &Verdict); 7] = [
        (&current, 1, version(0, i128::MAX), &Ok(rotated.verified(1))),
        (
            &current,
            1,
            version(1, instant(4)),
            &Ok(rotated.verified(1)),
        ),
        (&current, 1, version(1, instant(5)), &stale),
        (&current, 1, version(2, i128::MIN), &stale),
        (&superseded, 0, version(1, i128::MIN), &stale),
        (&superseded, 0, version(0, instant(5)), &stale),
        (
            &superseded,
            0,
            version(0, instant(4)),
            &Ok(rotated.verified(0)),
        ),
    ];
    for (role_wire, supplied, previous, expected) in cases {
        assert_eq!(
            &rotated.judged(role_wire, Some(supplied), Some(previous))?,
            expected,
            "state {supplied} previous {previous:?}"
        );
    }
    Ok(())
}

#[test]
fn a_key_from_another_establishment_never_verifies() -> TestResult {
    let rotated = Rotated::new()?;
    let cases = [
        (rotated.add(1, &rotated.first)?, 1),
        (rotated.add(0, &rotated.second)?, 0),
        (rotated.add(1, &Signer::new(0x4F))?, 1),
    ];
    for (role_wire, supplied) in &cases {
        assert_eq!(
            rotated.judged(role_wire, Some(*supplied), None)?,
            discovery(DiscoveryError::BadSignature)
        );
    }
    Ok(())
}

#[test]
fn key_state_that_is_not_the_claimed_establishment_is_a_mismatch() -> TestResult {
    let rotated = Rotated::new()?;
    let body = rotated.role_body()?;
    let sigs = [rotated.second.sign_at(&body, 0)?];
    let rotation = &rotated
        .controller
        .events
        .get(1)
        .ok_or("no rotation")?
        .parsed;
    let inception = &rotated
        .controller
        .events
        .first()
        .ok_or("no inception")?
        .parsed;
    let aid = rotated.controller.text();
    let wrong_said = seal_group(&aid, 1, &inception.said().to_qb64(), &sigs)?;
    let wrong_sn = seal_group(&aid, 2, &rotation.said().to_qb64(), &sigs)?;
    let cases = [
        (rotated.add(0, &rotated.first)?, 1),
        (rotated.add(1, &rotated.second)?, 0),
        (framed(body.clone(), &wrong_said), 1),
        (framed(body, &wrong_sn), 1),
    ];
    for (role_wire, supplied) in &cases {
        assert_eq!(
            rotated.judged(role_wire, Some(*supplied), None)?,
            discovery(DiscoveryError::SignerStateMismatch)
        );
    }
    Ok(())
}

#[test]
fn another_controllers_group_or_key_state_never_stands_in_for_the_owner() -> TestResult {
    let rotated = Rotated::new()?;
    let (alone, heir) = (Signer::new(0x51), Signer::new(0x52));
    let other = Controller::incept(&[&alone], &[&heir])?;
    let body = rotated.role_body()?;
    let foreign = other.group(0, &[alone.sign_at(&body, 0)?])?;
    let foreign_wire = framed(body, &foreign);
    let other_state = other.state(0)?;
    let evidence = EndpointAuthorizationEvidence {
        authorizer_state: Some(&other_state),
        ..clock(instant(5))
    };
    assert_eq!(
        judge(&foreign_wire, &rotated.locate()?, &evidence, &POLICY)?,
        discovery(DiscoveryError::WrongSigner)
    );
    assert_eq!(
        judge(
            &rotated.add(1, &rotated.second)?,
            &rotated.locate()?,
            &evidence,
            &POLICY
        )?,
        discovery(DiscoveryError::SignerStateMismatch)
    );
    Ok(())
}

#[test]
fn a_couple_from_a_controllers_own_key_is_not_its_transferable_authority() -> TestResult {
    let rotated = Rotated::new()?;
    let body = rotated.role_body()?;
    let keyless_twin = Keyless::coded(0x42, VerKeyCode::Ed25519N)?;
    let coupled = keyless_twin.signs(body.clone())?;
    assert_eq!(
        rotated.judged(&coupled, Some(1), None)?,
        discovery(DiscoveryError::WrongSigner)
    );
    let group = rotated
        .controller
        .group(1, &[rotated.second.sign_at(&body, 0)?])?;
    let both = framed(
        body.clone(),
        &format!("{group}-CAB{}", keyless_twin.couple(&body)?),
    );
    assert_eq!(
        rotated.judged(&both, Some(1), None)?,
        discovery(DiscoveryError::AmbiguousSigner)
    );
    Ok(())
}

#[test]
fn an_abandoned_authorizer_is_bound_by_its_last_establishment() -> TestResult {
    let (first, last) = (Signer::new(0x61), Signer::new(0x62));
    let mut controller = Controller::incept(&[&first], &[&last])?;
    controller.rotate(&[&last], &[])?;
    let abandoned = controller.state(1)?;
    assert!(!abandoned.is_transferable());
    let node = Keyless::new(0x72)?;
    let body = reply(
        "/end/role/add",
        &stamp(5),
        &role_payload(&controller.text(), "agent", &node.text()),
    )?;
    let loc_wire = node.signs(reply(
        "/loc/scheme",
        &stamp(7),
        &loc_payload(&node.text(), "selo-tls", URL),
    )?)?;
    let superseded = framed(
        body.clone(),
        &controller.group(0, &[first.sign_at(&body, 0)?])?,
    );
    let inception_state = controller.state(0)?;
    let evidence = EndpointAuthorizationEvidence {
        authorizer_state: Some(&inception_state),
        previous_end_role: Some(version(1, i128::MIN)),
        ..clock(instant(5))
    };
    assert_eq!(
        judge(&superseded, &loc_wire, &evidence, &POLICY)?,
        discovery(DiscoveryError::Stale)
    );
    let forged = framed(
        body.clone(),
        &controller.group(1, &[first.sign_at(&body, 0)?])?,
    );
    let evidence_at_abandonment = EndpointAuthorizationEvidence {
        authorizer_state: Some(&abandoned),
        ..clock(instant(5))
    };
    assert_eq!(
        judge(&forged, &loc_wire, &evidence_at_abandonment, &POLICY)?,
        discovery(DiscoveryError::BadSignature)
    );
    Ok(())
}

#[test]
fn a_two_key_authorizer_needs_both_distinct_signatures() -> TestResult {
    let (left, right, heir) = (Signer::new(0x81), Signer::new(0x82), Signer::new(0x83));
    let controller = Controller::incept(&[&left, &right], &[&heir])?;
    let node = Keyless::new(0x72)?;
    let body = reply(
        "/end/role/add",
        &stamp(5),
        &role_payload(&controller.text(), "agent", &node.text()),
    )?;
    let loc_wire = node.signs(reply(
        "/loc/scheme",
        &stamp(7),
        &loc_payload(&node.text(), "selo-tls", URL),
    )?)?;
    let state = controller.state(0)?;
    let evidence = EndpointAuthorizationEvidence {
        authorizer_state: Some(&state),
        ..clock(instant(5))
    };
    let (first, second) = (left.sign_at(&body, 0)?, right.sign_at(&body, 1)?);
    let short: [Vec<Siger<'static>>; 6] = [
        vec![first.clone()],
        vec![second.clone()],
        vec![first.clone(), first.clone()],
        vec![second.clone(), second.clone()],
        vec![left.sign_at(&body, 1)?, right.sign_at(&body, 0)?],
        vec![first.clone(), heir.sign_at(&body, 1)?],
    ];
    for sigs in &short {
        let role_wire = framed(body.clone(), &controller.group(0, sigs)?);
        assert_eq!(
            judge(&role_wire, &loc_wire, &evidence, &POLICY)?,
            discovery(DiscoveryError::BadSignature),
            "{} signatures",
            sigs.len()
        );
    }
    let role_wire = framed(body, &controller.group(0, &[first, second])?);
    assert_eq!(
        judge(&role_wire, &loc_wire, &evidence, &POLICY)?.map(|verified| verified.authorizer),
        Ok(controller.aid.clone())
    );
    Ok(())
}

#[test]
fn a_transferable_endpoint_locates_itself_through_its_own_key_state() -> TestResult {
    let cast = Cast::new()?;
    let (alone, heir) = (Signer::new(0x91), Signer::new(0x92));
    let endpoint = Controller::incept(&[&alone], &[&heir])?;
    let role_wire = cast.role_with(&role_payload(
        &cast.notary.text(),
        "agent",
        &endpoint.text(),
    ))?;
    let loc_body = reply(
        "/loc/scheme",
        &stamp(7),
        &loc_payload(&endpoint.text(), "selo-tls", URL),
    )?;
    let loc_wire = framed(
        loc_body.clone(),
        &endpoint.group(0, &[alone.sign_at(&loc_body, 0)?])?,
    );
    let state = endpoint.state(0)?;
    let evidence = EndpointAuthorizationEvidence {
        endpoint_state: Some(&state),
        ..clock(instant(5))
    };
    assert_eq!(
        judge(&role_wire, &loc_wire, &evidence, &POLICY)?.map(|verified| verified.endpoint),
        Ok(endpoint.aid.clone())
    );
    let misfiled = EndpointAuthorizationEvidence {
        authorizer_state: Some(&state),
        ..clock(instant(5))
    };
    assert_eq!(
        judge(&role_wire, &loc_wire, &misfiled, &POLICY)?,
        discovery(DiscoveryError::MissingSignerState)
    );
    Ok(())
}
