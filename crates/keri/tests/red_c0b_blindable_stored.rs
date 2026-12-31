//! Red-team suite for `W0-3`: the stored blindable-registry state
//! (`to_stored` / `from_stored`) and `is_replay_of_head`.
//!
//! Two `World` models share no code with `keri::blindable_registry`:
//!
//! - the fold: a `BTreeMap` from registry to its accepted `Vec` of events,
//!   judged by a hand-written linear-chain check that reports every fault a
//!   candidate event has;
//! - the stored form: a plain record written out primitive by primitive, with
//!   its own reachability rule.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, NumberCode, VerKeyCode};
use cesr::core::primitives::{Labeler, Noncer, Number};
use keri::{
    BlindableRegistryRejection, BlindableRegistryState, RegistryHeadState, StoredBlindableField,
    StoredBlindableRegistry, StoredStateError,
};
use keri_events::{
    BasicPrefix, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate, Identifier,
    InteractionEvent, KeriEvent, RegistryUpdateHeader, Said, Seal, StateUpdate,
    TransactionDisclosure, TransactionState,
};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;

const DT: &str = "2026-12-31T00:00:00.000000+00:00";

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

fn checked<T>(outcome: Fallible<T>) -> Result<T, TestCaseError> {
    outcome.map_err(|error| TestCaseError::fail(error.to_string()))
}

// ── Seeds to primitives ────────────────────────────────────────────────────

fn said(seed: u8) -> Fallible<Said<'static>> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![seed; 32])?
            .build()?
            .into_static(),
    ))
}

fn nonce(seed: u8) -> Fallible<Noncer<'static>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(vec![seed; 16])?
        .build()?
        .into_static())
}

/// The issuer forms a registry may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum WorldIssuer {
    Addressed(u8),
    Rotatable(u8),
    Keyless(u8),
}

impl WorldIssuer {
    fn identifier(self) -> Fallible<Identifier<'static>> {
        let basic = |code: VerKeyCode, seed: u8| -> Fallible<Identifier<'static>> {
            Ok(Identifier::Basic(BasicPrefix::from_matter(
                MatterBuilder::new()
                    .with_code(code)
                    .with_raw(vec![seed; 32])?
                    .build()?
                    .into_static(),
            )))
        };
        match self {
            Self::Addressed(seed) => Ok(Identifier::SelfAddressing(said(seed)?)),
            Self::Rotatable(seed) => basic(VerKeyCode::Ed25519, seed),
            Self::Keyless(seed) => basic(VerKeyCode::Ed25519N, seed),
        }
    }
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(digest) => digest.to_qb64(),
    }
}

// ── World: the fold ────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum WorldPayload {
    Inception,
    Blinded(u8),
    Disclosed {
        acdc: Option<u8>,
        state: Option<String>,
    },
}

/// One registry event. Seeds stand for SAIDs; a real SAID would bind every
/// field, so equal events are equal in every field here.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WorldEvent {
    registry: u8,
    sn: u128,
    said: u8,
    prior: u8,
    payload: WorldPayload,
}

/// The KEL event offered as the anchor: who issued it and what it seals.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WorldAnchor {
    issuer: WorldIssuer,
    seals: Vec<(u8, u128, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fault {
    DuplicateInception,
    WrongRegistry,
    Stale,
    Gap,
    PriorMismatch,
    MissingAnchor,
    AnchorIssuerMismatch,
    UnsealedEvent,
    Other,
}

/// One registry's accepted chain and the issuer its inception named.
#[derive(Clone, Debug)]
struct WorldChain {
    issuer: WorldIssuer,
    events: Vec<WorldEvent>,
}

type World = BTreeMap<u8, WorldChain>;

fn anchor_faults(
    issuer: WorldIssuer,
    event: &WorldEvent,
    anchor: Option<&WorldAnchor>,
) -> BTreeSet<Fault> {
    let Some(offered) = anchor else {
        return BTreeSet::from([Fault::MissingAnchor]);
    };
    let mut faults = BTreeSet::new();
    if offered.issuer != issuer {
        faults.insert(Fault::AnchorIssuerMismatch);
    }
    if !offered
        .seals
        .contains(&(event.registry, event.sn, event.said))
    {
        faults.insert(Fault::UnsealedEvent);
    }
    faults
}

/// Every fault `event` has against the chain filed under `slot`.
fn world_faults(
    world: &World,
    slot: u8,
    event: &WorldEvent,
    anchor: Option<&WorldAnchor>,
) -> Fallible<BTreeSet<Fault>> {
    let chain = world.get(&slot).ok_or("no such registry slot")?;
    let head = chain.events.last().ok_or("empty chain")?;
    if event.payload == WorldPayload::Inception {
        return Ok(BTreeSet::from([Fault::DuplicateInception]));
    }
    let mut faults = anchor_faults(chain.issuer, event, anchor);
    if event.registry != slot {
        faults.insert(Fault::WrongRegistry);
    }
    if event.sn <= head.sn {
        faults.insert(Fault::Stale);
    } else if event.sn - head.sn > 1 {
        faults.insert(Fault::Gap);
    }
    if event.prior != head.said {
        faults.insert(Fault::PriorMismatch);
    }
    Ok(faults)
}

/// A replay of the head is the head event itself, offered again.
fn world_is_replay(world: &World, slot: u8, event: &WorldEvent) -> bool {
    world
        .get(&slot)
        .and_then(|chain| chain.events.last())
        .is_some_and(|head| head == event)
}

// ── World → typed events ───────────────────────────────────────────────────

fn disclosure(acdc: Option<u8>, state: Option<&str>) -> Fallible<TransactionDisclosure<'static>> {
    Ok(TransactionDisclosure {
        acdc: acdc.map(said).transpose()?,
        state: state
            .map(|text| TransactionState::new(Cow::Owned(text.to_owned())))
            .transpose()?,
    })
}

fn typed(event: &WorldEvent, issuer: WorldIssuer) -> Fallible<BlindableTelEvent<'static>> {
    let header = || -> Fallible<RegistryUpdateHeader<'static>> {
        Ok(RegistryUpdateHeader {
            said: said(event.said)?,
            registry: said(event.registry)?,
            sn: Number::new(event.sn),
            prior: said(event.prior)?,
            datetime: Cow::Borrowed(DT),
        })
    };
    match &event.payload {
        WorldPayload::Inception => Ok(BlindableTelEvent::Inception(
            BlindableRegistryInception::new(
                said(event.said)?,
                nonce(event.said)?,
                issuer.identifier()?,
                Cow::Borrowed(DT),
            ),
        )),
        WorldPayload::Blinded(blid) => Ok(BlindableTelEvent::BlindedUpdate(
            BlindedStateUpdate::new(header()?, said(*blid)?)?,
        )),
        WorldPayload::Disclosed { acdc, state } => Ok(BlindableTelEvent::Update(StateUpdate::new(
            header()?,
            disclosure(*acdc, state.as_deref())?,
        )?)),
    }
}

fn typed_anchor(anchor: &WorldAnchor) -> Fallible<KeriEvent<'static>> {
    let seals = anchor
        .seals
        .iter()
        .map(|(registry, sn, digest)| -> Fallible<Seal<'static>> {
            Ok(Seal::Event {
                i: Identifier::SelfAddressing(said(*registry)?),
                s: Number::new(*sn),
                d: said(*digest)?,
            })
        })
        .collect::<Fallible<Vec<_>>>()?;
    Ok(KeriEvent::Interaction(InteractionEvent::new(
        anchor.issuer.identifier()?,
        Number::new(1),
        said(0xE1)?,
        said(0xE0)?,
        seals,
    )))
}

const fn fault_of(rejection: &BlindableRegistryRejection) -> Fault {
    match rejection {
        BlindableRegistryRejection::DuplicateInception => Fault::DuplicateInception,
        BlindableRegistryRejection::WrongRegistry { .. } => Fault::WrongRegistry,
        BlindableRegistryRejection::Stale { .. } => Fault::Stale,
        BlindableRegistryRejection::Gap { .. } => Fault::Gap,
        BlindableRegistryRejection::PriorMismatch { .. } => Fault::PriorMismatch,
        BlindableRegistryRejection::MissingAnchor => Fault::MissingAnchor,
        BlindableRegistryRejection::AnchorIssuerMismatch { .. } => Fault::AnchorIssuerMismatch,
        BlindableRegistryRejection::UnsealedEvent => Fault::UnsealedEvent,
        _ => Fault::Other,
    }
}

fn honest_anchor(issuer: WorldIssuer, event: &WorldEvent) -> WorldAnchor {
    WorldAnchor {
        issuer,
        seals: vec![(event.registry, event.sn, event.said)],
    }
}

/// Incept the registry `seed` in both the World and production.
fn incept(world: &mut World, seed: u8, issuer: WorldIssuer) -> Fallible<BlindableRegistryState> {
    let rip = WorldEvent {
        registry: seed,
        sn: 0,
        said: seed,
        prior: seed,
        payload: WorldPayload::Inception,
    };
    let anchor = typed_anchor(&honest_anchor(issuer, &rip))?;
    let state = BlindableRegistryState::incept(&typed(&rip, issuer)?, Some(&anchor))?;
    world.insert(
        seed,
        WorldChain {
            issuer,
            events: vec![rip],
        },
    );
    Ok(state)
}

// ── Moves ──────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
enum AnchorMove {
    Honest,
    Missing,
    /// The honest seal beside an unrelated one.
    Crowded,
    WrongIssuer,
    WrongRegistrySeal,
    WrongSnSeal,
    WrongSaidSeal,
    Empty,
}

#[derive(Clone, Debug)]
enum EventMove {
    /// The well-formed successor of the head.
    Next,
    /// The head event itself.
    ReplayHead,
    /// The head's slot and SAID under another payload.
    ForgeHead,
    /// The head's sequence number under a new SAID.
    Rival,
    /// The first accepted event of the chain.
    ReplayFirst,
    Skip(u8),
    WrongPrior,
    /// The successor, naming the other registry.
    OtherRegistry,
    /// A second inception with a new SAID.
    Reincept,
}

#[derive(Clone, Debug)]
struct Step {
    event: EventMove,
    anchor: AnchorMove,
    payload: WorldPayload,
    fresh: u8,
}

const SLOT: u8 = 0x10;
const OTHER_SLOT: u8 = 0x11;

fn successor(head: &WorldEvent, step: &Step) -> WorldEvent {
    WorldEvent {
        registry: head.registry,
        sn: head.sn + 1,
        said: step.fresh,
        prior: head.said,
        payload: step.payload.clone(),
    }
}

fn candidate(chain: &WorldChain, step: &Step) -> Fallible<WorldEvent> {
    let head = chain.events.last().ok_or("empty chain")?;
    let next = successor(head, step);
    Ok(match step.event {
        EventMove::Next => next,
        EventMove::ReplayHead => head.clone(),
        EventMove::ForgeHead => WorldEvent {
            payload: step.payload.clone(),
            ..head.clone()
        },
        EventMove::Rival => WorldEvent {
            sn: head.sn,
            ..next
        },
        EventMove::ReplayFirst => chain.events.first().ok_or("empty chain")?.clone(),
        EventMove::Skip(gap) => WorldEvent {
            sn: next.sn + 1 + u128::from(gap),
            ..next
        },
        EventMove::WrongPrior => WorldEvent {
            prior: step.fresh,
            ..next
        },
        EventMove::OtherRegistry => WorldEvent {
            registry: OTHER_SLOT,
            ..next
        },
        EventMove::Reincept => WorldEvent {
            registry: step.fresh,
            sn: 0,
            said: step.fresh,
            prior: step.fresh,
            payload: WorldPayload::Inception,
        },
    })
}

fn offered_anchor(issuer: WorldIssuer, event: &WorldEvent, step: &Step) -> Option<WorldAnchor> {
    let honest = (event.registry, event.sn, event.said);
    let sealing = |seals: Vec<(u8, u128, u8)>| Some(WorldAnchor { issuer, seals });
    match step.anchor {
        AnchorMove::Missing => None,
        AnchorMove::Honest => sealing(vec![honest]),
        AnchorMove::Crowded => sealing(vec![(OTHER_SLOT, 7, step.fresh), honest]),
        AnchorMove::WrongIssuer => Some(WorldAnchor {
            issuer: WorldIssuer::Addressed(0xFE),
            seals: vec![honest],
        }),
        AnchorMove::WrongRegistrySeal => sealing(vec![(OTHER_SLOT, event.sn, event.said)]),
        AnchorMove::WrongSnSeal => sealing(vec![(event.registry, event.sn + 1, event.said)]),
        AnchorMove::WrongSaidSeal => sealing(vec![(event.registry, event.sn, 0xFD)]),
        AnchorMove::Empty => sealing(Vec::new()),
    }
}

// ── Strategies ─────────────────────────────────────────────────────────────

fn state_text() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::from("issued")),
        Just(String::from("revoked")),
        Just(String::from("A")),
        Just(String::from("AAAA")),
        Just(String::from("-")),
        Just(String::from("_A")),
        Just(String::from("\u{0}")),
        "[A-Za-z0-9_-]{1,13}",
        "[ -~]{1,9}",
        any::<String>().prop_filter("a transaction state is not empty", |text| !text.is_empty()),
    ]
}

fn update_payload() -> impl Strategy<Value = WorldPayload> {
    prop_oneof![
        (0x40_u8..0x48).prop_map(WorldPayload::Blinded),
        (
            proptest::option::of(0x50_u8..0x54),
            proptest::option::of(state_text())
        )
            .prop_map(|(acdc, state)| WorldPayload::Disclosed { acdc, state }),
    ]
}

fn step_strategy() -> impl Strategy<Value = Step> {
    let events = prop_oneof![
        6 => Just(EventMove::Next),
        3 => Just(EventMove::ReplayHead),
        3 => Just(EventMove::ForgeHead),
        2 => Just(EventMove::Rival),
        1 => Just(EventMove::ReplayFirst),
        1 => (0_u8..3).prop_map(EventMove::Skip),
        1 => Just(EventMove::WrongPrior),
        1 => Just(EventMove::OtherRegistry),
        1 => Just(EventMove::Reincept),
    ];
    let anchors = prop_oneof![
        8 => Just(AnchorMove::Honest),
        1 => Just(AnchorMove::Missing),
        1 => Just(AnchorMove::Crowded),
        1 => Just(AnchorMove::WrongIssuer),
        1 => Just(AnchorMove::WrongRegistrySeal),
        1 => Just(AnchorMove::WrongSnSeal),
        1 => Just(AnchorMove::WrongSaidSeal),
        1 => Just(AnchorMove::Empty),
    ];
    (events, anchors, update_payload(), 0x80_u8..0xC0).prop_map(
        |(event, anchor, payload, fresh)| Step {
            event,
            anchor,
            payload,
            fresh,
        },
    )
}

fn issuer_strategy() -> impl Strategy<Value = WorldIssuer> {
    prop_oneof![
        (1_u8..4).prop_map(WorldIssuer::Addressed),
        (1_u8..4).prop_map(WorldIssuer::Rotatable),
        (1_u8..4).prop_map(WorldIssuer::Keyless),
    ]
}

/// Apply `step` to both models and compare every observable.
fn apply(
    world: &mut World,
    state: &mut BlindableRegistryState,
    step: &Step,
) -> Fallible<Result<(), String>> {
    let chain = world.get(&SLOT).ok_or("no slot")?.clone();
    let event = candidate(&chain, step)?;
    let unbuildable = event.payload != WorldPayload::Inception && event.sn == 0;
    // A SAID is a content address: only the deliberate forgery reuses one.
    let colliding = !matches!(step.event, EventMove::ForgeHead)
        && chain
            .events
            .iter()
            .any(|known| known.said == event.said && known != &event);
    if unbuildable || colliding {
        return Ok(Ok(()));
    }
    let anchor = offered_anchor(chain.issuer, &event, step);
    let faults = world_faults(world, SLOT, &event, anchor.as_ref())?;
    let replay = world_is_replay(world, SLOT, &event);

    let wire_anchor = anchor.as_ref().map(typed_anchor).transpose()?;
    let wire_event = typed(&event, chain.issuer)?;
    match state.ingest(&wire_event, wire_anchor.as_ref()) {
        Ok(advanced) => {
            if !faults.is_empty() {
                return Ok(Err(format!("accepted {event:?} despite {faults:?}")));
            }
            *state = advanced;
            world.get_mut(&SLOT).ok_or("no slot")?.events.push(event);
        }
        Err(rejection) => {
            if !faults.contains(&fault_of(&rejection)) {
                return Ok(Err(format!("{rejection:?} is not among {faults:?}")));
            }
            if rejection.is_replay_of_head(state, &wire_event) != replay {
                return Ok(Err(format!("replay verdict differs for {event:?}")));
            }
        }
    }
    Ok(agrees(world, state))
}

/// The production state names exactly the World head and survives storage.
fn agrees(world: &World, state: &BlindableRegistryState) -> Result<(), String> {
    let Some(head) = world.get(&SLOT).and_then(|chain| chain.events.last()) else {
        return Err(String::from("no head"));
    };
    let Ok(latest) = said(head.said) else {
        return Err(String::from("head SAID"));
    };
    if state.sn().value() != head.sn || state.latest() != &latest {
        return Err(format!("head differs: {state:?} vs {head:?}"));
    }
    let stored = state.to_stored();
    match BlindableRegistryState::from_stored(&stored) {
        Ok(loaded) if &loaded == state && loaded.to_stored() == stored => Ok(()),
        outcome => Err(format!("{state:?} did not survive storage: {outcome:?}")),
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn fold_accepts_exactly_the_linear_chain_and_names_only_head_replays(
        issuer in issuer_strategy(),
        steps in proptest::collection::vec(step_strategy(), 1..14),
    ) {
        let mut world = World::new();
        let mut state = checked(incept(&mut world, SLOT, issuer))?;
        checked(incept(&mut world, OTHER_SLOT, issuer))?;
        prop_assert_eq!(agrees(&world, &state), Ok(()));
        for step in &steps {
            let verdict = checked(apply(&mut world, &mut state, step))?;
            prop_assert_eq!(verdict, Ok(()), "{:?}", step);
        }
    }
}

// ── World: the stored form ─────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum WorldHead {
    Incepted,
    Blinded(u8),
    Disclosed {
        acdc: Option<u8>,
        state: Option<String>,
    },
}

#[derive(Clone, Debug)]
struct WorldStored {
    format: u128,
    id: u8,
    issuer: WorldIssuer,
    sn: u128,
    latest: u8,
    head: WorldHead,
}

fn number_text(value: u128) -> Fallible<String> {
    Ok(Number::new(value).to_matter()?.to_qb64())
}

fn optional_said_text(seed: Option<u8>) -> Fallible<String> {
    match seed {
        None => number_text(0),
        Some(value) => Ok(format!("{}{}", number_text(1)?, said(value)?.to_qb64())),
    }
}

fn optional_label_text(state: Option<&str>) -> Fallible<String> {
    match state {
        None => number_text(0),
        Some(text) => Ok(format!(
            "{}{}",
            number_text(1)?,
            Labeler::from_text(text)?.to_qb64()
        )),
    }
}

impl WorldStored {
    /// Format 1: version, id, issuer, sn, latest, head tag, head fields.
    fn encode(&self) -> Fallible<Vec<u8>> {
        let head = match &self.head {
            WorldHead::Incepted => number_text(0)?,
            WorldHead::Blinded(blid) => format!("{}{}", number_text(1)?, said(*blid)?.to_qb64()),
            WorldHead::Disclosed { acdc, state } => format!(
                "{}{}{}",
                number_text(2)?,
                optional_said_text(*acdc)?,
                optional_label_text(state.as_deref())?
            ),
        };
        Ok([
            number_text(self.format)?,
            said(self.id)?.to_qb64(),
            qb64(&self.issuer.identifier()?),
            number_text(self.sn)?,
            said(self.latest)?.to_qb64(),
            head,
        ]
        .concat()
        .into_bytes())
    }

    /// The first rule a record breaks, in the order a reader meets them.
    fn defect(&self) -> Option<StoredStateError> {
        let incepted = self.head == WorldHead::Incepted;
        if self.format != 1 {
            Some(StoredStateError::UnsupportedFormat { found: self.format })
        } else if (self.sn == 0) != incepted {
            Some(StoredStateError::InconsistentHeadAtZero)
        } else if self.sn == 0 && self.latest != self.id {
            Some(StoredStateError::InconsistentInceptionId)
        } else {
            None
        }
    }

    fn typed_head(&self) -> Fallible<RegistryHeadState> {
        Ok(match &self.head {
            WorldHead::Incepted => RegistryHeadState::Incepted,
            WorldHead::Blinded(blid) => RegistryHeadState::Blinded { blid: said(*blid)? },
            WorldHead::Disclosed { acdc, state } => {
                RegistryHeadState::Disclosed(disclosure(*acdc, state.as_deref())?)
            }
        })
    }

    /// Whether `state` holds exactly this record.
    fn matches(&self, state: &BlindableRegistryState) -> Fallible<bool> {
        Ok(state.id() == &said(self.id)?
            && state.issuer() == &self.issuer.identifier()?
            && state.sn().value() == self.sn
            && state.latest() == &said(self.latest)?
            && state.head() == &self.typed_head()?)
    }
}

fn load(bytes: &[u8]) -> Result<BlindableRegistryState, StoredStateError> {
    BlindableRegistryState::from_stored(&StoredBlindableRegistry::from_bytes(bytes.to_vec()))
}

fn head_strategy() -> impl Strategy<Value = WorldHead> {
    prop_oneof![
        Just(WorldHead::Incepted),
        (0x40_u8..0x48).prop_map(WorldHead::Blinded),
        (
            proptest::option::of(0x50_u8..0x54),
            proptest::option::of(state_text())
        )
            .prop_map(|(acdc, state)| WorldHead::Disclosed { acdc, state }),
    ]
}

fn stored_strategy() -> impl Strategy<Value = WorldStored> {
    let formats = prop_oneof![
        12 => Just(1_u128),
        1 => Just(0_u128),
        1 => Just(2_u128),
        1 => Just(u128::MAX),
    ];
    let numbers = prop_oneof![
        Just(0_u128),
        Just(1_u128),
        Just(u128::from(u64::MAX)),
        Just(u128::MAX - 1),
        Just(u128::MAX),
        any::<u128>(),
    ];
    (
        formats,
        0x20_u8..0x23,
        issuer_strategy(),
        numbers,
        0x20_u8..0x23,
        head_strategy(),
    )
        .prop_map(|(format, id, issuer, sn, latest, head)| WorldStored {
            format,
            id,
            issuer,
            sn,
            latest,
            head,
        })
}

/// A reachable record: the head and `latest` agree with `sn`.
fn reachable_strategy() -> impl Strategy<Value = WorldStored> {
    stored_strategy().prop_map(|record| {
        let incepted = record.head == WorldHead::Incepted;
        WorldStored {
            format: 1,
            sn: if incepted { 0 } else { record.sn.max(1) },
            latest: if incepted { record.id } else { record.latest },
            ..record
        }
    })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn stored_records_load_exactly_when_the_world_calls_them_reachable(
        record in stored_strategy(),
    ) {
        let bytes = checked(record.encode())?;
        match (record.defect(), load(&bytes)) {
            (Some(expected), outcome) => prop_assert_eq!(outcome, Err(expected)),
            (None, Ok(state)) => {
                prop_assert!(checked(record.matches(&state))?, "{:?} loaded as {:?}", record, state);
                prop_assert_eq!(state.to_stored().into_bytes(), bytes);
            }
            (None, Err(error)) => {
                return Err(TestCaseError::fail(format!("{record:?} refused: {error}")));
            }
        }
    }

    #[test]
    fn truncated_or_extended_stored_bytes_never_load(
        record in reachable_strategy(),
        cut in any::<proptest::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 1..24),
    ) {
        let bytes = checked(record.encode())?;
        prop_assert!(load(&bytes).is_ok());
        let kept = cut.index(bytes.len());
        prop_assert!(load(&bytes[..kept]).is_err(), "prefix of {} bytes loaded", kept);

        let mut extended = bytes;
        extended.extend_from_slice(&extra);
        prop_assert_eq!(
            load(&extended),
            Err(StoredStateError::TrailingBytes { count: extra.len() })
        );
    }

    #[test]
    fn a_changed_stored_byte_loads_only_as_another_canonical_record(
        record in reachable_strategy(),
        position in any::<proptest::sample::Index>(),
        replacement in any::<u8>(),
    ) {
        let bytes = checked(record.encode())?;
        let original = checked(load(&bytes).map_err(Into::into))?;
        let at = position.index(bytes.len());
        prop_assume!(bytes[at] != replacement);
        let mut changed = bytes;
        changed[at] = replacement;
        if let Ok(state) = load(&changed) {
            prop_assert_eq!(state.to_stored().into_bytes(), changed);
            prop_assert_ne!(state, original);
        }
    }
}

// ── Stored corruption table ────────────────────────────────────────────────

const fn blinded_record() -> WorldStored {
    WorldStored {
        format: 1,
        id: 0x20,
        issuer: WorldIssuer::Addressed(0x21),
        sn: 3,
        latest: 0x22,
        head: WorldHead::Blinded(0x23),
    }
}

fn disclosed_record() -> WorldStored {
    WorldStored {
        head: WorldHead::Disclosed {
            acdc: Some(0x24),
            state: Some(String::from("issued")),
        },
        ..blinded_record()
    }
}

fn incepted_record() -> WorldStored {
    WorldStored {
        sn: 0,
        latest: 0x20,
        head: WorldHead::Incepted,
        ..blinded_record()
    }
}

#[test]
fn every_proper_prefix_of_a_stored_state_is_refused() -> TestResult {
    for record in [incepted_record(), blinded_record(), disclosed_record()] {
        let bytes = record.encode()?;
        assert!(record.matches(&load(&bytes)?)?);
        for kept in 0..bytes.len() {
            assert!(load(&bytes[..kept]).is_err(), "{kept} of {record:?}");
        }
    }
    let bytes = blinded_record().encode()?;
    assert!(matches!(
        load(&bytes[..6]),
        Err(StoredStateError::Truncated {
            field: StoredBlindableField::Id,
            needed: 44,
            remaining: 2,
        })
    ));
    assert!(load(&[]).is_err());
    Ok(())
}

#[test]
fn head_and_sequence_number_must_agree() -> TestResult {
    let cases = [
        (
            WorldStored {
                sn: 0,
                ..blinded_record()
            },
            StoredStateError::InconsistentHeadAtZero,
        ),
        (
            WorldStored {
                sn: 0,
                latest: 0x20,
                ..disclosed_record()
            },
            StoredStateError::InconsistentHeadAtZero,
        ),
        (
            WorldStored {
                sn: 1,
                ..incepted_record()
            },
            StoredStateError::InconsistentHeadAtZero,
        ),
        (
            WorldStored {
                sn: u128::MAX,
                ..incepted_record()
            },
            StoredStateError::InconsistentHeadAtZero,
        ),
        (
            WorldStored {
                latest: 0x22,
                ..incepted_record()
            },
            StoredStateError::InconsistentInceptionId,
        ),
        (
            WorldStored {
                format: 0,
                ..incepted_record()
            },
            StoredStateError::UnsupportedFormat { found: 0 },
        ),
        (
            WorldStored {
                format: 2,
                sn: 0,
                ..blinded_record()
            },
            StoredStateError::UnsupportedFormat { found: 2 },
        ),
    ];
    for (record, expected) in cases {
        assert_eq!(load(&record.encode()?), Err(expected), "{record:?}");
    }
    let last = WorldStored {
        sn: u128::MAX,
        ..blinded_record()
    };
    let loaded = load(&last.encode()?)?;
    assert!(last.matches(&loaded)?);
    assert_eq!(loaded.to_stored().as_bytes(), last.encode()?.as_slice());
    Ok(())
}

/// The fields of a stored blinded record, in order, as qb64 text.
fn blinded_fields() -> Fallible<[String; 7]> {
    Ok([
        number_text(1)?,
        said(0x20)?.to_qb64(),
        said(0x21)?.to_qb64(),
        number_text(3)?,
        said(0x22)?.to_qb64(),
        number_text(1)?,
        said(0x23)?.to_qb64(),
    ])
}

fn swapped(index: usize, replacement: String) -> Fallible<Vec<u8>> {
    let mut fields = blinded_fields()?;
    fields[index] = replacement;
    Ok(fields.concat().into_bytes())
}

#[test]
fn every_field_refuses_a_primitive_of_another_kind() -> TestResult {
    assert!(load(&blinded_fields()?.concat().into_bytes()).is_ok());
    let key = qb64(&WorldIssuer::Rotatable(0x31).identifier()?);
    let digest = said(0x32)?.to_qb64();
    let salt = nonce(0x33)?.to_qb64();
    let one = number_text(1)?;
    let cases = [
        (0, digest.clone(), StoredBlindableField::Format),
        (1, key.clone(), StoredBlindableField::Id),
        (1, one.clone(), StoredBlindableField::Id),
        (2, one.clone(), StoredBlindableField::Issuer),
        (2, salt.clone(), StoredBlindableField::Issuer),
        (3, digest.clone(), StoredBlindableField::Sn),
        (4, key.clone(), StoredBlindableField::LatestSaid),
        (4, salt, StoredBlindableField::LatestSaid),
        (5, digest, StoredBlindableField::HeadTag),
        (6, key, StoredBlindableField::Blid),
        (6, one, StoredBlindableField::Blid),
    ];
    for (index, replacement, field) in cases {
        let outcome = load(&swapped(index, replacement)?);
        assert!(
            matches!(&outcome, Err(StoredStateError::Code { field: found, .. }) if *found == field),
            "field {index}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn numbers_and_tags_have_one_spelling() -> TestResult {
    let long = |value: u128| -> Fallible<String> {
        Ok(Number::with_code(NumberCode::Long, value)
            .to_matter()?
            .to_qb64())
    };
    let cases = [
        (0, long(1)?, StoredBlindableField::Format, 1),
        (3, long(3)?, StoredBlindableField::Sn, 3),
        (5, long(1)?, StoredBlindableField::HeadTag, 1),
    ];
    for (index, replacement, field, value) in cases {
        assert_eq!(
            load(&swapped(index, replacement)?),
            Err(StoredStateError::NonMinimalNumber { field, value }),
            "field {index}"
        );
    }
    for found in [3_u128, 4, 255, u128::MAX] {
        assert_eq!(
            load(&swapped(5, number_text(found)?)?),
            Err(StoredStateError::Tag {
                field: StoredBlindableField::HeadTag,
                found,
            })
        );
    }

    let disclosed = |acdc_tag: u128, state_tag: u128| -> Fallible<Vec<u8>> {
        let mut fields = blinded_fields()?.to_vec();
        fields.truncate(5);
        fields.push(number_text(2)?);
        fields.push(number_text(acdc_tag)?);
        if acdc_tag != 0 {
            fields.push(said(0x24)?.to_qb64());
        }
        fields.push(number_text(state_tag)?);
        if state_tag != 0 {
            fields.push(Labeler::from_text("issued")?.to_qb64());
        }
        Ok(fields.concat().into_bytes())
    };
    assert!(load(&disclosed(1, 1)?).is_ok());
    assert!(load(&disclosed(0, 0)?).is_ok());
    assert_eq!(
        load(&disclosed(2, 1)?),
        Err(StoredStateError::Tag {
            field: StoredBlindableField::DisclosedAcdc,
            found: 2,
        })
    );
    assert_eq!(
        load(&disclosed(1, 2)?),
        Err(StoredStateError::Tag {
            field: StoredBlindableField::DisclosedState,
            found: 2,
        })
    );
    Ok(())
}

#[test]
fn binary_and_garbage_input_is_refused_without_panicking() {
    let inputs: [&[u8]; 8] = [
        b"\x00",
        b"\xff\xff\xff\xff",
        b"M",
        b"MAA",
        b"{\"v\":1}",
        b"-AAB",
        b"1AAA",
        b"MAAB\xe2\x82\xac",
    ];
    for input in inputs {
        assert!(load(input).is_err(), "{input:?}");
    }
}

// ── Accepted states must survive storage ───────────────────────────────────

fn registry_with(disclosed: TransactionDisclosure<'static>) -> Fallible<BlindableRegistryState> {
    let issuer = WorldIssuer::Addressed(0x61);
    let mut world = World::new();
    let state = incept(&mut world, SLOT, issuer)?;
    let update = BlindableTelEvent::Update(StateUpdate::new(
        RegistryUpdateHeader {
            said: said(0x62)?,
            registry: said(SLOT)?,
            sn: Number::new(1),
            prior: said(SLOT)?,
            datetime: Cow::Borrowed(DT),
        },
        disclosed,
    )?);
    let anchor = typed_anchor(&WorldAnchor {
        issuer,
        seals: vec![(SLOT, 1, 0x62)],
    })?;
    Ok(state.ingest(&update, Some(&anchor))?)
}

#[test]
fn every_transaction_state_size_class_survives_storage() -> TestResult {
    for length in [1_usize, 2, 3, 4, 11, 12, 13, 12_285, 12_286, 65_537] {
        for unit in ["A", "z", "-", "~", "\u{e9}"] {
            let text = unit.repeat(length);
            let state = registry_with(disclosure(Some(0x63), Some(&text))?)?;
            let stored = state.to_stored();
            assert_eq!(
                BlindableRegistryState::from_stored(&stored).as_ref(),
                Ok(&state),
                "{length} x {unit:?}"
            );
        }
    }
    Ok(())
}

/// `to_stored` has no error path, so every state the fold accepts must come
/// back from `from_stored`. A transaction state longer than the largest
/// label primitive is accepted by the fold.
#[test]
fn a_state_the_fold_accepts_is_never_stored_as_unreadable_bytes() -> TestResult {
    let text = "~".repeat(LARGEST_LABEL_BYTES + 1);
    let state = registry_with(disclosure(None, Some(&text))?)?;
    let loaded = BlindableRegistryState::from_stored(&state.to_stored());
    assert!(
        loaded.as_ref().is_ok_and(|found| found == &state),
        "an accepted state was stored as bytes that load as {:?}",
        loaded.as_ref().map(BlindableRegistryState::sn)
    );
    Ok(())
}

// ── Chunked transaction states: one spelling, bounded work ─────────────────

/// Bytes of UTF-8 text the largest label primitive holds.
const LARGEST_LABEL_BYTES: usize = 16_777_215 * 3;

/// A stored disclosed record whose present transaction state is spelled by
/// `spelling`, everything before it being sound.
fn with_state_spelled(spelling: &[String]) -> Fallible<Vec<u8>> {
    let mut fields = blinded_fields()?.to_vec();
    fields.truncate(5);
    fields.extend([number_text(2)?, number_text(0)?, number_text(1)?]);
    fields.extend_from_slice(spelling);
    Ok(fields.concat().into_bytes())
}

fn label(text: &str) -> Fallible<String> {
    Ok(Labeler::from_text(text)?.to_qb64())
}

/// What a reader says of a state spelled as `count` chunks holding `chunks`.
fn spelled(
    count: u128,
    chunks: &[String],
) -> Fallible<Result<BlindableRegistryState, StoredStateError>> {
    let mut spelling = vec![number_text(count)?];
    spelling.extend_from_slice(chunks);
    Ok(load(&with_state_spelled(&spelling)?))
}

#[test]
fn a_small_state_has_no_chunked_spelling() -> TestResult {
    assert!(load(&with_state_spelled(&[label("issued")?])?).is_ok());
    let (first, second) = (label("iss")?, label("ued")?);
    let cases = [
        (0, Vec::new()),
        (0, vec![label("issued")?]),
        (1, vec![label("issued")?]),
        (1, Vec::new()),
        (2, vec![first.clone(), second.clone()]),
        (2, vec![label("")?, label("issued")?]),
        (2, vec![label("issued")?, label("")?]),
        (2, vec![label("\u{e9}")?, label("~~~~")?]),
        (3, vec![first, second, label("x")?]),
    ];
    for (count, chunks) in &cases {
        assert_eq!(
            spelled(*count, chunks)?,
            Err(StoredStateError::InvalidTransactionState),
            "{count} {chunks:?}"
        );
    }
    let long_two = Number::with_code(NumberCode::Long, 2)
        .to_matter()?
        .to_qb64();
    assert_eq!(
        load(&with_state_spelled(&[
            long_two,
            label("iss")?,
            label("ued")?
        ])?),
        Err(StoredStateError::NonMinimalNumber {
            field: StoredBlindableField::DisclosedState,
            value: 2,
        })
    );
    for foreign in [said(0x24)?.to_qb64(), number_text(2)?] {
        assert!(matches!(
            spelled(2, &[foreign])?,
            Err(StoredStateError::Code {
                field: StoredBlindableField::DisclosedState,
                ..
            })
        ));
    }
    Ok(())
}

/// A count is a claim. Each chunk is read from bytes that are there, so a
/// count far beyond the input ends at the first missing chunk. A reader that
/// looped or reserved by the count would not finish these.
#[test]
fn a_chunk_count_beyond_the_input_costs_nothing() -> TestResult {
    for count in [
        2,
        1_000_000_000,
        u128::from(u64::MAX) - 1,
        u128::from(u64::MAX),
        u128::from(u64::MAX) + 1,
        u128::MAX - 1,
        u128::MAX,
    ] {
        let expected_empty = |outcome: &Result<BlindableRegistryState, StoredStateError>| {
            matches!(
                outcome,
                Err(StoredStateError::Primitive {
                    field: StoredBlindableField::DisclosedState,
                    ..
                } | StoredStateError::InvalidTransactionState)
            )
        };
        let bare = spelled(count, &[])?;
        assert!(expected_empty(&bare), "{count}: {bare:?}");
        let started = spelled(count, &[label("issued")?])?;
        assert!(expected_empty(&started), "{count}: {started:?}");
        let mut cut = with_state_spelled(&[number_text(count)?, label("a longer label~")?])?;
        cut.truncate(cut.len() - 1);
        assert!(load(&cut).is_err(), "{count}");
    }
    Ok(())
}

/// Tag text is spelled in the code's soft part, so a state may read like a
/// count, a number or a digest. The primitive's code decides, never its text.
#[test]
fn a_state_that_reads_like_another_primitive_is_still_text() -> TestResult {
    let mut texts: Vec<String> = [
        "M", "0H", "R", "N", "S", "T", "U", "MAAC", "MAAB", "0HAAAAAC", "4BAA", "7AAAAAAA", "-",
        "_", "A", "AA", "AAAA", "-AAB", "0", "1", "2",
    ]
    .map(String::from)
    .to_vec();
    texts.push(said(0x24)?.to_qb64());
    texts.push(number_text(u128::MAX)?);
    texts.push(format!("{}{}", number_text(2)?, label("issued")?));
    for text in &texts {
        let state = registry_with(disclosure(None, Some(text))?)?;
        let stored = state.to_stored();
        assert_eq!(
            BlindableRegistryState::from_stored(&stored).as_ref(),
            Ok(&state),
            "{text}"
        );
        assert_eq!(
            stored.as_bytes()[stored.as_bytes().len() - label(text)?.len()..],
            *label(text)?.as_bytes(),
            "{text}"
        );
    }
    Ok(())
}

/// Past the largest label a state is spelled as the fewest chunks, each as
/// full as whole characters allow. A character that straddles the bound
/// moves to the next chunk; any other cut is not that state's spelling.
#[test]
fn an_oversize_state_is_cut_at_the_last_whole_character() -> TestResult {
    let almost = "~".repeat(LARGEST_LABEL_BYTES - 1);
    let straddling = format!("{almost}\u{e9}z");
    let state = registry_with(disclosure(None, Some(&straddling))?)?;
    let stored = state.to_stored();
    let chunks = [label(&almost)?, label("\u{e9}z")?];
    let mut tail = vec![number_text(2)?];
    tail.extend_from_slice(&chunks);
    assert!(
        stored.as_bytes().ends_with(tail.concat().as_bytes()),
        "a straddling character was not moved whole to the next chunk"
    );
    assert!(BlindableRegistryState::from_stored(&stored).is_ok_and(|found| found == state));
    drop((state, stored, straddling));

    let [first, last] = chunks;
    assert!(spelled(2, &[first.clone(), last])?.is_ok());
    let short_first = spelled(2, &[first.clone(), label("~\u{e9}")?])?;
    assert_eq!(
        short_first.err(),
        Some(StoredStateError::InvalidTransactionState),
        "the first chunk had room for one more character"
    );
    let missing = spelled(3, &[first, label("\u{e9}z")?])?;
    assert!(matches!(
        missing,
        Err(StoredStateError::Primitive {
            field: StoredBlindableField::DisclosedState,
            ..
        })
    ));
    Ok(())
}

/// Base64 text packs four characters in three bytes, so one label holds more
/// of it than of any other text. A state that one label holds has no chunked
/// spelling, however full the chunks are.
#[test]
fn a_state_one_label_holds_is_refused_in_full_chunks() -> TestResult {
    let full = "z".repeat(LARGEST_LABEL_BYTES);
    let whole = format!("{full}z");
    assert!(load(&with_state_spelled(&[label(&whole)?])?).is_ok());
    let split = spelled(2, &[label(&full)?, label("z")?])?;
    assert_eq!(split.err(), Some(StoredStateError::InvalidTransactionState));
    Ok(())
}

// ── `is_replay_of_head`, case by case ──────────────────────────────────────

struct Replays {
    issuer: WorldIssuer,
    world: World,
    state: BlindableRegistryState,
}

impl Replays {
    fn new() -> Fallible<Self> {
        let issuer = WorldIssuer::Rotatable(0x71);
        let mut world = World::new();
        let state = incept(&mut world, SLOT, issuer)?;
        incept(&mut world, OTHER_SLOT, issuer)?;
        Ok(Self {
            issuer,
            world,
            state,
        })
    }

    fn head(&self) -> Fallible<WorldEvent> {
        Ok(self
            .world
            .get(&SLOT)
            .and_then(|chain| chain.events.last())
            .ok_or("no head")?
            .clone())
    }

    /// Append the honest successor carrying `payload`.
    fn advance(&mut self, fresh: u8, payload: WorldPayload) -> TestResult {
        let head = self.head()?;
        let event = WorldEvent {
            registry: SLOT,
            sn: head.sn + 1,
            said: fresh,
            prior: head.said,
            payload,
        };
        let anchor = typed_anchor(&honest_anchor(self.issuer, &event))?;
        self.state = self
            .state
            .ingest(&typed(&event, self.issuer)?, Some(&anchor))?;
        self.world
            .get_mut(&SLOT)
            .ok_or("no slot")?
            .events
            .push(event);
        Ok(())
    }

    /// Offer `event` without an anchor and report the replay verdict.
    fn replayed(&self, event: &WorldEvent) -> Fallible<bool> {
        let wire = typed(event, self.issuer)?;
        let Err(rejection) = self.state.ingest(&wire, None) else {
            return Err("the offered event was accepted".into());
        };
        let verdict = rejection.is_replay_of_head(&self.state, &wire);
        assert_eq!(
            verdict,
            world_is_replay(&self.world, SLOT, event),
            "{event:?}: {rejection:?}"
        );
        Ok(verdict)
    }
}

#[test]
fn only_the_head_event_itself_is_a_replay_of_the_head() -> TestResult {
    let mut replays = Replays::new()?;
    let rip = replays.head()?;
    assert!(replays.replayed(&rip)?);
    let other_rip = WorldEvent {
        registry: 0x99,
        said: 0x99,
        prior: 0x99,
        ..rip.clone()
    };
    assert!(!replays.replayed(&other_rip)?);

    replays.advance(0x72, WorldPayload::Blinded(0x73))?;
    let blinded = replays.head()?;
    assert!(replays.replayed(&blinded)?);
    assert!(!replays.replayed(&rip)?);
    let distinct = [
        WorldEvent {
            payload: WorldPayload::Blinded(0x74),
            ..blinded.clone()
        },
        WorldEvent {
            payload: WorldPayload::Disclosed {
                acdc: Some(0x73),
                state: None,
            },
            ..blinded.clone()
        },
        WorldEvent {
            said: 0x75,
            ..blinded.clone()
        },
        WorldEvent {
            registry: OTHER_SLOT,
            ..blinded.clone()
        },
    ];
    for event in &distinct {
        assert!(!replays.replayed(event)?, "{event:?}");
    }

    let shown = WorldPayload::Disclosed {
        acdc: Some(0x76),
        state: Some(String::from("issued")),
    };
    replays.advance(0x77, shown)?;
    let disclosed = replays.head()?;
    assert!(replays.replayed(&disclosed)?);
    assert!(!replays.replayed(&blinded)?);
    for payload in [
        WorldPayload::Disclosed {
            acdc: Some(0x76),
            state: Some(String::from("revoked")),
        },
        WorldPayload::Disclosed {
            acdc: Some(0x78),
            state: Some(String::from("issued")),
        },
        WorldPayload::Disclosed {
            acdc: None,
            state: Some(String::from("issued")),
        },
        WorldPayload::Disclosed {
            acdc: Some(0x76),
            state: None,
        },
        WorldPayload::Blinded(0x76),
    ] {
        let event = WorldEvent {
            payload,
            ..disclosed.clone()
        };
        assert!(!replays.replayed(&event)?, "{event:?}");
    }
    Ok(())
}

#[test]
fn no_rejection_but_a_stale_head_or_duplicate_inception_is_a_replay() -> TestResult {
    let mut replays = Replays::new()?;
    replays.advance(0x72, WorldPayload::Blinded(0x73))?;
    let head = typed(&replays.head()?, replays.issuer)?;
    let state = &replays.state;
    let at = |head_sn: u128, found: u128| BlindableRegistryRejection::Stale {
        head: Number::new(head_sn),
        found: Number::new(found),
    };
    assert!(at(1, 1).is_replay_of_head(state, &head));
    let never = [
        at(1, 0),
        at(0, 1),
        at(2, 2),
        at(0, 0),
        BlindableRegistryRejection::DuplicateInception,
        BlindableRegistryRejection::NotInception,
        BlindableRegistryRejection::MissingAnchor,
        BlindableRegistryRejection::UnsealedEvent,
        BlindableRegistryRejection::NotBlinded,
        BlindableRegistryRejection::Gap {
            expected: Number::new(1),
            found: Number::new(1),
        },
        BlindableRegistryRejection::PriorMismatch {
            expected: said(0x72)?,
            found: said(0x72)?,
        },
        BlindableRegistryRejection::WrongRegistry {
            expected: said(SLOT)?,
            found: said(SLOT)?,
        },
        BlindableRegistryRejection::AnchorIssuerMismatch {
            found: replays.issuer.identifier()?,
        },
    ];
    for rejection in &never {
        assert!(!rejection.is_replay_of_head(state, &head), "{rejection:?}");
    }
    Ok(())
}

#[test]
fn an_update_can_never_claim_sequence_number_zero() -> TestResult {
    let header = || -> Fallible<RegistryUpdateHeader<'static>> {
        Ok(RegistryUpdateHeader {
            said: said(SLOT)?,
            registry: said(SLOT)?,
            sn: Number::new(0),
            prior: said(SLOT)?,
            datetime: Cow::Borrowed(DT),
        })
    };
    assert!(BlindedStateUpdate::new(header()?, said(0x73)?).is_err());
    assert!(StateUpdate::new(header()?, disclosure(None, None)?).is_err());
    Ok(())
}

#[test]
fn the_last_sequence_number_has_no_successor() -> TestResult {
    let last = WorldStored {
        sn: u128::MAX,
        ..blinded_record()
    };
    let state = load(&last.encode()?)?;
    let issuer = last.issuer;
    for sn in [u128::MAX, u128::MAX - 1, 1] {
        let event = WorldEvent {
            registry: last.id,
            sn,
            said: 0x7A,
            prior: last.latest,
            payload: WorldPayload::Blinded(0x7B),
        };
        let anchor = typed_anchor(&honest_anchor(issuer, &event))?;
        let outcome = state.ingest(&typed(&event, issuer)?, Some(&anchor));
        assert!(
            matches!(outcome, Err(BlindableRegistryRejection::Stale { .. })),
            "{sn}: {outcome:?}"
        );
    }
    Ok(())
}
