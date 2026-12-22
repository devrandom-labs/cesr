//! Stateful property tests for `BlindableRegistryState`.
//!
//! A machine incepts a blindable registry anchored in its issuer's KEL and
//! drives the fold from random operation sequences: honest blinded (`bup`)
//! and unblinded (`upd`) updates, each anchored by an issuer interaction
//! sealing `{i: registry, s: sn, d: SAID}`, interleaved with replays of any
//! accepted event, forks at any occupied sequence number, gaps, wrong
//! priors, wrong registries, missing and foreign anchors, anchors whose
//! seal names the wrong registry, sequence number or SAID, re-inceptions,
//! and honest or tampered reveals of bound and unbound BLID blocks.
//!
//! A model predicts every verdict with its exact payload and disposition
//! from the model's own head — never from the state under test. After
//! every step the state must equal the model's head, sequence numbers
//! never decrease, a rejection leaves the state unchanged, and folding the
//! same event twice is deterministic. The deterministic tests below pin
//! each law once with literal values.
mod common;

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, NumberCode};
use cesr::core::primitives::{Noncer, Number};
use common::{Event, Fallible, Key, genesis, interaction_anchoring};
use keri::{
    BlindableRegistryRejection, BlindableRegistryState, Disposition, EvidenceKind,
    RegistryHeadState,
};
use keri_codec::error::BlidError;
use keri_codec::{BlidCommitment, Deserialize, JsonLimits, Serialize};
use keri_events::{
    BlidAttributeBlock, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate,
    Identifier, InteractionEvent, KeriEvent, KeyStateBinding, RegistryUpdateHeader, Said, Seal,
    StateUpdate, TransactionDisclosure, TransactionState,
};
use proptest::prelude::*;
use proptest::sample::{Index, select};

const LIMITS: JsonLimits = JsonLimits::new(64, 4);
const STATES: [&str; 4] = ["issued", "revoked", "suspended", "Abcdefghijkl"];

/// How a blinded block is bound to issuee key state.
#[derive(Debug, Clone, Copy)]
enum Bound {
    Unbound,
    Placeholder,
    Event,
}

const BOUNDS: [Bound; 3] = [Bound::Unbound, Bound::Placeholder, Bound::Event];

/// The seal field an unsealing anchor gets wrong.
#[derive(Debug, Clone, Copy)]
enum SealFault {
    Registry,
    SequenceNumberAbove,
    SequenceNumberBelow,
    Said,
}

const SEAL_FAULTS: [SealFault; 4] = [
    SealFault::Registry,
    SealFault::SequenceNumberAbove,
    SealFault::SequenceNumberBelow,
    SealFault::Said,
];

/// The block field a dishonest reveal changes.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    Uuid,
    Acdc,
    State,
    Binding,
}

const TAMPERS: [Tamper; 4] = [Tamper::Uuid, Tamper::Acdc, Tamper::State, Tamper::Binding];

/// One step of the machine.
#[derive(Debug, Clone)]
enum Op {
    Blind {
        state: Index,
        bound: Bound,
    },
    Disclose(Index),
    /// An accepted event again: the head or any event below it.
    Replay(Index),
    /// A new update at an occupied sequence number, chained correctly.
    Fork(Index),
    /// An update this many sequence numbers past the next one.
    Skip(u8),
    WrongPrior,
    WrongRegistry,
    MissingAnchor,
    ForeignAnchor,
    UnsealedAnchor(SealFault),
    Reincept,
    Reveal(Option<Tamper>),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (any::<Index>(), select(BOUNDS.to_vec()))
            .prop_map(|(state, bound)| Op::Blind { state, bound }),
        3 => any::<Index>().prop_map(Op::Disclose),
        2 => any::<Index>().prop_map(Op::Replay),
        2 => any::<Index>().prop_map(Op::Fork),
        1 => (1u8..=u8::MAX).prop_map(Op::Skip),
        1 => Just(Op::WrongPrior),
        1 => Just(Op::WrongRegistry),
        1 => Just(Op::MissingAnchor),
        1 => Just(Op::ForeignAnchor),
        2 => select(SEAL_FAULTS.to_vec()).prop_map(Op::UnsealedAnchor),
        1 => Just(Op::Reincept),
        3 => prop::option::of(select(TAMPERS.to_vec())).prop_map(Op::Reveal),
    ]
}

/// The outcome of a step, with the payload a rejection carries.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Accepted,
    NotInception,
    DuplicateInception,
    WrongRegistry {
        expected: Said<'static>,
        found: Said<'static>,
    },
    Stale {
        head: Number,
        found: Number,
    },
    Gap {
        expected: Number,
        found: Number,
    },
    PriorMismatch {
        expected: Said<'static>,
        found: Said<'static>,
    },
    MissingAnchor,
    AnchorIssuerMismatch {
        found: Identifier<'static>,
    },
    UnsealedEvent,
    NotBlinded,
    BlidMismatch {
        claimed: String,
        computed: String,
    },
    BlidFailure,
}

impl Verdict {
    fn of(rejection: BlindableRegistryRejection) -> Self {
        match rejection {
            BlindableRegistryRejection::NotInception => Self::NotInception,
            BlindableRegistryRejection::DuplicateInception => Self::DuplicateInception,
            BlindableRegistryRejection::WrongRegistry { expected, found } => {
                Self::WrongRegistry { expected, found }
            }
            BlindableRegistryRejection::Stale { head, found } => Self::Stale { head, found },
            BlindableRegistryRejection::Gap { expected, found } => Self::Gap { expected, found },
            BlindableRegistryRejection::PriorMismatch { expected, found } => {
                Self::PriorMismatch { expected, found }
            }
            BlindableRegistryRejection::MissingAnchor => Self::MissingAnchor,
            BlindableRegistryRejection::AnchorIssuerMismatch { found } => {
                Self::AnchorIssuerMismatch { found }
            }
            BlindableRegistryRejection::UnsealedEvent => Self::UnsealedEvent,
            BlindableRegistryRejection::NotBlinded => Self::NotBlinded,
            BlindableRegistryRejection::Blid(BlidError::Mismatch { claimed, computed }) => {
                Self::BlidMismatch { claimed, computed }
            }
            BlindableRegistryRejection::Blid(_) => Self::BlidFailure,
        }
    }

    /// The disposition the fold's contract gives this verdict: a missing
    /// anchor and a gap wait for evidence, an occupied sequence number is
    /// contested, and everything else is terminal.
    const fn disposition(&self) -> Option<Disposition> {
        match self {
            Self::Accepted => None,
            Self::MissingAnchor => Some(Disposition::Awaiting(EvidenceKind::KelAnchor)),
            Self::Gap { expected, .. } => Some(Disposition::Awaiting(EvidenceKind::PriorEvents {
                expected_sn: expected.value(),
            })),
            Self::DuplicateInception | Self::Stale { .. } => Some(Disposition::Contested),
            Self::NotInception
            | Self::WrongRegistry { .. }
            | Self::PriorMismatch { .. }
            | Self::AnchorIssuerMismatch { .. }
            | Self::UnsealedEvent
            | Self::NotBlinded
            | Self::BlidMismatch { .. }
            | Self::BlidFailure => Some(Disposition::Terminal),
        }
    }
}

/// What the state under test did: its verdict and the disposition it
/// reported for a rejection.
type Observed = (Verdict, Option<Disposition>);

/// A step: what the state did, and what the model says it must do.
type Step = (Result<Observed, TestCaseError>, Verdict);

fn said(byte: u8) -> Fallible<Said<'static>> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![byte; 32])?
            .build()?,
    ))
}

fn nonce(byte: u8) -> Fallible<Noncer<'static>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(vec![byte; 32])?
        .build()?)
}

/// Serialize then parse, so the event carries its computed SAID.
fn sealed(event: &BlindableTelEvent<'_>) -> Fallible<BlindableTelEvent<'static>> {
    let bytes = event.serialize()?;
    Ok(BlindableTelEvent::deserialize(bytes.as_bytes(), LIMITS)?)
}

fn registry_of(event: &BlindableTelEvent<'_>) -> Identifier<'static> {
    Identifier::SelfAddressing(event.registry().clone().into_static())
}

fn seal_of(event: &BlindableTelEvent<'_>) -> Seal<'static> {
    Seal::Event {
        i: registry_of(event),
        s: event.sn(),
        d: event.said().clone().into_static(),
    }
}

fn blid_of(block: &BlidAttributeBlock<'_>) -> Fallible<Said<'static>> {
    Ok(block.blid(DigestCode::Blake3_256)?)
}

fn rejected<T: core::fmt::Debug>(
    result: Result<T, BlindableRegistryRejection>,
) -> Fallible<BlindableRegistryRejection> {
    match result {
        Err(rejection) => Ok(rejection),
        Ok(accepted) => Err(format!("accepted as {accepted:?}").into()),
    }
}

/// The modelled registry head.
#[derive(Debug, Clone)]
enum ModelHead {
    Incepted,
    Blinded(BlidAttributeBlock<'static>),
    Disclosed(TransactionDisclosure<'static>),
}

struct Machine {
    issuer: Identifier<'static>,
    kel: Event,
    foreign_kel: Event,
    rip: BlindableTelEvent<'static>,
    state: BlindableRegistryState,
    sn: u128,
    latest: Said<'static>,
    head: ModelHead,
    /// The accepted updates in order: `history[n - 1]` sits at sequence
    /// number `n`.
    history: Vec<BlindableTelEvent<'static>>,
    counter: u8,
}

impl Machine {
    fn new() -> Fallible<Self> {
        let kel = genesis(&Key::new()?, &Key::new()?)?;
        let foreign_kel = genesis(&Key::new()?, &Key::new()?)?;
        let issuer = kel.prefix.clone();
        let rip = sealed(&BlindableTelEvent::Inception(
            BlindableRegistryInception::new(
                said(0)?,
                nonce(1)?,
                issuer.clone(),
                Cow::Borrowed("2026-10-01T00:00:00.000000+00:00"),
            ),
        ))?;
        let anchor = interaction_anchoring(&kel, 1, vec![seal_of(&rip)])?;
        let state = BlindableRegistryState::incept(&rip, Some(&anchor.parsed))?;
        let latest = rip.said().clone();
        Ok(Self {
            issuer,
            kel: anchor,
            foreign_kel,
            rip,
            state,
            sn: 0,
            latest,
            head: ModelHead::Incepted,
            history: Vec::new(),
            counter: 2,
        })
    }

    const fn fresh(&mut self) -> u8 {
        self.counter = self.counter.wrapping_add(1);
        self.counter
    }

    fn header(&self, sn: u128, prior: Said<'static>) -> Fallible<RegistryUpdateHeader<'static>> {
        Ok(RegistryUpdateHeader {
            said: said(0)?,
            registry: self.rip.said().clone(),
            sn: Number::new(sn),
            prior,
            datetime: Cow::Owned(format!("2026-10-01T00:00:{:02}.000000+00:00", sn % 60)),
        })
    }

    fn block(&mut self, state: &str, bound: Bound) -> Fallible<BlidAttributeBlock<'static>> {
        Ok(BlidAttributeBlock {
            uuid: nonce(self.fresh())?,
            disclosure: TransactionDisclosure {
                acdc: Some(said(self.fresh())?),
                state: Some(TransactionState::new(Cow::Owned(state.to_owned()))?),
            },
            binding: match bound {
                Bound::Unbound => None,
                Bound::Placeholder => Some(KeyStateBinding::Placeholder),
                Bound::Event => Some(KeyStateBinding::Event {
                    sn: Number::new(u128::from(self.fresh())),
                    said: said(self.fresh())?,
                }),
            },
        })
    }

    fn bup(
        header: RegistryUpdateHeader<'static>,
        block: &BlidAttributeBlock<'_>,
    ) -> Fallible<BlindableTelEvent<'static>> {
        sealed(&BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
            header,
            blid_of(block)?,
        )?))
    }

    /// A blinded update of a fresh unbound block at `sn` over `prior`.
    fn forged_at(
        &mut self,
        sn: u128,
        prior: Said<'static>,
    ) -> Fallible<BlindableTelEvent<'static>> {
        let block = self.block(STATES[0], Bound::Unbound)?;
        Self::bup(self.header(sn, prior)?, &block)
    }

    /// The SAID of the accepted event below sequence number `sn`.
    fn prior_of(&self, sn: u128) -> Fallible<Said<'static>> {
        let below = usize::try_from(sn)?
            .checked_sub(1)
            .ok_or("the inception has no prior")?;
        Ok(match below.checked_sub(1) {
            None => self.rip.said().clone(),
            Some(index) => self
                .history
                .get(index)
                .ok_or("no accepted event there")?
                .said()
                .clone(),
        })
    }

    /// The issuer's next interaction, carrying `seals`.
    fn anchoring(&self, seals: Vec<Seal<'static>>) -> Fallible<Event> {
        let sn = self.kel.parsed.sn().value() + 1;
        interaction_anchoring(&self.kel, sn, seals)
    }

    fn anchor_for(&self, event: &BlindableTelEvent<'_>) -> Fallible<Event> {
        self.anchoring(vec![seal_of(event)])
    }

    /// A seal for `event` with one field wrong.
    fn faulty_seal(
        &mut self,
        event: &BlindableTelEvent<'_>,
        fault: SealFault,
    ) -> Fallible<Seal<'static>> {
        let (s, d) = (event.sn(), event.said().clone().into_static());
        Ok(match fault {
            SealFault::Registry => Seal::Event {
                i: Identifier::SelfAddressing(said(self.fresh())?),
                s,
                d,
            },
            SealFault::SequenceNumberAbove => Seal::Event {
                i: registry_of(event),
                s: Number::new(s.value() + 1),
                d,
            },
            SealFault::SequenceNumberBelow => Seal::Event {
                i: registry_of(event),
                s: Number::new(s.value().checked_sub(1).ok_or("no sequence number below")?),
                d,
            },
            SealFault::Said => Seal::Event {
                i: registry_of(event),
                s,
                d: said(self.fresh())?,
            },
        })
    }

    /// `block` with one field changed.
    fn tampered(
        &mut self,
        block: &BlidAttributeBlock<'static>,
        field: Tamper,
    ) -> Fallible<BlidAttributeBlock<'static>> {
        let mut forged = block.clone();
        match field {
            Tamper::Uuid => forged.uuid = nonce(self.fresh())?,
            Tamper::Acdc => forged.disclosure.acdc = Some(said(self.fresh())?),
            Tamper::State => {
                forged.disclosure.state = Some(TransactionState::new(Cow::Borrowed("forged"))?);
            }
            Tamper::Binding => {
                forged.binding = Some(match &block.binding {
                    None => KeyStateBinding::Placeholder,
                    Some(KeyStateBinding::Placeholder) => KeyStateBinding::Event {
                        sn: Number::new(1),
                        said: said(self.fresh())?,
                    },
                    Some(KeyStateBinding::Event { sn, said: event }) => KeyStateBinding::Event {
                        sn: Number::new(sn.value() + 1),
                        said: event.clone(),
                    },
                });
            }
        }
        Ok(forged)
    }

    /// Fold `event` under `anchor`, check determinism and the unchanged state
    /// on rejection, and adopt the new state on acceptance.
    fn fold(
        &mut self,
        event: &BlindableTelEvent<'static>,
        anchor: Option<&KeriEvent<'_>>,
    ) -> Result<Observed, TestCaseError> {
        let before = self.state.clone();
        let once = self.state.ingest(event, anchor);
        let twice = self.state.ingest(event, anchor);
        prop_assert_eq!(&self.state, &before);
        match (once, twice) {
            (Ok(next), Ok(again)) => {
                prop_assert_eq!(&next, &again);
                prop_assert!(next.sn().value() > self.state.sn().value());
                self.state = next;
                Ok((Verdict::Accepted, None))
            }
            (Err(first), Err(second)) => {
                let disposition = first.disposition();
                prop_assert_eq!(disposition, second.disposition());
                let verdict = Verdict::of(first);
                prop_assert_eq!(&verdict, &Verdict::of(second));
                Ok((verdict, Some(disposition)))
            }
            (first, second) => Err(TestCaseError::fail(format!(
                "nondeterministic fold: {first:?} then {second:?}"
            ))),
        }
    }

    fn step(&mut self, op: &Op) -> Result<(), TestCaseError> {
        let (observed, expected) = self
            .run(op)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let (verdict, disposition) = observed?;
        prop_assert_eq!(&verdict, &expected, "{:?}", op);
        prop_assert_eq!(disposition, expected.disposition(), "{:?}", op);
        self.check_invariants()
    }

    fn run(&mut self, op: &Op) -> Fallible<Step> {
        match op {
            Op::Blind { state, bound } => self.blind(state.get::<&str>(&STATES), *bound),
            Op::Disclose(state) => self.disclose(state.get::<&str>(&STATES)),
            Op::Replay(_) | Op::Fork(_) | Op::Reincept => self.occupied(op),
            Op::Skip(_) | Op::WrongPrior | Op::WrongRegistry => self.unchained(op),
            Op::MissingAnchor | Op::ForeignAnchor | Op::UnsealedAnchor(_) => self.misanchored(op),
            Op::Reveal(tamper) => self.reveal(*tamper),
        }
    }

    fn blind(&mut self, state: &str, bound: Bound) -> Fallible<Step> {
        let block = self.block(state, bound)?;
        let event = Self::bup(self.header(self.sn + 1, self.latest.clone())?, &block)?;
        let anchor = self.anchor_for(&event)?;
        let observed = self.fold(&event, Some(&anchor.parsed));
        self.accept(event, anchor, ModelHead::Blinded(block));
        Ok((observed, Verdict::Accepted))
    }

    fn disclose(&mut self, state: &str) -> Fallible<Step> {
        let disclosure = self.block(state, Bound::Unbound)?.disclosure;
        let header = self.header(self.sn + 1, self.latest.clone())?;
        let event = sealed(&BlindableTelEvent::Update(StateUpdate::new(
            header,
            disclosure.clone(),
        )?))?;
        let anchor = self.anchor_for(&event)?;
        let observed = self.fold(&event, Some(&anchor.parsed));
        self.accept(event, anchor, ModelHead::Disclosed(disclosure));
        Ok((observed, Verdict::Accepted))
    }

    /// The ops that present an event at a sequence number already taken,
    /// each under an anchor that does seal it.
    fn occupied(&mut self, op: &Op) -> Fallible<Step> {
        let head = Number::new(self.sn);
        let (event, expected) = match (op, self.history.len()) {
            (Op::Reincept, _) | (Op::Replay(_), 0) => {
                (self.rip.clone(), Verdict::DuplicateInception)
            }
            (Op::Replay(pick), accepted) => {
                let event = self.history[pick.index(accepted)].clone();
                let found = event.sn();
                (event, Verdict::Stale { head, found })
            }
            (Op::Fork(_), 0) => {
                let block = self.block(STATES[0], Bound::Unbound)?;
                let header = self.header(0, self.latest.clone())?;
                let event = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new_unchecked(
                    header,
                    blid_of(&block)?,
                ));
                let found = Number::new(0);
                (event, Verdict::Stale { head, found })
            }
            (Op::Fork(pick), accepted) => {
                let at = u128::try_from(pick.index(accepted))? + 1;
                let event = self.forged_at(at, self.prior_of(at)?)?;
                let found = Number::new(at);
                (event, Verdict::Stale { head, found })
            }
            _ => return Err(format!("{op:?} does not reuse a sequence number").into()),
        };
        let anchor = self.anchor_for(&event)?;
        Ok((self.fold(&event, Some(&anchor.parsed)), expected))
    }

    /// The ops that forge an update breaking one chain law, each under an
    /// anchor that does seal it.
    fn unchained(&mut self, op: &Op) -> Fallible<Step> {
        let next = self.sn + 1;
        let latest = self.latest.clone();
        let (event, expected) = match op {
            Op::Skip(distance) => {
                let found = next + u128::from(*distance);
                let expected = Verdict::Gap {
                    expected: Number::new(next),
                    found: Number::new(found),
                };
                (self.forged_at(found, latest)?, expected)
            }
            Op::WrongPrior => {
                let prior = said(self.fresh())?;
                let expected = Verdict::PriorMismatch {
                    expected: latest,
                    found: prior.clone(),
                };
                (self.forged_at(next, prior)?, expected)
            }
            Op::WrongRegistry => {
                let registry = said(self.fresh())?;
                let block = self.block(STATES[2], Bound::Unbound)?;
                let mut header = self.header(next, latest)?;
                header.registry = registry.clone();
                let expected = Verdict::WrongRegistry {
                    expected: self.rip.said().clone(),
                    found: registry,
                };
                (Self::bup(header, &block)?, expected)
            }
            _ => return Err(format!("{op:?} does not break the chain").into()),
        };
        let anchor = self.anchor_for(&event)?;
        Ok((self.fold(&event, Some(&anchor.parsed)), expected))
    }

    /// The ops that present a well-chained update without an anchor that
    /// authenticates it.
    fn misanchored(&mut self, op: &Op) -> Fallible<Step> {
        let event = self.forged_at(self.sn + 1, self.latest.clone())?;
        Ok(match op {
            Op::MissingAnchor => (self.fold(&event, None), Verdict::MissingAnchor),
            Op::ForeignAnchor => {
                let foreign = interaction_anchoring(&self.foreign_kel, 1, vec![seal_of(&event)])?;
                let expected = Verdict::AnchorIssuerMismatch {
                    found: self.foreign_kel.prefix.clone(),
                };
                (self.fold(&event, Some(&foreign.parsed)), expected)
            }
            Op::UnsealedAnchor(fault) => {
                let wrong = self.faulty_seal(&event, *fault)?;
                let unsealing = self.anchoring(vec![wrong])?;
                (
                    self.fold(&event, Some(&unsealing.parsed)),
                    Verdict::UnsealedEvent,
                )
            }
            _ => return Err(format!("{op:?} does not misanchor").into()),
        })
    }

    fn reveal(&mut self, tamper: Option<Tamper>) -> Fallible<Step> {
        let (block, expected) = match (self.head.clone(), tamper) {
            (ModelHead::Blinded(block), None) => (block, Verdict::Accepted),
            (ModelHead::Blinded(block), Some(field)) => {
                let forged = self.tampered(&block, field)?;
                let expected = Verdict::BlidMismatch {
                    claimed: blid_of(&block)?.to_qb64(),
                    computed: blid_of(&forged)?.to_qb64(),
                };
                (forged, expected)
            }
            (ModelHead::Incepted | ModelHead::Disclosed(_), _) => {
                (self.block(STATES[0], Bound::Unbound)?, Verdict::NotBlinded)
            }
        };
        let observed = match self.state.reveal(&block) {
            Ok(disclosure) if disclosure == &block.disclosure => Ok((Verdict::Accepted, None)),
            Ok(other) => Err(TestCaseError::fail(format!("revealed {other:?}"))),
            Err(rejection) => {
                let disposition = rejection.disposition();
                Ok((Verdict::of(rejection), Some(disposition)))
            }
        };
        Ok((observed, expected))
    }

    fn accept(&mut self, event: BlindableTelEvent<'static>, anchor: Event, head: ModelHead) {
        self.sn += 1;
        self.latest = event.said().clone();
        self.history.push(event);
        self.kel = anchor;
        self.head = head;
    }

    fn check_invariants(&self) -> Result<(), TestCaseError> {
        prop_assert_eq!(self.state.sn(), Number::new(self.sn));
        prop_assert_eq!(self.state.latest(), &self.latest);
        prop_assert_eq!(self.state.id(), self.rip.said());
        prop_assert_eq!(self.state.issuer(), &self.issuer);
        match (&self.head, self.state.head()) {
            (ModelHead::Incepted, RegistryHeadState::Incepted) => {}
            (ModelHead::Blinded(block), RegistryHeadState::Blinded { blid }) => {
                prop_assert_eq!(
                    &blid_of(block).map_err(|e| TestCaseError::fail(e.to_string()))?,
                    blid
                );
            }
            (ModelHead::Disclosed(model), RegistryHeadState::Disclosed(state)) => {
                prop_assert_eq!(model, state);
            }
            (model, state) => {
                return Err(TestCaseError::fail(format!("head {model:?} vs {state:?}")));
            }
        }
        Ok(())
    }

    /// Accept one honest blinded update, outside a property run.
    fn advance(&mut self, state: &str, bound: Bound) -> Fallible<()> {
        let (observed, expected) = self.blind(state, bound)?;
        assert_eq!(observed.map_err(|e| e.to_string())?, (expected, None));
        Ok(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn blindable_registry_machine(ops in prop::collection::vec(op(), 1..24)) {
        let mut machine = Machine::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        for op in &ops {
            machine.step(op)?;
        }
    }
}

#[test]
fn inception_requires_its_anchor_and_an_inception() -> Fallible<()> {
    let mut machine = Machine::new()?;
    let missing = rejected(BlindableRegistryState::incept(&machine.rip, None))?;
    assert!(matches!(missing, BlindableRegistryRejection::MissingAnchor));
    assert_eq!(
        missing.disposition(),
        Disposition::Awaiting(EvidenceKind::KelAnchor)
    );

    let foreign = interaction_anchoring(&machine.foreign_kel, 1, vec![seal_of(&machine.rip)])?;
    let rejection = rejected(BlindableRegistryState::incept(
        &machine.rip,
        Some(&foreign.parsed),
    ))?;
    assert_eq!(rejection.disposition(), Disposition::Terminal);
    let BlindableRegistryRejection::AnchorIssuerMismatch { found } = rejection else {
        return Err(format!("expected AnchorIssuerMismatch, got {rejection:?}").into());
    };
    assert_eq!(found, machine.foreign_kel.prefix);

    let bup = machine.forged_at(1, machine.latest.clone())?;
    let anchor = machine.anchor_for(&bup)?;
    let not_inception = rejected(BlindableRegistryState::incept(&bup, Some(&anchor.parsed)))?;
    assert!(matches!(
        not_inception,
        BlindableRegistryRejection::NotInception
    ));
    assert_eq!(not_inception.disposition(), Disposition::Terminal);

    let duplicate = rejected(machine.state.ingest(&machine.rip, Some(&anchor.parsed)))?;
    assert!(matches!(
        duplicate,
        BlindableRegistryRejection::DuplicateInception
    ));
    assert_eq!(duplicate.disposition(), Disposition::Contested);
    Ok(())
}

/// An update past the next sequence number waits for the ones before it,
/// and is accepted unchanged once they have arrived.
#[test]
fn a_gap_awaits_the_updates_before_it() -> Fallible<()> {
    let mut machine = Machine::new()?;
    let first = machine.forged_at(1, machine.latest.clone())?;
    let second = machine.forged_at(2, first.said().clone())?;
    let first_anchor = machine.anchor_for(&first)?;
    let second_anchor = interaction_anchoring(
        &first_anchor,
        first_anchor.parsed.sn().value() + 1,
        vec![seal_of(&second)],
    )?;

    let early = rejected(machine.state.ingest(&second, Some(&second_anchor.parsed)))?;
    assert_eq!(
        early.disposition(),
        Disposition::Awaiting(EvidenceKind::PriorEvents { expected_sn: 1 })
    );
    let BlindableRegistryRejection::Gap { expected, found } = early else {
        return Err(format!("expected Gap, got {early:?}").into());
    };
    assert_eq!((expected, found), (Number::new(1), Number::new(2)));

    let state = machine
        .state
        .ingest(&first, Some(&first_anchor.parsed))?
        .ingest(&second, Some(&second_anchor.parsed))?;
    assert_eq!(state.sn(), Number::new(2));
    assert_eq!(state.latest(), second.said());
    Ok(())
}

/// At head 2, every event at sequence number 2, 1 or 0 is contested with
/// the head and its own number — a replay or a correctly chained fork —
/// even under an anchor that seals it, and the state does not move.
#[test]
fn an_update_at_an_occupied_sequence_number_is_contested() -> Fallible<()> {
    let mut machine = Machine::new()?;
    machine.advance(STATES[0], Bound::Unbound)?;
    machine.advance(STATES[1], Bound::Unbound)?;
    let before = machine.state.clone();

    let below_inception = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new_unchecked(
        machine.header(0, machine.latest.clone())?,
        said(200)?,
    ));
    let candidates = [
        (machine.history[1].clone(), 2),
        (machine.history[0].clone(), 1),
        (machine.forged_at(2, machine.prior_of(2)?)?, 2),
        (machine.forged_at(1, machine.prior_of(1)?)?, 1),
        (below_inception, 0),
    ];
    for (event, at) in candidates {
        let anchor = machine.anchor_for(&event)?;
        let rejection = rejected(machine.state.ingest(&event, Some(&anchor.parsed)))?;
        assert_eq!(rejection.disposition(), Disposition::Contested, "sn {at}");
        let BlindableRegistryRejection::Stale { head, found } = rejection else {
            return Err(format!("sn {at}: expected Stale, got {rejection:?}").into());
        };
        assert_eq!((head, found), (Number::new(2), Number::new(at)));
    }
    assert_eq!(machine.state, before);
    Ok(())
}

/// A sequence number is the number it encodes: a wider code than the value
/// needs neither opens a gap, nor hides a stale update, nor breaks the
/// anchor seal, and the accepted state stores the smallest code.
#[test]
fn sequence_numbers_compare_by_value_not_by_code() -> Fallible<()> {
    let mut machine = Machine::new()?;
    let wide = |value: u128| Number::with_code(NumberCode::Long, value);
    let rewidened = |event: &BlindableTelEvent<'static>| -> Fallible<BlindableTelEvent<'static>> {
        let BlindableTelEvent::BlindedUpdate(bup) = event else {
            return Err("expected a blinded update".into());
        };
        let mut header = bup.header().clone();
        header.sn = wide(header.sn.value());
        Ok(BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
            header,
            bup.blid().clone(),
        )?))
    };

    // A wide event number under a seal in the smallest code.
    let first = machine.forged_at(1, machine.latest.clone())?;
    let anchor = machine.anchor_for(&first)?;
    let widened = rewidened(&first)?;
    assert_eq!(widened.sn(), wide(1));
    let state = machine.state.ingest(&widened, Some(&anchor.parsed))?;
    assert_eq!(state.sn(), Number::new(1));

    // The smallest event number under a seal with a wide one.
    let wide_seal = KeriEvent::Interaction(InteractionEvent::new(
        machine.issuer.clone(),
        Number::new(2),
        said(201)?,
        machine.kel.said.clone(),
        vec![Seal::Event {
            i: registry_of(&first),
            s: wide(1),
            d: first.said().clone(),
        }],
    ));
    assert_eq!(
        machine.state.ingest(&first, Some(&wide_seal))?.sn(),
        Number::new(1)
    );

    // Against the head at 1: a wide 1 is stale, a wide 3 is a gap past 2.
    let replayed = rejected(state.ingest(&widened, Some(&anchor.parsed)))?;
    let BlindableRegistryRejection::Stale { head, found: at } = replayed else {
        return Err(format!("expected Stale, got {replayed:?}").into());
    };
    assert_eq!((head, at), (Number::new(1), wide(1)));

    let third = rewidened(&machine.forged_at(3, first.said().clone())?)?;
    let third_anchor = machine.anchor_for(&third)?;
    let skipped = rejected(state.ingest(&third, Some(&third_anchor.parsed)))?;
    let BlindableRegistryRejection::Gap { expected, found } = skipped else {
        return Err(format!("expected Gap, got {skipped:?}").into());
    };
    assert_eq!((expected, found), (Number::new(2), wide(3)));
    Ok(())
}

/// The anchor must carry the seal `{i: registry, s: sn, d: SAID}`: a seal
/// that differs in any one field authenticates nothing, alone or together,
/// and the exact seal does among others.
#[test]
fn the_anchor_seals_the_registry_the_sequence_number_and_the_said() -> Fallible<()> {
    let mut machine = Machine::new()?;
    machine.advance(STATES[0], Bound::Unbound)?;
    let event = machine.forged_at(2, machine.latest.clone())?;

    let mut wrong = Vec::new();
    for fault in SEAL_FAULTS {
        let seal = machine.faulty_seal(&event, fault)?;
        let anchor = machine.anchoring(vec![seal.clone()])?;
        let rejection = rejected(machine.state.ingest(&event, Some(&anchor.parsed)))?;
        assert!(
            matches!(rejection, BlindableRegistryRejection::UnsealedEvent),
            "{fault:?}: {rejection:?}"
        );
        assert_eq!(rejection.disposition(), Disposition::Terminal, "{fault:?}");
        wrong.push(seal);
    }
    wrong.push(seal_of(&machine.rip));
    wrong.push(seal_of(&machine.history[0]));

    let all_wrong = machine.anchoring(wrong.clone())?;
    let rejection = rejected(machine.state.ingest(&event, Some(&all_wrong.parsed)))?;
    assert!(
        matches!(rejection, BlindableRegistryRejection::UnsealedEvent),
        "{rejection:?}"
    );

    wrong.push(seal_of(&event));
    let among_others = machine.anchoring(wrong)?;
    let state = machine.state.ingest(&event, Some(&among_others.parsed))?;
    assert_eq!(state.sn(), Number::new(2));
    assert_eq!(state.latest(), event.said());
    Ok(())
}

/// A reveal returns the disclosure of exactly the block the head commits
/// to — unbound, bound to the placeholder, or bound to a key event — and
/// a block that differs in its UUID, ACDC, state or binding is a mismatch
/// naming the head's BLID and the BLID the block hashes to.
#[test]
fn a_reveal_checks_every_field_of_the_block() -> Fallible<()> {
    for bound in BOUNDS {
        let mut machine = Machine::new()?;
        machine.advance(STATES[0], bound)?;
        let ModelHead::Blinded(block) = machine.head.clone() else {
            return Err("the head is not blinded".into());
        };
        let claimed = blid_of(&block)?.to_qb64();
        assert_eq!(machine.state.reveal(&block)?, &block.disclosure);

        for field in TAMPERS {
            let forged = machine.tampered(&block, field)?;
            let rejection = rejected(machine.state.reveal(&forged))?;
            assert_eq!(
                rejection.disposition(),
                Disposition::Terminal,
                "{bound:?} {field:?}"
            );
            let BlindableRegistryRejection::Blid(BlidError::Mismatch {
                claimed: named,
                computed,
            }) = rejection
            else {
                return Err(format!("{bound:?} {field:?}: {rejection:?}").into());
            };
            assert_eq!(
                (named, &computed),
                (claimed.clone(), &blid_of(&forged)?.to_qb64()),
                "{bound:?} {field:?}"
            );
            assert_ne!(computed, claimed, "{bound:?} {field:?}");
        }
    }
    Ok(())
}

#[test]
fn only_a_blinded_head_can_be_revealed() -> Fallible<()> {
    let mut machine = Machine::new()?;
    let block = machine.block(STATES[0], Bound::Unbound)?;
    let incepted = rejected(machine.state.reveal(&block))?;
    assert!(matches!(incepted, BlindableRegistryRejection::NotBlinded));
    assert_eq!(incepted.disposition(), Disposition::Terminal);

    let (observed, expected) = machine.disclose(STATES[1])?;
    assert_eq!(observed.map_err(|e| e.to_string())?, (expected, None));
    let disclosed = rejected(machine.state.reveal(&block))?;
    assert!(matches!(disclosed, BlindableRegistryRejection::NotBlinded));
    Ok(())
}
