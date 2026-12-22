//! Stateful property tests for `BlindableRegistryState`.
//!
//! A machine incepts a blindable registry anchored in its issuer's KEL and
//! drives the fold from random operation sequences: honest blinded (`bup`)
//! and unblinded (`upd`) updates, each anchored by an issuer interaction
//! sealing `{i: registry, s: sn, d: SAID}`, interleaved with replays, gaps,
//! wrong priors, wrong registries, missing, foreign and unsealing anchors,
//! re-inceptions, and honest or tampered BLID reveals. Every verdict is
//! compared with a model; after every step the state must equal the model's
//! head, sequence numbers never decrease, a rejection leaves the state
//! unchanged, and folding the same event twice is deterministic.
mod common;

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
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
    Identifier, KeriEvent, RegistryUpdateHeader, Said, Seal, StateUpdate, TransactionDisclosure,
    TransactionState,
};
use proptest::prelude::*;

const LIMITS: JsonLimits = JsonLimits::new(64, 4);
const STATES: [&str; 4] = ["issued", "revoked", "suspended", "Abcdefghijkl"];

/// One step of the machine.
#[derive(Debug, Clone)]
enum Op {
    Blind(prop::sample::Index),
    Disclose(prop::sample::Index),
    Replay,
    Skip,
    WrongPrior,
    WrongRegistry,
    MissingAnchor,
    ForeignAnchor,
    UnsealedAnchor,
    Reincept,
    Reveal { honest: bool },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => any::<prop::sample::Index>().prop_map(Op::Blind),
        3 => any::<prop::sample::Index>().prop_map(Op::Disclose),
        1 => Just(Op::Replay),
        1 => Just(Op::Skip),
        1 => Just(Op::WrongPrior),
        1 => Just(Op::WrongRegistry),
        1 => Just(Op::MissingAnchor),
        1 => Just(Op::ForeignAnchor),
        1 => Just(Op::UnsealedAnchor),
        1 => Just(Op::Reincept),
        2 => any::<bool>().prop_map(|honest| Op::Reveal { honest }),
    ]
}

/// The verdict a step must produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Accepted,
    NotInception,
    DuplicateInception,
    WrongRegistry,
    Stale,
    Gap,
    PriorMismatch,
    MissingAnchor,
    AnchorIssuerMismatch,
    UnsealedEvent,
    NotBlinded,
    BlidMismatch,
}

impl Expected {
    const fn of(rejection: &BlindableRegistryRejection) -> Self {
        match rejection {
            BlindableRegistryRejection::NotInception => Self::NotInception,
            BlindableRegistryRejection::Blid(_) => Self::BlidMismatch,
            BlindableRegistryRejection::DuplicateInception => Self::DuplicateInception,
            BlindableRegistryRejection::WrongRegistry { .. } => Self::WrongRegistry,
            BlindableRegistryRejection::Stale { .. } => Self::Stale,
            BlindableRegistryRejection::Gap { .. } => Self::Gap,
            BlindableRegistryRejection::PriorMismatch { .. } => Self::PriorMismatch,
            BlindableRegistryRejection::MissingAnchor => Self::MissingAnchor,
            BlindableRegistryRejection::AnchorIssuerMismatch { .. } => Self::AnchorIssuerMismatch,
            BlindableRegistryRejection::UnsealedEvent => Self::UnsealedEvent,
            BlindableRegistryRejection::NotBlinded => Self::NotBlinded,
        }
    }
}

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

fn seal_of(event: &BlindableTelEvent<'_>) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(event.registry().clone().into_static()),
        s: event.sn(),
        d: event.said().clone().into_static(),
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
    last: Option<BlindableTelEvent<'static>>,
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
            last: None,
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

    fn block(&mut self, state: &str) -> Fallible<BlidAttributeBlock<'static>> {
        Ok(BlidAttributeBlock {
            uuid: nonce(self.fresh())?,
            disclosure: TransactionDisclosure {
                acdc: Some(said(self.fresh())?),
                state: Some(TransactionState::new(Cow::Owned(state.to_owned()))?),
            },
            binding: None,
        })
    }

    fn bup(
        header: RegistryUpdateHeader<'static>,
        block: &BlidAttributeBlock<'_>,
    ) -> Fallible<BlindableTelEvent<'static>> {
        let blid = block.blid(DigestCode::Blake3_256)?;
        sealed(&BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
            header, blid,
        )?))
    }

    fn anchor_for(&self, event: &BlindableTelEvent<'_>) -> Fallible<Event> {
        let sn = self.kel.parsed.sn().value() + 1;
        interaction_anchoring(&self.kel, sn, vec![seal_of(event)])
    }

    /// Fold `event` under `anchor`, check determinism and the unchanged state
    /// on rejection, and adopt the new state on acceptance.
    fn fold(
        &mut self,
        event: &BlindableTelEvent<'static>,
        anchor: Option<&KeriEvent<'_>>,
    ) -> Result<Expected, TestCaseError> {
        let before = self.state.clone();
        let once = self.state.ingest(event, anchor);
        let twice = self.state.ingest(event, anchor);
        prop_assert_eq!(self.state.clone(), before);
        match (once, twice) {
            (Ok(next), Ok(again)) => {
                prop_assert_eq!(&next, &again);
                prop_assert!(next.sn().value() > self.state.sn().value());
                self.state = next;
                Ok(Expected::Accepted)
            }
            (Err(first), Err(second)) => {
                prop_assert_eq!(Expected::of(&first), Expected::of(&second));
                Ok(Expected::of(&first))
            }
            (first, second) => Err(TestCaseError::fail(format!(
                "nondeterministic fold: {first:?} then {second:?}"
            ))),
        }
    }

    fn step(&mut self, op: &Op) -> Result<(), TestCaseError> {
        let expected = self.expected(op);
        let observed = self
            .observe(op)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(observed?, expected, "{:?}", op);
        self.check_invariants()
    }

    const fn expected(&self, op: &Op) -> Expected {
        match op {
            Op::Blind(_) | Op::Disclose(_) => Expected::Accepted,
            Op::Replay if self.last.is_some() => Expected::Stale,
            Op::Replay | Op::Reincept => Expected::DuplicateInception,
            Op::Skip => Expected::Gap,
            Op::WrongPrior => Expected::PriorMismatch,
            Op::WrongRegistry => Expected::WrongRegistry,
            Op::MissingAnchor => Expected::MissingAnchor,
            Op::ForeignAnchor => Expected::AnchorIssuerMismatch,
            Op::UnsealedAnchor => Expected::UnsealedEvent,
            Op::Reveal { honest } => match self.head {
                ModelHead::Blinded(_) if *honest => Expected::Accepted,
                ModelHead::Blinded(_) => Expected::BlidMismatch,
                ModelHead::Incepted | ModelHead::Disclosed(_) => Expected::NotBlinded,
            },
        }
    }

    fn observe(&mut self, op: &Op) -> Fallible<Result<Expected, TestCaseError>> {
        let next = self.sn + 1;
        let latest = self.latest.clone();
        Ok(match op {
            Op::Blind(index) => {
                let block = self.block(index.get::<&str>(&STATES))?;
                let header = self.header(next, latest)?;
                let event = Self::bup(header, &block)?;
                let anchor = self.anchor_for(&event)?;
                let verdict = self.fold(&event, Some(&anchor.parsed));
                self.accept(event, anchor, ModelHead::Blinded(block));
                verdict
            }
            Op::Disclose(index) => {
                let disclosure = self.block(index.get::<&str>(&STATES))?.disclosure;
                let header = self.header(next, latest)?;
                let event = sealed(&BlindableTelEvent::Update(StateUpdate::new(
                    header,
                    disclosure.clone(),
                )?))?;
                let anchor = self.anchor_for(&event)?;
                let verdict = self.fold(&event, Some(&anchor.parsed));
                self.accept(event, anchor, ModelHead::Disclosed(disclosure));
                verdict
            }
            Op::Replay => {
                let event = self.last.clone().unwrap_or_else(|| self.rip.clone());
                let anchor = self.anchor_for(&event)?;
                self.fold(&event, Some(&anchor.parsed))
            }
            Op::Reincept => {
                let rip = self.rip.clone();
                let anchor = self.anchor_for(&rip)?;
                self.fold(&rip, Some(&anchor.parsed))
            }
            Op::Skip
            | Op::WrongPrior
            | Op::WrongRegistry
            | Op::MissingAnchor
            | Op::ForeignAnchor
            | Op::UnsealedAnchor => self.forged(op)?,
            Op::Reveal { honest } => self.reveal(*honest)?,
        })
    }

    /// The ops that forge one law-violating update.
    fn forged(&mut self, op: &Op) -> Fallible<Result<Expected, TestCaseError>> {
        let next = self.sn + 1;
        let latest = self.latest.clone();
        Ok(match op {
            Op::Skip => {
                let block = self.block(STATES[0])?;
                let header = self.header(next + 1, latest)?;
                let event = Self::bup(header, &block)?;
                let anchor = self.anchor_for(&event)?;
                self.fold(&event, Some(&anchor.parsed))
            }
            Op::WrongPrior => {
                let block = self.block(STATES[1])?;
                let prior = said(self.fresh())?;
                let header = self.header(next, prior)?;
                let event = Self::bup(header, &block)?;
                let anchor = self.anchor_for(&event)?;
                self.fold(&event, Some(&anchor.parsed))
            }
            Op::WrongRegistry => {
                let block = self.block(STATES[2])?;
                let mut header = self.header(next, latest)?;
                header.registry = said(self.fresh())?;
                let event = Self::bup(header, &block)?;
                let anchor = self.anchor_for(&event)?;
                self.fold(&event, Some(&anchor.parsed))
            }
            Op::MissingAnchor => {
                let block = self.block(STATES[0])?;
                let header = self.header(next, latest)?;
                let event = Self::bup(header, &block)?;
                let verdict = self.fold(&event, None);
                match self.state.ingest(&event, None) {
                    Err(rejection)
                        if rejection.disposition()
                            != Disposition::Awaiting(EvidenceKind::KelAnchor) =>
                    {
                        Err(TestCaseError::fail(format!(
                            "missing anchor is {:?}",
                            rejection.disposition()
                        )))
                    }
                    _ => verdict,
                }
            }
            Op::ForeignAnchor => {
                let block = self.block(STATES[0])?;
                let header = self.header(next, latest)?;
                let event = Self::bup(header, &block)?;
                let foreign = interaction_anchoring(&self.foreign_kel, 1, vec![seal_of(&event)])?;
                self.fold(&event, Some(&foreign.parsed))
            }
            Op::UnsealedAnchor => {
                let block = self.block(STATES[0])?;
                let header = self.header(next, latest)?;
                let event = Self::bup(header, &block)?;
                let sn = self.kel.parsed.sn().value() + 1;
                let wrong = Seal::Event {
                    i: Identifier::SelfAddressing(event.registry().clone().into_static()),
                    s: event.sn(),
                    d: said(self.fresh())?,
                };
                let unsealing = interaction_anchoring(&self.kel, sn, vec![wrong])?;
                self.fold(&event, Some(&unsealing.parsed))
            }
            Op::Blind(_) | Op::Disclose(_) | Op::Replay | Op::Reincept | Op::Reveal { .. } => {
                Err(TestCaseError::fail(format!("{op:?} is not forged")))
            }
        })
    }

    fn reveal(&mut self, honest: bool) -> Fallible<Result<Expected, TestCaseError>> {
        let block = match (&self.head, honest) {
            (ModelHead::Blinded(block), true) => block.clone(),
            (ModelHead::Blinded(block), false) => BlidAttributeBlock {
                disclosure: TransactionDisclosure {
                    state: Some(TransactionState::new(Cow::Borrowed("forged"))?),
                    ..block.disclosure.clone()
                },
                ..block.clone()
            },
            (ModelHead::Incepted | ModelHead::Disclosed(_), _) => self.block(STATES[0])?,
        };
        Ok(match self.state.reveal(&block) {
            Ok(disclosure) => {
                let ModelHead::Blinded(recorded) = &self.head else {
                    return Ok(Err(TestCaseError::fail("revealed a non-blinded head")));
                };
                if disclosure != &recorded.disclosure {
                    return Ok(Err(TestCaseError::fail("revealed another disclosure")));
                }
                Ok(Expected::Accepted)
            }
            Err(BlindableRegistryRejection::Blid(BlidError::Mismatch { claimed, .. })) => {
                let RegistryHeadState::Blinded { blid } = self.state.head() else {
                    return Ok(Err(TestCaseError::fail("mismatch on a non-blinded head")));
                };
                if claimed != blid.to_qb64() {
                    return Ok(Err(TestCaseError::fail("mismatch names another BLID")));
                }
                Ok(Expected::BlidMismatch)
            }
            Err(rejection) => Ok(Expected::of(&rejection)),
        })
    }

    fn accept(&mut self, event: BlindableTelEvent<'static>, anchor: Event, head: ModelHead) {
        self.sn += 1;
        self.latest = event.said().clone();
        self.last = Some(event);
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
                    &block
                        .blid(DigestCode::Blake3_256)
                        .map_err(|e| TestCaseError::fail(e.to_string()))?,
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
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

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
    let missing = BlindableRegistryState::incept(&machine.rip, None).unwrap_err();
    assert!(matches!(missing, BlindableRegistryRejection::MissingAnchor));
    assert_eq!(
        missing.disposition(),
        Disposition::Awaiting(EvidenceKind::KelAnchor)
    );

    let foreign = interaction_anchoring(&machine.foreign_kel, 1, vec![seal_of(&machine.rip)])?;
    let rejection =
        BlindableRegistryState::incept(&machine.rip, Some(&foreign.parsed)).unwrap_err();
    assert_eq!(rejection.disposition(), Disposition::Terminal);
    let BlindableRegistryRejection::AnchorIssuerMismatch { found } = rejection else {
        return Err(format!("expected AnchorIssuerMismatch, got {rejection:?}").into());
    };
    assert_eq!(found, machine.foreign_kel.prefix);

    let block = machine.block(STATES[0])?;
    let header = machine.header(1, machine.latest.clone())?;
    let bup = Machine::bup(header, &block)?;
    let anchor = machine.anchor_for(&bup)?;
    let not_inception = BlindableRegistryState::incept(&bup, Some(&anchor.parsed)).unwrap_err();
    assert!(matches!(
        not_inception,
        BlindableRegistryRejection::NotInception
    ));

    let duplicate = machine
        .state
        .ingest(&machine.rip, Some(&anchor.parsed))
        .unwrap_err();
    assert_eq!(duplicate.disposition(), Disposition::Contested);
    Ok(())
}
