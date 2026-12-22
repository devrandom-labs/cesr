//! Stateful property tests for `KeyState::judge_same_sn`.
//!
//! Two machines drive the judge from random operation sequences and compare
//! every verdict against a model of keripy's rules (main `9161a705`):
//!
//! - **Gate (A0/A1).** A direct KEL grows by `Interact` and `Rotate`. At
//!   any point a contest is judged at a stale sn: a rotation supersedes iff
//!   `lastEst.s < sn` (eventing.py:4409, A0 + A1); everything else compares
//!   SAIDs: duplicate when equal, duplicitous otherwise
//!   (eventing.py:4448-4478).
//! - **Cascade (B1/B2/B3/C).** A drt-over-drt contest with a random chain
//!   of delegation levels, each a tie (C, climbs — including a lower
//!   challenger sn), a later challenger sn (B1), a drt over an ixn (B3), or
//!   one delegating event sealing both sides (B2: later seal supersedes,
//!   earlier yields). The first decisive level decides; an all-tie chain is
//!   undecided (`Kever.validateDelegation`, eventing.py:3413-3492).
mod common;

use cesr::core::primitives::Number;
use common::{
    Event, Fallible, Key, delegated_inception, delegated_rotation, delegated_rotation_anchoring,
    genesis, interaction, interaction_anchoring, plain_rotation,
};
use keri::{DelegationContest, KeyStateSnapshot, SameSnVerdict};
use keri_events::{KeriEvent, Seal};
use proptest::prelude::*;

/// One step of the gate machine.
#[derive(Debug, Clone)]
enum GateOp {
    Interact,
    Rotate,
    /// A rotation with fresh keys at a stale sn.
    ContestRotation(prop::sample::Index),
    /// An interaction rebuilt on the recorded prior at a stale sn.
    ContestInteraction(prop::sample::Index),
    /// The recorded event itself, re-delivered.
    Replay(prop::sample::Index),
}

fn gate_op() -> impl Strategy<Value = GateOp> {
    prop_oneof![
        3 => Just(GateOp::Interact),
        2 => Just(GateOp::Rotate),
        2 => any::<prop::sample::Index>().prop_map(GateOp::ContestRotation),
        2 => any::<prop::sample::Index>().prop_map(GateOp::ContestInteraction),
        1 => any::<prop::sample::Index>().prop_map(GateOp::Replay),
    ]
}

/// The modelled verdict, without the recorded SAID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Duplicate,
    Supersedes,
    Duplicitous,
    Yields,
    Undecided,
}

impl Expected {
    const fn of(verdict: SameSnVerdict<'_>) -> Self {
        match verdict {
            SameSnVerdict::Duplicate => Self::Duplicate,
            SameSnVerdict::Supersedes => Self::Supersedes,
            SameSnVerdict::Duplicitous { .. } => Self::Duplicitous,
            SameSnVerdict::Yields => Self::Yields,
            SameSnVerdict::Undecided => Self::Undecided,
        }
    }
}

fn sn_of(index: usize) -> u128 {
    u128::try_from(index).unwrap_or_else(|err| unreachable!("{err}"))
}

/// The direct KEL under test and the model's own bookkeeping.
struct Gate {
    events: Vec<Event>,
    snapshot: KeyStateSnapshot,
    next: Key,
    /// The model's last establishment sn, kept apart from the snapshot's.
    last_establishment: u128,
}

impl Gate {
    fn new() -> Fallible<Self> {
        let (k0, next) = (Key::new()?, Key::new()?);
        let icp = genesis(&k0, &next)?;
        let KeriEvent::Inception(inception) = &icp.parsed else {
            return Err("genesis must parse as an inception".into());
        };
        let snapshot = KeyStateSnapshot::genesis(inception);
        Ok(Self {
            events: vec![icp],
            snapshot,
            next,
            last_establishment: 0,
        })
    }

    fn last(&self) -> Result<&Event, TestCaseError> {
        self.events
            .last()
            .ok_or_else(|| TestCaseError::fail("a KEL is never empty"))
    }

    fn head(&self) -> u128 {
        sn_of(self.events.len() - 1)
    }

    fn append(&mut self, event: Event) {
        self.snapshot = self.snapshot.clone().advance(&event.parsed);
        self.events.push(event);
    }

    /// A stale sn: `1..=head` (sn 0 is the inception, contested elsewhere).
    fn stale(&self, at: prop::sample::Index) -> Option<usize> {
        let head = self.events.len() - 1;
        (head >= 1).then(|| 1 + at.index(head))
    }

    /// The model: keripy's gate on a direct KEL.
    fn expected(&self, incoming: &Event, sn: usize) -> Expected {
        let recorded = &self.events[sn];
        if matches!(incoming.parsed, KeriEvent::Rotation(_)) && self.last_establishment < sn_of(sn)
        {
            return Expected::Supersedes;
        }
        if incoming.said == recorded.said {
            Expected::Duplicate
        } else {
            Expected::Duplicitous
        }
    }

    fn judge(&self, incoming: &Event, sn: usize) -> Fallible<Expected> {
        let verdict =
            self.snapshot
                .view()
                .judge_same_sn(&incoming.parsed, &self.events[sn].parsed, &[])?;
        Ok(Expected::of(verdict))
    }

    fn step(&mut self, op: &GateOp) -> Result<(), TestCaseError> {
        let fail = |err: Box<dyn std::error::Error>| TestCaseError::fail(err.to_string());
        let contest = |built: Fallible<Event>, sn: usize, gate: &Self| {
            let incoming = built.map_err(fail)?;
            let verdict = gate.judge(&incoming, sn).map_err(fail)?;
            prop_assert_eq!(
                verdict,
                gate.expected(&incoming, sn),
                "{:?} at sn {}",
                op,
                sn
            );
            Ok(())
        };
        match op {
            GateOp::Interact => {
                let ixn = interaction(self.last()?, self.head() + 1).map_err(fail)?;
                self.append(ixn);
            }
            GateOp::Rotate => {
                let reveal = core::mem::replace(&mut self.next, Key::new().map_err(fail)?);
                let rot = plain_rotation(self.last()?, self.head() + 1, &reveal, &self.next)
                    .map_err(fail)?;
                self.last_establishment = self.head() + 1;
                self.append(rot);
            }
            GateOp::ContestRotation(at) => {
                if let Some(sn) = self.stale(*at) {
                    let fresh = (Key::new().map_err(fail)?, Key::new().map_err(fail)?);
                    contest(
                        plain_rotation(&self.events[sn - 1], sn_of(sn), &fresh.0, &fresh.1),
                        sn,
                        self,
                    )?;
                }
            }
            GateOp::ContestInteraction(at) => {
                if let Some(sn) = self.stale(*at) {
                    contest(interaction(&self.events[sn - 1], sn_of(sn)), sn, self)?;
                }
            }
            GateOp::Replay(at) => {
                if let Some(sn) = self.stale(*at) {
                    let recorded = &self.events[sn];
                    let verdict = self.judge(recorded, sn).map_err(fail)?;
                    prop_assert_eq!(verdict, Expected::Duplicate, "replay at sn {}", sn);
                }
            }
        }
        Ok(())
    }
}

/// How one cascade level relates its two delegating events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// Different ixns at the same sn: C, climb.
    Tie,
    /// The challenger's ixn is at a lower sn: keripy still climbs (C).
    LowerChallenger,
    /// The challenger's ixn is at a later sn: B1.
    LaterChallenger,
    /// The challenger is delegated by a drt, the incumbent by an ixn: B3.
    DrtOverIxn,
    /// One delegating event seals the incumbent, then the challenger: B2.
    SameEventLaterSeal,
    /// One delegating event seals the challenger, then the incumbent: B2.
    SameEventEarlierSeal,
}

impl Level {
    /// The verdict this level decides, if it decides.
    const fn decides(self) -> Option<Expected> {
        match self {
            Self::Tie | Self::LowerChallenger => None,
            Self::LaterChallenger | Self::DrtOverIxn | Self::SameEventLaterSeal => {
                Some(Expected::Supersedes)
            }
            Self::SameEventEarlierSeal => Some(Expected::Yields),
        }
    }
}

fn level() -> impl Strategy<Value = Level> {
    prop_oneof![
        Just(Level::Tie),
        Just(Level::LowerChallenger),
        Just(Level::LaterChallenger),
        Just(Level::DrtOverIxn),
        Just(Level::SameEventLaterSeal),
        Just(Level::SameEventEarlierSeal),
    ]
}

/// The seal approving `event`.
fn seal(event: &Event) -> Seal<'static> {
    Seal::Event {
        i: event.prefix.clone(),
        s: Number::new(event.parsed.sn().value()),
        d: event.said.clone(),
    }
}

/// One level's delegating events, sealing the level below: one event
/// sealing both sides when `challenger` is `None`.
struct Pair {
    incumbent: Event,
    challenger: Option<Event>,
}

impl Pair {
    const fn incumbent(&self) -> &Event {
        &self.incumbent
    }

    fn challenger(&self) -> &Event {
        self.challenger.as_ref().unwrap_or(&self.incumbent)
    }

    /// The delegating events of `kind` by `delegator`, sealing `old` on the
    /// incumbent side and `new` on the challenger side.
    fn build(
        kind: Level,
        delegator: &Event,
        next: &Key,
        old: &Event,
        new: &Event,
    ) -> Fallible<Self> {
        let distinct = |incumbent, challenger| Self {
            incumbent,
            challenger: Some(challenger),
        };
        let same = |incumbent| Self {
            incumbent,
            challenger: None,
        };
        Ok(match kind {
            Level::Tie => distinct(
                interaction_anchoring(delegator, 1, vec![seal(old)])?,
                interaction_anchoring(delegator, 1, vec![seal(new)])?,
            ),
            Level::LowerChallenger => distinct(
                interaction_anchoring(delegator, 2, vec![seal(old)])?,
                interaction_anchoring(delegator, 1, vec![seal(new)])?,
            ),
            Level::LaterChallenger => distinct(
                interaction_anchoring(delegator, 1, vec![seal(old)])?,
                interaction_anchoring(delegator, 2, vec![seal(new)])?,
            ),
            Level::DrtOverIxn => distinct(
                interaction_anchoring(delegator, 1, vec![seal(old)])?,
                delegated_rotation_anchoring(delegator, 1, next, vec![seal(new)])?,
            ),
            Level::SameEventLaterSeal => same(interaction_anchoring(
                delegator,
                1,
                vec![seal(old), seal(new)],
            )?),
            Level::SameEventEarlierSeal => same(interaction_anchoring(
                delegator,
                1,
                vec![seal(new), seal(old)],
            )?),
        })
    }
}

/// Judge a drt-over-drt contest through `levels`, returning the judge's
/// verdict.
fn cascade(levels: &[Level]) -> Fallible<Expected> {
    let (dk0, dk1, dk2) = (Key::new()?, Key::new()?, Key::new()?);
    let mut delegators = Vec::new();
    for _ in levels {
        let next = Key::new()?;
        delegators.push((genesis(&Key::new()?, &next)?, next));
    }
    let Some((first_delegator, _)) = delegators.first() else {
        return Err("a cascade has at least one level".into());
    };
    let dip = delegated_inception(&dk0, &dk1, first_delegator.prefix.clone())?;
    let drt = delegated_rotation(&dip, 1, &dk1)?;
    let drt_b = delegated_rotation(&dip, 1, &dk2)?;
    let KeriEvent::DelegatedInception(d) = &dip.parsed else {
        return Err("delegated_inception must parse as a dip".into());
    };
    let snapshot = KeyStateSnapshot::genesis(d.inception())
        .advance(&dip.parsed)
        .advance(&drt.parsed);
    let mut pairs: Vec<Pair> = Vec::new();
    for (kind, (delegator, next)) in levels.iter().zip(&delegators) {
        let (old, new) = pairs
            .last()
            .map_or((&drt, &drt_b), |pair| (pair.incumbent(), pair.challenger()));
        let pair = Pair::build(*kind, delegator, next, old, new)?;
        pairs.push(pair);
    }
    let chain: Vec<DelegationContest<'_>> = pairs
        .iter()
        .map(|pair| DelegationContest {
            incumbent: &pair.incumbent().parsed,
            challenger: &pair.challenger().parsed,
        })
        .collect();
    let verdict = snapshot
        .view()
        .judge_same_sn(&drt_b.parsed, &drt.parsed, &chain)?;
    Ok(Expected::of(verdict))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn the_gate_matches_keripy_over_any_direct_kel(
        ops in prop::collection::vec(gate_op(), 1..=24),
    ) {
        let mut gate = Gate::new().unwrap();
        for op in &ops {
            gate.step(op)?;
        }
        prop_assert_eq!(gate.snapshot.view().sn().value(), gate.head());
        prop_assert_eq!(gate.snapshot.view().last_establishment().sn.value(), gate.last_establishment);
    }

    #[test]
    fn the_cascade_is_decided_by_its_first_decisive_level(
        levels in prop::collection::vec(level(), 1..=4),
    ) {
        let expected = levels
            .iter()
            .find_map(|level| level.decides())
            .unwrap_or(Expected::Undecided);
        prop_assert_eq!(cascade(&levels).unwrap(), expected, "{:?}", levels);
    }
}
