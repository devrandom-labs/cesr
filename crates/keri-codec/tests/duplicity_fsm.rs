//! Stateful property tests for `KeyState::judge_same_sn`.
//!
//! Two machines drive the judge from random operation sequences and compare
//! every verdict against a model of keripy's rules (main `9161a705`):
//!
//! - **Gate.** A direct KEL (`icp`/`rot`/`ixn`) or a delegated one
//!   (`dip`/`drt`/`ixn`) grows by `Interact` and `Rotate`. At any point a
//!   contest is judged at any occupied sn, the inception's included. A
//!   `rot` supersedes iff `lastEst.s < sn` (eventing.py:4409, A0 + A1); a
//!   `drt` is in its recovery range iff `lastEst.s <= sn`
//!   (eventing.py:4411): above the last establishment it supersedes the
//!   interaction there, at the last establishment it contests the recorded
//!   `drt` through the delegation chain, and it never supersedes the `dip`.
//!   Everything else compares SAIDs: duplicate when equal, duplicitous
//!   otherwise (eventing.py:4448-4478). A rotation of the other chain's
//!   kind, or an event past the head, is an evidence error.
//!
//!   A `Recover` step makes the recovery real: when the judge says a valid
//!   recovery rotation supersedes, the KEL is rewound to `sn - 1`, the
//!   rotation is appended, and the machine keeps going on the recovered
//!   KEL. The validating fold must accept every recovered KEL from its
//!   inception, signatures and commitments included, and agree with the
//!   trusted fold.
//! - **Cascade (B1/B2/B3/C).** A drt-over-drt contest under a chain of
//!   delegated delegators, each incepted by a `dip` naming the one above.
//!   Every level is a tie (C, climbs: two `ixn`s, two `drt`s, a lower
//!   challenger sn, or a challenger `ixn` against an incumbent `drt`), a
//!   later challenger sn (B1), a challenger `drt` over an incumbent `ixn`
//!   (B3), or one delegating event sealing both sides (B2: later seal
//!   supersedes, earlier yields). The first decisive level decides; an
//!   all-tie chain is undecided (`Kever.validateDelegation`,
//!   eventing.py:3413-3492).
mod common;

use cesr::core::primitives::Number;
use common::{
    Event, Fallible, Key, delegated_inception, delegated_rotation, delegated_rotation_anchoring,
    delegated_rotation_full, genesis, interaction, interaction_anchoring, plain_rotation,
    reseal_spans,
};
use keri::{
    DelegationContest, DelegationEvidence, DelegationKind, EvidenceError, KeyState,
    KeyStateSnapshot, SameSnVerdict, Signed,
};
use keri_events::{KeriEvent, MessageType, Said, Seal};
use proptest::prelude::*;
use proptest::sample::Index;

/// The delegation-chain evidence a contest is judged with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// No delegating events.
    Absent,
    /// The delegator's anchor of each side: the challenger's at a later
    /// delegator sn, or the one shared anchor when the challenger is the
    /// recorded event itself.
    Anchored,
}

fn evidence() -> impl Strategy<Value = Evidence> {
    prop_oneof![Just(Evidence::Absent), Just(Evidence::Anchored)]
}

/// One step of the gate machine.
#[derive(Debug, Clone)]
enum GateOp {
    Interact,
    Rotate,
    /// A rotation of the KEL's own kind with fresh keys at an occupied sn.
    ContestRotation {
        at: Index,
        evidence: Evidence,
    },
    /// A rotation of the other chain's kind at an occupied sn.
    ContestForeignRotation(Index),
    /// An interaction rebuilt on the recorded prior at an occupied sn.
    ContestInteraction(Index),
    /// The recorded event itself, re-delivered.
    Replay {
        at: Index,
        evidence: Evidence,
    },
    /// An interaction one past the head.
    ContestBeyondHead,
    /// A valid recovery rotation in the recovery range; the KEL is rewound
    /// and continues from it.
    Recover(Index),
}

fn gate_op() -> impl Strategy<Value = GateOp> {
    prop_oneof![
        4 => Just(GateOp::Interact),
        2 => Just(GateOp::Rotate),
        3 => (any::<Index>(), evidence())
            .prop_map(|(at, evidence)| GateOp::ContestRotation { at, evidence }),
        1 => any::<Index>().prop_map(GateOp::ContestForeignRotation),
        2 => any::<Index>().prop_map(GateOp::ContestInteraction),
        2 => (any::<Index>(), evidence())
            .prop_map(|(at, evidence)| GateOp::Replay { at, evidence }),
        1 => Just(GateOp::ContestBeyondHead),
        2 => any::<Index>().prop_map(GateOp::Recover),
    ]
}

/// The modelled verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expected {
    Duplicate,
    Supersedes,
    Duplicitous { recorded: Said<'static> },
    Yields,
    Undecided,
}

impl Expected {
    fn of(verdict: SameSnVerdict<'_>) -> Self {
        match verdict {
            SameSnVerdict::Duplicate => Self::Duplicate,
            SameSnVerdict::Supersedes => Self::Supersedes,
            SameSnVerdict::Duplicitous { recorded } => Self::Duplicitous {
                recorded: recorded.clone().into_static(),
            },
            SameSnVerdict::Yields => Self::Yields,
            SameSnVerdict::Undecided => Self::Undecided,
        }
    }
}

/// A judgment: a verdict, or the evidence error that precluded one.
type Judged = Result<Expected, EvidenceError>;

fn sn_of(index: usize) -> u128 {
    u128::try_from(index).unwrap_or_else(|err| unreachable!("{err}"))
}

/// The seal approving `event`.
fn seal(event: &Event) -> Seal<'static> {
    Seal::Event {
        i: event.prefix.clone(),
        s: Number::new(event.parsed.sn().value()),
        d: event.said.clone(),
    }
}

/// The builders refuse a rotation or an interaction at sn 0; the wire
/// grammar does not, so a contest at the inception is one built at sn 1,
/// moved onto sn 0 and resealed.
fn at_inception(built: &Event) -> Fallible<Event> {
    const AT_ONE: &[u8] = br#","s":"1","#;
    let field = built
        .bytes
        .windows(AT_ONE.len())
        .position(|window| window == AT_ONE)
        .ok_or("the event is not at sn 1")?;
    let mut raw = built.bytes.clone();
    raw[field + AT_ONE.len() - 3] = b'0';
    let (bytes, said) = reseal_spans(raw, &[br#""d":""#])?;
    Event::build(bytes, said, built.prefix.clone())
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

    fn contest(&self) -> DelegationContest<'_> {
        DelegationContest {
            incumbent: &self.incumbent().parsed,
            challenger: &self.challenger().parsed,
        }
    }
}

/// The KEL under test and the model's own bookkeeping.
struct Gate {
    kind: DelegationKind,
    /// The delegator's inception, when the KEL is delegated.
    delegator: Option<Event>,
    events: Vec<Event>,
    /// `signers[n]` indexes the key in `keys` that signs `events[n]`.
    signers: Vec<usize>,
    /// The key each establishment event revealed, in order, then the key
    /// the last one commits to.
    keys: Vec<Key>,
    snapshot: KeyStateSnapshot,
    /// The model's last establishment sn, kept apart from the snapshot's.
    last_establishment: u128,
}

impl Gate {
    fn new(kind: DelegationKind) -> Fallible<Self> {
        let (k0, next) = (Key::new()?, Key::new()?);
        let (delegator, inception) = match kind {
            DelegationKind::Direct => (None, genesis(&k0, &next)?),
            DelegationKind::Delegated => {
                let delegator = genesis(&Key::new()?, &Key::new()?)?;
                let dip = delegated_inception(&k0, &next, delegator.prefix.clone())?;
                (Some(delegator), dip)
            }
        };
        let events = vec![inception];
        let snapshot = Self::refold(&events)?;
        Ok(Self {
            kind,
            delegator,
            events,
            signers: vec![0],
            keys: vec![k0, next],
            snapshot,
            last_establishment: 0,
        })
    }

    /// The trusted fold of `events` from their inception.
    fn refold(events: &[Event]) -> Fallible<KeyStateSnapshot> {
        let (first, rest) = events.split_first().ok_or("a KEL is never empty")?;
        let seed = match &first.parsed {
            KeriEvent::Inception(icp) => KeyStateSnapshot::genesis(icp),
            KeriEvent::DelegatedInception(dip) => {
                KeyStateSnapshot::genesis(dip.inception()).advance(&first.parsed)
            }
            _ => return Err("a KEL begins at an inception".into()),
        };
        Ok(rest
            .iter()
            .fold(seed, |state, event| state.advance(&event.parsed)))
    }

    fn signed(&self, index: usize) -> Fallible<Signed<'_>> {
        let event = &self.events[index];
        let key = &self.keys[self.signers[index]];
        Ok(event.signed(vec![key.sign(&event.bytes, 0)?]))
    }

    /// The validating fold of the whole KEL: every signature and next-key
    /// commitment checked. Delegation is host-accepted — the delegator's
    /// seals are the cascade machine's subject.
    fn validated(&self) -> Fallible<KeyStateSnapshot> {
        let accepted = DelegationEvidence::HostAccepted;
        let seeded = match self.kind {
            DelegationKind::Direct => KeyState::incept(&self.signed(0)?)?,
            DelegationKind::Delegated => KeyState::incept_delegated(&self.signed(0)?, &accepted)?,
        };
        let state = (1..self.events.len()).try_fold(seeded, |state, index| -> Fallible<_> {
            let signed = self.signed(index)?;
            Ok(match signed.event() {
                KeriEvent::DelegatedRotation(_) => state.ingest_delegated(&signed, &accepted)?,
                _ => state.ingest(&signed)?,
            })
        })?;
        Ok(KeyStateSnapshot::from(&state))
    }

    fn last(&self) -> Fallible<&Event> {
        self.events
            .last()
            .ok_or_else(|| "a KEL is never empty".into())
    }

    fn head(&self) -> u128 {
        sn_of(self.events.len() - 1)
    }

    /// An occupied sn: `0..=head`.
    fn occupied(&self, at: Index) -> usize {
        at.index(self.events.len())
    }

    /// The event a contest at `sn` chains onto; a contest at the inception
    /// has nothing below it and names the inception.
    fn prior_of(&self, sn: usize) -> &Event {
        &self.events[sn.saturating_sub(1)]
    }

    /// A rotation of `kind` with fresh keys at `sn`.
    fn fresh_rotation(&self, sn: usize, kind: DelegationKind) -> Fallible<Event> {
        let (reveal, next) = (Key::new()?, Key::new()?);
        let (prior, built) = (self.prior_of(sn), sn_of(sn.max(1)));
        let rotation = match kind {
            DelegationKind::Direct => plain_rotation(prior, built, &reveal, &next)?,
            DelegationKind::Delegated => delegated_rotation_full(prior, built, &reveal, &next)?,
        };
        if sn == 0 {
            return at_inception(&rotation);
        }
        Ok(rotation)
    }

    /// An interaction at `sn` chained onto the recorded event below it:
    /// the recorded interaction itself wherever one is recorded.
    fn rebuilt_interaction(&self, sn: usize) -> Fallible<Event> {
        let ixn = interaction(self.prior_of(sn), sn_of(sn.max(1)))?;
        if sn == 0 {
            return at_inception(&ixn);
        }
        Ok(ixn)
    }

    /// The valid establishment rotation at `sn`: it chains onto the event
    /// below, reveals the key committed by the establishment in force
    /// there, and commits to the returned fresh key.
    fn establishment(&self, sn: usize) -> Fallible<(Event, Key)> {
        let prior = &self.events[sn - 1];
        let reveal = &self.keys[self.signers[sn - 1] + 1];
        let next = Key::new()?;
        let event = match self.kind {
            DelegationKind::Direct => plain_rotation(prior, sn_of(sn), reveal, &next)?,
            DelegationKind::Delegated => delegated_rotation_full(prior, sn_of(sn), reveal, &next)?,
        };
        Ok((event, next))
    }

    /// Rewind to `sn - 1` and append `establishment` there: a no-op rewind
    /// for the next sn, a recovery for an occupied one.
    fn adopt(&mut self, sn: usize, establishment: Event, next: Key) -> Fallible<()> {
        let revealed = self.signers[sn - 1] + 1;
        self.events.truncate(sn);
        self.signers.truncate(sn);
        self.keys.truncate(revealed + 1);
        self.keys.push(next);
        self.events.push(establishment);
        self.signers.push(revealed);
        self.last_establishment = sn_of(sn);
        self.snapshot = Self::refold(&self.events)?;
        Ok(())
    }

    /// The model: keripy's same-sn gate, from the model's own bookkeeping.
    fn expected(&self, incoming: &Event, sn: usize, evidence: Evidence) -> Judged {
        let recorded = &self.events[sn];
        let at = sn_of(sn);
        let same = incoming.said == recorded.said;
        let kind = incoming.parsed.message_type();
        let in_range = match (kind, self.kind) {
            (MessageType::Rot, DelegationKind::Delegated)
            | (MessageType::Drt, DelegationKind::Direct) => {
                return Err(EvidenceError::IncompatibleEventKind {
                    event_kind: kind,
                    state: self.kind,
                });
            }
            (MessageType::Rot, DelegationKind::Direct) => self.last_establishment < at,
            (MessageType::Drt, DelegationKind::Delegated) => self.last_establishment <= at,
            _ => false,
        };
        Ok(match recorded.parsed.message_type() {
            MessageType::Ixn if in_range => Expected::Supersedes,
            MessageType::Drt if in_range => match evidence {
                Evidence::Absent => Expected::Undecided,
                Evidence::Anchored if same => Expected::Yields,
                Evidence::Anchored => Expected::Supersedes,
            },
            _ if same => Expected::Duplicate,
            _ => Expected::Duplicitous {
                recorded: recorded.said.clone(),
            },
        })
    }

    fn judge(&self, incoming: &Event, sn: usize, evidence: Evidence) -> Fallible<Judged> {
        let recorded = &self.events[sn];
        let anchors = match (evidence, &self.delegator) {
            (Evidence::Anchored, Some(delegator)) => Some(Pair {
                incumbent: interaction_anchoring(delegator, 1, vec![seal(recorded)])?,
                challenger: (incoming.said != recorded.said)
                    .then(|| interaction_anchoring(delegator, 2, vec![seal(incoming)]))
                    .transpose()?,
            }),
            _ => None,
        };
        let chain: Vec<DelegationContest<'_>> = anchors.iter().map(Pair::contest).collect();
        Ok(self
            .snapshot
            .view()
            .judge_same_sn(&incoming.parsed, &recorded.parsed, &chain)
            .map(Expected::of))
    }

    /// Judge `incoming` at `sn` and hold the judgment to the model.
    fn contest(&self, incoming: &Event, sn: usize, evidence: Evidence) -> Fallible<()> {
        let judged = self.judge(incoming, sn, evidence)?;
        let expected = self.expected(incoming, sn, evidence);
        if judged == expected {
            return Ok(());
        }
        Err(format!(
            "{:?} at sn {sn} of a {:?} KEL with last establishment {} and {evidence:?} evidence: \
             judged {judged:?}, expected {expected:?}",
            incoming.parsed.message_type(),
            self.kind,
            self.last_establishment,
        )
        .into())
    }

    fn step(&mut self, op: &GateOp) -> Fallible<()> {
        match op {
            GateOp::Interact => {
                let ixn = interaction(self.last()?, self.head() + 1)?;
                self.signers.push(self.signers[self.signers.len() - 1]);
                self.snapshot = self.snapshot.clone().advance(&ixn.parsed);
                self.events.push(ixn);
            }
            GateOp::Rotate => {
                let sn = self.events.len();
                let (rotation, next) = self.establishment(sn)?;
                self.adopt(sn, rotation, next)?;
            }
            GateOp::ContestRotation { at, evidence } => {
                let sn = self.occupied(*at);
                self.contest(&self.fresh_rotation(sn, self.kind)?, sn, *evidence)?;
            }
            GateOp::ContestForeignRotation(at) => {
                let sn = self.occupied(*at);
                let other = match self.kind {
                    DelegationKind::Direct => DelegationKind::Delegated,
                    DelegationKind::Delegated => DelegationKind::Direct,
                };
                self.contest(&self.fresh_rotation(sn, other)?, sn, Evidence::Absent)?;
            }
            GateOp::ContestInteraction(at) => {
                let sn = self.occupied(*at);
                self.contest(&self.rebuilt_interaction(sn)?, sn, Evidence::Absent)?;
            }
            GateOp::Replay { at, evidence } => {
                let sn = self.occupied(*at);
                self.contest(&self.events[sn], sn, *evidence)?;
            }
            GateOp::ContestBeyondHead => self.contest_beyond_head()?,
            GateOp::Recover(at) => self.recover(*at)?,
        }
        Ok(())
    }

    fn contest_beyond_head(&self) -> Fallible<()> {
        let head = self.last()?;
        let beyond = interaction(head, self.head() + 1)?;
        let judged = self
            .snapshot
            .view()
            .judge_same_sn(&beyond.parsed, &head.parsed, &[])
            .map(Expected::of);
        let expected = Err(EvidenceError::IncomingNotStale {
            incoming_sn: self.head() + 1,
            state_sn: self.head(),
        });
        if judged == expected {
            return Ok(());
        }
        Err(format!("past the head: judged {judged:?}, expected {expected:?}").into())
    }

    /// The lowest sn a recovery rotation can supersede: above the last
    /// establishment, or — for a `drt` — the last establishment itself
    /// unless that is the `dip`.
    fn recovery_floor(&self) -> Fallible<usize> {
        Ok(usize::try_from(match self.kind {
            DelegationKind::Direct => self.last_establishment + 1,
            DelegationKind::Delegated => self.last_establishment.max(1),
        })?)
    }

    fn recover(&mut self, at: Index) -> Fallible<()> {
        let floor = self.recovery_floor()?;
        let Some(span) = self
            .events
            .len()
            .checked_sub(floor)
            .filter(|span| *span > 0)
        else {
            return Ok(());
        };
        let sn = floor + at.index(span);
        let (recovery, next) = self.establishment(sn)?;
        self.contest(&recovery, sn, Evidence::Anchored)?;
        let judged = self.judge(&recovery, sn, Evidence::Anchored)?;
        if judged != Ok(Expected::Supersedes) {
            return Err(format!("a recovery rotation at sn {sn} was judged {judged:?}").into());
        }
        self.adopt(sn, recovery, next)?;
        self.check_folds()
    }

    /// The trusted snapshot is the model's KEL, and the validating fold
    /// reaches the same state over the same events.
    fn check_folds(&self) -> Fallible<()> {
        let view = self.snapshot.view();
        let held = (view.sn().value(), view.last_establishment().sn.value());
        if held != (self.head(), self.last_establishment) {
            return Err(format!(
                "the state is at {held:?}, the model at {:?}",
                (self.head(), self.last_establishment)
            )
            .into());
        }
        if self.validated()? != self.snapshot {
            return Err("the validating fold reaches another state".into());
        }
        Ok(())
    }
}

/// How one cascade level relates its two delegating events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// Different ixns at the same sn: C, climb.
    Tie,
    /// Different drts at the same sn — the delegator's own rotation is
    /// contested: C, climb.
    DrtTie,
    /// The challenger's ixn is at a lower sn: keripy still climbs (C).
    LowerChallenger,
    /// The challenger's ixn is at a later sn: B1.
    LaterChallenger,
    /// The challenger is delegated by a drt, the incumbent by an ixn: B3.
    DrtOverIxn,
    /// The challenger is delegated by an ixn, the incumbent by a drt: B3
    /// is one-directional, so this climbs (C).
    IxnOverDrt,
    /// One delegating event seals the incumbent, then the challenger: B2.
    SameEventLaterSeal,
    /// One delegating event seals the challenger, then the incumbent: B2.
    SameEventEarlierSeal,
}

const LEVELS: [Level; 8] = [
    Level::Tie,
    Level::DrtTie,
    Level::LowerChallenger,
    Level::LaterChallenger,
    Level::DrtOverIxn,
    Level::IxnOverDrt,
    Level::SameEventLaterSeal,
    Level::SameEventEarlierSeal,
];

impl Level {
    /// The verdict this level decides, if it decides.
    const fn decides(self) -> Option<Expected> {
        match self {
            Self::Tie | Self::DrtTie | Self::LowerChallenger | Self::IxnOverDrt => None,
            Self::LaterChallenger | Self::DrtOverIxn | Self::SameEventLaterSeal => {
                Some(Expected::Supersedes)
            }
            Self::SameEventEarlierSeal => Some(Expected::Yields),
        }
    }

    /// The delegating events of this kind by `delegator`, whose committed
    /// key is `next`, sealing `old` on the incumbent side and `new` on the
    /// challenger side.
    fn pair(self, delegator: &Event, next: &Key, old: &Event, new: &Event) -> Fallible<Pair> {
        let distinct = |incumbent, challenger| Pair {
            incumbent,
            challenger: Some(challenger),
        };
        let same = |incumbent| Pair {
            incumbent,
            challenger: None,
        };
        let ixn = |sn, sealed: &Event| interaction_anchoring(delegator, sn, vec![seal(sealed)]);
        let drt = |reveal: &Key, sealed: &Event| {
            delegated_rotation_anchoring(delegator, 1, reveal, vec![seal(sealed)])
        };
        Ok(match self {
            Self::Tie => distinct(ixn(1, old)?, ixn(1, new)?),
            Self::DrtTie => distinct(drt(next, old)?, drt(&Key::new()?, new)?),
            Self::LowerChallenger => distinct(ixn(2, old)?, ixn(1, new)?),
            Self::LaterChallenger => distinct(ixn(1, old)?, ixn(2, new)?),
            Self::DrtOverIxn => distinct(ixn(1, old)?, drt(next, new)?),
            Self::IxnOverDrt => distinct(drt(next, old)?, ixn(1, new)?),
            Self::SameEventLaterSeal => same(interaction_anchoring(
                delegator,
                1,
                vec![seal(old), seal(new)],
            )?),
            Self::SameEventEarlierSeal => same(interaction_anchoring(
                delegator,
                1,
                vec![seal(new), seal(old)],
            )?),
        })
    }
}

/// A chain of `depth` delegated delegators, nearest the contest first:
/// each is incepted by a `dip` naming the one after it, and the last is
/// delegated by a root outside the contest. Each comes with the key its
/// inception commits to.
fn delegators(depth: usize) -> Fallible<Vec<(Event, Key)>> {
    let root = genesis(&Key::new()?, &Key::new()?)?;
    let mut chain: Vec<(Event, Key)> = Vec::with_capacity(depth);
    for _ in 0..depth {
        let above = chain
            .last()
            .map_or_else(|| root.prefix.clone(), |(dip, _)| dip.prefix.clone());
        let next = Key::new()?;
        chain.push((delegated_inception(&Key::new()?, &next, above)?, next));
    }
    chain.reverse();
    Ok(chain)
}

/// Judge a drt-over-drt contest through `levels`, returning the judge's
/// verdict.
fn cascade(levels: &[Level]) -> Fallible<Expected> {
    let (dk0, dk1, dk2) = (Key::new()?, Key::new()?, Key::new()?);
    let delegators = delegators(levels.len())?;
    let (nearest, _) = delegators.first().ok_or("a cascade has a level")?;
    for (below, above) in delegators.iter().zip(delegators.iter().skip(1)) {
        let KeriEvent::DelegatedInception(dip) = &below.0.parsed else {
            return Err("every delegator is delegated".into());
        };
        assert_eq!(dip.delegator(), &above.0.prefix);
    }
    let dip = delegated_inception(&dk0, &dk1, nearest.prefix.clone())?;
    let drt = delegated_rotation(&dip, 1, &dk1)?;
    let drt_b = delegated_rotation(&dip, 1, &dk2)?;
    let KeriEvent::DelegatedInception(inception) = &dip.parsed else {
        return Err("delegated_inception must parse as a dip".into());
    };
    let snapshot = KeyStateSnapshot::genesis(inception.inception())
        .advance(&dip.parsed)
        .advance(&drt.parsed);
    let mut pairs: Vec<Pair> = Vec::new();
    for (kind, (delegator, next)) in levels.iter().zip(&delegators) {
        let (old, new) = pairs
            .last()
            .map_or((&drt, &drt_b), |pair| (pair.incumbent(), pair.challenger()));
        let pair = kind.pair(delegator, next, old, new)?;
        pairs.push(pair);
    }
    let chain: Vec<DelegationContest<'_>> = pairs.iter().map(Pair::contest).collect();
    let verdict = snapshot
        .view()
        .judge_same_sn(&drt_b.parsed, &drt.parsed, &chain)?;
    Ok(Expected::of(verdict))
}

fn run_gate(kind: DelegationKind, ops: &[GateOp]) -> Fallible<()> {
    let mut gate = Gate::new(kind)?;
    for op in ops {
        gate.step(op)?;
    }
    gate.check_folds()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn the_gate_matches_keripy_over_any_direct_kel(
        ops in prop::collection::vec(gate_op(), 1..=24),
    ) {
        run_gate(DelegationKind::Direct, &ops).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }

    #[test]
    fn the_gate_matches_keripy_over_any_delegated_kel(
        ops in prop::collection::vec(gate_op(), 1..=24),
    ) {
        run_gate(DelegationKind::Delegated, &ops)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
    }

    #[test]
    fn the_cascade_is_decided_by_its_first_decisive_level(
        levels in prop::collection::vec(prop::sample::select(LEVELS.to_vec()), 1..=5),
    ) {
        let expected = levels
            .iter()
            .find_map(|level| level.decides())
            .unwrap_or(Expected::Undecided);
        let judged = cascade(&levels).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(judged, expected, "{:?}", levels);
    }
}

/// A delegated KEL `dip, ixn, drt, ixn` (last establishment 2), contested
/// by a `drt` at every sn: above the last establishment it supersedes the
/// interaction; at it, the recorded `drt` is contested through the chain;
/// below it, and at the `dip`, it is only a different event.
#[test]
fn a_delegated_rotation_recovers_from_its_last_establishment_onward() -> Fallible<()> {
    let mut gate = Gate::new(DelegationKind::Delegated)?;
    for op in [GateOp::Interact, GateOp::Rotate, GateOp::Interact] {
        gate.step(&op)?;
    }
    assert_eq!((gate.head(), gate.last_establishment), (3, 2));
    let duplicitous = |sn: usize| Expected::Duplicitous {
        recorded: gate.events[sn].said.clone(),
    };
    let contested = |sn: usize, evidence| -> Fallible<Judged> {
        gate.judge(
            &gate.fresh_rotation(sn, DelegationKind::Delegated)?,
            sn,
            evidence,
        )
    };

    assert_eq!(contested(3, Evidence::Absent)?, Ok(Expected::Supersedes));
    assert_eq!(contested(2, Evidence::Absent)?, Ok(Expected::Undecided));
    assert_eq!(contested(2, Evidence::Anchored)?, Ok(Expected::Supersedes));
    assert_eq!(contested(1, Evidence::Anchored)?, Ok(duplicitous(1)));
    assert_eq!(contested(0, Evidence::Anchored)?, Ok(duplicitous(0)));

    // The recorded events themselves: the last establishment is judged as
    // a recovery claim against itself, everything else is a duplicate.
    let replayed =
        |sn: usize, evidence| -> Fallible<Judged> { gate.judge(&gate.events[sn], sn, evidence) };
    assert_eq!(replayed(3, Evidence::Absent)?, Ok(Expected::Duplicate));
    assert_eq!(replayed(2, Evidence::Absent)?, Ok(Expected::Undecided));
    assert_eq!(replayed(2, Evidence::Anchored)?, Ok(Expected::Yields));
    assert_eq!(replayed(1, Evidence::Anchored)?, Ok(Expected::Duplicate));
    assert_eq!(replayed(0, Evidence::Anchored)?, Ok(Expected::Duplicate));
    Ok(())
}

/// At a freshly incepted delegated KEL the `drt` bound `lastEst.s <= sn`
/// holds at sn 0, and the `dip` there is still not superseded.
#[test]
fn a_delegated_rotation_never_supersedes_the_delegated_inception() -> Fallible<()> {
    let gate = Gate::new(DelegationKind::Delegated)?;
    let drt = gate.fresh_rotation(0, DelegationKind::Delegated)?;
    for evidence in [Evidence::Absent, Evidence::Anchored] {
        assert_eq!(
            gate.judge(&drt, 0, evidence)?,
            Ok(Expected::Duplicitous {
                recorded: gate.events[0].said.clone(),
            })
        );
        assert_eq!(
            gate.judge(&gate.events[0], 0, evidence)?,
            Ok(Expected::Duplicate)
        );
    }
    Ok(())
}

/// The direct bound is strict where the delegated one is not: on
/// `icp, ixn, rot, ixn` a `rot` supersedes only above the last
/// establishment, and a rotation of the other chain's kind is refused as
/// evidence on either KEL.
#[test]
fn a_rotation_recovers_only_above_its_last_establishment() -> Fallible<()> {
    let mut gate = Gate::new(DelegationKind::Direct)?;
    for op in [GateOp::Interact, GateOp::Rotate, GateOp::Interact] {
        gate.step(&op)?;
    }
    let contested = |sn: usize, kind| -> Fallible<Judged> {
        gate.judge(&gate.fresh_rotation(sn, kind)?, sn, Evidence::Absent)
    };
    let duplicitous = |sn: usize| Expected::Duplicitous {
        recorded: gate.events[sn].said.clone(),
    };
    assert_eq!(
        contested(3, DelegationKind::Direct)?,
        Ok(Expected::Supersedes)
    );
    for sn in [2, 1, 0] {
        assert_eq!(contested(sn, DelegationKind::Direct)?, Ok(duplicitous(sn)));
    }
    assert_eq!(
        contested(3, DelegationKind::Delegated)?,
        Err(EvidenceError::IncompatibleEventKind {
            event_kind: MessageType::Drt,
            state: DelegationKind::Direct,
        })
    );

    let delegated = Gate::new(DelegationKind::Delegated)?;
    assert_eq!(
        delegated.judge(
            &delegated.fresh_rotation(0, DelegationKind::Direct)?,
            0,
            Evidence::Absent
        )?,
        Err(EvidenceError::IncompatibleEventKind {
            event_kind: MessageType::Rot,
            state: DelegationKind::Delegated,
        })
    );
    Ok(())
}

/// A superseding rotation is acted on: the KEL `icp, ixn, ixn, ixn` is
/// rewound to sn 1, the recovery rotation becomes sn 2, and the fold goes
/// on from it. The superseded interactions are then conflicting events,
/// and a second rotation at sn 2 no longer supersedes.
#[test]
fn a_superseding_rotation_rewinds_the_kel_and_the_fold_continues() -> Fallible<()> {
    let mut gate = Gate::new(DelegationKind::Direct)?;
    for _ in 0..3 {
        gate.step(&GateOp::Interact)?;
    }
    let superseded_at_2 = interaction(&gate.events[1], 2)?;
    assert_eq!(superseded_at_2.said, gate.events[2].said);

    let (recovery, next) = gate.establishment(2)?;
    let recovery_said = recovery.said.clone();
    assert_eq!(
        gate.judge(&recovery, 2, Evidence::Absent)?,
        Ok(Expected::Supersedes)
    );
    gate.adopt(2, recovery, next)?;
    gate.check_folds()?;
    assert_eq!((gate.head(), gate.last_establishment), (2, 2));
    assert_eq!(gate.snapshot.view().latest_said(), &recovery_said);

    assert_eq!(
        gate.judge(&superseded_at_2, 2, Evidence::Absent)?,
        Ok(Expected::Duplicitous {
            recorded: recovery_said.clone(),
        })
    );
    assert_eq!(
        gate.judge(
            &gate.fresh_rotation(2, DelegationKind::Direct)?,
            2,
            Evidence::Absent
        )?,
        Ok(Expected::Duplicitous {
            recorded: recovery_said,
        })
    );

    gate.step(&GateOp::Interact)?;
    gate.step(&GateOp::Rotate)?;
    gate.check_folds()?;
    assert_eq!((gate.head(), gate.last_establishment), (4, 4));
    Ok(())
}

/// A delegated recovery at the last establishment itself: on
/// `dip, drt, ixn` a `drt` anchored later than the recorded one supersedes
/// it, the KEL is rewound to the `dip`, and the validating fold accepts
/// the recovered KEL and what follows.
#[test]
fn a_superseding_delegated_rotation_replaces_the_last_establishment() -> Fallible<()> {
    let mut gate = Gate::new(DelegationKind::Delegated)?;
    gate.step(&GateOp::Rotate)?;
    gate.step(&GateOp::Interact)?;
    let superseded = gate.events[1].said.clone();

    let (recovery, next) = gate.establishment(1)?;
    assert_ne!(recovery.said, superseded);
    assert_eq!(
        gate.judge(&recovery, 1, Evidence::Anchored)?,
        Ok(Expected::Supersedes)
    );
    let recovery_said = recovery.said.clone();
    gate.adopt(1, recovery, next)?;
    gate.check_folds()?;
    assert_eq!((gate.head(), gate.last_establishment), (1, 1));
    assert_eq!(gate.snapshot.view().latest_said(), &recovery_said);

    gate.step(&GateOp::Interact)?;
    gate.step(&GateOp::Rotate)?;
    gate.check_folds()?;
    assert_eq!((gate.head(), gate.last_establishment), (3, 3));
    Ok(())
}

/// B3 is one-directional (eventing.py:3444-3446): a challenger delegated
/// by a `drt` outranks an incumbent delegated by an `ixn`, and the reverse
/// is a tie the next level decides.
#[test]
fn an_interaction_does_not_outrank_a_delegated_rotation() -> Fallible<()> {
    for (levels, expected) in [
        (vec![Level::DrtOverIxn], Expected::Supersedes),
        (vec![Level::IxnOverDrt], Expected::Undecided),
        (
            vec![Level::IxnOverDrt, Level::LaterChallenger],
            Expected::Supersedes,
        ),
        (
            vec![Level::IxnOverDrt, Level::SameEventEarlierSeal],
            Expected::Yields,
        ),
        (
            vec![Level::IxnOverDrt, Level::IxnOverDrt, Level::DrtOverIxn],
            Expected::Supersedes,
        ),
    ] {
        assert_eq!(cascade(&levels)?, expected, "{levels:?}");
    }
    Ok(())
}

/// Two delegated rotations of one delegated delegator at the same sn are a
/// tie: the contest moves to the delegator above, which decides it.
#[test]
fn contested_delegator_rotations_climb_the_delegation_chain() -> Fallible<()> {
    for (levels, expected) in [
        (vec![Level::DrtTie], Expected::Undecided),
        (vec![Level::DrtTie, Level::DrtTie], Expected::Undecided),
        (
            vec![Level::DrtTie, Level::LaterChallenger],
            Expected::Supersedes,
        ),
        (
            vec![Level::DrtTie, Level::DrtTie, Level::SameEventLaterSeal],
            Expected::Supersedes,
        ),
        (
            vec![Level::DrtTie, Level::Tie, Level::SameEventEarlierSeal],
            Expected::Yields,
        ),
    ] {
        assert_eq!(cascade(&levels)?, expected, "{levels:?}");
    }
    Ok(())
}
