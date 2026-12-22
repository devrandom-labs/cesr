//! KERI 2.00 rotation configuration traits (`c`) through the key-state fold.
//!
//! The rules and where they come from:
//!
//! * KERI specification, "Configuration traits field": `EO`, `DND` and `DID`
//!   are "Inception Only"; `RB` and `NRB` may be declared by a rotation, and
//!   of the two the one declared last is enforced.
//! * keripy (pin de59bc7d) reads traits at inception only (`Kever.config`),
//!   so `Kever.update` accepts a rotation declaring `EO` and the interaction
//!   after it. `scripts/keripy_keri20_gen.py` records that outcome under
//!   `inception_only_rotation`; this fold rejects the rotation instead, and
//!   `keripy_accepts_the_inception_only_rotation_this_fold_rejects` pins
//!   both sides.
//!
//! Every rejection is asserted as its exact typed value, and every accepted
//! rotation is checked against the trusted fold
//! ([`KeyStateSnapshot::advance`]), which must reach the same state.
mod common;

use cesr::core::version::CesrVersion;
use cesr_stream::scanner::FrameWorkLimits;
use common::{
    Event, Fallible, Key, commit, delegated_inception, interaction, interaction_anchoring,
};
use keri::{
    AnchoredDelegation, DelegationError, DelegationEvidence, Disposition, KeyState,
    KeyStateSnapshot, Rejection, Signed, StructuralError,
};
use keri_codec::{CesrFrameLimits, EventMessage, InceptionBuilder, JsonLimits, RotationBuilder};
use keri_events::{
    ConfigTrait, InceptionEvent, KeriEvent, ProtocolGenusVersion, RotationRevision, Seal,
    SigningThreshold,
};
use proptest::prelude::*;
use serde_json::Value;

const KERIPY_KERI20_KEL: &[u8] = include_bytes!("fixtures/keripy_keri20_kel_signed.cesr");

const KERIPY_KERI20_SUMMARY: &str = include_str!("fixtures/keripy_keri20_kel.json");

const EVERY_TRAIT: [ConfigTrait; 6] = [
    ConfigTrait::EstOnly,
    ConfigTrait::DoNotDelegate,
    ConfigTrait::DelegateIsDelegator,
    ConfigTrait::RegistrarBackers,
    ConfigTrait::NoRegistrarBackers,
    ConfigTrait::NoBackers,
];

const fn limits() -> CesrFrameLimits {
    CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: 1 << 20,
            max_attachment_bytes: 1 << 20,
            max_attachment_groups: 64,
            max_signatures: 256,
            max_nesting_depth: 4,
        },
        JsonLimits::new(4096, 64),
    )
}

/// A single-signer KERI 2.00 inception committing to `next`.
fn incepted(k0: &Key, next: &Key, config: Vec<ConfigTrait>) -> Fallible<Event> {
    let serialized = InceptionBuilder::new()
        .keys(vec![k0.verfer.clone()])
        .next_keys(vec![commit(&next.verfer)?])
        .config(config)
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    let prefix = serialized
        .identifier()
        .ok_or("a self-addressing inception names its prefix")?;
    Event::build(
        serialized.as_bytes().to_vec(),
        serialized.said().clone().into_static(),
        prefix,
    )
}

/// A single-signer rotation at `sn` onto `prior` under `revision`.
fn rotated(
    prior: &Event,
    sn: u128,
    reveal: &Key,
    next: &Key,
    revision: RotationRevision,
) -> Fallible<Event> {
    let serialized = RotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(vec![reveal.verfer.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .revision(revision)
        .build()?;
    Event::build(
        serialized.as_bytes().to_vec(),
        serialized.said().clone().into_static(),
        prior.prefix.clone(),
    )
}

fn inception_of(event: &Event) -> Fallible<&InceptionEvent<'static>> {
    match &event.parsed {
        KeriEvent::Inception(icp) => Ok(icp),
        _ => Err("fixture genesis is a plain inception".into()),
    }
}

fn structural(rejection: Rejection) -> Fallible<StructuralError> {
    match rejection {
        Rejection::Structural(structural) => Ok(structural),
        other => Err(format!("expected a structural rejection, got {other:?}").into()),
    }
}

/// A KEL whose controller rotates once per key: `keys[sn]` signs the event at
/// `sn` and `keys[sn + 1]` is its committed successor.
struct Chain {
    keys: Vec<Key>,
    events: Vec<Event>,
}

impl Chain {
    fn incept(config: Vec<ConfigTrait>, rotations: usize) -> Fallible<Self> {
        let keys = (0..rotations.saturating_add(2))
            .map(|_| Key::new())
            .collect::<Fallible<Vec<_>>>()?;
        let (k0, k1) = (keys.first(), keys.get(1));
        let icp = incepted(
            k0.ok_or("a chain has a signing key")?,
            k1.ok_or("a chain has a successor key")?,
            config,
        )?;
        Ok(Self {
            keys,
            events: vec![icp],
        })
    }

    fn head(&self) -> Fallible<&Event> {
        self.events
            .last()
            .ok_or_else(|| "a chain has a head".into())
    }

    fn key(&self, index: usize) -> Fallible<&Key> {
        self.keys
            .get(index)
            .ok_or_else(|| "the chain ran out of keys".into())
    }

    /// Append the next rotation under `revision` and return its index.
    fn rotate(&mut self, revision: RotationRevision) -> Fallible<usize> {
        let index = self.events.len();
        let rot = rotated(
            self.head()?,
            u128::try_from(index)?,
            self.key(index)?,
            self.key(index.saturating_add(1))?,
            revision,
        )?;
        self.events.push(rot);
        Ok(index)
    }

    fn signed(&self, index: usize) -> Fallible<Signed<'_>> {
        let event = self.events.get(index).ok_or("no such event")?;
        Ok(event.signed(vec![self.key(index)?.sign(&event.bytes, 0)?]))
    }
}

// ── Inception-only traits ───────────────────────────────────────────────────

#[test]
fn a_rotation_cannot_declare_an_inception_only_trait() -> Fallible<()> {
    for declared in [
        ConfigTrait::EstOnly,
        ConfigTrait::DoNotDelegate,
        ConfigTrait::DelegateIsDelegator,
    ] {
        let mut chain = Chain::incept(vec![], 1)?;
        let rot = chain.rotate(RotationRevision::Keri20 {
            config: vec![ConfigTrait::RegistrarBackers, declared],
        })?;
        let mut state = KeyState::incept(&chain.signed(0)?)?;

        let Err(rejection) = state.ingest_mut(&chain.signed(rot)?) else {
            return Err(format!("a rotation declaring {declared:?} was accepted").into());
        };
        assert_eq!(
            rejection.disposition(),
            Disposition::Terminal,
            "{declared:?}"
        );
        assert_eq!(
            structural(rejection)?,
            StructuralError::InceptionOnlyTraitInRotation { declared }
        );
        assert_eq!(state.sn().value(), 0, "{declared:?}");
        assert_eq!(state.config(), [].as_slice(), "{declared:?}");
    }
    Ok(())
}

#[test]
fn the_first_inception_only_trait_in_the_list_is_the_one_reported() -> Fallible<()> {
    let mut chain = Chain::incept(vec![], 1)?;
    let rot = chain.rotate(RotationRevision::Keri20 {
        config: vec![
            ConfigTrait::NoRegistrarBackers,
            ConfigTrait::DoNotDelegate,
            ConfigTrait::EstOnly,
        ],
    })?;
    let Err(rejection) = KeyState::incept(&chain.signed(0)?)?.ingest(&chain.signed(rot)?) else {
        return Err("a rotation declaring DND and EO was accepted".into());
    };
    assert_eq!(
        structural(rejection)?,
        StructuralError::InceptionOnlyTraitInRotation {
            declared: ConfigTrait::DoNotDelegate
        }
    );
    Ok(())
}

#[test]
fn a_rotation_cannot_restate_an_inception_only_trait_already_in_force() -> Fallible<()> {
    let mut chain = Chain::incept(vec![ConfigTrait::EstOnly], 1)?;
    let rot = chain.rotate(RotationRevision::Keri20 {
        config: vec![ConfigTrait::EstOnly],
    })?;
    let Err(rejection) = KeyState::incept(&chain.signed(0)?)?.ingest(&chain.signed(rot)?) else {
        return Err("a rotation restating EO was accepted".into());
    };
    assert_eq!(
        structural(rejection)?,
        StructuralError::InceptionOnlyTraitInRotation {
            declared: ConfigTrait::EstOnly
        }
    );
    Ok(())
}

/// keripy folds this KEL to sn 2 with `estOnly` False: the `EO` its rotation
/// declares never takes effect, so the interaction after it is accepted. The
/// rotation is not a valid KERI 2.00 event (`EO` is inception-only), so here
/// it is rejected, and the interaction keripy accepted has nothing to chain
/// onto.
#[test]
fn keripy_accepts_the_inception_only_rotation_this_fold_rejects() -> Fallible<()> {
    let keripy: Value = serde_json::from_str(KERIPY_KERI20_SUMMARY)?;
    let oracle = &keripy["inception_only_rotation"];
    assert_eq!(oracle["declared"], serde_json::json!(["EO"]));
    assert_eq!(oracle["accepted_sn"], serde_json::json!(2));
    assert_eq!(oracle["est_only"], serde_json::json!(false));

    let (icp, after_icp) =
        EventMessage::parse_with_genus(KERIPY_KERI20_KEL, limits(), CesrVersion::V2)?;
    let (rot, after_rot) = EventMessage::parse_with_genus(after_icp, limits(), CesrVersion::V2)?;
    let (ixn, trailing) = EventMessage::parse_with_genus(after_rot, limits(), CesrVersion::V2)?;
    assert!(trailing.is_empty());

    let mut state = KeyState::incept(&Signed::from(&icp))?;
    let Err(rejection) = state.ingest_mut(&Signed::from(&rot)) else {
        return Err("keripy's rotation declaring EO was accepted".into());
    };
    assert_eq!(
        structural(rejection)?,
        StructuralError::InceptionOnlyTraitInRotation {
            declared: ConfigTrait::EstOnly
        }
    );
    assert!(matches!(
        state.ingest_mut(&Signed::from(&ixn)),
        Err(Rejection::OutOfOrder {
            expected: 1,
            actual: 2
        })
    ));
    assert_eq!(state.sn().value(), 0);
    Ok(())
}

// ── Traits a rotation may declare ───────────────────────────────────────────

/// One rotation per step, each checked against the config it must leave in
/// force and against the trusted fold.
#[test]
fn declared_backer_traits_amend_the_config_and_the_last_conflicting_one_wins() -> Fallible<()> {
    const EO: ConfigTrait = ConfigTrait::EstOnly;
    const DND: ConfigTrait = ConfigTrait::DoNotDelegate;
    const RB: ConfigTrait = ConfigTrait::RegistrarBackers;
    const NRB: ConfigTrait = ConfigTrait::NoRegistrarBackers;
    const NB: ConfigTrait = ConfigTrait::NoBackers;
    let steps: [(RotationRevision, &[ConfigTrait]); 7] = [
        (RotationRevision::Keri20 { config: vec![] }, &[EO, DND]),
        (RotationRevision::Keri10, &[EO, DND]),
        (
            RotationRevision::Keri20 { config: vec![RB] },
            &[EO, DND, RB],
        ),
        (
            RotationRevision::Keri20 { config: vec![RB] },
            &[EO, DND, RB],
        ),
        (
            RotationRevision::Keri20 { config: vec![NRB] },
            &[EO, DND, NRB],
        ),
        (
            RotationRevision::Keri20 {
                config: vec![RB, NB],
            },
            &[EO, DND, NB],
        ),
        (
            RotationRevision::Keri20 {
                config: vec![NRB, RB, NRB, RB],
            },
            &[EO, DND, RB],
        ),
    ];

    let mut chain = Chain::incept(vec![EO, DND], steps.len())?;
    let rotations = steps
        .iter()
        .map(|(revision, _)| chain.rotate(revision.clone()))
        .collect::<Fallible<Vec<_>>>()?;
    let genesis = inception_of(chain.events.first().ok_or("a chain has a genesis")?)?;

    let mut state = KeyState::incept(&chain.signed(0)?)?;
    let mut trusted = KeyStateSnapshot::genesis(genesis);
    for (rot, (_, in_force)) in rotations.iter().zip(&steps) {
        state.ingest_mut(&chain.signed(*rot)?)?;
        let event = chain.events.get(*rot).ok_or("rotation was appended")?;
        trusted = trusted.advance(&event.parsed);
        assert_eq!(state.config(), *in_force, "rotation {rot}");
        assert_eq!(KeyStateSnapshot::from(&state), trusted, "rotation {rot}");
        assert_eq!(trusted.view().config(), *in_force, "rotation {rot}");
    }

    // The inception's EO outlives every amendment.
    let ixn = interaction(chain.head()?, u128::try_from(chain.events.len())?)?;
    let signer = chain.key(chain.events.len().saturating_sub(1))?;
    let Err(rejection) = state.ingest_mut(&ixn.signed(vec![signer.sign(&ixn.bytes, 0)?])) else {
        return Err("an interaction on an establishment-only identifier was accepted".into());
    };
    assert_eq!(
        structural(rejection)?,
        StructuralError::InteractionOnEstablishmentOnly
    );
    Ok(())
}

/// The state lends the inception's own `c` slice until a rotation changes
/// what is in force; only then does it own a config.
#[test]
fn the_config_stays_borrowed_from_the_inception_until_a_rotation_changes_it() -> Fallible<()> {
    let mut chain = Chain::incept(vec![ConfigTrait::RegistrarBackers], 3)?;
    let unchanged = [
        chain.rotate(RotationRevision::Keri20 { config: vec![] })?,
        chain.rotate(RotationRevision::Keri20 {
            config: vec![ConfigTrait::RegistrarBackers],
        })?,
    ];
    let changing = chain.rotate(RotationRevision::Keri20 {
        config: vec![ConfigTrait::NoRegistrarBackers],
    })?;
    let lent = inception_of(chain.events.first().ok_or("a chain has a genesis")?)?
        .config()
        .as_ptr();

    let mut state = KeyState::incept(&chain.signed(0)?)?;
    assert_eq!(state.config().as_ptr(), lent);
    for rot in unchanged {
        state.ingest_mut(&chain.signed(rot)?)?;
        assert_eq!(state.config().as_ptr(), lent, "rotation {rot}");
    }
    state.ingest_mut(&chain.signed(changing)?)?;
    assert_ne!(state.config().as_ptr(), lent);
    assert_eq!(state.config(), [ConfigTrait::NoRegistrarBackers].as_slice());
    Ok(())
}

/// `DND` declared at inception still denies a delegation once a rotation has
/// replaced the borrowed config with an owned one; the same rotation on an
/// identifier without `DND` leaves delegation open.
#[test]
fn do_not_delegate_survives_a_rotation_that_amends_the_config() -> Fallible<()> {
    for (config, denied) in [(vec![ConfigTrait::DoNotDelegate], true), (vec![], false)] {
        let mut delegator = Chain::incept(config.clone(), 1)?;
        let rot = delegator.rotate(RotationRevision::Keri20 {
            config: vec![ConfigTrait::RegistrarBackers],
        })?;
        let delegator_state =
            KeyState::incept(&delegator.signed(0)?)?.ingest(&delegator.signed(rot)?)?;
        let in_force: Vec<ConfigTrait> = config
            .iter()
            .copied()
            .chain([ConfigTrait::RegistrarBackers])
            .collect();
        assert_eq!(delegator_state.config(), in_force.as_slice());

        let (k0, k1) = (Key::new()?, Key::new()?);
        let dip = delegated_inception(&k0, &k1, delegator.head()?.prefix.clone())?;
        let anchor = interaction_anchoring(
            delegator.head()?,
            2,
            vec![Seal::Event {
                i: dip.prefix.clone(),
                s: dip.parsed.sn(),
                d: dip.said.clone(),
            }],
        )?;
        let outcome = KeyState::incept_delegated(
            &dip.signed(vec![k0.sign(&dip.bytes, 0)?]),
            &DelegationEvidence::Anchored(AnchoredDelegation {
                delegator: &delegator_state,
                delegating_event: &anchor.parsed,
            }),
        );
        if denied {
            assert!(matches!(
                outcome,
                Err(Rejection::Delegation(DelegationError::Denied))
            ));
        } else {
            assert_eq!(outcome?.delegator(), Some(&delegator.head()?.prefix));
        }
    }
    Ok(())
}

/// The trusted fold never validates, so a stored rotation no validating fold
/// accepts must still not hand an identifier a restriction or a permission
/// its inception did not declare.
#[test]
fn the_trusted_fold_takes_no_inception_only_trait_from_a_rotation() -> Fallible<()> {
    let mut chain = Chain::incept(vec![], 1)?;
    let rot = chain.rotate(RotationRevision::Keri20 {
        config: vec![
            ConfigTrait::EstOnly,
            ConfigTrait::RegistrarBackers,
            ConfigTrait::DoNotDelegate,
        ],
    })?;
    let genesis = inception_of(chain.events.first().ok_or("a chain has a genesis")?)?;
    let stored = chain.events.get(rot).ok_or("rotation was appended")?;

    let trusted = KeyStateSnapshot::genesis(genesis).advance(&stored.parsed);
    assert_eq!(
        trusted.view().config(),
        [ConfigTrait::RegistrarBackers].as_slice()
    );
    assert!(!trusted.view().is_establishment_only());
    Ok(())
}

// ── Properties ──────────────────────────────────────────────────────────────

fn declared_lists() -> impl Strategy<Value = Vec<Vec<ConfigTrait>>> {
    prop::collection::vec(
        prop::collection::vec(prop::sample::select(EVERY_TRAIT.to_vec()), 0..=4),
        0..=4,
    )
}

/// Fold `rotations` onto an inception declaring `genesis`, checking after
/// each one that the validating and trusted folds agree, that the
/// inception-only traits in force are exactly the inception's, and that the
/// last trait a rotation declares is in force with nothing it supersedes.
/// The first rotation declaring an inception-only trait must be rejected
/// naming that trait and leave the state where it was.
fn fold_declared(genesis: Vec<ConfigTrait>, rotations: &[Vec<ConfigTrait>]) -> Fallible<()> {
    let fixed: Vec<ConfigTrait> = genesis
        .iter()
        .copied()
        .filter(|held| held.is_inception_only())
        .collect();
    // Nothing chains onto a rejected rotation, so the KEL ends at the first
    // one declaring an inception-only trait.
    let foldable = rotations
        .iter()
        .position(|declared| declared.iter().any(|held| held.is_inception_only()))
        .map_or(rotations, |barred| &rotations[..=barred]);
    let mut chain = Chain::incept(genesis, foldable.len())?;
    let appended = foldable
        .iter()
        .map(|declared| {
            chain.rotate(RotationRevision::Keri20 {
                config: declared.clone(),
            })
        })
        .collect::<Fallible<Vec<_>>>()?;
    let mut state = KeyState::incept(&chain.signed(0)?)?;
    let mut trusted =
        KeyStateSnapshot::genesis(inception_of(chain.events.first().ok_or("genesis")?)?);

    for (declared, rot) in foldable.iter().zip(appended) {
        let before = KeyStateSnapshot::from(&state);
        let outcome = state.ingest_mut(&chain.signed(rot)?);

        if let Some(barred) = declared.iter().find(|held| held.is_inception_only()) {
            let Err(rejection) = outcome else {
                return Err(format!("a rotation declaring {barred:?} was accepted").into());
            };
            if structural(rejection)?
                != (StructuralError::InceptionOnlyTraitInRotation { declared: *barred })
            {
                return Err(format!("the rejection does not name {barred:?}").into());
            }
            if KeyStateSnapshot::from(&state) != before {
                return Err("a rejected rotation changed the state".into());
            }
            return Ok(());
        }

        outcome?;
        let event = chain.events.get(rot).ok_or("rotation was appended")?;
        trusted = trusted.advance(&event.parsed);
        if KeyStateSnapshot::from(&state) != trusted {
            return Err(format!("trusted fold diverged after declaring {declared:?}").into());
        }
        let in_force = state.config();
        let still_fixed: Vec<ConfigTrait> = in_force
            .iter()
            .copied()
            .filter(|held| held.is_inception_only())
            .collect();
        if still_fixed != fixed {
            return Err(format!("inception-only traits changed: {in_force:?}").into());
        }
        if declared.is_empty() && in_force != before.view().config() {
            return Err(format!("an empty `c` changed the config: {in_force:?}").into());
        }
        if let Some(last) = declared.last()
            && (!in_force.contains(last) || in_force.iter().any(|held| last.supersedes(*held)))
        {
            return Err(format!("{last:?} is not enforced in {in_force:?}").into());
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn any_declared_traits_fold_identically_and_never_touch_inception_only_ones(
        genesis in prop::sample::subsequence(EVERY_TRAIT.to_vec(), 0..=EVERY_TRAIT.len()),
        rotations in declared_lists(),
    ) {
        if let Err(failure) = fold_declared(genesis.clone(), &rotations) {
            return Err(TestCaseError::fail(format!(
                "{failure} (genesis {genesis:?}, rotations {rotations:?})"
            )));
        }
    }
}
