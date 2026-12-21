//! Key custody: the [`Custodian`] boundary and the deterministic salty
//! reference implementation ([#93] K7).
//!
//! A custodian owns private key material and answers three questions the
//! KERI core needs: which verification keys are current ([`Custodian::incept`],
//! [`Custodian::rotate`] — each returning the next-key commitments alongside),
//! and what are the indexed signatures over a serialized event
//! ([`Custodian::sign`]). Everything else — storage, passcode UX, hardware
//! backends — lives above this trait.
//!
//! Salty custody is split by cost. [`SaltyStretcher`] is the one-time
//! Argon2id policy: root [`Salt`], cost [`Tier`] and derivation-path
//! convention. keripy keys Argon2id by derivation path (`Salter.stretch`
//! hashes the path with the root salt as Argon2 salt, `signing.py:446`), so
//! every key is stretched exactly once, when it enters custody, into a
//! [`StretchedKey`]. [`SaltyCustodian`] holds the stretched current and next
//! sets: signing never runs Argon2id, and rotation stretches only the fresh
//! next set — keripy's own `Manager` likewise signs from stored signers
//! rather than re-stretching. [`SaltyCustodian::params`] deliberately exclude
//! salt material — persist them LOCALLY and re-supply the salt (or the
//! passcode that derives it) to [`SaltyCustodian::resume`]. Transmitting
//! custody state to another party is the key-light trade-off signify makes;
//! it is never the default here.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem;
use core::num::TryFromIntError;

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Siger;
use cesr::crypto::salt::{Salt, Tier};
use cesr::crypto::{DigestError, Ed25519, KeyError, KeyPair, SaltError, SignatureError, digest};
use keri_events::{Digest, VerifyingKey};

use crate::state::Transferability;

/// How many keys an establishment event exposes and commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySpec {
    /// Number of current signing keys to derive.
    pub count: usize,
    /// Number of next keys to commit to (must be 0 when non-transferable).
    pub ncount: usize,
    /// Key code family at inception (keripy `Manager.incept(transferable=)`):
    /// transferable keys carry `D` (Ed25519) and may commit to next keys;
    /// non-transferable keys carry `B` (`Ed25519N`) and commit to none.
    pub transferability: Transferability,
}

/// The public output of an establishment operation: current verification
/// keys and the digests committing to the next set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCommitment {
    /// Current verification keys, in signing order.
    pub verkeys: Vec<VerifyingKey<'static>>,
    /// Blake3-256 commitments to the next verification keys, in order.
    pub next_digests: Vec<Digest<'static>>,
}

/// Key custody boundary: derive/expose establishment key sets and produce
/// indexed signatures. Object-safe so hardware-backed custodians can sit
/// behind `dyn Custodian`.
pub trait Custodian {
    /// Failure domain of this custodian.
    type Error;

    /// Derives the inception key sets.
    ///
    /// # Errors
    ///
    /// Implementation-defined; for [`SaltyCustodian`] see [`CustodyError`].
    fn incept(&mut self, spec: KeySpec) -> Result<KeyCommitment, Self::Error>;

    /// Rotates: promotes the committed next set to current and commits to a
    /// fresh next set.
    ///
    /// # Errors
    ///
    /// Implementation-defined; for [`SaltyCustodian`] see [`CustodyError`].
    fn rotate(&mut self, spec: KeySpec) -> Result<KeyCommitment, Self::Error>;

    /// Signs `ser` with every current key, returning indexed signatures in
    /// key order. `indices` overrides the per-key signature index (length
    /// must equal the current key count); `None` uses each key's position.
    ///
    /// # Errors
    ///
    /// Implementation-defined; for [`SaltyCustodian`] see [`CustodyError`].
    fn sign(&self, ser: &[u8], indices: Option<&[u32]>)
    -> Result<Vec<Siger<'static>>, Self::Error>;
}

/// Errors from [`SaltyStretcher`] and [`SaltyCustodian`] operations.
#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    /// `incept` called twice.
    #[error("custodian already incepted")]
    AlreadyIncepted,
    /// `rotate` or `sign` called before `incept`.
    #[error("custodian not incepted")]
    NotIncepted,
    /// Inception with zero current keys.
    #[error("inception requires at least one current key")]
    EmptyCurrentKeys,
    /// Non-transferable custody cannot commit to next keys.
    #[error("non-transferable custody cannot commit next keys (ncount {ncount})")]
    NonTransferableNextKeys {
        /// The rejected next-key count.
        ncount: usize,
    },
    /// Rotation on a non-transferable or abandoned (empty next set) custodian.
    #[error("custodian cannot rotate (non-transferable or abandoned)")]
    NotRotatable,
    /// Rotation must expose exactly the committed next set.
    #[error("rotation must expose the committed next set: expected {expected}, got {actual}")]
    RotationCountMismatch {
        /// The committed next-key count.
        expected: usize,
        /// The requested current-key count.
        actual: usize,
    },
    /// `sign` indices length does not match the current key count.
    #[error("sign indices length {actual} != current key count {expected}")]
    IndicesLengthMismatch {
        /// Current key count.
        expected: usize,
        /// Provided indices length.
        actual: usize,
    },
    /// Key-index arithmetic overflowed `u64`.
    #[error("key index arithmetic overflowed")]
    IndexOverflow,
    /// A key position does not fit the integer width it is used at.
    #[error("key position does not fit its index width")]
    IndexWidth(#[from] TryFromIntError),
    /// Salt stretch failed.
    #[error(transparent)]
    Salt(#[from] SaltError),
    /// Key material handling failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Signing failed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
    /// Next-key digest computation failed.
    #[error(transparent)]
    Digest(#[from] DigestError),
}

/// Derivation-path stem convention — which wallet family the derived keys
/// interoperate with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathConvention {
    /// keripy `Manager` default: stem is the account index in lowercase hex
    /// (`keeping.py:542`).
    Keripy,
    /// signify: fixed stem `"signify:aid"` (`keeping.ts:312`).
    Signify,
    /// Explicit stem string (keripy/signify both accept custom stems).
    Custom(String),
}

/// One-time Argon2id stretch policy: root salt, cost tier, account index and
/// derivation-path convention.
///
/// Every [`stretch`](Self::stretch) runs Argon2id once at the policy's tier
/// (64 MiB, two passes at [`Tier::Low`]) and yields a [`StretchedKey`] that
/// signs with no further stretching. `Debug` shows the policy and redacts the
/// salt.
#[derive(Debug)]
pub struct SaltyStretcher {
    salt: Salt,
    tier: Tier,
    convention: PathConvention,
    pidx: u64,
}

impl SaltyStretcher {
    /// The stretch policy for account index 0.
    #[must_use]
    pub const fn new(salt: Salt, tier: Tier, convention: PathConvention) -> Self {
        Self {
            salt,
            tier,
            convention,
            pidx: 0,
        }
    }

    /// The derivation path for one key: `stem + hex(ridx) + hex(kidx)`,
    /// keripy `keeping.py:542-544`.
    #[must_use]
    pub fn derivation_path(&self, ridx: u64, kidx: u64) -> String {
        let stem = match &self.convention {
            PathConvention::Keripy => format!("{:x}", self.pidx),
            PathConvention::Signify => String::from("signify:aid"),
            PathConvention::Custom(stem) => stem.clone(),
        };
        format!("{stem}{ridx:x}{kidx:x}")
    }

    /// Runs Argon2id once for the key at `(ridx, kidx)` — byte-identical to
    /// keripy `Salter.signer(path=...)`.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Salt`] when Argon2id rejects the parameters or fails.
    pub fn stretch(&self, ridx: u64, kidx: u64) -> Result<StretchedKey, CustodyError> {
        let seed = self
            .salt
            .stretch(&self.derivation_path(ridx, kidx), self.tier)?;
        Ok(StretchedKey {
            key: KeyPair::from_seed_bytes(&seed),
        })
    }

    /// Stretches the `count` consecutive keys of rotation `ridx` from `kidx`.
    fn stretch_set(
        &self,
        ridx: u64,
        kidx: u64,
        count: usize,
    ) -> Result<Vec<StretchedKey>, CustodyError> {
        (0..u64::try_from(count)?)
            .map(|offset| {
                let key_index = kidx
                    .checked_add(offset)
                    .ok_or(CustodyError::IndexOverflow)?;
                self.stretch(ridx, key_index)
            })
            .collect()
    }
}

/// An Ed25519 signing key whose Argon2id stretch is already done.
///
/// Signing with it costs one Ed25519 signature. The secret is zeroed on drop
/// and `Debug` prints no key material.
pub struct StretchedKey {
    key: KeyPair<Ed25519>,
}

impl fmt::Debug for StretchedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StretchedKey").finish_non_exhaustive()
    }
}

impl StretchedKey {
    /// The verification key under `code` (`D` transferable, `B`
    /// non-transferable).
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the verification-key primitive does not build.
    pub fn verifying_key(&self, code: VerKeyCode) -> Result<VerifyingKey<'static>, KeyError> {
        Ok(VerifyingKey::from_matter(
            self.key.verfer(code)?.into_static(),
        ))
    }

    /// An indexed signature over `ser` at `index`, valid as both a current
    /// and a prior-next signature (`IndexMode::Both`, keripy's default).
    ///
    /// # Errors
    ///
    /// [`SignatureError`] when the signature primitive does not build.
    pub fn sign_indexed(&self, ser: &[u8], index: u32) -> Result<Siger<'static>, SignatureError> {
        self.key.sign_indexed(ser, index, IndexMode::Both)
    }
}

/// Where an incepted custodian's current set sits on the derivation ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCoordinates {
    /// Rotation index of the current key set.
    pub ridx: u64,
    /// Key index of the first current key.
    pub kidx: u64,
    /// Current key count.
    pub count: usize,
    /// Committed next-key count.
    pub ncount: usize,
    /// Key code family chosen at inception.
    pub transferability: Transferability,
}

/// The position of one key set: its rotation index and first key index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rung {
    ridx: u64,
    kidx: u64,
}

impl Rung {
    /// The set one rung up from a `count`-key set here —
    /// `(ridx + 1, kidx + count)`, keripy's next-set bookkeeping
    /// (`keeping.py:1019-1030`).
    fn up(self, count: usize) -> Result<Self, CustodyError> {
        Ok(Self {
            ridx: self
                .ridx
                .checked_add(1)
                .ok_or(CustodyError::IndexOverflow)?,
            kidx: self
                .kidx
                .checked_add(u64::try_from(count)?)
                .ok_or(CustodyError::IndexOverflow)?,
        })
    }

    fn stretch(
        self,
        stretcher: &SaltyStretcher,
        count: usize,
    ) -> Result<Vec<StretchedKey>, CustodyError> {
        stretcher.stretch_set(self.ridx, self.kidx, count)
    }
}

impl KeyCoordinates {
    const fn rung(self) -> Rung {
        Rung {
            ridx: self.ridx,
            kidx: self.kidx,
        }
    }
}

/// Lifecycle of a salty custodian, as persisted in [`SaltyParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyPhase {
    /// No inception yet; the first set will be derived at `(0, 0)`.
    Fresh,
    /// Incepted; the current set sits at `coordinates`.
    Incepted {
        /// The current set's position and the committed next count.
        coordinates: KeyCoordinates,
    },
}

/// The stretched key sets of an incepted custodian.
struct KeySets {
    coordinates: KeyCoordinates,
    current: Vec<StretchedKey>,
    next: Vec<StretchedKey>,
}

impl fmt::Debug for KeySets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySets")
            .field("coordinates", &self.coordinates)
            .finish_non_exhaustive()
    }
}

impl KeySets {
    /// Stretches the current and committed next sets at `coordinates`.
    fn stretch(
        stretcher: &SaltyStretcher,
        coordinates: KeyCoordinates,
    ) -> Result<Self, CustodyError> {
        let here = coordinates.rung();
        Ok(Self {
            coordinates,
            current: here.stretch(stretcher, coordinates.count)?,
            next: here
                .up(coordinates.count)?
                .stretch(stretcher, coordinates.ncount)?,
        })
    }

    /// The commitment a set pair exposes: current verification keys in the
    /// inception code family, Blake3-256 digests of the next keys.
    fn commitment(
        current: &[StretchedKey],
        transferability: Transferability,
        next: &[StretchedKey],
    ) -> Result<KeyCommitment, CustodyError> {
        let code = match transferability {
            Transferability::Transferable => VerKeyCode::Ed25519,
            Transferability::NonTransferable => VerKeyCode::Ed25519N,
        };
        let verkeys = current
            .iter()
            .map(|key| key.verifying_key(code))
            .collect::<Result<Vec<_>, _>>()?;
        let next_digests = next
            .iter()
            .map(|key| {
                let verkey = key.verifying_key(VerKeyCode::Ed25519)?;
                Ok(Digest::from_matter(digest(
                    DigestCode::Blake3_256,
                    &verkey.to_qb64b(),
                )?))
            })
            .collect::<Result<Vec<_>, CustodyError>>()?;
        Ok(KeyCommitment {
            verkeys,
            next_digests,
        })
    }
}

#[derive(Debug)]
enum Custody {
    Fresh,
    Incepted { sets: KeySets },
}

/// Deterministic salt-derived custody over stretched key sets.
///
/// Inception stretches the current and next sets once; rotation promotes the
/// already-stretched next set and stretches only the fresh one; signing uses
/// the stretched current set and never runs Argon2id. Every operation leaves
/// the custodian unchanged when it fails. `Debug` prints the stretch policy
/// and coordinates, never key or salt material.
#[derive(Debug)]
pub struct SaltyCustodian {
    stretcher: SaltyStretcher,
    custody: Custody,
}

impl SaltyCustodian {
    /// A fresh, un-incepted custodian under `stretcher`'s policy.
    #[must_use]
    pub const fn new(stretcher: SaltyStretcher) -> Self {
        Self {
            stretcher,
            custody: Custody::Fresh,
        }
    }

    /// The stretch policy this custodian derives keys under.
    #[must_use]
    pub const fn stretcher(&self) -> &SaltyStretcher {
        &self.stretcher
    }
}

impl Custodian for SaltyCustodian {
    type Error = CustodyError;

    fn incept(&mut self, spec: KeySpec) -> Result<KeyCommitment, CustodyError> {
        if matches!(self.custody, Custody::Incepted { .. }) {
            return Err(CustodyError::AlreadyIncepted);
        }
        if spec.count == 0 {
            return Err(CustodyError::EmptyCurrentKeys);
        }
        if spec.transferability == Transferability::NonTransferable && spec.ncount != 0 {
            return Err(CustodyError::NonTransferableNextKeys {
                ncount: spec.ncount,
            });
        }
        let sets = KeySets::stretch(
            &self.stretcher,
            KeyCoordinates {
                ridx: 0,
                kidx: 0,
                count: spec.count,
                ncount: spec.ncount,
                transferability: spec.transferability,
            },
        )?;
        let commitment = KeySets::commitment(&sets.current, spec.transferability, &sets.next)?;
        self.custody = Custody::Incepted { sets };
        Ok(commitment)
    }

    fn rotate(&mut self, spec: KeySpec) -> Result<KeyCommitment, CustodyError> {
        let Self { stretcher, custody } = self;
        let Custody::Incepted { sets } = custody else {
            return Err(CustodyError::NotIncepted);
        };
        let held = sets.coordinates;
        if held.transferability == Transferability::NonTransferable || held.ncount == 0 {
            return Err(CustodyError::NotRotatable);
        }
        if spec.count != held.ncount {
            return Err(CustodyError::RotationCountMismatch {
                expected: held.ncount,
                actual: spec.count,
            });
        }
        let promoted = held.rung().up(held.count)?;
        let fresh_next = promoted.up(spec.count)?.stretch(stretcher, spec.ncount)?;
        let commitment = KeySets::commitment(&sets.next, held.transferability, &fresh_next)?;
        sets.current = mem::replace(&mut sets.next, fresh_next);
        sets.coordinates = KeyCoordinates {
            ridx: promoted.ridx,
            kidx: promoted.kidx,
            count: spec.count,
            ncount: spec.ncount,
            transferability: held.transferability,
        };
        Ok(commitment)
    }

    fn sign(
        &self,
        ser: &[u8],
        indices: Option<&[u32]>,
    ) -> Result<Vec<Siger<'static>>, CustodyError> {
        let Custody::Incepted { sets } = &self.custody else {
            return Err(CustodyError::NotIncepted);
        };
        match indices {
            Some(explicit) if explicit.len() != sets.current.len() => {
                Err(CustodyError::IndicesLengthMismatch {
                    expected: sets.current.len(),
                    actual: explicit.len(),
                })
            }
            Some(explicit) => sets
                .current
                .iter()
                .zip(explicit)
                .map(|(key, &index)| Ok(key.sign_indexed(ser, index)?))
                .collect(),
            None => sets
                .current
                .iter()
                .enumerate()
                .map(|(position, key)| Ok(key.sign_indexed(ser, u32::try_from(position)?)?))
                .collect(),
        }
    }
}

/// Persistable [`SaltyCustodian`] state — everything EXCEPT the salt.
///
/// Persist locally; reconstruct with [`SaltyCustodian::resume`] by
/// re-supplying the salt (or re-deriving it from the passcode). Shipping
/// these fields plus the salt to another party hands over the identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaltyParams {
    /// Derivation-path stem convention.
    pub convention: PathConvention,
    /// Argon2id cost tier.
    pub tier: Tier,
    /// Account (prefix) index.
    pub pidx: u64,
    /// Whether inception has happened, and where the key sets sit.
    pub phase: CustodyPhase,
}

impl SaltyCustodian {
    /// Snapshot of the custody counters for local persistence — never
    /// includes salt material.
    #[must_use]
    pub fn params(&self) -> SaltyParams {
        SaltyParams {
            convention: self.stretcher.convention.clone(),
            tier: self.stretcher.tier,
            pidx: self.stretcher.pidx,
            phase: match &self.custody {
                Custody::Fresh => CustodyPhase::Fresh,
                Custody::Incepted { sets } => CustodyPhase::Incepted {
                    coordinates: sets.coordinates,
                },
            },
        }
    }

    /// Reconstructs a custodian from persisted [`SaltyParams`] plus the
    /// re-supplied root salt — the unlock step. An incepted custodian's
    /// current and next sets are stretched here, once.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Salt`] when a stretch fails;
    /// [`CustodyError::IndexOverflow`] / [`CustodyError::IndexWidth`] when
    /// the persisted coordinates overflow the derivation ladder.
    pub fn resume(salt: Salt, params: SaltyParams) -> Result<Self, CustodyError> {
        let stretcher = SaltyStretcher {
            salt,
            tier: params.tier,
            convention: params.convention,
            pidx: params.pidx,
        };
        let custody = match params.phase {
            CustodyPhase::Fresh => Custody::Fresh,
            CustodyPhase::Incepted { coordinates } => Custody::Incepted {
                sets: KeySets::stretch(&stretcher, coordinates)?,
            },
        };
        Ok(Self { stretcher, custody })
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::disallowed_methods,
    reason = "test assertions use unwrap and panic for clarity"
)]
mod tests {
    use super::*;
    use cesr::core::primitives::Verfer;
    use proptest::prelude::*;

    const RAW: &[u8; 16] = b"0123456789abcdef";

    const ONE_ONE: KeySpec = KeySpec {
        count: 1,
        ncount: 1,
        transferability: Transferability::Transferable,
    };

    fn stretcher(convention: PathConvention) -> SaltyStretcher {
        SaltyStretcher::new(Salt::from_raw(RAW).unwrap(), Tier::Low, convention)
    }

    fn salty() -> SaltyCustodian {
        SaltyCustodian::new(stretcher(PathConvention::Keripy))
    }

    #[test]
    fn custodian_is_object_safe() {
        fn probe(_: &dyn Custodian<Error = CustodyError>) {}
        let _ = probe;
    }

    #[test]
    fn keripy_path_convention_builds_stem_from_pidx() {
        let s = stretcher(PathConvention::Keripy);
        assert_eq!(s.derivation_path(0, 0), "000");
        assert_eq!(s.derivation_path(1, 2), "012");
        assert_eq!(s.derivation_path(16, 31), "0101f");
    }

    #[test]
    fn signify_path_convention_uses_fixed_stem() {
        assert_eq!(
            stretcher(PathConvention::Signify).derivation_path(0, 0),
            "signify:aid00"
        );
    }

    #[test]
    fn debug_output_carries_no_key_or_salt_material() {
        let mut c = salty();
        c.incept(ONE_ONE).unwrap();
        let key = c.stretcher().stretch(0, 0).unwrap();
        assert_eq!(alloc::format!("{key:?}"), "StretchedKey { .. }");

        let seed = Salt::from_raw(RAW)
            .unwrap()
            .stretch(&c.stretcher().derivation_path(0, 0), Tier::Low)
            .unwrap();
        let rendered = alloc::format!("{c:?} {:?}", c.stretcher());
        let seed_debug = alloc::format!("{:?}", &seed[..]);
        let salt_debug = alloc::format!("{:?}", &RAW[..]);
        let salt_text = core::str::from_utf8(RAW).unwrap();
        for secret in [seed_debug.as_str(), salt_debug.as_str(), salt_text] {
            assert!(!rendered.contains(secret), "{rendered} leaks {secret}");
        }
        assert!(rendered.contains("Low"), "policy stays visible: {rendered}");
        assert!(
            rendered.contains("ridx: 0"),
            "coordinates stay visible: {rendered}"
        );
    }

    #[test]
    fn incept_derives_deterministic_commitment() {
        let a = salty().incept(ONE_ONE).unwrap();
        let b = salty().incept(ONE_ONE).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.verkeys.len(), 1);
        assert_eq!(a.next_digests.len(), 1);
        assert_eq!(*a.verkeys[0].code(), VerKeyCode::Ed25519);
        let direct = stretcher(PathConvention::Keripy)
            .stretch(0, 0)
            .unwrap()
            .verifying_key(VerKeyCode::Ed25519)
            .unwrap();
        assert_eq!(a.verkeys[0], direct);
    }

    #[test]
    fn incept_twice_is_rejected() {
        let mut c = salty();
        c.incept(ONE_ONE).unwrap();
        assert!(matches!(
            c.incept(ONE_ONE),
            Err(CustodyError::AlreadyIncepted)
        ));
    }

    #[test]
    fn empty_current_set_is_rejected() {
        let spec = KeySpec {
            count: 0,
            ..ONE_ONE
        };
        assert!(matches!(
            salty().incept(spec),
            Err(CustodyError::EmptyCurrentKeys)
        ));
    }

    #[test]
    fn rotate_and_sign_before_incept_are_rejected() {
        let mut c = salty();
        assert!(matches!(c.rotate(ONE_ONE), Err(CustodyError::NotIncepted)));
        assert!(matches!(c.sign(b"x", None), Err(CustodyError::NotIncepted)));
        assert_eq!(c.params().phase, CustodyPhase::Fresh);
    }

    #[test]
    fn non_transferable_incept_uses_n_code_and_rejects_next_keys() {
        let bad = KeySpec {
            count: 1,
            ncount: 1,
            transferability: Transferability::NonTransferable,
        };
        assert!(matches!(
            salty().incept(bad),
            Err(CustodyError::NonTransferableNextKeys { ncount: 1 })
        ));
        let mut c = salty();
        let out = c.incept(KeySpec { ncount: 0, ..bad }).unwrap();
        assert_eq!(*out.verkeys[0].code(), VerKeyCode::Ed25519N);
        assert!(out.next_digests.is_empty());
        assert!(matches!(c.rotate(ONE_ONE), Err(CustodyError::NotRotatable)));
    }

    #[test]
    fn rotate_promotes_the_committed_next_set() {
        let mut c = salty();
        let icp = c.incept(ONE_ONE).unwrap();
        let rot = c.rotate(ONE_ONE).unwrap();
        let commitment = Digest::from_matter(
            digest(DigestCode::Blake3_256, &rot.verkeys[0].to_qb64b()).unwrap(),
        );
        assert_eq!(commitment, icp.next_digests[0]);
        assert_ne!(rot.verkeys, icp.verkeys);
        assert_ne!(rot.next_digests, icp.next_digests);
        assert_eq!(
            c.params().phase,
            CustodyPhase::Incepted {
                coordinates: KeyCoordinates {
                    ridx: 1,
                    kidx: 1,
                    count: 1,
                    ncount: 1,
                    transferability: Transferability::Transferable,
                }
            }
        );
    }

    #[test]
    fn rotate_count_mismatch_leaves_custody_unchanged() {
        let mut c = salty();
        c.incept(KeySpec {
            ncount: 2,
            ..ONE_ONE
        })
        .unwrap();
        let before = c.params();
        let sigs_before = c.sign(b"x", None).unwrap();
        let err = c.rotate(ONE_ONE).unwrap_err();
        assert!(matches!(
            err,
            CustodyError::RotationCountMismatch {
                expected: 2,
                actual: 1
            }
        ));
        assert_eq!(c.params(), before);
        assert_eq!(c.sign(b"x", None).unwrap(), sigs_before);
    }

    #[test]
    fn abandoned_custodian_cannot_rotate() {
        let mut c = salty();
        c.incept(KeySpec {
            ncount: 0,
            ..ONE_ONE
        })
        .unwrap();
        assert!(matches!(c.rotate(ONE_ONE), Err(CustodyError::NotRotatable)));
    }

    #[test]
    fn sign_produces_verifiable_indexed_signatures() {
        let mut c = salty();
        let icp = c
            .incept(KeySpec {
                count: 2,
                ncount: 0,
                transferability: Transferability::NonTransferable,
            })
            .unwrap();
        let sigs = c.sign(b"event bytes", None).unwrap();
        assert_eq!(sigs.len(), 2);
        for (i, sig) in sigs.iter().enumerate() {
            assert_eq!(sig.index(), u32::try_from(i).unwrap());
        }
        let keys: Vec<Verfer<'_>> = icp
            .verkeys
            .iter()
            .map(|vk| vk.as_matter().clone())
            .collect();
        let verified: Vec<u32> = cesr::crypto::verify_indexed(&keys, b"event bytes", &sigs)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(verified, [0, 1]);
    }

    #[test]
    fn sign_with_explicit_indices_and_length_mismatch() {
        let mut c = salty();
        c.incept(KeySpec {
            count: 2,
            ncount: 0,
            transferability: Transferability::NonTransferable,
        })
        .unwrap();
        let sigs = c.sign(b"x", Some(&[5, 9])).unwrap();
        assert_eq!(sigs[0].index(), 5);
        assert_eq!(sigs[1].index(), 9);
        for wrong in [&[0_u32][..], &[0, 1, 2], &[]] {
            assert!(matches!(
                c.sign(b"x", Some(wrong)),
                Err(CustodyError::IndicesLengthMismatch { expected: 2, actual })
                    if actual == wrong.len()
            ));
        }
    }

    #[test]
    fn resume_re_stretches_identical_sets() {
        let mut c = salty();
        c.incept(ONE_ONE).unwrap();
        c.rotate(ONE_ONE).unwrap();

        let mut resumed = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), c.params()).unwrap();
        assert_eq!(resumed.params(), c.params());
        assert_eq!(
            resumed.sign(b"data", None).unwrap(),
            c.sign(b"data", None).unwrap()
        );
        assert_eq!(resumed.rotate(ONE_ONE).unwrap(), c.rotate(ONE_ONE).unwrap());
    }

    #[test]
    fn resume_of_a_fresh_custodian_stretches_nothing_and_incepts_alike() {
        let fresh = salty().params();
        assert_eq!(fresh.phase, CustodyPhase::Fresh);
        let mut resumed = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), fresh).unwrap();
        assert_eq!(
            resumed.incept(ONE_ONE).unwrap(),
            salty().incept(ONE_ONE).unwrap()
        );
    }

    #[test]
    fn resume_rejects_coordinates_past_the_ladder_top() {
        let params = SaltyParams {
            convention: PathConvention::Keripy,
            tier: Tier::Low,
            pidx: 0,
            phase: CustodyPhase::Incepted {
                coordinates: KeyCoordinates {
                    ridx: u64::MAX,
                    kidx: 0,
                    count: 0,
                    ncount: 0,
                    transferability: Transferability::Transferable,
                },
            },
        };
        let err = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), params).unwrap_err();
        assert!(matches!(err, CustodyError::IndexOverflow), "{err}");
    }

    proptest! {
        #[test]
        fn derivation_paths_are_unique_per_key_index(
            ridx in 0_u64..=u64::MAX,
            kidx_a in 0_u64..=u64::MAX,
            kidx_b in 0_u64..=u64::MAX,
        ) {
            prop_assume!(kidx_a != kidx_b);
            let s = stretcher(PathConvention::Keripy);
            // Hex concatenation is ambiguous across (ridx,kidx) pairs in
            // general (keripy inherits the same ambiguity); within a fixed
            // ridx the kidx must disambiguate.
            prop_assert_ne!(s.derivation_path(ridx, kidx_a), s.derivation_path(ridx, kidx_b));
        }

        #[test]
        fn ladder_overflow_is_typed_at_every_boundary(
            ridx in prop_oneof![Just(0_u64), Just(1), Just(u64::MAX - 1), Just(u64::MAX)],
            kidx in prop_oneof![Just(0_u64), Just(1), Just(u64::MAX - 1), Just(u64::MAX)],
            count in prop_oneof![Just(0_usize), Just(1), Just(2)],
        ) {
            let up = Rung { ridx, kidx }.up(count);
            let fits = ridx.checked_add(1).is_some()
                && kidx.checked_add(u64::try_from(count).unwrap()).is_some();
            match up {
                Ok(rung) => {
                    prop_assert!(fits);
                    prop_assert_eq!(rung, Rung { ridx: ridx + 1, kidx: kidx + u64::try_from(count).unwrap() });
                }
                Err(err) => {
                    prop_assert!(!fits);
                    prop_assert!(matches!(err, CustodyError::IndexOverflow));
                }
            }
        }
    }

    proptest! {
        // argon2 at Tier::Low costs ~1 s per stretched key in a debug build;
        // keep case count and key counts tiny so the suite stays fast.
        #![proptest_config(ProptestConfig::with_cases(8))]

        #[test]
        fn spec_validation_is_total(
            count in 0_usize..3,
            ncount in 0_usize..3,
            transferability in prop_oneof![
                Just(Transferability::Transferable),
                Just(Transferability::NonTransferable),
            ],
        ) {
            let mut c = salty();
            let spec = KeySpec { count, ncount, transferability };
            let rejected_for = if count == 0 {
                Some("empty")
            } else if transferability == Transferability::NonTransferable && ncount != 0 {
                Some("non-transferable next")
            } else {
                None
            };
            match (c.incept(spec), rejected_for) {
                (Ok(out), None) => {
                    prop_assert_eq!(out.verkeys.len(), count);
                    prop_assert_eq!(out.next_digests.len(), ncount);
                }
                (Err(CustodyError::EmptyCurrentKeys), Some("empty"))
                | (Err(CustodyError::NonTransferableNextKeys { .. }), Some("non-transferable next")) => {
                    prop_assert_eq!(c.params().phase, CustodyPhase::Fresh);
                }
                (outcome, expected) => prop_assert!(false, "{:?} for {:?}", outcome.map(|_| ()), expected),
            }
        }
    }
}
