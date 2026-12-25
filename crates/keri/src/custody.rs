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
//! Argon2id policy: root [`Salt`](cesr::crypto::salt::Salt), cost
//! [`Tier`](cesr::crypto::salt::Tier) and derivation-path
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
use cesr::crypto::{
    DigestError, KeyError, SaltKeyError, SignatureAlgorithm, SignatureError, SigningKeyMaterial,
    digest,
};
use keri_events::{Digest, VerifyingKey};

use crate::state::Transferability;

/// The signature algorithm a key set is derived for and the digest its
/// next-key commitments use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySuite {
    /// Algorithm of the derived keys; each key's seed is stretched to the
    /// algorithm's seed length (keripy `Salter.signer` sizes the stretch to
    /// the seed code's raw size).
    pub algorithm: SignatureAlgorithm,
    /// Digest committing to each next verification key.
    pub next_digest: DigestCode,
}

impl KeySuite {
    /// keripy `Manager` default: Ed25519 keys, Blake3-256 next-key digests.
    pub const KERIPY: Self = Self {
        algorithm: SignatureAlgorithm::Ed25519,
        next_digest: DigestCode::Blake3_256,
    };
}

impl Default for KeySuite {
    fn default() -> Self {
        Self::KERIPY
    }
}

/// How many keys an inception exposes and commits to, and how they are
/// derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InceptionKeySpec {
    /// Number of current signing keys to derive.
    pub count: usize,
    /// Number of next keys to commit to (must be 0 when non-transferable).
    pub ncount: usize,
    /// Key code family (keripy `Manager.incept(transferable=)`): transferable
    /// keys carry the algorithm's transferable code and may commit to next
    /// keys; non-transferable keys carry its `N` code and commit to none.
    pub transferability: Transferability,
    /// Algorithm of the current and next sets and digest of the commitments.
    pub suite: KeySuite,
}

impl InceptionKeySpec {
    /// `count` current and `ncount` next keys under [`KeySuite::KERIPY`].
    #[must_use]
    pub const fn new(count: usize, ncount: usize, transferability: Transferability) -> Self {
        Self {
            count,
            ncount,
            transferability,
            suite: KeySuite::KERIPY,
        }
    }

    /// This spec under `suite`.
    #[must_use]
    pub const fn with_suite(self, suite: KeySuite) -> Self {
        Self { suite, ..self }
    }
}

/// How many keys a rotation exposes and commits to.
///
/// The exposed keys are the committed next set, derived when it was
/// committed; `suite` governs only the fresh next set, so a rotation can
/// migrate the identifier to another algorithm or digest. Transferability is
/// fixed at inception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationKeySpec {
    /// Number of keys to expose: must equal the committed next-key count.
    pub count: usize,
    /// Number of fresh next keys to commit to; 0 abandons the identifier.
    pub ncount: usize,
    /// Algorithm of the fresh next set and digest of its commitments.
    pub suite: KeySuite,
}

impl RotationKeySpec {
    /// Expose `count` keys and commit to `ncount` under [`KeySuite::KERIPY`].
    #[must_use]
    pub const fn new(count: usize, ncount: usize) -> Self {
        Self {
            count,
            ncount,
            suite: KeySuite::KERIPY,
        }
    }

    /// This spec under `suite`.
    #[must_use]
    pub const fn with_suite(self, suite: KeySuite) -> Self {
        Self { suite, ..self }
    }
}

/// The public output of an establishment operation: current verification
/// keys and the digests committing to the next set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCommitment {
    /// Current verification keys, in signing order.
    pub verkeys: Vec<VerifyingKey<'static>>,
    /// Commitments to the next verification keys under the spec's
    /// [`KeySuite::next_digest`], in order.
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
    fn incept(&mut self, spec: InceptionKeySpec) -> Result<KeyCommitment, Self::Error>;

    /// Rotates: promotes the committed next set to current and commits to a
    /// fresh next set.
    ///
    /// # Errors
    ///
    /// Implementation-defined; for [`SaltyCustodian`] see [`CustodyError`].
    fn rotate(&mut self, spec: RotationKeySpec) -> Result<KeyCommitment, Self::Error>;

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
    /// Inception (or resumed coordinates) with zero current keys.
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
    /// Stretching a key failed: Argon2id, or the stretched seed as a key.
    #[error(transparent)]
    Stretch(#[from] SaltKeyError),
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

    /// This policy for account index `pidx` — keripy `Manager.incept`'s
    /// per-identifier `pidx`, the [`PathConvention::Keripy`] stem.
    #[must_use]
    pub fn with_pidx(self, pidx: u64) -> Self {
        Self { pidx, ..self }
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

    /// Runs Argon2id once for the `algorithm` key at `(ridx, kidx)`, sized
    /// to the algorithm's seed — for Ed25519 byte-identical to keripy
    /// `Salter.signer(path=...)`.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Stretch`] when Argon2id fails or the stretched seed is
    /// not a valid key (an ECDSA scalar outside the curve order).
    pub fn stretch(
        &self,
        ridx: u64,
        kidx: u64,
        algorithm: SignatureAlgorithm,
    ) -> Result<StretchedKey, CustodyError> {
        Ok(StretchedKey {
            key: self
                .salt
                .signing_key(&self.derivation_path(ridx, kidx), self.tier, algorithm)?,
        })
    }

    /// Stretches the `count` consecutive `algorithm` keys of rotation `ridx`
    /// from `kidx`.
    fn stretch_set(
        &self,
        ridx: u64,
        kidx: u64,
        algorithm: SignatureAlgorithm,
        count: usize,
    ) -> Result<Vec<StretchedKey>, CustodyError> {
        (0..u64::try_from(count)?)
            .map(|offset| {
                let key_index = kidx
                    .checked_add(offset)
                    .ok_or(CustodyError::IndexOverflow)?;
                self.stretch(ridx, key_index, algorithm)
            })
            .collect()
    }
}

/// A signing key whose Argon2id stretch is already done.
///
/// Signing with it costs one signature of its algorithm. The secret is
/// zeroed on drop and `Debug` prints no key material.
pub struct StretchedKey {
    key: SigningKeyMaterial,
}

impl fmt::Debug for StretchedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StretchedKey").finish_non_exhaustive()
    }
}

impl StretchedKey {
    /// The algorithm this key signs with.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }

    /// The verification key under `code`, the algorithm's transferable or
    /// non-transferable verification-key code.
    ///
    /// # Errors
    ///
    /// [`KeyError::VerKeyCodeMismatch`] for another algorithm's code;
    /// [`KeyError`] when the verification-key primitive does not build.
    pub fn verifying_key(&self, code: VerKeyCode) -> Result<VerifyingKey<'static>, KeyError> {
        Ok(VerifyingKey::from_matter(self.key.verfer(code)?))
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
    /// Algorithm of the current set.
    pub algorithm: SignatureAlgorithm,
    /// Algorithm of the committed next set.
    pub next_algorithm: SignatureAlgorithm,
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
        algorithm: SignatureAlgorithm,
        count: usize,
    ) -> Result<Vec<StretchedKey>, CustodyError> {
        stretcher.stretch_set(self.ridx, self.kidx, algorithm, count)
    }
}

impl KeyCoordinates {
    const fn rung(self) -> Rung {
        Rung {
            ridx: self.ridx,
            kidx: self.kidx,
        }
    }

    /// The incepted-custody laws: a nonempty current set, and no next set
    /// on a non-transferable identifier.
    const fn check(self) -> Result<Self, CustodyError> {
        if self.count == 0 {
            return Err(CustodyError::EmptyCurrentKeys);
        }
        if matches!(self.transferability, Transferability::NonTransferable) && self.ncount != 0 {
            return Err(CustodyError::NonTransferableNextKeys {
                ncount: self.ncount,
            });
        }
        Ok(self)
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
            current: here.stretch(stretcher, coordinates.algorithm, coordinates.count)?,
            next: here.up(coordinates.count)?.stretch(
                stretcher,
                coordinates.next_algorithm,
                coordinates.ncount,
            )?,
        })
    }

    /// The commitment a set pair exposes: current verification keys in the
    /// inception code family of their algorithm, `next_digest` digests of
    /// the next keys' transferable verification keys.
    fn commitment(
        current: &[StretchedKey],
        transferability: Transferability,
        next: &[StretchedKey],
        next_digest: DigestCode,
    ) -> Result<KeyCommitment, CustodyError> {
        let verkeys = current
            .iter()
            .map(|key| {
                key.verifying_key(match transferability {
                    Transferability::Transferable => key.algorithm().verkey_code(),
                    Transferability::NonTransferable => {
                        key.algorithm().nontransferable_verkey_code()
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next_digests = next
            .iter()
            .map(|key| {
                let verkey = key.verifying_key(key.algorithm().verkey_code())?;
                Ok(Digest::from_matter(digest(
                    next_digest,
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

    fn incept(&mut self, spec: InceptionKeySpec) -> Result<KeyCommitment, CustodyError> {
        if matches!(self.custody, Custody::Incepted { .. }) {
            return Err(CustodyError::AlreadyIncepted);
        }
        let coordinates = KeyCoordinates {
            ridx: 0,
            kidx: 0,
            count: spec.count,
            ncount: spec.ncount,
            transferability: spec.transferability,
            algorithm: spec.suite.algorithm,
            next_algorithm: spec.suite.algorithm,
        }
        .check()?;
        let sets = KeySets::stretch(&self.stretcher, coordinates)?;
        let commitment = KeySets::commitment(
            &sets.current,
            spec.transferability,
            &sets.next,
            spec.suite.next_digest,
        )?;
        self.custody = Custody::Incepted { sets };
        Ok(commitment)
    }

    fn rotate(&mut self, spec: RotationKeySpec) -> Result<KeyCommitment, CustodyError> {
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
        let fresh_next =
            promoted
                .up(spec.count)?
                .stretch(stretcher, spec.suite.algorithm, spec.ncount)?;
        let commitment = KeySets::commitment(
            &sets.next,
            held.transferability,
            &fresh_next,
            spec.suite.next_digest,
        )?;
        sets.current = mem::replace(&mut sets.next, fresh_next);
        sets.coordinates = KeyCoordinates {
            ridx: promoted.ridx,
            kidx: promoted.kidx,
            count: spec.count,
            ncount: spec.ncount,
            transferability: held.transferability,
            algorithm: held.next_algorithm,
            next_algorithm: spec.suite.algorithm,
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
    /// [`CustodyError::EmptyCurrentKeys`] /
    /// [`CustodyError::NonTransferableNextKeys`] when incepted coordinates
    /// break a law [`Custodian::incept`] enforces;
    /// [`CustodyError::Stretch`] when a stretch fails;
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
                sets: KeySets::stretch(&stretcher, coordinates.check()?)?,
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
    use cesr::crypto::{MlDsaParameterSet, SlhDsaParameterSet};
    use proptest::prelude::*;

    const RAW: &[u8; 16] = b"0123456789abcdef";

    const ONE_ONE: InceptionKeySpec = InceptionKeySpec::new(1, 1, Transferability::Transferable);

    const ROTATE_ONE: RotationKeySpec = RotationKeySpec::new(1, 1);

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
        let key = c
            .stretcher()
            .stretch(0, 0, SignatureAlgorithm::Ed25519)
            .unwrap();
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
            .stretch(0, 0, SignatureAlgorithm::Ed25519)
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
        let spec = InceptionKeySpec {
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
        assert!(matches!(
            c.rotate(ROTATE_ONE),
            Err(CustodyError::NotIncepted)
        ));
        assert!(matches!(c.sign(b"x", None), Err(CustodyError::NotIncepted)));
        assert_eq!(c.params().phase, CustodyPhase::Fresh);
    }

    #[test]
    fn non_transferable_incept_uses_n_code_and_rejects_next_keys() {
        let bad = InceptionKeySpec::new(1, 1, Transferability::NonTransferable);
        assert!(matches!(
            salty().incept(bad),
            Err(CustodyError::NonTransferableNextKeys { ncount: 1 })
        ));
        let mut c = salty();
        let out = c.incept(InceptionKeySpec { ncount: 0, ..bad }).unwrap();
        assert_eq!(*out.verkeys[0].code(), VerKeyCode::Ed25519N);
        assert!(out.next_digests.is_empty());
        assert!(matches!(
            c.rotate(ROTATE_ONE),
            Err(CustodyError::NotRotatable)
        ));
    }

    #[test]
    fn rotate_promotes_the_committed_next_set() {
        let mut c = salty();
        let icp = c.incept(ONE_ONE).unwrap();
        let rot = c.rotate(ROTATE_ONE).unwrap();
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
                    algorithm: SignatureAlgorithm::Ed25519,
                    next_algorithm: SignatureAlgorithm::Ed25519,
                }
            }
        );
    }

    #[test]
    fn rotate_count_mismatch_leaves_custody_unchanged() {
        let mut c = salty();
        c.incept(InceptionKeySpec {
            ncount: 2,
            ..ONE_ONE
        })
        .unwrap();
        let before = c.params();
        let sigs_before = c.sign(b"x", None).unwrap();
        let err = c.rotate(ROTATE_ONE).unwrap_err();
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
        c.incept(InceptionKeySpec {
            ncount: 0,
            ..ONE_ONE
        })
        .unwrap();
        assert!(matches!(
            c.rotate(ROTATE_ONE),
            Err(CustodyError::NotRotatable)
        ));
    }

    #[test]
    fn sign_produces_verifiable_indexed_signatures() {
        let mut c = salty();
        let icp = c
            .incept(InceptionKeySpec::new(
                2,
                0,
                Transferability::NonTransferable,
            ))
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
        c.incept(InceptionKeySpec::new(
            2,
            0,
            Transferability::NonTransferable,
        ))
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
        c.rotate(ROTATE_ONE).unwrap();

        let mut resumed = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), c.params()).unwrap();
        assert_eq!(resumed.params(), c.params());
        assert_eq!(
            resumed.sign(b"data", None).unwrap(),
            c.sign(b"data", None).unwrap()
        );
        assert_eq!(
            resumed.rotate(ROTATE_ONE).unwrap(),
            c.rotate(ROTATE_ONE).unwrap()
        );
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
                    count: 1,
                    ncount: 0,
                    transferability: Transferability::Transferable,
                    algorithm: SignatureAlgorithm::Ed25519,
                    next_algorithm: SignatureAlgorithm::Ed25519,
                },
            },
        };
        let err = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), params).unwrap_err();
        assert!(matches!(err, CustodyError::IndexOverflow), "{err}");
    }

    fn verifies(commitment: &KeyCommitment, custodian: &SaltyCustodian, message: &[u8]) {
        let keys: Vec<Verfer<'_>> = commitment
            .verkeys
            .iter()
            .map(|vk| vk.as_matter().clone())
            .collect();
        let sigs = custodian.sign(message, None).unwrap();
        let verified: Vec<u32> = cesr::crypto::verify_indexed(&keys, message, &sigs)
            .collect::<Result<_, _>>()
            .unwrap();
        let expected: Vec<u32> = (0..u32::try_from(keys.len()).unwrap()).collect();
        assert_eq!(verified, expected);
    }

    fn commits_to(next_digest: &Digest<'_>, code: DigestCode, verkey: &VerifyingKey<'_>) -> bool {
        Digest::from_matter(digest(code, &verkey.to_qb64b()).unwrap()) == *next_digest
    }

    /// ECDSA and post-quantum custody: inception exposes the algorithm's
    /// verification keys and Blake3-512 commitments, signatures verify, and
    /// rotation exposes exactly the keys inception committed to.
    #[test]
    fn classical_and_post_quantum_custody_incept_sign_and_rotate() {
        for algorithm in [
            SignatureAlgorithm::Secp256r1,
            SignatureAlgorithm::Secp256k1,
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
        ] {
            let suite = KeySuite {
                algorithm,
                next_digest: DigestCode::Blake3_512,
            };
            let mut c = salty();
            let icp = c.incept(ONE_ONE.with_suite(suite)).unwrap();
            assert_eq!(*icp.verkeys[0].code(), algorithm.verkey_code());
            assert_eq!(
                *icp.next_digests[0].as_matter().code(),
                DigestCode::Blake3_512
            );
            verifies(&icp, &c, b"inception");
            let rot = c.rotate(ROTATE_ONE.with_suite(suite)).unwrap();
            assert!(
                commits_to(
                    &icp.next_digests[0],
                    DigestCode::Blake3_512,
                    &rot.verkeys[0]
                ),
                "{algorithm:?}"
            );
            assert_ne!(rot.verkeys, icp.verkeys);
            verifies(&rot, &c, b"rotation");
        }
    }

    /// A rotation's suite governs the fresh next set: an Ed25519 identifier
    /// commits to ML-DSA-65 keys, then exposes them at the next rotation.
    #[test]
    fn rotation_migrates_the_next_set_to_another_algorithm() {
        let ml_dsa = SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65);
        let suite = KeySuite {
            algorithm: ml_dsa,
            next_digest: DigestCode::Blake3_512,
        };
        let mut c = salty();
        let icp = c.incept(ONE_ONE).unwrap();
        let first = c.rotate(ROTATE_ONE.with_suite(suite)).unwrap();
        assert_eq!(*first.verkeys[0].code(), VerKeyCode::Ed25519);
        assert!(commits_to(
            &icp.next_digests[0],
            DigestCode::Blake3_256,
            &first.verkeys[0]
        ));
        let second = c.rotate(ROTATE_ONE.with_suite(suite)).unwrap();
        assert_eq!(*second.verkeys[0].code(), VerKeyCode::MlDsa65);
        assert!(commits_to(
            &first.next_digests[0],
            DigestCode::Blake3_512,
            &second.verkeys[0]
        ));
        verifies(&second, &c, b"post-quantum");
        let CustodyPhase::Incepted { coordinates } = c.params().phase else {
            panic!("rotated custodian is incepted");
        };
        assert_eq!(
            (coordinates.algorithm, coordinates.next_algorithm),
            (ml_dsa, ml_dsa)
        );
        let resumed = SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), c.params()).unwrap();
        verifies(&second, &resumed, b"resumed post-quantum");
    }

    #[test]
    fn non_transferable_post_quantum_keys_carry_the_n_code() {
        let suite = KeySuite {
            algorithm: SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            next_digest: DigestCode::Blake3_512,
        };
        let mut c = salty();
        let out = c
            .incept(InceptionKeySpec::new(1, 0, Transferability::NonTransferable).with_suite(suite))
            .unwrap();
        assert_eq!(*out.verkeys[0].code(), VerKeyCode::MlDsa87N);
        verifies(&out, &c, b"non-transferable");
    }

    /// B9: resume enforces the same laws incept does, so a persisted record
    /// cannot yield an empty or next-committing non-transferable custodian.
    #[test]
    fn resume_rejects_coordinates_incept_would_reject() {
        let incepted = |count, ncount, transferability| SaltyParams {
            convention: PathConvention::Keripy,
            tier: Tier::Low,
            pidx: 0,
            phase: CustodyPhase::Incepted {
                coordinates: KeyCoordinates {
                    ridx: 0,
                    kidx: 0,
                    count,
                    ncount,
                    transferability,
                    algorithm: SignatureAlgorithm::Ed25519,
                    next_algorithm: SignatureAlgorithm::Ed25519,
                },
            },
        };
        let resume = |params| SaltyCustodian::resume(Salt::from_raw(RAW).unwrap(), params);
        assert!(matches!(
            resume(incepted(0, 1, Transferability::Transferable)),
            Err(CustodyError::EmptyCurrentKeys)
        ));
        assert!(matches!(
            resume(incepted(1, 2, Transferability::NonTransferable)),
            Err(CustodyError::NonTransferableNextKeys { ncount: 2 })
        ));
    }

    #[test]
    fn with_pidx_selects_the_account_stem() {
        let s = stretcher(PathConvention::Keripy).with_pidx(0x1f);
        assert_eq!(s.derivation_path(1, 2), "1f12");
        let mut chosen = SaltyCustodian::new(s);
        assert_eq!(chosen.params().pidx, 0x1f);
        let mut via_params = SaltyCustodian::resume(
            Salt::from_raw(RAW).unwrap(),
            SaltyParams {
                pidx: 0x1f,
                ..salty().params()
            },
        )
        .unwrap();
        let account = chosen.incept(ONE_ONE).unwrap();
        assert_eq!(account, via_params.incept(ONE_ONE).unwrap());
        assert_ne!(account, salty().incept(ONE_ONE).unwrap());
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
            let spec = InceptionKeySpec::new(count, ncount, transferability);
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
