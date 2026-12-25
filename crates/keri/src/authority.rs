//! The fold's domain vocabulary: the controlling [`Authority`] an event is
//! authenticated against, the pre-rotation [`Commitment`] a rotation opens, the
//! [`Witnessing`] agreement its receipts must satisfy, and the
//! [`Establishment`] trait that reads the authority off an establishment event.
//!
//! These make the key rule of the fold explicit: an establishment event is
//! self-certifying (authenticated against its *own* authority), while an
//! interaction is authenticated against the *current* state's authority.

use alloc::vec::Vec;

use cesr::core::primitives::Siger;
use cesr::crypto::verify;
use keri_events::{
    BasicPrefix, Digest, InceptionEvent, RotationEvent, SigningThreshold, SigningThresholdError,
    ThresholdBitmask, ThresholdVerdict, Toad, VerifyingKey,
};

use crate::error::Rejection;
use crate::verification::{SeenWireSignatures, Verifier};

/// Who may sign: the controlling keys and their signing threshold — the unit an
/// event is authenticated against.
#[derive(Debug, Clone, Copy)]
pub struct Authority<'e> {
    keys: &'e [VerifyingKey<'e>],
    threshold: &'e SigningThreshold,
}

impl<'e> Authority<'e> {
    /// A borrowed view over a key set and its signing threshold.
    #[must_use]
    pub const fn new(keys: &'e [VerifyingKey<'e>], threshold: &'e SigningThreshold) -> Self {
        Self { keys, threshold }
    }

    /// The threshold is well-formed for the key count (also rejects an empty set).
    ///
    /// # Errors
    ///
    /// Returns a [`SigningThresholdError`] if the threshold is malformed for the key count.
    pub fn well_formed(&self) -> Result<(), SigningThresholdError> {
        self.threshold.check_well_formed(self.keys.len())
    }

    /// `sigs` authenticate against this authority: each is verified against the
    /// key its `index` selects, and the *valid subset* must satisfy the
    /// threshold.
    ///
    /// Filter semantics, matching keripy `verifySigs`
    /// (`src/keri/core/eventing.py:305-350`): a signature whose `index`
    /// addresses no key is *skipped* (L334-337), a signature that fails
    /// verification is *skipped* (L345-348), exact wire duplicates are removed
    /// before crypto (keripy dedups by full signature qb64, L324-329), and
    /// distinct verified indices count toward the threshold. Different wire
    /// signatures at one index remain candidates, including different ondices
    /// used by commitment opening. Skipping is never an error; only the final
    /// threshold check can fail.
    ///
    /// On success, returns a [`Verified`] witness carrying the valid subset.
    /// To open a prior-next commitment, use [`Commitment::verify_opening`]
    /// with the event's authority, bytes, and signatures together.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::MissingSignatures`] if the valid subset does not
    /// satisfy the threshold; the carried `verified` counts distinct valid
    /// signature indices. Returns [`Rejection::SignerCapacity`] if the key
    /// list exceeds [`ThresholdBitmask::CAPACITY`].
    pub fn verify<'s>(
        &self,
        bytes: &[u8],
        sigs: &'s [Siger<'s>],
    ) -> Result<Verified<'s>, Rejection> {
        Ok(Verified {
            sigs: Verifier::with_keys(self.keys, self.threshold, bytes, sigs)?,
        })
    }

    /// Verify `sigs` over `bytes` against this authority's indexed keys,
    /// returning the distinct verified indices and threshold verdict.
    ///
    /// Uses the same deduplication and out-of-range/invalid signature skipping
    /// rules as [`Self::verify`], so `partial.verdict() ==
    /// ThresholdVerdict::Satisfied` agrees with `self.verify(bytes,
    /// sigs).is_ok()` on every input.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::SignerCapacity`] if the key list exceeds
    /// [`ThresholdBitmask::CAPACITY`].
    pub fn verify_partial<'s>(
        &self,
        bytes: &[u8],
        sigs: &'s [Siger<'s>],
    ) -> Result<PartialVerification<'s>, Rejection> {
        let judgment = Verifier::judge_with_keys(self.keys, self.threshold, bytes, sigs)?;
        Ok(PartialVerification {
            sigs: judgment.valid,
            verified_indices: judgment.signers,
            verdict: judgment.verdict,
        })
    }
}

/// Partial signature verification outcome from [`Authority::verify_partial`].
#[derive(Debug, Clone)]
pub struct PartialVerification<'s> {
    sigs: Vec<&'s Siger<'s>>,
    verified_indices: ThresholdBitmask,
    verdict: ThresholdVerdict,
}

impl<'s> PartialVerification<'s> {
    /// Validated, deduplicated signatures that verified against their indexed
    /// controlling keys.
    #[must_use]
    pub fn sigs(&self) -> &[&'s Siger<'s>] {
        &self.sigs
    }

    /// Bitmask of distinct controlling-key positions that produced a valid
    /// signature.
    #[must_use]
    pub const fn verified_indices(&self) -> ThresholdBitmask {
        self.verified_indices
    }

    /// Whether the distinct verified indices satisfy the authority's signing
    /// threshold.
    pub const fn verdict(&self) -> ThresholdVerdict {
        self.verdict
    }
}

/// A valid subset from one [`Authority::verify`] call.
///
/// The result does not encode the authority or message bytes and must not
/// be treated as a transferable authentication certificate for another operation.
///
/// Carries the valid subset of the provided signatures — each verified against
/// the key its index selects; invalid or out-of-range signatures were
/// filtered.
#[derive(Debug, Clone)]
pub struct Verified<'s> {
    sigs: Vec<&'s Siger<'s>>,
}

impl<'s> Verified<'s> {
    /// The valid signature subset this proof witnesses.
    #[must_use]
    pub fn sigs(&self) -> &[&'s Siger<'s>] {
        &self.sigs
    }
}

/// The pre-rotation commitment to the *next* authority.
///
/// A proof verified for some earlier message cannot be submitted directly as
/// this commitment's opening:
///
/// ```compile_fail
/// # use keri::{Authority, Commitment, Verified};
/// fn reuse(commitment: &Commitment<'_>, revealed: &Authority<'_>, old: &Verified<'_>) {
///     commitment.opened_by(revealed, old);
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Commitment<'e> {
    next_digests: &'e [Digest<'e>],
    next_threshold: &'e SigningThreshold,
}

impl<'e> Commitment<'e> {
    /// A borrowed view over a next-key digest set and its threshold.
    #[must_use]
    pub const fn new(next_digests: &'e [Digest<'e>], next_threshold: &'e SigningThreshold) -> Self {
        Self {
            next_digests,
            next_threshold,
        }
    }

    /// Verify this rotation's signatures over `bytes` against `revealed`,
    /// then require the same valid subset to expose the committed next keys.
    /// This is the public opening operation: both checks receive the same
    /// authority, message bytes, and signature set in one call.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::MissingSignatures`] when the signatures do not
    /// authenticate `bytes`; otherwise returns
    /// [`Rejection::PriorNextThresholdUnsatisfied`] if their exposed keys do
    /// not satisfy the prior-next threshold.
    pub fn verify_opening<'s>(
        &self,
        revealed: &Authority<'_>,
        bytes: &[u8],
        sigs: &'s [Siger<'s>],
    ) -> Result<(), Rejection> {
        let verified = revealed.verify(bytes, sigs)?;
        self.opened_by(revealed, &verified)
    }

    /// `revealed` opens this commitment: the verified signatures select exposed
    /// prior-next keys by dual index, and the exposed set satisfies the prior
    /// next threshold.
    ///
    /// Spec anchors (`ToIP` KERI specification, line refs into its markdown source):
    /// - S1 (spec L174, L1387): the rotation must be signed by private keys
    ///   from the newly exposed pre-rotated keypairs satisfying the *prior next
    ///   threshold*; the new current key list must include a
    ///   threshold-satisficing subset of the prior next key list.
    /// - S2 (spec L1488): exposed pre-rotated keys must verify against their
    ///   pre-committed digests from the prior establishment event.
    /// - S3 (spec L1470, L1496-1498): partial rotation (some pre-rotated keys
    ///   held in reserve, unexposed) and augmented rotation (current list
    ///   contains new keys never pre-rotated) are both legal.
    /// - S4 (spec L1256): dual-index verification. A signature's `ondex`
    ///   selects the prior next *digest*; its `index` selects the exposed
    ///   public key in the current signing list; the digest is recomputed over
    ///   the exposed key's qb64 **under the committed digest's own code**
    ///   (crypto agility) and compared before the signature can count.
    /// - S5 (spec L1537, L1543 reserve examples): prior-next-threshold
    ///   satisfaction is measured over *signatures* from exposed keys, not
    ///   mere key presence.
    ///
    /// Skip semantics, matching keripy `Kever.exposeds`
    /// (`src/keri/core/eventing.py:2962-3007`, threshold call at L2875): a
    /// verified signature contributes nothing if its `ondex` is `None`, its
    /// `ondex` is out of range of the committed digest list, its `index` is
    /// out of range of the revealed current key list, or the digest does not
    /// match under the committed code. Skipping is never an error; only the final
    /// threshold check can fail.
    ///
    /// Internal helper: `verify_opening` produces `verified` against this
    /// call's `revealed` and `bytes`. Each index is still guarded with `.get()`.
    ///
    /// Divergence: keripy's numeric `_satisfy_numeric` (`coring.py:L4873`)
    /// counts duplicate ondices from duplicated current keys; this fold dedups
    /// them, which is conservative (over-rejects, never over-accepts). The
    /// K9 differential must account for it.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::PriorNextThresholdUnsatisfied`] if the exposed
    /// prior-next keys do not satisfy the prior next threshold,
    /// [`Rejection::SignerCapacity`] if the committed digest list exceeds
    /// [`ThresholdBitmask::CAPACITY`].
    pub(crate) fn opened_by(
        &self,
        revealed: &Authority<'_>,
        verified: &Verified<'_>,
    ) -> Result<(), Rejection> {
        ThresholdBitmask::check_capacity(self.next_digests.len())?;
        let exposed = ThresholdBitmask::from_indices(verified.sigs().iter().filter_map(|sig| {
            let ondex = sig.ondex()?;
            let digest = self.next_digests.get(usize::try_from(ondex).ok()?)?;
            let key = revealed.keys.get(usize::try_from(sig.index()).ok()?)?;
            digest.verify(&key.to_qb64b()).then_some(ondex)
        }))?;
        match self.next_threshold.judge(exposed) {
            ThresholdVerdict::Satisfied => Ok(()),
            ThresholdVerdict::Unsatisfied => Err(Rejection::PriorNextThresholdUnsatisfied {
                exposed: exposed.positions().len(),
            }),
        }
    }
}

/// The witnessing agreement an event must carry: the governing witness set and
/// the threshold of accountable duplicity (TOAD) its receipts must satisfy.
///
/// The governing set is the event's *current* witness set — the declared `b`
/// list at inception, the post-cut/add resolved set for a rotation, and the
/// state's carried set for an interaction — exactly the `wits` keripy passes
/// into `Kever.valSigsWigsDel` (`eventing.py:1963` inception from
/// `Kever.incept`'s `self.wits = ked["b"]` at `eventing.py:2272`;
/// `eventing.py:2390` rotation from `wits = list((witset - cutset) | addset)`
/// at `eventing.py:2624`; `eventing.py:2459` interaction from the Kever
/// state). Witness prefixes are non-transferable, so each prefix IS the
/// verification key ([`BasicPrefix`] and [`VerifyingKey`] wrap the same
/// `Matter<VerKeyCode>`), mirroring keripy's
/// `werfers = [Verfer(qb64=wit) for wit in wits]` (`eventing.py:2735`).
#[derive(Debug, Clone, Copy)]
pub struct Witnessing<'e> {
    witnesses: &'e [BasicPrefix<'e>],
    toad: Toad,
}

impl<'e> Witnessing<'e> {
    /// A borrowed view over a witness set and its agreement threshold.
    #[must_use]
    pub const fn new(witnesses: &'e [BasicPrefix<'e>], toad: Toad) -> Self {
        Self { witnesses, toad }
    }

    /// The governing witness set (read by the K5 receipt judgments in
    /// [`crate::receipt`]).
    pub(crate) const fn witnesses(&self) -> &'e [BasicPrefix<'e>] {
        self.witnesses
    }

    /// The threshold of accountable duplicity (read by the K5 receipt
    /// judgments in [`crate::receipt`]).
    pub(crate) const fn toad(&self) -> Toad {
        self.toad
    }

    /// `wigs` witness this event: at least TOAD *distinct* witnesses have a
    /// receipt over `bytes` that verifies against the witness at its index.
    ///
    /// keripy semantics (pinned checkout, `src/keri/core/eventing.py`):
    /// each receipt is verified over the event's raw serialization against
    /// the witness its index selects (`verifySigs` at `eventing.py:2737`);
    /// a receipt whose index addresses no witness is *skipped*, not an error
    /// (`eventing.py:332-334`); exact wire duplicates are removed before crypto
    /// (`verifySigs` dedups by full signature qb64 at `eventing.py:325`), while
    /// only distinct verified witness indices count; a receipt that fails
    /// verification is likewise skipped and
    /// simply does not count. The TOAD is checked against the count of
    /// *valid* receipts (`len(windices) < toader.num`, `eventing.py:2788`).
    /// Where keripy escrows the event as partially witnessed
    /// (`escrowPWEvent` + `MissingWitnessSignatureError`,
    /// `eventing.py:2788-2799`), this pure fold returns a terminal
    /// [`Rejection::InsufficientWitnessReceipts`] and the consumer re-drives
    /// once more receipts arrive — the same pattern as
    /// [`Rejection::OutOfOrder`]. A TOAD of zero is vacuously satisfied.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::InsufficientWitnessReceipts`] if fewer than TOAD
    /// distinct witnesses have a valid receipt, or
    /// [`Rejection::SignerCapacity`] if the witness set exceeds
    /// [`ThresholdBitmask::CAPACITY`].
    pub fn receipted_by(&self, bytes: &[u8], wigs: &[Siger<'_>]) -> Result<(), Rejection> {
        let required = self.toad.value();
        if required == 0 {
            return Ok(());
        }
        ThresholdBitmask::check_capacity(self.witnesses.len())?;
        let mut seen = SeenWireSignatures::default();
        let mut receipted = ThresholdBitmask::new();
        for sig in wigs {
            if !seen.insert(sig) {
                continue;
            }
            let Some(witness) = usize::try_from(sig.index())
                .ok()
                .and_then(|position| self.witnesses.get(position))
            else {
                continue;
            };
            if verify(witness.as_matter(), bytes, sig).is_ok() {
                receipted.insert(sig.index())?;
            }
        }
        let valid = receipted.positions().len();
        if usize::try_from(required).is_ok_and(|r| valid >= r) {
            Ok(())
        } else {
            Err(Rejection::InsufficientWitnessReceipts { valid, required })
        }
    }
}

/// An establishment event, viewed as the [`Authority`] it declares.
///
/// That authority is the one its own signatures are verified against —
/// establishment events are self-certifying. Implemented for the establishment
/// event types (`icp`, `rot`); delegated events are rejected before this applies.
pub trait Establishment {
    /// The authority this event declares.
    fn authority(&self) -> Authority<'_>;
}

impl Establishment for InceptionEvent<'_> {
    fn authority(&self) -> Authority<'_> {
        Authority::new(self.keys(), self.threshold())
    }
}

impl Establishment for RotationEvent<'_> {
    fn authority(&self) -> Authority<'_> {
        Authority::new(self.keys(), self.threshold())
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures construct known-good values with unwrap for clarity"
)]
mod tests {
    use super::*;
    use crate::error::Disposition;
    use alloc::vec;
    use alloc::vec::Vec;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::crypto::{Ed25519, KeyPair, digest};
    use keri_events::{ThresholdBitmaskError, Weight, WeightedThreshold};

    /// `n` distinct keys, each signing `msg` at its own index.
    fn keyed(msg: &[u8], n: u32) -> (Vec<VerifyingKey<'static>>, Vec<Siger<'static>>) {
        let mut keys = Vec::new();
        let mut sigs = Vec::new();
        for i in 0..n {
            let kp = KeyPair::<Ed25519>::generate().unwrap();
            keys.push(VerifyingKey::from_matter(
                kp.verfer(VerKeyCode::Ed25519).unwrap().into_static(),
            ));
            sigs.push(kp.sign_indexed(msg, i, IndexMode::Both).unwrap());
        }
        (keys, sigs)
    }

    #[test]
    fn verify_accepts_a_fully_signed_set() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 2);
        let th = SigningThreshold::Simple(2);
        assert!(Authority::new(&keys, &th).verify(msg, &sigs).is_ok());
    }

    #[test]
    fn verify_under_threshold_is_missing_signatures() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 2);
        let th = SigningThreshold::Simple(2);
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &sigs[..1]),
            Err(Rejection::MissingSignatures { verified: 1 })
        ));
    }

    #[test]
    fn forged_only_signature_set_is_missing_signatures_zero() {
        let msg = b"event bytes";
        let (keys, _) = keyed(msg, 1);
        // A signature from an unrelated key presented at index 0: filtered,
        // leaving zero valid signatures.
        let impostor = KeyPair::<Ed25519>::generate().unwrap();
        let forged = impostor.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let th = SigningThreshold::Simple(1);
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &[forged]),
            Err(Rejection::MissingSignatures { verified: 0 })
        ));
    }

    #[test]
    fn forged_extra_signature_is_filtered_not_fatal() {
        let msg = b"event bytes";
        let (keys, mut sigs) = keyed(msg, 2);
        let impostor = KeyPair::<Ed25519>::generate().unwrap();
        sigs.push(impostor.sign_indexed(msg, 0, IndexMode::Both).unwrap());
        let th = SigningThreshold::Simple(2);
        let verified = Authority::new(&keys, &th).verify(msg, &sigs).unwrap();
        assert_eq!(verified.sigs().len(), 2);
    }

    #[test]
    fn out_of_range_index_is_skipped() {
        let msg = b"event bytes";
        let kp = KeyPair::<Ed25519>::generate().unwrap();
        let keys = [VerifyingKey::from_matter(
            kp.verfer(VerKeyCode::Ed25519).unwrap().into_static(),
        )];
        let valid = kp.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let out_of_range = kp.sign_indexed(msg, 5, IndexMode::Both).unwrap();
        let th = SigningThreshold::Simple(1);
        let sigs = [valid, out_of_range];
        let verified = Authority::new(&keys, &th).verify(msg, &sigs).unwrap();
        assert_eq!(verified.sigs().len(), 1);
    }

    #[test]
    fn forged_below_threshold_reports_valid_count() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 2);
        let valid = sigs.into_iter().next().unwrap();
        let impostor = KeyPair::<Ed25519>::generate().unwrap();
        let forged = impostor.sign_indexed(msg, 1, IndexMode::Both).unwrap();
        let th = SigningThreshold::Simple(2);
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &[valid, forged]),
            Err(Rejection::MissingSignatures { verified: 1 })
        ));
    }

    #[test]
    fn duplicate_signature_counts_once() {
        let msg = b"event bytes";
        let kp = KeyPair::<Ed25519>::generate().unwrap();
        let other = KeyPair::<Ed25519>::generate().unwrap();
        let keys = [
            VerifyingKey::from_matter(kp.verfer(VerKeyCode::Ed25519).unwrap().into_static()),
            VerifyingKey::from_matter(other.verfer(VerKeyCode::Ed25519).unwrap().into_static()),
        ];
        // Ed25519 is deterministic: the same key over the same bytes at the
        // same index reproduces the identical signature.
        let first = kp.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let again = kp.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let th = SigningThreshold::Simple(2);
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &[first, again]),
            Err(Rejection::MissingSignatures { verified: 1 })
        ));
    }

    #[test]
    fn opened_by_ignores_filtered_signatures() {
        let msg = b"rotation bytes";
        let rk = KeyPair::<Ed25519>::generate().unwrap();
        let revealed_key =
            VerifyingKey::from_matter(rk.verfer(VerKeyCode::Ed25519).unwrap().into_static());
        let committed =
            Digest::from_matter(digest(DigestCode::Blake3_256, &revealed_key.to_qb64b()).unwrap());
        let next_digests = [committed];
        let next_th = SigningThreshold::Simple(1);
        let commitment = Commitment::new(&next_digests, &next_th);
        let keys = [revealed_key];
        let th = SigningThreshold::Simple(1);
        let revealed = Authority::new(&keys, &th);
        // One valid exposing sig (index 0, ondex 0) plus a forged sig also
        // carrying ondex 0: the forged sig is filtered at verify, so only the
        // valid sig's ondex can count toward exposure.
        let exposing = rk.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let impostor = KeyPair::<Ed25519>::generate().unwrap();
        let forged = impostor.sign_indexed(msg, 0, IndexMode::Both).unwrap();
        let sigs = [exposing, forged];
        let verified = revealed.verify(msg, &sigs).unwrap();
        assert_eq!(verified.sigs().len(), 1);
        assert!(commitment.verify_opening(&revealed, msg, &sigs).is_ok());
        assert!(matches!(
            commitment.verify_opening(&revealed, b"another event", &sigs),
            Err(Rejection::MissingSignatures { .. })
        ));
    }

    #[test]
    fn noncontiguous_ondices_open_only_the_committed_prior_next_keys() {
        let msg = b"signed multisig rotation body";
        let first = KeyPair::<Ed25519>::generate().unwrap();
        let second = KeyPair::<Ed25519>::generate().unwrap();
        let unused_zero = KeyPair::<Ed25519>::generate().unwrap();
        let unused_two = KeyPair::<Ed25519>::generate().unwrap();
        let first_key =
            VerifyingKey::from_matter(first.verfer(VerKeyCode::Ed25519).unwrap().into_static());
        let second_key =
            VerifyingKey::from_matter(second.verfer(VerKeyCode::Ed25519).unwrap().into_static());
        let unused_zero_key = VerifyingKey::from_matter(
            unused_zero
                .verfer(VerKeyCode::Ed25519)
                .unwrap()
                .into_static(),
        );
        let unused_two_key = VerifyingKey::from_matter(
            unused_two
                .verfer(VerKeyCode::Ed25519)
                .unwrap()
                .into_static(),
        );
        let committed = [
            Digest::from_matter(
                digest(DigestCode::Blake3_256, &unused_zero_key.to_qb64b()).unwrap(),
            ),
            Digest::from_matter(digest(DigestCode::Blake3_256, &second_key.to_qb64b()).unwrap()),
            Digest::from_matter(
                digest(DigestCode::Blake3_256, &unused_two_key.to_qb64b()).unwrap(),
            ),
            Digest::from_matter(digest(DigestCode::Blake3_256, &first_key.to_qb64b()).unwrap()),
        ];
        let current = [first_key, second_key];
        let threshold = SigningThreshold::Simple(2);
        let authority = Authority::new(&current, &threshold);
        let commitment = Commitment::new(&committed, &threshold);
        let sign_at = |key: &KeyPair<Ed25519>, index, ondex| {
            let signed = key.sign_indexed(msg, index, IndexMode::Both).unwrap();
            let indexer = IndexerBuilder::new()
                .with_code(IndexedSigCode::Ed25519Big)
                .with_indices(index, ondex)
                .unwrap()
                .with_raw(signed.raw().to_vec())
                .unwrap();
            Siger::new(indexer)
        };
        let signatures = [sign_at(&first, 0, 3), sign_at(&second, 1, 1)];
        assert!(
            commitment
                .verify_opening(&authority, msg, &signatures)
                .is_ok()
        );

        let substituted = [sign_at(&first, 0, 2), sign_at(&second, 1, 1)];
        assert!(authority.verify(msg, &substituted).is_ok());
        assert!(matches!(
            commitment.verify_opening(&authority, msg, &substituted),
            Err(Rejection::PriorNextThresholdUnsatisfied { exposed: 1 })
        ));
    }

    #[test]
    fn verify_counts_a_signer_at_the_last_bitmask_position() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 128);
        let th = SigningThreshold::Simple(2);
        let edge = [sigs[0].clone(), sigs[127].clone()];
        let verified = Authority::new(&keys, &th).verify(msg, &edge).unwrap();
        assert_eq!(
            verified
                .sigs()
                .iter()
                .map(|sig| sig.index())
                .collect::<Vec<_>>(),
            [0, 127]
        );
        let all = SigningThreshold::Simple(128);
        assert!(Authority::new(&keys, &all).verify(msg, &sigs).is_ok());
    }

    #[test]
    fn verify_rejects_a_key_list_beyond_bitmask_capacity() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 129);
        let th = SigningThreshold::Simple(1);
        let err = Authority::new(&keys, &th).verify(msg, &sigs).unwrap_err();
        assert!(matches!(
            err,
            Rejection::SignerCapacity(ThresholdBitmaskError::CapacityExceeded { count: 129 })
        ));
        assert_eq!(err.disposition(), Disposition::Terminal);
    }

    #[test]
    fn weighted_sum_beyond_u128_is_judged_exactly() {
        // Regression: once a partial sum's common denominator exceeded u128
        // the verdict was a terminal `ThresholdEvaluation` rejection; keripy
        // sums unbounded `Fraction`s. With M = u64::MAX the pairwise-coprime
        // denominators M, M-1, M-2 overflow u128 only at the third term, and
        // 1/M + 1/(M-1) + (M-3)/(M-2) exceeds one only with that term.
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 3);
        let weights = [
            (1, u64::MAX),
            (1, u64::MAX - 1),
            (u64::MAX - 3, u64::MAX - 2),
        ]
        .map(|(num, den)| Weight::new(num, den).unwrap());
        let th = SigningThreshold::Weighted(
            WeightedThreshold::from_nested(vec![weights.to_vec()]).unwrap(),
        );
        assert_eq!(
            Authority::new(&keys, &th)
                .verify(msg, &sigs)
                .unwrap()
                .sigs()
                .len(),
            3
        );
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &sigs[..2]),
            Err(Rejection::MissingSignatures { verified: 2 })
        ));
        assert!(matches!(
            Authority::new(&keys, &th).verify(msg, &sigs[2..]),
            Err(Rejection::MissingSignatures { verified: 1 })
        ));
    }

    #[test]
    fn opening_rejects_a_digest_list_beyond_bitmask_capacity() {
        let msg = b"rotation bytes";
        let (keys, sigs) = keyed(msg, 1);
        let committed =
            Digest::from_matter(digest(DigestCode::Blake3_256, &keys[0].to_qb64b()).unwrap());
        let next_digests = vec![committed; 129];
        let th = SigningThreshold::Simple(1);
        let commitment = Commitment::new(&next_digests, &th);
        let revealed = Authority::new(&keys, &th);
        assert!(matches!(
            commitment.verify_opening(&revealed, msg, &sigs),
            Err(Rejection::SignerCapacity(
                ThresholdBitmaskError::CapacityExceeded { count: 129 }
            ))
        ));
        assert!(
            Commitment::new(&next_digests[..128], &th)
                .verify_opening(&revealed, msg, &sigs)
                .is_ok()
        );
    }

    #[test]
    fn receipts_reject_a_witness_set_beyond_bitmask_capacity() {
        let msg = b"event bytes";
        let (keys, sigs) = keyed(msg, 129);
        let witnesses: Vec<BasicPrefix<'static>> = keys
            .iter()
            .map(|key| BasicPrefix::from_matter(key.as_matter().clone()))
            .collect();
        assert!(matches!(
            Witnessing::new(&witnesses, Toad::from_wire(1)).receipted_by(msg, &sigs),
            Err(Rejection::SignerCapacity(
                ThresholdBitmaskError::CapacityExceeded { count: 129 }
            ))
        ));
        assert!(
            Witnessing::new(&witnesses[..128], Toad::from_wire(128))
                .receipted_by(msg, &sigs[..128])
                .is_ok()
        );
        assert!(matches!(
            Witnessing::new(&witnesses[..128], Toad::from_wire(128))
                .receipted_by(msg, &sigs[1..128]),
            Err(Rejection::InsufficientWitnessReceipts {
                valid: 127,
                required: 128
            })
        ));
    }

    #[test]
    fn well_formed_rejects_threshold_exceeding_keys() {
        let (keys, _) = keyed(b"x", 2);
        let th = SigningThreshold::Simple(3);
        assert!(matches!(
            Authority::new(&keys, &th).well_formed(),
            Err(SigningThresholdError::ExceedsKeyCount { .. })
        ));
    }
}
