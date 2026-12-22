//! BLID commitments: the SAID of a blinded attribute block.
//!
//! keripy `core/structing.py` `Blinder` at pin `de59bc7d`: the block is the
//! ordered CESR primitives `d` (the BLID itself, dummied while hashing),
//! `u` (`Noncer`), `td` (`Noncer`: the ACDC SAID or `Empty`), `ts`
//! (`Labeler` of the state text) and, for a bound block, `bn` (`Number`) and
//! `bd` (`Noncer`). The BLID digests the concatenated qb64 with `d` filled
//! by the digest code's dummy characters. `Blinder.makeUUID` derives `u` by
//! stretching the shared salt along the update's sequence number in hex at
//! tier low, as a `Salt_256` nonce.

use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::iter;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode as _, DigestCode, NoncerCode};
use cesr::core::matter::error::MatterBuildError;
use cesr::core::primitives::{Labeler, Noncer, Number, Ordinal as _, Saider};
use cesr::crypto::salt::{Salt, Tier};
use keri_events::{
    BlidAttributeBlock, KeyStateBinding, Said, TransactionDisclosure, TransactionState,
};

use crate::error::BlidError;

/// The qb64 of the `Empty` noncer, keripy's encoding of an empty `td`/`bd`.
const EMPTY_NONCE: &str = "1AAP";

/// Computes and checks the BLID a blinded attribute block commits to.
pub trait BlidCommitment {
    /// The block's BLID under `code` (keripy `Blinder.said`).
    ///
    /// # Errors
    ///
    /// [`BlidError`] when a field has no CESR encoding or the digest fails.
    fn blid(&self, code: DigestCode) -> Result<Said<'static>, BlidError>;

    /// Check that the block hashes to `claimed`, under `claimed`'s own code.
    ///
    /// # Errors
    ///
    /// [`BlidError::Mismatch`] when it does not, or a [`Self::blid`] error.
    fn verify_blid(&self, claimed: &Said<'_>) -> Result<(), BlidError>;
}

impl BlidCommitment for BlidAttributeBlock<'_> {
    fn blid(&self, code: DigestCode) -> Result<Said<'static>, BlidError> {
        let dummy = code.placeholder().map_err(MatterBuildError::from)?;
        let mut ser = dummy;
        ser.push_str(&self.uuid.to_qb64());
        let disclosure = &self.disclosure;
        ser.push_str(
            &disclosure
                .acdc
                .as_ref()
                .map_or_else(|| String::from(EMPTY_NONCE), |said| said.to_qb64()),
        );
        let state = disclosure
            .state
            .as_ref()
            .map_or("", TransactionState::as_str);
        ser.push_str(&Labeler::from_text(state)?.to_qb64());
        if let Some(binding) = &self.binding {
            let (sn, said) = match binding {
                KeyStateBinding::Placeholder => (Number::new(0), String::from(EMPTY_NONCE)),
                KeyStateBinding::Event { sn, said } => (*sn, said.to_qb64()),
            };
            ser.push_str(&sn.to_matter()?.to_qb64());
            ser.push_str(&said);
        }
        Ok(Said::from_matter(Saider::digest(code, ser.as_bytes())?))
    }

    fn verify_blid(&self, claimed: &Said<'_>) -> Result<(), BlidError> {
        let computed = self.blid(*claimed.as_matter().code())?;
        if &computed != claimed {
            return Err(BlidError::Mismatch {
                claimed: claimed.to_qb64(),
                computed: computed.to_qb64(),
            });
        }
        Ok(())
    }
}

/// The shared secret a blinding issuer derives each update's blinding factor
/// from (keripy `Blinder.makeUUID` / `Blinder.blind`).
pub struct BlindingSalt<'s> {
    salt: &'s Salt,
}

impl<'s> BlindingSalt<'s> {
    /// Borrow the shared salt.
    #[must_use]
    pub const fn new(salt: &'s Salt) -> Self {
        Self { salt }
    }

    /// The blinding factor of the update at `sn`: the salt stretched along
    /// `sn` in lowercase hex at tier low, as a `Salt_256` nonce.
    ///
    /// # Errors
    ///
    /// [`BlidError::Salt`] when stretching fails, or
    /// [`BlidError::Placeholder`] when the nonce does not build.
    pub fn uuid(&self, sn: Number) -> Result<Noncer<'static>, BlidError> {
        let path = format!("{}", sn.numh());
        let seed = self.salt.stretch(&path, Tier::Low)?;
        Ok(MatterBuilder::new()
            .with_code(NoncerCode::Salt256)
            .with_raw(seed.as_slice())
            .map_err(MatterBuildError::from)?
            .build()?
            .into_static())
    }

    /// The blinded attribute block of the update at `sn`.
    ///
    /// # Errors
    ///
    /// See [`Self::uuid`].
    pub fn blind(
        &self,
        sn: Number,
        disclosure: TransactionDisclosure<'_>,
        binding: Option<KeyStateBinding<'_>>,
    ) -> Result<BlidAttributeBlock<'static>, BlidError> {
        Ok(BlidAttributeBlock {
            uuid: self.uuid(sn)?,
            disclosure: disclosure.into_static(),
            binding: binding.map(KeyStateBinding::into_static),
        })
    }
}

/// The disclosures a verifier tries against a BLID (keripy
/// `Blinder.unblind`). The ACDC and state placeholders are always tried
/// too, and for a bound search the binding placeholder.
#[derive(Clone, Debug, Default)]
pub struct RevealCandidates<'a> {
    /// The transaction event ACDC's SAID, if known.
    pub acdc: Option<Said<'a>>,
    /// The possible state texts.
    pub states: Vec<TransactionState<'a>>,
    /// The possible key-state bindings; `None` searches unbound blocks.
    pub bindings: Option<Vec<KeyStateBinding<'a>>>,
}

impl RevealCandidates<'_> {
    /// Find the block under `uuid` that hashes to `blid`, trying the ACDC
    /// then its placeholder, each state then the state placeholder, and each
    /// binding then the binding placeholder — keripy `Blinder.unblind`'s
    /// order.
    ///
    /// # Errors
    ///
    /// [`BlidError::NoCandidate`] when no combination hashes to `blid`, or a
    /// [`BlidCommitment::blid`] error.
    pub fn unblind(
        &self,
        blid: &Said<'_>,
        uuid: &Noncer<'_>,
    ) -> Result<BlidAttributeBlock<'static>, BlidError> {
        let acdcs: Vec<Option<Said<'static>>> = self
            .acdc
            .iter()
            .map(|said| Some(said.clone().into_static()))
            .chain(iter::once(None))
            .collect();
        let states: Vec<Option<TransactionState<'static>>> = self
            .states
            .iter()
            .map(|state| Some(state.clone().into_static()))
            .chain(iter::once(None))
            .collect();
        let bindings: Vec<Option<KeyStateBinding<'static>>> = self.bindings.as_ref().map_or_else(
            || vec![None],
            |bindings| {
                bindings
                    .iter()
                    .map(|binding| Some(binding.clone().into_static()))
                    .chain(iter::once(Some(KeyStateBinding::Placeholder)))
                    .collect()
            },
        );
        let code = *blid.as_matter().code();
        acdcs
            .iter()
            .flat_map(|acdc| states.iter().map(move |state| (acdc, state)))
            .flat_map(|(acdc, state)| {
                bindings.iter().map(move |binding| BlidAttributeBlock {
                    uuid: uuid.clone().into_static(),
                    disclosure: TransactionDisclosure {
                        acdc: acdc.clone(),
                        state: state.clone(),
                    },
                    binding: binding.clone(),
                })
            })
            .map(|block| {
                block
                    .blid(code)
                    .map(|computed| (&computed == blid).then_some(block))
            })
            .find_map(Result::transpose)
            .unwrap_or_else(|| {
                Err(BlidError::NoCandidate {
                    blid: blid.to_qb64(),
                })
            })
    }
}
