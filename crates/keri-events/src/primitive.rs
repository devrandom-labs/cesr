//! Role-distinct KERI primitive newtypes over cesr [`Matter`].
//!
//! CESR encodes a value's *code family* (e.g. `VerKeyCode`) but not its
//! *role*: a verification key (`k`) and a basic AID prefix (`i`) share
//! `VerKeyCode`, and a next-key digest (`n`) and a SAID (`d`) share
//! `DigestCode`. As bare `Matter<C>` those pairs are the same Rust type and
//! swap silently. These newtypes make the role a compile-time fact — a
//! [`VerifyingKey`] cannot be assigned where a [`BasicPrefix`] is expected.
//!
//! Each is a transparent wrapper: `Deref` gives read-through access to the
//! inner [`Matter`] (code, raw, qb64…), and encoding routes through that
//! inner value so wire bytes are identical to the pre-newtype representation.
//!
//! The distinction is enforced at compile time — crucially for the two
//! same-code-family pairs, `Said`/`Digest` (both `DigestCode`) and
//! `VerifyingKey`/`BasicPrefix` (both `VerKeyCode`), where a swap would
//! otherwise produce byte-identical wire output and slip past the differential
//! tests:
//!
//! ```compile_fail
//! use keri_events::{Digest, Said};
//! fn wants_said(_: Said<'_>) {}
//! let d: Digest<'static> = unreachable!();
//! wants_said(d); // Digest is not Said — must not compile
//! ```
//!
//! ```compile_fail
//! use keri_events::{BasicPrefix, VerifyingKey};
//! fn wants_prefix(_: BasicPrefix<'_>) {}
//! let k: VerifyingKey<'static> = unreachable!();
//! wants_prefix(k); // VerifyingKey is not BasicPrefix — must not compile
//! ```
//!
//! [`Matter`]: cesr::core::matter::Matter

use alloc::format;
use alloc::string::String;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode, VerKeyCode};
use cesr::core::matter::error::{MatterBuildError, ValidationError};
use cesr::core::matter::matter::Matter;
use core::ops::Deref;

macro_rules! role_newtype {
    ($(#[$m:meta])* $name:ident, $code:ty) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name<'a>(Matter<'a, $code>);

        impl<'a> $name<'a> {
            /// Wrap a `Matter` in this role. Naming the role here is the
            /// safety checkpoint — the conversion site must state intent.
            #[must_use]
            pub const fn from_matter(inner: Matter<'a, $code>) -> Self {
                Self(inner)
            }

            /// The underlying CESR primitive.
            #[must_use]
            pub const fn as_matter(&self) -> &Matter<'a, $code> {
                &self.0
            }

            /// Detach from the source buffer by owning the inner primitive.
            #[must_use]
            pub fn into_static(self) -> $name<'static> {
                $name(self.0.into_static())
            }
        }

        impl<'a> Deref for $name<'a> {
            type Target = Matter<'a, $code>;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<'a> From<Matter<'a, $code>> for $name<'a> {
            fn from(inner: Matter<'a, $code>) -> Self {
                Self(inner)
            }
        }
    };
}

role_newtype!(
    /// Verification key (`k`) — verifies signatures. keripy `Verfer`.
    VerifyingKey, VerKeyCode
);
role_newtype!(
    /// Next-key commitment (`n`). keripy `Diger`.
    Digest, DigestCode
);
role_newtype!(
    /// Self-addressing identifier — the event's SAID (`d`) or a prior event's
    /// SAID (`p`). keripy `Saider`.
    Said, DigestCode
);
role_newtype!(
    /// Basic AID prefix / witness prefix (`i`, `bi`, `b`). keripy `Prefixer`.
    BasicPrefix, VerKeyCode
);

/// A `urn:said:` URN does not name a SAID.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SaidUrnError {
    /// The text does not start with [`Said::URN_PREFIX`], which is lowercase.
    #[error("SAID URN does not start with \"urn:said:\"")]
    MissingPrefix,
    /// Nothing follows the prefix.
    #[error("SAID URN has an empty digest")]
    EmptyDigest,
    /// Characters follow the digest: a query, a fragment, whitespace or
    /// further CESR material.
    #[error("SAID URN has {count} bytes after its digest")]
    TrailingCharacters {
        /// How many bytes follow the digest.
        count: usize,
    },
    /// What follows the prefix does not start with a CESR primitive.
    #[error(transparent)]
    InvalidCesr(#[from] MatterBuildError),
    /// The CESR primitive is not a digest.
    #[error(transparent)]
    NotDigestCode(#[from] ValidationError),
}

impl Said<'static> {
    /// The scheme and namespace of a SAID URN.
    pub const URN_PREFIX: &'static str = "urn:said:";

    /// Reads a `urn:said:<qb64>` URN. The qb64 digest must be all that
    /// follows the prefix: no query, fragment or whitespace.
    ///
    /// # Errors
    ///
    /// The [`SaidUrnError`] naming the part of the URN that is malformed.
    pub fn from_urn(urn: &str) -> Result<Self, SaidUrnError> {
        let qb64 = urn
            .strip_prefix(Self::URN_PREFIX)
            .ok_or(SaidUrnError::MissingPrefix)?;
        if qb64.is_empty() {
            return Err(SaidUrnError::EmptyDigest);
        }
        // Both checks precede decoding, so what is decoded and allocated is
        // one fixed-size digest, however long a payload the URN declares.
        let code =
            MatterCode::from_base64_stream(qb64.as_bytes()).map_err(MatterBuildError::from)?;
        DigestCode::try_from(code)?;
        let size = MatterCode::frame_size(qb64.as_bytes())?;
        if let Some(count @ 1..) = qb64.len().checked_sub(size) {
            return Err(SaidUrnError::TrailingCharacters { count });
        }
        let matter = MatterBuilder::new().from_qualified_base64(qb64.as_bytes())?;
        Ok(Self(matter.narrow()?.into_static()))
    }
}

impl Said<'_> {
    /// This SAID as a `urn:said:<qb64>` URN.
    #[must_use]
    pub fn to_urn(&self) -> String {
        format!("{}{}", Said::URN_PREFIX, self.to_qb64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::Cow;
    use alloc::vec;
    use cesr::core::matter::builder::MatterBuilder;

    fn verkey_matter() -> Matter<'static, VerKeyCode> {
        MatterBuilder::new()
            .with_code(VerKeyCode::Ed25519)
            .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
            .unwrap()
            .build()
            .unwrap()
    }

    fn digest_matter() -> Matter<'static, DigestCode> {
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
            .unwrap()
            .build()
            .unwrap()
    }

    #[test]
    fn deref_reads_through_to_inner_code() {
        let vk = VerifyingKey::from_matter(verkey_matter());
        assert_eq!(*vk.code(), VerKeyCode::Ed25519);
        assert_eq!(*vk.as_matter().code(), VerKeyCode::Ed25519);
    }

    #[test]
    fn into_static_preserves_value() {
        let d = Digest::from_matter(digest_matter());
        let owned: Digest<'static> = d.clone().into_static();
        assert_eq!(d, owned);
        assert_eq!(*owned.code(), DigestCode::Blake3_256);
    }

    // The role-distinctness guarantee (same-family types are not
    // substitutable) is enforced by the `compile_fail` doctests in the module
    // documentation — a runtime test cannot assert non-compilation.
}
