//! ECDSA encodings of external signers, converted to CESR's raw forms.
//!
//! Signatures arrive as ASN.1 DER or IEEE P1363 and may be high-S; public
//! keys arrive as SEC 1 points or affine coordinates.

use alloc::string::ToString;

use k256::ecdsa::{Signature as K256Signature, VerifyingKey as K256VerifyingKey};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};

use crate::core::layout::{
    PrimitiveCodeSpec, Secp256k1KeySpec, Secp256k1SigSpec, Secp256r1KeySpec, Secp256r1SigSpec,
};
use crate::crypto::algo::{ExactBytes, Secp256k1, Secp256r1};
use crate::crypto::error::{KeyError, SignatureError};

/// Lead byte of a SEC 1 uncompressed point (SEC 1 v2 §2.3.3).
const SEC1_UNCOMPRESSED: u8 = 0x04;

/// Affine coordinates of an elliptic-curve public key, big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcAffineCoords {
    /// The x coordinate.
    pub x: [u8; 32],
    /// The y coordinate.
    pub y: [u8; 32],
}

macro_rules! external_encodings {
    ($curve:ty, $signature:ident, $verifying_key:ident, $key_spec:ident, $sig_spec:ident) => {
        impl $curve {
            /// Converts a strict ASN.1 DER `ECDSA-Sig-Value` to the raw
            /// `r‖s` form, replacing a high `s` with its low-S twin `n − s`.
            ///
            /// # Errors
            ///
            /// [`SignatureError::VerificationFailed`] when `der` is not
            /// exactly one DER signature with both scalars in range.
            pub fn signature_from_der_low_s(der: &[u8]) -> Result<[u8; 64], SignatureError> {
                $signature::from_der(der)
                    .map(Self::to_low_s)
                    .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
            }

            /// Replaces a high `s` in a raw `r‖s` (IEEE P1363) signature with
            /// its low-S twin `n − s`; a low-S signature is returned as is.
            ///
            /// # Errors
            ///
            /// [`SignatureError::InvalidSignatureLength`] when `raw_r_s` is
            /// not 64 bytes, or [`SignatureError::VerificationFailed`] for a
            /// scalar out of range.
            pub fn normalize_signature_low_s(raw_r_s: &[u8]) -> Result<[u8; 64], SignatureError> {
                Self::parse_signature(raw_r_s).map(Self::to_low_s)
            }

            /// Parses a raw `r‖s` signature, accepting low-S only.
            pub(crate) fn parse_low_s(raw: &[u8]) -> Result<$signature, SignatureError> {
                let signature = Self::parse_signature(raw)?;
                if signature.normalize_s().is_some() {
                    return Err(SignatureError::HighS);
                }
                Ok(signature)
            }

            fn parse_signature(raw: &[u8]) -> Result<$signature, SignatureError> {
                $signature::from_slice(raw.signature_array::<{ $sig_spec::RAW_BYTES }>()?)
                    .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
            }

            fn to_low_s(signature: $signature) -> [u8; 64] {
                signature
                    .normalize_s()
                    .unwrap_or(signature)
                    .to_bytes()
                    .into()
            }

            /// Compresses a SEC 1 public key, given compressed or
            /// uncompressed, after checking that it is a point on the curve.
            ///
            /// # Errors
            ///
            /// [`KeyError::InvalidPublicKey`] for bytes that are not a SEC 1
            /// point on the curve.
            pub fn compress_sec1_public_key(sec1: &[u8]) -> Result<[u8; 33], KeyError> {
                Self::parse_sec1(sec1)?
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .map_err(|_err| KeyError::InvalidPublicKey("point is not compressible".into()))
            }

            /// Builds the compressed SEC 1 public key at (`x`, `y`) after
            /// checking that it is a point on the curve.
            ///
            /// # Errors
            ///
            /// [`KeyError::InvalidPublicKey`] when the coordinates are out of
            /// range or off the curve.
            pub fn public_key_from_affine_coords(
                x: &[u8; 32],
                y: &[u8; 32],
            ) -> Result<[u8; 33], KeyError> {
                let mut sec1 = [SEC1_UNCOMPRESSED; 65];
                sec1[1..33].copy_from_slice(x);
                sec1[33..].copy_from_slice(y);
                Self::compress_sec1_public_key(&sec1)
            }

            /// The affine coordinates of a SEC 1 public key, given compressed
            /// or uncompressed.
            ///
            /// # Errors
            ///
            /// [`KeyError::InvalidPublicKey`] for bytes that are not a SEC 1
            /// point on the curve.
            pub fn public_key_affine_coords(sec1: &[u8]) -> Result<EcAffineCoords, KeyError> {
                let point = Self::parse_sec1(sec1)?.to_encoded_point(false);
                let (Some(x), Some(y)) = (point.x(), point.y()) else {
                    return Err(KeyError::InvalidPublicKey(
                        "point has no affine coordinates".into(),
                    ));
                };
                Ok(EcAffineCoords {
                    x: (*x).into(),
                    y: (*y).into(),
                })
            }

            /// Parses the raw bytes of a CESR key code, which are always a
            /// compressed point.
            pub(crate) fn parse_compressed_key(
                raw: &[u8],
            ) -> Result<$verifying_key, SignatureError> {
                let sec1 = raw.public_key_array::<{ $key_spec::RAW_BYTES }>()?;
                if !matches!(sec1.first(), Some(&(0x02 | 0x03))) {
                    return Err(SignatureError::VerificationFailed(
                        "public key is not a compressed SEC 1 point".into(),
                    ));
                }
                $verifying_key::from_sec1_bytes(sec1)
                    .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
            }

            /// The underlying crate also reads the `0x05` compact form, which
            /// is not SEC 1 and leaves the sign of `y` implicit.
            fn parse_sec1(sec1: &[u8]) -> Result<$verifying_key, KeyError> {
                if !matches!(sec1.first(), Some(&(0x02 | 0x03 | SEC1_UNCOMPRESSED))) {
                    return Err(KeyError::InvalidPublicKey(
                        "not a compressed or uncompressed SEC 1 point".into(),
                    ));
                }
                $verifying_key::from_sec1_bytes(sec1)
                    .map_err(|e| KeyError::InvalidPublicKey(e.to_string()))
            }
        }
    };
}

external_encodings!(
    Secp256k1,
    K256Signature,
    K256VerifyingKey,
    Secp256k1KeySpec,
    Secp256k1SigSpec
);
external_encodings!(
    Secp256r1,
    P256Signature,
    P256VerifyingKey,
    Secp256r1KeySpec,
    Secp256r1SigSpec
);

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST P-256 base point `G` (SP 800-186 §3.2.1.3).
    const P256_GX: [u8; 32] = [
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ];

    fn tagged(tag: u8) -> [u8; 33] {
        let mut sec1 = [tag; 33];
        sec1[1..].copy_from_slice(&P256_GX);
        sec1
    }

    #[test]
    fn rejects_the_compact_tag_for_an_on_curve_x() {
        assert_eq!(
            Secp256r1::compress_sec1_public_key(&tagged(0x03)).unwrap(),
            tagged(0x03)
        );
        assert!(matches!(
            Secp256r1::compress_sec1_public_key(&tagged(0x05)),
            Err(KeyError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn rejects_malformed_points_and_signatures_without_panicking() {
        for len in [0, 1, 32, 33, 34, 64, 65, 66] {
            for fill in [0x00, 0x02, 0x04, 0x05, 0xFF] {
                let bytes = alloc::vec![fill; len];
                // `x = 0x0202…02` is on both curves, so of these fills only
                // the 33-byte one tagged `0x02` is a point.
                let is_point = (len, fill) == (33, 0x02);
                assert_eq!(
                    Secp256k1::public_key_affine_coords(&bytes).is_ok(),
                    is_point
                );
                assert_eq!(
                    Secp256r1::public_key_affine_coords(&bytes).is_ok(),
                    is_point
                );
                assert_eq!(Secp256k1::parse_compressed_key(&bytes).is_ok(), is_point);
                assert_eq!(Secp256r1::parse_compressed_key(&bytes).is_ok(), is_point);
                assert!(Secp256k1::signature_from_der_low_s(&bytes).is_err());
                assert!(Secp256r1::signature_from_der_low_s(&bytes).is_err());
            }
            if len != 64 {
                assert!(matches!(
                    Secp256r1::normalize_signature_low_s(&alloc::vec![1; len]),
                    Err(SignatureError::InvalidSignatureLength { expected: 64, actual })
                        if actual == len
                ));
            }
        }
        for scalar in [0x00, 0xFF] {
            assert!(matches!(
                Secp256k1::normalize_signature_low_s(&[scalar; 64]),
                Err(SignatureError::VerificationFailed(_))
            ));
        }
    }
}
