//! JSON Web Key form of verification keys, with RFC 7638 thumbprints.
//!
//! Covers `OKP` Ed25519 (RFC 8037), `EC` P-256 (RFC 7518) and secp256k1
//! (RFC 8812), and `AKP` ML-DSA (RFC 9964).
//!
//! Public keys only: a JWK carrying private key material is rejected, not
//! stripped, since its presence means a secret has already leaked.

mod json;

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use crate::core::layout::{MlDsa44KeySpec, MlDsa65KeySpec, MlDsa87KeySpec, PrimitiveCodeSpec};
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::VerKeyCode;
use crate::core::primitives::Verfer;
use crate::crypto::algo::{
    ExactBytes, KeyTransferability, MlDsaParameterSet, Secp256k1, Secp256r1, SignatureAlgorithm,
};
use crate::crypto::ecdsa::EcAffineCoords;
use crate::crypto::error::{ByteLengthError, KeyError, SignatureError};
use crate::crypto::material::FixedBytes;

use json::{JsonReader, JsonValue, MAX_DEPTH};

/// Member names that carry private key material (RFC 7518 §6.2.2, RFC 8037
/// §2, RFC 9964).
const PRIVATE_MEMBERS: [&str; 2] = ["d", "priv"];

/// A verification key does not convert to or from a JWK.
#[derive(Debug, thiserror::Error)]
pub enum JwkError {
    /// The JWK holds a private key member (`d` or `priv`).
    #[error("JWK holds private key material")]
    PrivateKeyMaterialRejected,
    /// A member name occurs twice, which parsers resolve differently.
    #[error("JWK member {field:?} is duplicated")]
    DuplicateField {
        /// The repeated member name.
        field: String,
    },
    /// A member the key type requires is absent.
    #[error("JWK member {field:?} is missing")]
    MissingField {
        /// The absent member name.
        field: &'static str,
    },
    /// A member that must be a string holds another JSON value.
    #[error("JWK member {field:?} is not a string")]
    NotAString {
        /// The member name.
        field: &'static str,
    },
    /// The text is not one well-formed JSON object.
    #[error("JWK is not a well-formed JSON object")]
    MalformedJson,
    /// A member value nests arrays or objects too deeply.
    #[error("JWK member nests deeper than {max} levels")]
    NestingTooDeep {
        /// The deepest nesting accepted.
        max: usize,
    },
    /// A key member is not canonical base64url without padding.
    #[error("JWK key member is not unpadded base64url")]
    InvalidBase64Url,
    /// The `kty` is none of `OKP`, `EC` and `AKP`.
    #[error("JWK key type is unsupported")]
    UnsupportedKeyType,
    /// The curve or algorithm has no counterpart here, or the `alg` member
    /// names another algorithm than the key's.
    #[error("JWK curve or algorithm is unsupported")]
    UnsupportedCurveOrAlg,
    /// The key bytes are not a valid public key of their algorithm.
    #[error(transparent)]
    InvalidKeyMaterial(#[from] KeyError),
}

/// A public JSON Web Key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicJwk {
    /// `OKP` key on `Ed25519`: the RFC 8032 public key.
    OkpEd25519([u8; 32]),
    /// `EC` key on `P-256`.
    EcP256(EcAffineCoords),
    /// `EC` key on `secp256k1`.
    EcSecp256k1(EcAffineCoords),
    /// `AKP` key for `ML-DSA-44`, which this crate carries but does not
    /// verify with.
    AkpMlDsa44(FixedBytes<{ MlDsa44KeySpec::RAW_BYTES }>),
    /// `AKP` key for `ML-DSA-65`.
    AkpMlDsa65(FixedBytes<{ MlDsa65KeySpec::RAW_BYTES }>),
    /// `AKP` key for `ML-DSA-87`.
    AkpMlDsa87(FixedBytes<{ MlDsa87KeySpec::RAW_BYTES }>),
}

impl PublicJwk {
    /// The JWK of a CESR verification key. Whether the key is transferable
    /// has no JWK form and is dropped.
    ///
    /// # Errors
    ///
    /// [`JwkError::UnsupportedCurveOrAlg`] for a key algorithm without a JWK
    /// form here, or [`JwkError::InvalidKeyMaterial`] for bytes that are not
    /// a valid key.
    pub fn from_verfer(verfer: &Verfer<'_>) -> Result<Self, JwkError> {
        if matches!(verfer.code(), VerKeyCode::MlDsa44 | VerKeyCode::MlDsa44N) {
            return Self::ml_dsa_44(verfer.raw());
        }
        SignatureAlgorithm::from_verkey(*verfer.code())
            .ok_or(JwkError::UnsupportedCurveOrAlg)
            .and_then(|algorithm| Self::from_raw(algorithm, verfer.raw()))
    }

    /// The CESR verification key of this JWK, which carries no
    /// transferability of its own.
    ///
    /// # Errors
    ///
    /// [`JwkError::InvalidKeyMaterial`] when the key bytes are not a valid
    /// key.
    pub fn to_verfer(
        &self,
        transferability: KeyTransferability,
    ) -> Result<Verfer<'static>, JwkError> {
        let verfer = match self {
            Self::OkpEd25519(key) => {
                SignatureAlgorithm::Ed25519.verfer_from_raw(key, transferability)
            }
            Self::EcP256(point) => SignatureAlgorithm::Secp256r1.verfer_from_raw(
                &Secp256r1::public_key_from_affine_coords(&point.x, &point.y)?,
                transferability,
            ),
            Self::EcSecp256k1(point) => SignatureAlgorithm::Secp256k1.verfer_from_raw(
                &Secp256k1::public_key_from_affine_coords(&point.x, &point.y)?,
                transferability,
            ),
            Self::AkpMlDsa44(key) => Self::ml_dsa_44_verfer(key, transferability),
            Self::AkpMlDsa65(key) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65)
                .verfer_from_raw(key.as_slice(), transferability),
            Self::AkpMlDsa87(key) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87)
                .verfer_from_raw(key.as_slice(), transferability),
        };
        Ok(verfer?)
    }

    /// Built apart from [`SignatureAlgorithm`], which names only algorithms
    /// this crate verifies.
    fn ml_dsa_44_verfer(
        key: &FixedBytes<{ MlDsa44KeySpec::RAW_BYTES }>,
        transferability: KeyTransferability,
    ) -> Result<Verfer<'static>, KeyError> {
        let code = match transferability {
            KeyTransferability::Transferable => VerKeyCode::MlDsa44,
            KeyTransferability::NonTransferable => VerKeyCode::MlDsa44N,
        };
        MatterBuilder::new()
            .with_code(code)
            .with_raw(key.as_slice().to_vec())
            .map_err(|e| KeyError::BuildFailed(e.to_string()))?
            .build()
            .map_err(|e| KeyError::BuildFailed(e.to_string()))
    }

    /// The JOSE `alg` value signatures by this key carry.
    #[must_use]
    pub const fn jose_alg(&self) -> &'static str {
        match self {
            Self::OkpEd25519(_) => "EdDSA",
            Self::EcP256(_) => "ES256",
            Self::EcSecp256k1(_) => "ES256K",
            Self::AkpMlDsa44(_) => "ML-DSA-44",
            Self::AkpMlDsa65(_) => "ML-DSA-65",
            Self::AkpMlDsa87(_) => "ML-DSA-87",
        }
    }

    /// The RFC 7638 §3 thumbprint input: the required members alone, in
    /// lexicographic order, without whitespace.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        match self {
            Self::OkpEd25519(key) => format!(
                r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(key)
            ),
            Self::EcP256(point) => Self::ec_json("P-256", point),
            Self::EcSecp256k1(point) => Self::ec_json("secp256k1", point),
            Self::AkpMlDsa44(key) => self.akp_json(key.as_slice()),
            Self::AkpMlDsa65(key) => self.akp_json(key.as_slice()),
            Self::AkpMlDsa87(key) => self.akp_json(key.as_slice()),
        }
    }

    /// The RFC 7638 SHA-256 thumbprint.
    #[must_use]
    pub fn thumbprint_sha256_bytes(&self) -> [u8; 32] {
        Sha256::digest(self.to_canonical_json()).into()
    }

    /// The RFC 7638 SHA-256 thumbprint in base64url without padding.
    #[must_use]
    pub fn thumbprint_sha256_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.thumbprint_sha256_bytes())
    }

    /// Reads a public JWK. Members the key does not need, such as `kid` or
    /// `key_ops`, are checked for well-formedness and ignored.
    ///
    /// # Errors
    ///
    /// [`JwkError::PrivateKeyMaterialRejected`] for a `d` or `priv` member,
    /// and otherwise the [`JwkError`] naming what is malformed, missing or
    /// unsupported.
    pub fn from_json_str(json: &str) -> Result<Self, JwkError> {
        let members = JwkMembers::parse(json)?;
        let key = match members.required("kty")? {
            "OKP" => match members.required("crv")? {
                "Ed25519" => Self::from_raw(SignatureAlgorithm::Ed25519, &members.bytes("x")?),
                _ => Err(JwkError::UnsupportedCurveOrAlg),
            },
            "EC" => match members.required("crv")? {
                "P-256" => {
                    let point = members.point()?;
                    Secp256r1::public_key_from_affine_coords(&point.x, &point.y)?;
                    Ok(Self::EcP256(point))
                }
                "secp256k1" => {
                    let point = members.point()?;
                    Secp256k1::public_key_from_affine_coords(&point.x, &point.y)?;
                    Ok(Self::EcSecp256k1(point))
                }
                _ => Err(JwkError::UnsupportedCurveOrAlg),
            },
            "AKP" => match members.required("alg")? {
                "ML-DSA-44" => Self::ml_dsa_44(&members.bytes("pub")?),
                "ML-DSA-65" => Self::from_raw(
                    SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
                    &members.bytes("pub")?,
                ),
                "ML-DSA-87" => Self::from_raw(
                    SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
                    &members.bytes("pub")?,
                ),
                _ => Err(JwkError::UnsupportedCurveOrAlg),
            },
            _ => Err(JwkError::UnsupportedKeyType),
        }?;
        if members.text("alg")?.is_none_or(|alg| key.signs_as(alg)) {
            Ok(key)
        } else {
            Err(JwkError::UnsupportedCurveOrAlg)
        }
    }

    /// Whether `alg` names this key's algorithm. RFC 9864 registers
    /// `Ed25519` as the fully-specified name of `EdDSA` with this curve.
    fn signs_as(&self, alg: &str) -> bool {
        alg == self.jose_alg() || (matches!(self, Self::OkpEd25519(_)) && alg == "Ed25519")
    }

    fn from_raw(algorithm: SignatureAlgorithm, raw: &[u8]) -> Result<Self, JwkError> {
        algorithm.validate_public_key(raw)?;
        Ok(match algorithm {
            SignatureAlgorithm::Ed25519 => Self::OkpEd25519(
                *raw.public_key_array()
                    .map_err(|e: SignatureError| KeyError::InvalidPublicKey(e.to_string()))?,
            ),
            SignatureAlgorithm::Secp256r1 => {
                Self::EcP256(Secp256r1::public_key_affine_coords(raw)?)
            }
            SignatureAlgorithm::Secp256k1 => {
                Self::EcSecp256k1(Secp256k1::public_key_affine_coords(raw)?)
            }
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65) => {
                Self::AkpMlDsa65(FixedBytes::copy_from_slice(raw).map_err(Self::ill_sized)?)
            }
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87) => {
                Self::AkpMlDsa87(FixedBytes::copy_from_slice(raw).map_err(Self::ill_sized)?)
            }
            SignatureAlgorithm::SlhDsa(_) => return Err(JwkError::UnsupportedCurveOrAlg),
        })
    }

    fn ml_dsa_44(raw: &[u8]) -> Result<Self, JwkError> {
        Ok(Self::AkpMlDsa44(
            FixedBytes::copy_from_slice(raw).map_err(Self::ill_sized)?,
        ))
    }

    fn ill_sized(error: ByteLengthError) -> KeyError {
        KeyError::InvalidPublicKey(error.to_string())
    }

    fn ec_json(curve: &str, point: &EcAffineCoords) -> String {
        format!(
            r#"{{"crv":"{curve}","kty":"EC","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(point.x),
            URL_SAFE_NO_PAD.encode(point.y)
        )
    }

    fn akp_json(&self, key: &[u8]) -> String {
        format!(
            r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
            self.jose_alg(),
            URL_SAFE_NO_PAD.encode(key)
        )
    }
}

/// The members of a JWK object, free of duplicates and private key members.
struct JwkMembers(BTreeMap<String, JsonValue>);

impl JwkMembers {
    fn parse(json: &str) -> Result<Self, JwkError> {
        let mut reader = JsonReader::new(json);
        let mut members = BTreeMap::new();
        reader.object(|value, name| {
            // Rejected before its value is read, so the secret is never copied.
            if PRIVATE_MEMBERS.contains(&name.as_str()) {
                return Err(JwkError::PrivateKeyMaterialRejected);
            }
            match members.entry(name) {
                Entry::Occupied(member) => Err(JwkError::DuplicateField {
                    field: member.key().clone(),
                }),
                Entry::Vacant(member) => {
                    member.insert(value.value(MAX_DEPTH)?);
                    Ok(())
                }
            }
        })?;
        reader.finish()?;
        Ok(Self(members))
    }

    fn text(&self, field: &'static str) -> Result<Option<&str>, JwkError> {
        match self.0.get(field) {
            None => Ok(None),
            Some(JsonValue::Text(text)) => Ok(Some(text)),
            Some(JsonValue::Other) => Err(JwkError::NotAString { field }),
        }
    }

    fn required(&self, field: &'static str) -> Result<&str, JwkError> {
        self.text(field)?.ok_or(JwkError::MissingField { field })
    }

    fn bytes(&self, field: &'static str) -> Result<Vec<u8>, JwkError> {
        URL_SAFE_NO_PAD
            .decode(self.required(field)?)
            .map_err(|_err| JwkError::InvalidBase64Url)
    }

    /// The `x` and `y` members, each the curve's full field size (RFC 7518
    /// §6.2.1.2).
    fn point(&self) -> Result<EcAffineCoords, JwkError> {
        let coordinate = |field| {
            <[u8; 32]>::try_from(self.bytes(field)?).map_err(|bytes| {
                let error = ByteLengthError {
                    expected: 32,
                    actual: bytes.len(),
                };
                JwkError::from(KeyError::InvalidPublicKey(error.to_string()))
            })
        };
        Ok(EcAffineCoords {
            x: coordinate("x")?,
            y: coordinate("y")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    fn okp_with(member: &str) -> Result<PublicJwk, JwkError> {
        PublicJwk::from_json_str(&format!(
            r#"{{"kty":"OKP","crv":"Ed25519","x":"{X}",{member}}}"#
        ))
    }

    #[test]
    fn ignores_well_formed_metadata_of_every_json_type() {
        let plain = PublicJwk::from_json_str(&format!(
            " {{ \"kty\" : \"OKP\",\n\t\"crv\":\"Ed\\u00325519\",\r\"x\":\"{X}\" }} "
        ))
        .unwrap();
        for member in [
            r#""key_ops":["verify"]"#,
            r#""ext":true"#,
            r#""ext":null"#,
            r#""exp":-0.5e+10"#,
            r#""n":0"#,
            r#""meta":{"d":[1,{"priv":[]}],"e":{}}"#,
            r#""kid":"\ud83d\ude00\"\\\/\b\f\n\r\t""#,
            r#""alg":"EdDSA""#,
            r#""alg":"Ed25519""#,
        ] {
            assert_eq!(okp_with(member).unwrap(), plain, "{member}");
        }
    }

    #[test]
    fn rejects_malformed_json() {
        for member in [
            r#""a":01"#,
            r#""a":1."#,
            r#""a":.5"#,
            r#""a":1e"#,
            r#""a":-"#,
            r#""a":+1"#,
            r#""a":tru"#,
            r#""a":[1,]"#,
            r#""a":{"b"}"#,
            r#""a":"\x""#,
            r#""a":"\u12""#,
            r#""a":"\u+123""#,
            r#""a":"\ud83d""#,
            r#""a":"\ud83d\u0041""#,
            r#""a":"\ude00\ud83d""#,
            "\"a\":\"\n\"",
            r#""a":1,"#,
            r#""a":"#,
            "",
        ] {
            assert!(
                matches!(okp_with(member), Err(JwkError::MalformedJson)),
                "{member}"
            );
        }
        for json in ["", "[]", "{", "{}{}", "null", "{\"kty\":\"OKP\"} x"] {
            assert!(
                matches!(PublicJwk::from_json_str(json), Err(JwkError::MalformedJson)),
                "{json}"
            );
        }
    }

    #[test]
    fn bounds_nesting_depth() {
        let nested = |depth: usize| {
            okp_with(&format!(
                r#""a":{}{}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            ))
        };
        assert!(nested(MAX_DEPTH).is_ok());
        for depth in [MAX_DEPTH + 1, 100_000] {
            assert!(matches!(
                nested(depth),
                Err(JwkError::NestingTooDeep { max: MAX_DEPTH })
            ));
        }
    }

    #[test]
    fn sees_through_escaped_member_names() {
        assert!(matches!(
            okp_with(r#""\u0064":"AAAA""#),
            Err(JwkError::PrivateKeyMaterialRejected)
        ));
        assert!(matches!(
            okp_with(r#""\u0070riv":null"#),
            Err(JwkError::PrivateKeyMaterialRejected)
        ));
        assert!(matches!(
            okp_with(r#""\u0078":"AAAA""#),
            Err(JwkError::DuplicateField { field }) if field == "x"
        ));
    }

    #[test]
    fn names_missing_mistyped_and_unsupported_members() {
        let read = PublicJwk::from_json_str;
        assert!(matches!(
            read("{}"),
            Err(JwkError::MissingField { field: "kty" })
        ));
        assert!(matches!(
            read(r#"{"kty":"OKP","crv":"Ed25519"}"#),
            Err(JwkError::MissingField { field: "x" })
        ));
        assert!(matches!(
            read(r#"{"kty":"OKP","crv":"Ed25519","x":7}"#),
            Err(JwkError::NotAString { field: "x" })
        ));
        assert!(matches!(
            read(r#"{"kty":"oct","k":"AAAA"}"#),
            Err(JwkError::UnsupportedKeyType)
        ));
        for json in [
            r#"{"kty":"OKP","crv":"X25519","x":"AAAA"}"#,
            r#"{"kty":"EC","crv":"P-384","x":"AAAA","y":"AAAA"}"#,
            r#"{"kty":"AKP","alg":"SLH-DSA-SHAKE-128s","pub":"AAAA"}"#,
        ] {
            assert!(matches!(read(json), Err(JwkError::UnsupportedCurveOrAlg)));
        }
        assert!(matches!(
            okp_with(r#""alg":"ES256""#),
            Err(JwkError::UnsupportedCurveOrAlg)
        ));
    }

    #[test]
    fn rejects_non_canonical_base64url_and_ill_sized_keys() {
        for x in [
            format!("{X}="),
            X.replace('_', "/"),
            format!("{}p", &X[..42]),
        ] {
            assert!(matches!(
                PublicJwk::from_json_str(&format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}"#)),
                Err(JwkError::InvalidBase64Url)
            ));
        }
        for json in [
            r#"{"kty":"OKP","crv":"Ed25519","x":"AAAA"}"#,
            r#"{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}"#,
            r#"{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}"#,
            r#"{"kty":"AKP","alg":"ML-DSA-87","pub":""}"#,
        ] {
            assert!(matches!(
                PublicJwk::from_json_str(json),
                Err(JwkError::InvalidKeyMaterial(KeyError::InvalidPublicKey(_)))
            ));
        }
    }

    /// RFC 7517 Appendix A.1 P-256 key.
    #[test]
    fn reads_the_rfc7517_p256_key_and_rejects_it_off_curve() {
        let jwk = |curve: &str, y: &str| {
            PublicJwk::from_json_str(&format!(
                r#"{{"kty":"EC","crv":"{curve}","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"{y}","use":"enc","kid":"1"}}"#
            ))
        };
        let y = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
        assert!(matches!(jwk("P-256", y), Ok(PublicJwk::EcP256(_))));
        assert!(matches!(
            jwk("secp256k1", y),
            Err(JwkError::InvalidKeyMaterial(_))
        ));
        assert!(matches!(
            jwk("P-256", X),
            Err(JwkError::InvalidKeyMaterial(_))
        ));
    }

    proptest! {
        #[test]
        fn arbitrary_text_never_panics(json in r#"[\[\]{}:,"\\ud0-9eE+.a-z -]{0,64}"#) {
            prop_assert!(PublicJwk::from_json_str(&json).is_err());
        }
    }
}
