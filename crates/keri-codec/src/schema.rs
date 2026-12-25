//! Schema verification for V1 ACDC credentials.
//!
//! Provides `#![no_std]` + `alloc` SAID-pinned schemas ([`SaidPinnedSchema`])
//! and optional local Draft 7 / Draft 2020-12 JSON Schema validators
//! ([`VerifiedSchema`], `feature = "jsonschema"`). Neither validator uses an
//! HTTP or filesystem resolver; schemas arrive as exact host-supplied bytes (or
//! pre-pinned SAIDs) checked against `$id`.

use alloc::{string::String, string::ToString};

use keri_events::Said;
use keri_events::acdc::{Acdc, AcdcField};
#[cfg(feature = "jsonschema")]
use serde_json::Value;

use crate::codec::field::Field;
use crate::codec::scanner::Scanner;
use crate::error::CodecError;
use crate::json_view::JsonObjectView;
use crate::said::infer_digest_code;
use crate::{Deserialize, JsonLimits, SadCodes};

const MAX_SCHEMA_BYTES: usize = 1_048_576;
const MAX_CREDENTIAL_BYTES: usize = 1_048_576;
const MAX_JSON_DEPTH: usize = 128;

/// Which disclosure forms a schema validation pass admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaDisclosure {
    /// Only inline expanded sections (or absent `a` on untargeted Dossiers)
    /// are admitted.
    ///
    /// Compacted SAID strings and `A` aggregates are rejected with
    /// [`SchemaError::UnsupportedDisclosure`].
    ExpandedOnly,
    /// Graduated disclosure admitting compacted section SAID strings.
    ///
    /// Under [`VerifiedSchema`], compacted strings proceed to JSON Schema
    /// validation so `oneOf` schemas decide whether a compact string is
    /// permitted; `A` aggregates remain unsupported without an aggregate proof.
    Graduated,
}

/// Why a supplied schema or credential failed the schema boundary.
#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    /// Canonical JSON or SAID validation failed.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The schema lacks a string `$id` SAID or a supported `$schema` dialect marker.
    #[error(
        "schema requires a `$id` SAID and a supported Draft 7 or Draft 2020-12 `$schema` marker"
    )]
    Header,
    /// Schema document failed local JSON Schema compilation.
    #[error("invalid JSON Schema: {0}")]
    InvalidSchema(String),
    /// Credential's `s` does not name this [`VerifiedSchema`].
    #[error("credential schema SAID does not match supplied schema")]
    SchemaMismatch,
    /// Credential's `s` does not name this [`SaidPinnedSchema`].
    #[error("credential schema SAID does not match pinned schema")]
    CredentialSchemaMismatch,
    /// The selected profile needs an `s` SAID, not an inline schema block.
    #[error("inline credential schema block is outside the selected verification profile")]
    UnsupportedSchemaForm,
    /// Aggregate or compacted sections are outside the selected disclosure policy.
    #[error("aggregate or referenced sections are outside the selected verification profile")]
    UnsupportedDisclosure,
    /// Credential JSON violates the supplied JSON Schema.
    #[error("credential violates the supplied JSON Schema: {0}")]
    InvalidCredential(String),
    /// A selected hard bound was exceeded before schema compilation or validation.
    #[error("schema or credential resource limit exceeded")]
    ResourceLimit,
    /// External or recursive schema resolution is outside this local profile.
    #[error(
        "schema reference (`$ref` / `$dynamicRef` / `$recursiveRef`) is outside the selected local profile"
    )]
    UnsupportedReference,
}

/// Common schema-boundary contract shared by [`SaidPinnedSchema`] (`alloc`)
/// and [`VerifiedSchema`] (`jsonschema`).
pub trait CredentialSchema {
    /// Verified SAID (`$id`) of this schema.
    fn said(&self) -> &Said<'static>;

    /// Validate one exact V1 ACDC body under [`SchemaDisclosure::ExpandedOnly`].
    ///
    /// # Errors
    ///
    /// Rejects malformed ACDC, wrong schema reference, unsupported inline
    /// schema form, compacted/aggregate sections, or schema violations.
    fn validate_credential(
        &self,
        raw: &[u8],
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError> {
        self.validate_credential_with_disclosure(raw, SchemaDisclosure::ExpandedOnly, limits)
    }

    /// Validate one exact V1 ACDC body under `disclosure`.
    ///
    /// # Errors
    ///
    /// Rejects malformed ACDC, wrong schema reference, unsupported inline
    /// schema form, disclosure forms outside `disclosure`, or schema violations.
    fn validate_credential_with_disclosure(
        &self,
        raw: &[u8],
        disclosure: SchemaDisclosure,
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError>;
}

/// A `#![no_std]` + `alloc` schema verifier pinned by verified `$id` SAID.
///
/// Enforces canonical ACDC deserialization, outer and nested section SAIDs,
/// exact `s` SAID matching against the pinned schema SAID, and the selected
/// [`SchemaDisclosure`] rule without pulling a runtime JSON Schema engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaidPinnedSchema {
    said: Said<'static>,
}

impl SaidPinnedSchema {
    /// Pin a trusted schema SAID directly.
    #[must_use]
    pub const fn from_said(said: Said<'static>) -> Self {
        Self { said }
    }

    /// Parse canonical schema JSON bytes, verify its `$id` SAID over `raw`, and
    /// pin the verified schema SAID without compiling a JSON Schema validator.
    ///
    /// # Errors
    ///
    /// Rejects oversized/over-deep inputs, non-canonical JSON, missing or
    /// non-digest `$id`, or `$id` SAID mismatches.
    pub fn from_schema_bytes(raw: &[u8], limits: JsonLimits) -> Result<Self, SchemaError> {
        if raw.len() > MAX_SCHEMA_BYTES || limits.max_depth > MAX_JSON_DEPTH {
            return Err(SchemaError::ResourceLimit);
        }
        let mut scan = Scanner::with_budget(raw, limits.into());
        scan.object_value_span()?;
        scan.finish().map_err(CodecError::from)?;

        let view = JsonObjectView::parse(raw, limits)?;
        let said_text = view.get_str("$id").ok_or(SchemaError::Header)?;
        if said_text.is_empty() {
            return Err(SchemaError::Header);
        }
        let code = infer_digest_code(said_text).map_err(CodecError::from)?;
        let config = SadCodes::from_pairs(&[("$id", code)])
            .map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        config.verify(raw)?;
        let said = Field::new("$id", said_text)
            .decode::<Said>()
            .map_err(CodecError::from)?
            .into_static();
        Ok(Self { said })
    }

    /// The pinned schema SAID (`$id`).
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }
}

fn check_credential_disclosure(
    credential: &Acdc<'_>,
    disclosure: SchemaDisclosure,
) -> Result<(), SchemaError> {
    if credential.aggregate_attributes().is_some() {
        return Err(SchemaError::UnsupportedDisclosure);
    }
    if disclosure == SchemaDisclosure::ExpandedOnly
        && (matches!(credential.attributes(), Some(AcdcField::Said(_)))
            || matches!(credential.edges(), Some(AcdcField::Said(_)))
            || matches!(credential.rules(), Some(AcdcField::Said(_))))
    {
        return Err(SchemaError::UnsupportedDisclosure);
    }
    Ok(())
}

impl CredentialSchema for SaidPinnedSchema {
    fn said(&self) -> &Said<'static> {
        &self.said
    }

    fn validate_credential_with_disclosure(
        &self,
        raw: &[u8],
        disclosure: SchemaDisclosure,
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError> {
        if raw.len() > MAX_CREDENTIAL_BYTES || limits.max_depth > MAX_JSON_DEPTH {
            return Err(SchemaError::ResourceLimit);
        }
        let credential = Acdc::deserialize(raw, limits)?;
        match credential.schema() {
            AcdcField::Said(said) if said == &self.said => {}
            AcdcField::Said(_) => return Err(SchemaError::CredentialSchemaMismatch),
            AcdcField::Block(_) => return Err(SchemaError::UnsupportedSchemaForm),
        }
        check_credential_disclosure(&credential, disclosure)?;
        Ok(credential)
    }
}

#[cfg(feature = "jsonschema")]
#[derive(Clone, Copy)]
enum SchemaDialect {
    Draft7,
    Draft202012,
}

#[cfg(feature = "jsonschema")]
impl SchemaDialect {
    fn from_marker(marker: &str) -> Option<Self> {
        match marker {
            "http://json-schema.org/draft-07/schema#"
            | "https://json-schema.org/draft-07/schema#" => Some(Self::Draft7),
            "https://json-schema.org/draft/2020-12/schema"
            | "http://json-schema.org/draft/2020-12/schema"
            | "https://json-schema.org/draft/2020-12/schema#"
            | "http://json-schema.org/draft/2020-12/schema#" => Some(Self::Draft202012),
            _ => None,
        }
    }

    fn compile(self, value: &Value) -> Result<jsonschema::Validator, SchemaError> {
        match self {
            Self::Draft7 => jsonschema::draft7::new(value),
            Self::Draft202012 => jsonschema::draft202012::new(value),
        }
        .map_err(|e| SchemaError::InvalidSchema(e.to_string()))
    }
}

/// A schema whose `$id` SAID and JSON Schema grammar have been checked locally.
///
/// Supports Draft 7 and Draft 2020-12 with no network or filesystem resolver.
#[cfg(feature = "jsonschema")]
pub struct VerifiedSchema {
    said: Said<'static>,
    validator: jsonschema::Validator,
}

#[cfg(feature = "jsonschema")]
impl VerifiedSchema {
    /// Parse canonical schema bytes, verify `$id`, and compile Draft 7 or
    /// Draft 2020-12 locally.
    ///
    /// # Errors
    ///
    /// Returns a typed grammar, SAID, dialect, reference, or schema compilation
    /// error.
    pub fn from_bytes(raw: &[u8], limits: JsonLimits) -> Result<Self, SchemaError> {
        if raw.len() > MAX_SCHEMA_BYTES || limits.max_depth > MAX_JSON_DEPTH {
            return Err(SchemaError::ResourceLimit);
        }
        let mut scan = Scanner::with_budget(raw, limits.into());
        scan.object_value_span()?;
        scan.finish().map_err(CodecError::from)?;
        let value: Value =
            serde_json::from_slice(raw).map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        if has_reference(&value) {
            return Err(SchemaError::UnsupportedReference);
        }
        let said_text = value
            .get("$id")
            .and_then(Value::as_str)
            .ok_or(SchemaError::Header)?;
        let dialect_marker = value
            .get("$schema")
            .and_then(Value::as_str)
            .ok_or(SchemaError::Header)?;
        let dialect = SchemaDialect::from_marker(dialect_marker).ok_or(SchemaError::Header)?;
        let code = infer_digest_code(said_text).map_err(CodecError::from)?;
        let config = SadCodes::from_pairs(&[("$id", code)])
            .map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        config.verify(raw)?;
        let said = Field::new("$id", said_text)
            .decode::<Said>()
            .map_err(CodecError::from)?
            .into_static();
        let validator = dialect.compile(&value)?;
        Ok(Self { said, validator })
    }

    /// Schema SAID whose verified bytes and validator back this value.
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// Validate one exact V1 ACDC body under this schema using
    /// [`SchemaDisclosure::ExpandedOnly`].
    ///
    /// # Errors
    ///
    /// Rejects malformed ACDC, wrong schema reference, unsupported inline
    /// schema form, compacted/aggregate attributes, or any JSON Schema instance
    /// violation.
    pub fn validate_credential(
        &self,
        raw: &[u8],
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError> {
        self.validate_credential_with_disclosure(raw, SchemaDisclosure::ExpandedOnly, limits)
    }

    /// Validate one exact V1 ACDC body under this schema and the selected
    /// [`SchemaDisclosure`] policy.
    ///
    /// # Errors
    ///
    /// Rejects malformed ACDC, wrong schema reference, unsupported inline
    /// schema form, disclosure forms outside `disclosure`, or any JSON Schema
    /// instance violation.
    pub fn validate_credential_with_disclosure(
        &self,
        raw: &[u8],
        disclosure: SchemaDisclosure,
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError> {
        if raw.len() > MAX_CREDENTIAL_BYTES || limits.max_depth > MAX_JSON_DEPTH {
            return Err(SchemaError::ResourceLimit);
        }
        let credential = Acdc::deserialize(raw, limits)?;
        match credential.schema() {
            AcdcField::Said(said) if said == &self.said => {}
            AcdcField::Said(_) => return Err(SchemaError::SchemaMismatch),
            AcdcField::Block(_) => return Err(SchemaError::UnsupportedSchemaForm),
        }
        check_credential_disclosure(&credential, disclosure)?;
        let value: Value = serde_json::from_slice(raw)
            .map_err(|e| SchemaError::InvalidCredential(e.to_string()))?;
        self.validator
            .validate(&value)
            .map_err(|e| SchemaError::InvalidCredential(e.to_string()))?;
        Ok(credential)
    }
}

#[cfg(feature = "jsonschema")]
impl CredentialSchema for VerifiedSchema {
    fn said(&self) -> &Said<'static> {
        &self.said
    }

    fn validate_credential_with_disclosure(
        &self,
        raw: &[u8],
        disclosure: SchemaDisclosure,
        limits: JsonLimits,
    ) -> Result<Acdc<'static>, SchemaError> {
        Self::validate_credential_with_disclosure(self, raw, disclosure, limits)
    }
}

#[cfg(feature = "jsonschema")]
fn has_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            map.contains_key("$ref")
                || map.contains_key("$dynamicRef")
                || map.contains_key("$recursiveRef")
                || map.values().any(has_reference)
        }
        Value::Array(items) => items.iter().any(has_reference),
        _ => false,
    }
}
