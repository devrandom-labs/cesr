//! Canonical JSON wire codec and identifier text conversion for [`CaveatSet`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use keri_codec::{JsonLimits, JsonObjectView, JsonValueView};
use keri_events::acdc::{Acdc, AcdcAttributes, AcdcField};
use keri_events::{BasicPrefix, Identifier, Said};

use super::{
    AudienceScope, AudienceSet, CaveatCore, CaveatError, CaveatSet, CeilingSet, IdentifierText,
    MAX_CAVEAT_AUDIENCES, MAX_CAVEAT_CEILINGS, MAX_CAVEAT_PREFIXES, NumericCeiling, OpBitmask,
    PrefixSet, ResourcePrefix, ResourceScope,
};

const CAVEATS_KEY: &str = "caveats";
const AUDIENCES_KEY: &str = "audiences";
const RESOURCES_KEY: &str = "resources";
const CEILINGS_KEY: &str = "ceilings";
const ALLOWED_OPS_KEY: &str = "allowed_ops";
const NOT_BEFORE_KEY: &str = "not_before_unix_s";
const EXPIRES_AT_KEY: &str = "expires_at_unix_s";
const DEPTH_KEY: &str = "remaining_delegation_depth";
const DIMENSION_KEY: &str = "dimension";
const MAX_VALUE_KEY: &str = "max_value";
const CAVEAT_MEMBERS: [&str; 7] = [
    AUDIENCES_KEY,
    RESOURCES_KEY,
    CEILINGS_KEY,
    ALLOWED_OPS_KEY,
    NOT_BEFORE_KEY,
    EXPIRES_AT_KEY,
    DEPTH_KEY,
];

impl CaveatSet {
    /// Decode the optional `"caveats"` member from an ACDC `a` [`JsonObjectView`].
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError`] if `"caveats"` is present and malformed, contains
    /// unknown fields, exceeds budgets, or is empty/inverted.
    pub fn from_attributes_view(attributes: &JsonObjectView) -> Result<Option<Self>, CaveatError> {
        let Some(raw_caveats) = attributes.get(CAVEATS_KEY) else {
            return Ok(None);
        };
        let view = raw_caveats.as_object().ok_or(CaveatError::MalformedField)?;
        Self::decode_view(view).map(Some)
    }

    /// Extract the optional `"caveats"` member from a deserialized [`Acdc`].
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::UndisclosedAttributes`] if `a` is compacted to a SAID
    /// or `A` aggregate attributes are used, or [`CaveatError`] on malformed caveats.
    pub fn from_acdc(
        credential: &Acdc<'_>,
        limits: JsonLimits,
    ) -> Result<Option<Self>, CaveatError> {
        match credential.attribute_alternate() {
            None => Ok(None),
            Some(AcdcAttributes::Aggregate(_) | AcdcAttributes::Section(AcdcField::Said(_))) => {
                Err(CaveatError::UndisclosedAttributes)
            }
            Some(AcdcAttributes::Section(AcdcField::Block(block))) => {
                let view = JsonObjectView::parse(block.payload().as_bytes(), limits)
                    .map_err(|_err| CaveatError::MalformedField)?;
                Self::from_attributes_view(&view)
            }
        }
    }

    fn decode_view(view: &JsonObjectView) -> Result<Self, CaveatError> {
        reject_unknown_keys(view, &CAVEAT_MEMBERS)?;
        let audiences = decode_array(view, AUDIENCES_KEY, MAX_CAVEAT_AUDIENCES, |item| {
            item.as_str()
                .and_then(IdentifierText::parse)
                .ok_or(CaveatError::MalformedField)
        })?
        .map_or(Ok(AudienceScope::Any), |items| {
            AudienceSet::new(items).map(AudienceScope::Restricted)
        })?;
        let resources = decode_array(view, RESOURCES_KEY, MAX_CAVEAT_PREFIXES, |item| {
            item.as_str()
                .ok_or(CaveatError::MalformedField)
                .and_then(ResourcePrefix::parse)
        })?
        .map_or(Ok(ResourceScope::Unrestricted), |items| {
            PrefixSet::new(items).map(ResourceScope::Prefixes)
        })?;
        let ceilings = match decode_array(view, CEILINGS_KEY, MAX_CAVEAT_CEILINGS, decode_ceiling)?
        {
            Some(items) => CeilingSet::new(items)?,
            None => CeilingSet::empty(),
        };
        let depth_u64 = required_u64(view, DEPTH_KEY)?;
        let remaining_delegation_depth =
            u8::try_from(depth_u64).map_err(|_err| CaveatError::MalformedField)?;
        Self::new(
            audiences,
            resources,
            ceilings,
            CaveatCore {
                allowed_ops: OpBitmask::new(required_u64(view, ALLOWED_OPS_KEY)?),
                not_before_unix_s: required_u64(view, NOT_BEFORE_KEY)?,
                expires_at_unix_s: required_u64(view, EXPIRES_AT_KEY)?,
                remaining_delegation_depth,
            },
        )
    }

    /// Encode this [`CaveatSet`] as a compact canonical JSON object suitable for
    /// embedding under `"caveats"` in an ACDC `a` block.
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::EmptyOrInvertedOnMint`], [`CaveatError::BudgetExceeded`],
    /// or [`CaveatError::InvalidDimensionKey`].
    pub fn encode_json_value(&self) -> Result<String, CaveatError> {
        self.validate_for_mint()?;
        let mut out = String::from("{");
        if let AudienceScope::Restricted(allowed) = &self.audiences {
            write_json_array(&mut out, AUDIENCES_KEY, allowed.as_slice(), |buf, id| {
                write_json_str(buf, &IdentifierText::encode(id));
            });
        }
        if let ResourceScope::Prefixes(allowed) = &self.resources {
            write_json_array(
                &mut out,
                RESOURCES_KEY,
                allowed.as_slice(),
                |buf, prefix| {
                    write_json_str(buf, prefix.as_str());
                },
            );
        }
        if !self.ceilings.is_empty() {
            let mut named: Vec<(&str, u64)> = Vec::with_capacity(self.ceilings.as_slice().len());
            for entry in self.ceilings.as_slice() {
                let name = entry
                    .dimension_name()
                    .ok_or(CaveatError::InvalidDimensionKey)?;
                named.push((name, entry.max_value));
            }
            write_json_array(&mut out, CEILINGS_KEY, &named, |buf, &(name, max_val)| {
                buf.push('{');
                write_json_key(buf, DIMENSION_KEY);
                write_json_str(buf, name);
                buf.push(',');
                write_json_key(buf, MAX_VALUE_KEY);
                write_u64(buf, max_val);
                buf.push('}');
            });
        }
        write_core(&mut out, self.core);
        out.push('}');
        Ok(out)
    }
}

impl IdentifierText {
    pub(crate) fn encode(identifier: &Identifier<'_>) -> String {
        match identifier {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Identifier<'static>> {
        let matter = MatterBuilder::new()
            .from_qualified_base64(text.as_bytes())
            .ok()?;
        if matter.to_qb64().len() != text.len() {
            return None;
        }
        if let Ok(verkey) = matter.clone().narrow::<VerKeyCode>() {
            return Some(Identifier::Basic(BasicPrefix::from_matter(
                verkey.into_static(),
            )));
        }
        matter
            .narrow::<DigestCode>()
            .ok()
            .map(|digest| Identifier::SelfAddressing(Said::from_matter(digest.into_static())))
    }
}

fn reject_unknown_keys(view: &JsonObjectView, allowed: &[&str]) -> Result<(), CaveatError> {
    if view.iter().all(|(key, _)| allowed.contains(&key)) {
        Ok(())
    } else {
        Err(CaveatError::UnknownField)
    }
}

fn required_u64(view: &JsonObjectView, key: &str) -> Result<u64, CaveatError> {
    view.get_u64(key).ok_or(CaveatError::MalformedField)
}

fn decode_array<T>(
    view: &JsonObjectView,
    key: &str,
    limit: usize,
    decode_item: impl Fn(&JsonValueView) -> Result<T, CaveatError>,
) -> Result<Option<Vec<T>>, CaveatError> {
    let Some(value) = view.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let arr = value.as_array().ok_or(CaveatError::MalformedField)?;
    if arr.len() > limit {
        return Err(CaveatError::BudgetExceeded);
    }
    arr.iter()
        .map(decode_item)
        .collect::<Result<Vec<T>, _>>()
        .map(Some)
}

fn decode_ceiling(value: &JsonValueView) -> Result<NumericCeiling, CaveatError> {
    let obj = value.as_object().ok_or(CaveatError::MalformedField)?;
    reject_unknown_keys(obj, &[DIMENSION_KEY, MAX_VALUE_KEY])?;
    let dim = obj
        .get_str(DIMENSION_KEY)
        .ok_or(CaveatError::MalformedField)?;
    NumericCeiling::new(dim, required_u64(obj, MAX_VALUE_KEY)?)
}

fn write_core(out: &mut String, core: CaveatCore) {
    write_json_key(out, ALLOWED_OPS_KEY);
    write_u64(out, core.allowed_ops.bits);
    out.push(',');
    write_json_key(out, NOT_BEFORE_KEY);
    write_u64(out, core.not_before_unix_s);
    out.push(',');
    write_json_key(out, EXPIRES_AT_KEY);
    write_u64(out, core.expires_at_unix_s);
    out.push(',');
    write_json_key(out, DEPTH_KEY);
    write_u64(out, u64::from(core.remaining_delegation_depth));
}

fn write_json_array<T>(
    out: &mut String,
    key: &str,
    items: &[T],
    write_item: impl Fn(&mut String, &T),
) {
    write_json_key(out, key);
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_item(out, item);
    }
    out.push_str("],");
}

fn write_json_key(out: &mut String, key: &str) {
    write_json_str(out, key);
    out.push(':');
}

fn write_json_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

fn write_u64(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}
