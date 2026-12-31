//! Whitespace-tolerant RFC 8259 JSON object reader (`#![no_std]` + `alloc`).
//!
//! Backed by `serde_json` (`#![no_std]` + `alloc`) with a bounded
//! [`DeserializeSeed`] visitor enforcing [`JsonLimits`] (with container depth
//! capped at [`MostCompactForm::MAX_DEPTH`]) and post-unescape unique object
//! keys.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};

use crate::compact::MostCompactForm;
use crate::error::{CodecError, DeserializeError};
use crate::traits::JsonLimits;

const ARBITRARY_PRECISION_NUMBER_KEY: &str = "$serde_json::private::Number";

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonNumber {
    Unsigned(u64),
    Negative(i64),
    Other,
}

impl JsonNumber {
    fn from_serde_number(number: &serde_json::Number) -> Self {
        number.as_u64().map_or_else(
            || number.as_i64().map_or(Self::Other, Self::Negative),
            Self::Unsigned,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValueRepr {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValueView>),
    Object(JsonObjectView),
}

/// Read-only view of one RFC 8259 JSON value inside a [`JsonObjectView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonValueView(JsonValueRepr);

impl JsonValueView {
    /// Borrow as a string iff this value is a JSON string.
    #[must_use]
    pub const fn as_str(&self) -> Option<&str> {
        match &self.0 {
            JsonValueRepr::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Extract as `u64` iff this value is an integer JSON number in `0..=u64::MAX`.
    #[must_use]
    pub const fn as_u64(&self) -> Option<u64> {
        match &self.0 {
            JsonValueRepr::Number(JsonNumber::Unsigned(value)) => Some(*value),
            _ => None,
        }
    }

    /// Extract as `i64` iff this value is an integer JSON number in `i64::MIN..=i64::MAX`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match &self.0 {
            JsonValueRepr::Number(JsonNumber::Unsigned(value)) => i64::try_from(*value).ok(),
            JsonValueRepr::Number(JsonNumber::Negative(value)) => Some(*value),
            _ => None,
        }
    }

    /// Extract as `bool` iff this value is a JSON boolean.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match &self.0 {
            JsonValueRepr::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    /// Borrow elements iff this value is a JSON array.
    #[must_use]
    pub const fn as_array(&self) -> Option<&[Self]> {
        match &self.0 {
            JsonValueRepr::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Borrow nested map iff this value is a JSON object.
    #[must_use]
    pub const fn as_object(&self) -> Option<&JsonObjectView> {
        match &self.0 {
            JsonValueRepr::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Whether this value is JSON `null`.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self.0, JsonValueRepr::Null)
    }
}

/// Read-only view of a parsed RFC 8259 JSON object with unique unescaped keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonObjectView {
    members: BTreeMap<String, JsonValueView>,
}

impl JsonObjectView {
    /// Parse one RFC 8259 JSON object from `raw` with optional surrounding
    /// RFC 8259 whitespace, enforcing `limits.max_fields` and capping open
    /// container depth at `limits.max_depth.min(MostCompactForm::MAX_DEPTH)`.
    ///
    /// # Errors
    ///
    /// Returns a [`CodecError::Deserialize`] rejection on non-object roots,
    /// trailing non-whitespace bytes, duplicate keys (after unescaping),
    /// malformed escapes/surrogates/UTF-8/numbers, or exceeded `limits`.
    pub fn parse(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let first_non_ws = raw
            .iter()
            .copied()
            .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
        if first_non_ws != Some(b'{') {
            return Err(DeserializeError::NonCanonical {
                offset: 0,
                expected: "JSON object root",
                found: first_non_ws,
            }
            .into());
        }

        let max_depth = limits.max_depth.min(MostCompactForm::MAX_DEPTH);
        let raw_start = raw.as_ptr().addr();
        let raw_end = raw_start.saturating_add(raw.len());
        let mut state = ParseState {
            raw_start,
            raw_end,
            depth: 0,
            max_depth,
            fields_seen: 0,
            max_fields: limits.max_fields,
            abort: None,
        };

        let mut deserializer = serde_json::Deserializer::from_slice(raw);
        deserializer.disable_recursion_limit();
        let Ok(root) = (RootObjectSeed { state: &mut state }).deserialize(&mut deserializer) else {
            if let Some(limit_error) = state.abort {
                return Err(limit_error.into());
            }
            return Err(DeserializeError::NonCanonical {
                offset: 0,
                expected: "valid RFC 8259 JSON object",
                found: None,
            }
            .into());
        };
        deserializer.end().map_err(|_err| {
            CodecError::from(DeserializeError::NonCanonical {
                offset: raw.len(),
                expected: "end of JSON document",
                found: None,
            })
        })?;
        Ok(root)
    }

    /// Look up the value under `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValueView> {
        self.members.get(key)
    }

    /// Look up `key` as a JSON string.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(JsonValueView::as_str)
    }

    /// Look up `key` as a JSON integer in `0..=u64::MAX`.
    #[must_use]
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(JsonValueView::as_u64)
    }

    /// Look up `key` as a JSON boolean.
    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(JsonValueView::as_bool)
    }

    /// Look up `key` as a JSON array.
    #[must_use]
    pub fn get_array(&self, key: &str) -> Option<&[JsonValueView]> {
        self.get(key).and_then(JsonValueView::as_array)
    }

    /// Look up `key` as a nested JSON object.
    #[must_use]
    pub fn get_object(&self, key: &str) -> Option<&Self> {
        self.get(key).and_then(JsonValueView::as_object)
    }

    /// Number of top-level members in this object.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether this object holds zero members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Iterate over `(&str, &JsonValueView)` entries in this object.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &JsonValueView)> {
        self.members
            .iter()
            .map(|(key, value)| (key.as_str(), value))
    }
}

struct ParseState {
    raw_start: usize,
    raw_end: usize,
    depth: usize,
    max_depth: usize,
    fields_seen: usize,
    max_fields: usize,
    abort: Option<DeserializeError>,
}

enum MapFirstKey {
    SyntheticArbitraryPrecisionNumber,
    ObjectKey(String),
}

struct FirstKeySeed {
    raw_start: usize,
    raw_end: usize,
}

impl<'de> DeserializeSeed<'de> for FirstKeySeed {
    type Value = MapFirstKey;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for FirstKeySeed {
    type Value = MapFirstKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key")
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, text: &'de str) -> Result<Self::Value, E> {
        let addr = text.as_ptr().addr();
        let from_input_slice = addr >= self.raw_start && addr < self.raw_end;
        if !from_input_slice && text == ARBITRARY_PRECISION_NUMBER_KEY {
            return Ok(MapFirstKey::SyntheticArbitraryPrecisionNumber);
        }
        Ok(MapFirstKey::ObjectKey(String::from(text)))
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
        Ok(MapFirstKey::ObjectKey(String::from(text)))
    }

    fn visit_string<E: serde::de::Error>(self, text: String) -> Result<Self::Value, E> {
        Ok(MapFirstKey::ObjectKey(text))
    }
}

impl ParseState {
    fn enter_container<E: serde::de::Error>(&mut self) -> Result<(), E> {
        if self.depth >= self.max_depth {
            self.abort = Some(DeserializeError::JsonDepthLimit {
                offset: 0,
                limit: self.max_depth,
            });
            return Err(E::custom("JSON depth limit exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    const fn leave_container(&mut self) {
        self.depth -= 1;
    }

    fn charge_field<E: serde::de::Error>(&mut self) -> Result<(), E> {
        self.fields_seen = self.fields_seen.saturating_add(1);
        if self.fields_seen > self.max_fields {
            self.abort = Some(DeserializeError::JsonFieldLimit {
                offset: 0,
                limit: self.max_fields,
            });
            return Err(E::custom("JSON field limit exceeded"));
        }
        Ok(())
    }
}

fn read_object_members<'de, A: MapAccess<'de>>(
    state: &mut ParseState,
    first_key: Option<String>,
    map: &mut A,
) -> Result<JsonObjectView, A::Error> {
    let mut members = BTreeMap::new();
    if let Some(key) = first_key {
        insert_member(state, &mut members, key, map)?;
    }
    while let Some(key) = map.next_key::<String>()? {
        insert_member(state, &mut members, key, map)?;
    }
    Ok(JsonObjectView { members })
}

fn insert_member<'de, A: MapAccess<'de>>(
    state: &mut ParseState,
    members: &mut BTreeMap<String, JsonValueView>,
    key: String,
    map: &mut A,
) -> Result<(), A::Error> {
    state.charge_field()?;
    if members.contains_key(&key) {
        return Err(A::Error::custom("duplicate JSON object key"));
    }
    let value = map.next_value_seed(ValueSeed { state })?;
    members.insert(key, value);
    Ok(())
}

struct RootObjectSeed<'a> {
    state: &'a mut ParseState,
}

impl<'de> DeserializeSeed<'de> for RootObjectSeed<'_> {
    type Value = JsonObjectView;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(RootObjectVisitor { state: self.state })
    }
}

struct RootObjectVisitor<'a> {
    state: &'a mut ParseState,
}

impl<'de> Visitor<'de> for RootObjectVisitor<'_> {
    type Value = JsonObjectView;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.state.enter_container()?;
        let object = read_object_members(self.state, None, &mut map)?;
        self.state.leave_container();
        Ok(object)
    }
}

struct ValueSeed<'a> {
    state: &'a mut ParseState,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = JsonValueView;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(ValueVisitor { state: self.state })
    }
}

struct ValueVisitor<'a> {
    state: &'a mut ParseState,
}

impl<'de> Visitor<'de> for ValueVisitor<'_> {
    type Value = JsonValueView;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::Null))
    }

    fn visit_bool<E: serde::de::Error>(self, flag: bool) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::Bool(flag)))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::Number(JsonNumber::Unsigned(
            value,
        ))))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        let number = u64::try_from(value).map_or(JsonNumber::Negative(value), JsonNumber::Unsigned);
        Ok(JsonValueView(JsonValueRepr::Number(number)))
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::Number(JsonNumber::Other)))
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::String(String::from(text))))
    }

    fn visit_string<E: serde::de::Error>(self, text: String) -> Result<Self::Value, E> {
        Ok(JsonValueView(JsonValueRepr::String(text)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.state.enter_container()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(ValueSeed { state: self.state })? {
            items.push(item);
        }
        self.state.leave_container();
        Ok(JsonValueView(JsonValueRepr::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let first_key = map.next_key_seed(FirstKeySeed {
            raw_start: self.state.raw_start,
            raw_end: self.state.raw_end,
        })?;
        if matches!(
            first_key,
            Some(MapFirstKey::SyntheticArbitraryPrecisionNumber)
        ) {
            let raw_number: String = map.next_value()?;
            let parsed: serde_json::Number = raw_number.parse().map_err(A::Error::custom)?;
            return Ok(JsonValueView(JsonValueRepr::Number(
                JsonNumber::from_serde_number(&parsed),
            )));
        }
        let real_first_key = match first_key {
            Some(MapFirstKey::ObjectKey(key)) => Some(key),
            None | Some(MapFirstKey::SyntheticArbitraryPrecisionNumber) => None,
        };
        self.state.enter_container()?;
        let object = read_object_members(self.state, real_first_key, &mut map)?;
        self.state.leave_container();
        Ok(JsonValueView(JsonValueRepr::Object(object)))
    }
}
