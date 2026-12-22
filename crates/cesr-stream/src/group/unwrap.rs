//! Lazy unwrapping of a generic-group payload into its constituent groups,
//! with genus-version switching via `KERIACDCGenusVersion` counters.

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, vec::Vec};
use bytes::Bytes;
use cesr::core::counter::CounterCodeV2;
use cesr::core::version::CesrVersion;

use super::CesrGroup;
use super::QuadletGroup;
use crate::error::ParseError;

/// Maximum nesting depth for `GenericGroup` unwrapping.
const MAX_DEPTH: usize = 8;

/// Text-domain size of a `KERIACDCGenusVersion` counter: `-_AAA` plus three
/// soft characters.
const GENUS_VERSION_LEN: usize = 8;

impl QuadletGroup {
    /// Lazily unwrap this generic-group payload into its constituent groups,
    /// handling genus-version switching via `KERIACDCGenusVersion` counters.
    ///
    /// `version` selects the initial parsing mode (V1 or V2). When a nested
    /// group begins with a `KERIACDCGenusVersion` counter, parsing switches to
    /// the version that counter indicates.
    ///
    /// Returns an iterator that yields one group at a time, matching the lazy
    /// idiom of [`Group::iter`](super::Group::iter) and [`Groups`](super::Groups)
    /// rather than eagerly collecting into a `Vec`. Parsing work happens on each
    /// [`next`](Iterator::next); the first malformed item, unknown code, short
    /// read, or a nesting depth past 8 yields a single `Err` and ends the
    /// iterator. Collect into `Result<Vec<_>, _>` for the previous all-or-nothing
    /// behavior.
    #[must_use]
    pub fn unwrap_generic(&self, version: CesrVersion) -> UnwrapGeneric {
        UnwrapGeneric {
            stack: Vec::new(),
            current_version: version,
            current_data: self.to_bytes(),
            depth: 0,
            done: false,
        }
    }
}

/// Iterator over the groups unwrapped from a [`QuadletGroup`] generic payload.
///
/// Created by [`QuadletGroup::unwrap_generic`]. Yields `Result<CesrGroup,
/// ParseError>`; the first `Err` is terminal — the iterator fuses to `None`
/// afterward.
#[derive(Debug)]
pub struct UnwrapGeneric {
    /// Suspended sibling levels: `(version, remaining bytes, depth)`, resumed
    /// after the nested generic they enclose is exhausted.
    stack: Vec<(CesrVersion, Bytes, usize)>,
    current_version: CesrVersion,
    current_data: Bytes,
    depth: usize,
    done: bool,
}

impl Iterator for UnwrapGeneric {
    type Item = Result<CesrGroup, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            if self.current_data.is_empty() {
                if let Some((prev_version, prev_data, prev_depth)) = self.stack.pop() {
                    self.current_version = prev_version;
                    self.current_data = prev_data;
                    self.depth = prev_depth;
                    continue;
                }
                self.done = true;
                return None;
            }

            let parsed = match self.current_version {
                CesrVersion::V1 => CesrGroup::parse_bytes(&self.current_data),
                CesrVersion::V2 => CesrGroup::parse_bytes_v2(&self.current_data),
            };
            let (parsed_group, rest) = match parsed {
                Ok(pair) => pair,
                Err(e) => return Some(self.fail(e)),
            };

            match parsed_group {
                CesrGroup::GenericGroup(g) => {
                    if self.depth >= MAX_DEPTH {
                        return Some(self.fail(ParseError::DepthExceeded { max: MAX_DEPTH }));
                    }
                    let inner_full = g.to_bytes();
                    let (inner_version, genus_size) =
                        match Self::check_genus_version_offset(&inner_full, self.current_version) {
                            Ok(pair) => pair,
                            Err(e) => return Some(self.fail(e)),
                        };
                    let inner_bytes = inner_full.slice(genus_size..);
                    if !rest.is_empty() {
                        self.stack.push((self.current_version, rest, self.depth));
                    }
                    self.current_version = inner_version;
                    self.current_data = inner_bytes;
                    self.depth += 1;
                }
                other => {
                    self.current_data = rest;
                    return Some(Ok(other));
                }
            }
        }
    }
}

impl UnwrapGeneric {
    /// Mark the iterator terminated and surface `e` as its final item.
    const fn fail(&mut self, e: ParseError) -> Result<CesrGroup, ParseError> {
        self.done = true;
        Err(e)
    }

    /// The counter table a genus-version counter's 18-bit soft value selects:
    /// keripy reads it as `(value >> 12, value & 0xFFF)` = `(major, minor)`,
    /// and only the major chooses the table.
    pub(crate) const fn genus_of_soft_value(value: u32) -> Result<CesrVersion, ParseError> {
        match value >> 12 {
            1 => Ok(CesrVersion::V1),
            2 => Ok(CesrVersion::V2),
            major => Err(ParseError::UnsupportedGenusVersion { major }),
        }
    }

    /// Check an enclosed payload's optional genus-version selector. Return
    /// the active table and bytes consumed by the selector.
    ///
    /// Only the `-_AAA` hard code is a selector, and its soft field is then
    /// decoded strictly, as the binary domain decodes it. Any other `-_`
    /// counter is left to the group reader.
    pub(crate) fn check_genus_version_offset(
        input: &[u8],
        default: CesrVersion,
    ) -> Result<(CesrVersion, usize), ParseError> {
        if !input.starts_with(b"-_") {
            return Ok((default, 0));
        }
        let Some(counter) = input.get(..GENUS_VERSION_LEN) else {
            return Err(ParseError::NeedBytes(GENUS_VERSION_LEN - input.len()));
        };
        counter
            .strip_prefix(CounterCodeV2::KERIACDCGenusVersion.as_str().as_bytes())
            .map_or(Ok((default, 0)), |soft| {
                decode_genus_version(soft).map(|version| (version, GENUS_VERSION_LEN))
            })
    }
}

/// Decode genus version from the 3 B64 soft chars of `KERIACDCGenusVersion`.
///
/// The 3 B64 characters encode an 18-bit integer. keripy splits this as
/// `(value >> 12, value & 0xFFF)` = `(major, minor)`. Major version 1
/// selects V1 parsing; major version 2 selects V2 parsing.
fn decode_genus_version(soft: &[u8]) -> Result<CesrVersion, ParseError> {
    let soft_str = core::str::from_utf8(soft).map_err(|source| ParseError::InvalidUtf8 {
        field: "genus version",
        source,
    })?;
    let value: u32 = cesr::b64::decode_int(soft_str)?;
    UnwrapGeneric::genus_of_soft_value(value)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "test code: panics and type conversions acceptable"
)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use cesr::core::counter::CounterCodeV1;
    use cesr::core::counter::CounterCodeV2;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::IndexedSigCode;
    use core::num::NonZeroUsize;

    /// Collect the lazy unwrap into the all-or-nothing `Vec` the tests assert
    /// against (any yielded `Err` short-circuits to `Err`).
    fn unwrap_all(
        group: &QuadletGroup,
        version: CesrVersion,
    ) -> Result<Vec<CesrGroup>, ParseError> {
        group.unwrap_generic(version).collect()
    }

    fn build_siger_qb64(index: u32) -> Vec<u8> {
        IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap()
            .to_qb64()
            .into_bytes()
    }

    fn build_counter_qb64(code: CounterCodeV1, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn build_counter_v2_qb64(code: CounterCodeV2, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn build_simple_inner_group() -> Vec<u8> {
        let mut inner = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        inner.extend_from_slice(&build_siger_qb64(0));
        inner
    }

    fn wrap_in_quadlet_group_v1(inner: &[u8]) -> QuadletGroup {
        assert_eq!(inner.len() % 4, 0, "inner must be multiple of 4 bytes");
        let group_bytes = Bytes::copy_from_slice(inner);
        QuadletGroup::new(group_bytes, CesrGroup::parse_bytes)
    }

    #[test]
    fn unwrap_simple_v1() {
        let inner = build_simple_inner_group();
        let group = wrap_in_quadlet_group_v1(&inner);
        let results = unwrap_all(&group, CesrVersion::V1).unwrap();
        assert_eq!(results.len(), 1);
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
    }

    #[test]
    fn unwrap_multiple_groups_inside() {
        let mut inner = build_simple_inner_group();
        inner.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
        inner.extend_from_slice(&build_siger_qb64(1));
        let group = wrap_in_quadlet_group_v1(&inner);
        let results = unwrap_all(&group, CesrVersion::V1).unwrap();
        assert_eq!(results.len(), 2);
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
        assert!(matches!(results[1], CesrGroup::WitnessIdxSigs(_)));
    }

    #[test]
    fn unwrap_nested_generic_groups() {
        let inner_content = build_simple_inner_group();
        let inner_quadlets = inner_content.len() / 4;
        let mut nested = build_counter_qb64(CounterCodeV1::GenericGroup, inner_quadlets as u32);
        nested.extend_from_slice(&inner_content);

        let outer = wrap_in_quadlet_group_v1(&nested);
        let results = unwrap_all(&outer, CesrVersion::V1).unwrap();

        assert_eq!(results.len(), 1);
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
    }

    #[test]
    fn unwrap_nested_generic_groups_slices_without_copying() {
        let inner_content = build_simple_inner_group();
        let inner_quadlets = inner_content.len() / 4;
        let mut nested = build_counter_qb64(CounterCodeV1::GenericGroup, inner_quadlets as u32);
        nested.extend_from_slice(&inner_content);

        let outer = wrap_in_quadlet_group_v1(&nested);
        let parent = outer.raw_bytes();
        let start = parent.as_ptr() as usize;
        let end = start + parent.len();

        let results = unwrap_all(&outer, CesrVersion::V1).unwrap();

        assert_eq!(results.len(), 1);
        let CesrGroup::ControllerIdxSigs(inner) = &results[0] else {
            panic!("expected ControllerIdxSigs group");
        };
        let inner_ptr = inner.raw_bytes().as_ptr() as usize;
        assert!(
            inner_ptr >= start && inner_ptr < end,
            "unwrapped inner group must be a slice of the parent buffer, not a copy"
        );
    }

    #[test]
    fn unwrap_empty_group() {
        let group_bytes = Bytes::new();
        let group = QuadletGroup::new(group_bytes, CesrGroup::parse_bytes);
        let results = unwrap_all(&group, CesrVersion::V1).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn unwrap_v2_mode() {
        let mut inner = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        inner.extend_from_slice(&build_siger_qb64(0));
        let group_bytes = Bytes::copy_from_slice(&inner);
        let group = QuadletGroup::new(group_bytes, CesrGroup::parse_bytes_v2);
        let results = unwrap_all(&group, CesrVersion::V2).unwrap();
        assert_eq!(results.len(), 1);
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
    }

    #[test]
    fn unwrap_is_lazy_first_item_before_full_parse() {
        // Two sibling groups; taking one item must not require parsing both.
        let mut inner = build_simple_inner_group();
        inner.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
        inner.extend_from_slice(&build_siger_qb64(1));
        let group = wrap_in_quadlet_group_v1(&inner);

        let mut it = group.unwrap_generic(CesrVersion::V1);
        let first = it.next().unwrap().unwrap();
        assert!(matches!(first, CesrGroup::ControllerIdxSigs(_)));
        // The second group is still unparsed until the next pull.
        let second = it.next().unwrap().unwrap();
        assert!(matches!(second, CesrGroup::WitnessIdxSigs(_)));
        assert!(it.next().is_none());
    }

    #[test]
    fn genus_version_decode_v1() {
        // Major=1, minor=0: value = (1 << 12) | 0 = 4096
        // 4096 in B64 with 3 chars = "BAA"
        let soft = b"BAA";
        let version = decode_genus_version(soft).unwrap();
        assert_eq!(version, CesrVersion::V1);
    }

    #[test]
    fn genus_version_decode_v2() {
        // Major=2, minor=0: value = (2 << 12) | 0 = 8192
        // 8192 in B64 with 3 chars = "CAA"
        let soft = b"CAA";
        let version = decode_genus_version(soft).unwrap();
        assert_eq!(version, CesrVersion::V2);
    }

    #[test]
    fn genus_version_decode_unsupported() {
        // Major=0: value = 0
        let soft = b"AAA";
        let result = decode_genus_version(soft);
        assert!(result.is_err());
    }

    #[test]
    fn genus_version_switches_parsing() {
        // Build inner content that starts with a KERIACDCGenusVersion counter
        // indicating V2, followed by a V2-encoded ControllerIdxSigs group.
        let genus_counter = build_genus_version_counter(2, 0);
        let mut v2_group = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        v2_group.extend_from_slice(&build_siger_qb64(0));

        // Wrap genus counter + V2 group inside a GenericGroup counter (V1)
        let mut inner_of_nested = genus_counter;
        inner_of_nested.extend_from_slice(&v2_group);
        let nested_quadlets = inner_of_nested.len() / 4;
        let mut nested_group =
            build_counter_qb64(CounterCodeV1::GenericGroup, nested_quadlets as u32);
        nested_group.extend_from_slice(&inner_of_nested);

        // Wrap in outer QuadletGroup
        let outer = wrap_in_quadlet_group_v1(&nested_group);
        let results = unwrap_all(&outer, CesrVersion::V1).unwrap();

        assert_eq!(results.len(), 1);
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
    }

    fn build_genus_version_counter(major: u32, minor: u32) -> Vec<u8> {
        // KERIACDCGenusVersion: hard = "-_AAA" (hs=5), ss=3, fs=8
        // Soft encodes (major << 12 | minor) as 3 B64 chars
        let value = (major << 12) | minor;
        let ss_nz = NonZeroUsize::new(3).unwrap();
        let soft = cesr::b64::encode_int(value, ss_nz);
        format!("-_AAA{soft}").into_bytes()
    }

    // A GenericGroup followed by a sibling group at the same level. When the
    // nested generic is entered, its trailing siblings (`rest`) must be pushed
    // onto the stack so they are parsed after the recursion returns. Dropping
    // the `!` in `if !rest.is_empty()` inverts the guard: siblings are silently
    // discarded, so the second group vanishes from the results.
    #[test]
    fn unwrap_generic_group_preserves_trailing_sibling() {
        let inner_content = build_simple_inner_group();
        let inner_quadlets = inner_content.len() / 4;
        let mut generic = build_counter_qb64(CounterCodeV1::GenericGroup, inner_quadlets as u32);
        generic.extend_from_slice(&inner_content);

        let mut sibling = build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1);
        sibling.extend_from_slice(&build_siger_qb64(1));

        let mut payload = generic;
        payload.extend_from_slice(&sibling);
        let outer = wrap_in_quadlet_group_v1(&payload);

        let results = unwrap_all(&outer, CesrVersion::V1).unwrap();
        assert_eq!(results.len(), 2, "trailing sibling must survive recursion");
        assert!(matches!(results[0], CesrGroup::ControllerIdxSigs(_)));
        assert!(matches!(results[1], CesrGroup::WitnessIdxSigs(_)));
    }

    // A GenericGroup whose payload is EXACTLY an 8-byte genus-version counter
    // (`input.len() == 8`) with no following group. The offset guard
    // `if input.len() < 8` must let this through and parse the genus counter,
    // returning `(V2, 8)`. Mutating `<` → `==` or `<` → `<=` early-returns
    // `(default, 0)` at the boundary, so assert the exact parsed offset.
    #[test]
    fn check_genus_offset_parses_exact_8_byte_counter() {
        let genus = build_genus_version_counter(2, 0);
        assert_eq!(genus.len(), 8, "genus counter must be exactly 8 bytes");
        let (version, size) =
            UnwrapGeneric::check_genus_version_offset(&genus, CesrVersion::V1).unwrap();
        assert_eq!(version, CesrVersion::V2);
        assert_eq!(size, 8);
    }

    /// A `-_AAA` selector decodes its soft field strictly: a character
    /// outside the Base64 alphabet is an error, never "no selector here".
    #[test]
    fn check_genus_offset_rejects_a_malformed_soft_field() {
        assert_eq!(
            UnwrapGeneric::check_genus_version_offset(b"-_AAA***", CesrVersion::V1).unwrap_err(),
            ParseError::Base64(cesr::b64::error::Error::InvalidBase64Char('*'))
        );
        assert_eq!(
            UnwrapGeneric::check_genus_version_offset(b"-_AAADAA", CesrVersion::V1).unwrap_err(),
            ParseError::UnsupportedGenusVersion { major: 3 }
        );
    }

    /// Only the `-_AAA` hard code selects a genus; any other `-_` counter and
    /// any other lead are left to the group reader with the table unchanged.
    #[test]
    fn check_genus_offset_leaves_other_counters_to_the_group_reader() {
        for input in [&b"-_AABCAA"[..], b"-_***CAA", b"-AABAAAA", b"DAAAAAAA", b""] {
            for default in [CesrVersion::V1, CesrVersion::V2] {
                assert_eq!(
                    UnwrapGeneric::check_genus_version_offset(input, default).unwrap(),
                    (default, 0)
                );
            }
        }
        assert_eq!(
            UnwrapGeneric::check_genus_version_offset(b"-_AAA", CesrVersion::V1).unwrap_err(),
            ParseError::NeedBytes(3)
        );
    }

    #[test]
    fn max_depth_exceeded() {
        // Build deeply nested GenericGroups exceeding MAX_DEPTH
        // Start with the innermost content
        let mut content = build_simple_inner_group();

        // Wrap in MAX_DEPTH + 1 layers of GenericGroup
        for _ in 0..=MAX_DEPTH {
            let quadlets = content.len() / 4;
            let mut wrapped = build_counter_qb64(CounterCodeV1::GenericGroup, quadlets as u32);
            wrapped.extend_from_slice(&content);
            content = wrapped;
        }

        let outer = wrap_in_quadlet_group_v1(&content);
        let result = unwrap_all(&outer, CesrVersion::V1);
        assert_eq!(
            result.unwrap_err(),
            ParseError::DepthExceeded { max: MAX_DEPTH }
        );
    }

    #[test]
    fn decode_genus_version_rejects_unsupported_major() {
        // 3 B64 chars encoding major=3, minor=0: 3 << 12 = 12288 = "DAA".
        assert_eq!(
            decode_genus_version(b"DAA").unwrap_err(),
            ParseError::UnsupportedGenusVersion { major: 3 }
        );
    }
}
