# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.8.0...keri-events-v0.9.0) - 2026-12-31

### Added

- *(keri,keri-codec)* [**breaking**] Wave 0 typed edge authority, CaveatSet, IssueePolicy, stored blindable TEL, endpoint auth, AGID, and did:webs ([#321](https://github.com/devrandom-labs/cesr/pull/321))

## [0.8.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.7.0...keri-events-v0.8.0) - 2026-12-25

### Added

- [**breaking**] add Pather, V1/V2 Seqner wire projection, write-spine attachment groups, external ECDSA/JWK codecs, and Said URNs ([#317](https://github.com/devrandom-labs/cesr/pull/317))

### Added

- `Said::from_urn`, `Said::to_urn` and `Said::URN_PREFIX`: the
  `urn:said:<qb64>` form of a SAID. `from_urn` accepts exactly one digest;
  `SaidUrnError` names what else it found (`MissingPrefix`, `EmptyDigest`,
  `TrailingCharacters`, `InvalidCesr`, `NotDigestCode`).

## [0.7.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.6.0...keri-events-v0.7.0) - 2026-12-22

### Added

- [**breaking**] CESR 2.00, post-quantum signatures, typestate stream scanner, zero-lifetime ParsedCesrFrame, blindable TEL & KRAM ([#313](https://github.com/devrandom-labs/cesr/pull/313))

### Other

- release

### Added

- `ConfigTrait::is_inception_only`: whether only an inception may declare
  the trait (`EO`, `DND`, `DID`, per the KERI specification's
  configuration-traits table). `ConfigTrait::supersedes`: whether declaring
  a trait replaces an earlier one (`RB` against `NRB`/`NB`, both ways).

- `blindable`: the ACDC protocol v2 blindable-registry vocabulary (keripy
  `acdc/messaging.py` `regcept`/`blindate`/`update`, `core/structing.py`
  `Blinder`, pin `de59bc7d`). `BlindableTelEvent` (`Inception` /
  `BlindedUpdate` / `Update`) over `BlindableRegistryInception` (`rip`),
  `BlindedStateUpdate` (`bup`, with its BLID) and `StateUpdate` (`upd`);
  `RegistryUpdateHeader`; `BlidAttributeBlock` (uuid, `TransactionDisclosure`,
  optional `KeyStateBinding`) with no SAID field, since `keri-codec` derives
  the BLID; `TransactionState` (non-empty, `EmptyTransactionState`);
  `BlindableIlk`. Updates reject sequence number 0
  (`InceptionSequenceError`); `new_unchecked` exists only under `test-utils`.

- `ProtocolGenusVersion` (`Keri10` default | `Keri20`): the protocol and
  genus version an event serializes in. `InceptionEvent` and
  `InteractionEvent` gain `with_protocol` / `protocol`; `KeriEvent::protocol`
  reports it across variants (delegated variants forward to the inner event).
- `RotationRevision` (`Keri10` default | `Keri20 { config }`): KERI 2.00
  rotations carry configuration traits (`c`, keripy
  `Fields[KERI][Vrsn_2_0][rot]`), which a KERI 1.0 rotation cannot.
  `RotationEvent` gains `with_revision`, `revision`, `protocol` and `config`.
  Every constructor still yields KERI 1.0, so existing events are unchanged.

- `ThresholdBitmask`: a zero-allocation, `Copy` set of up to 128 distinct
  signer positions in one `u128` (`insert` is idempotent and rejects
  positions `>= 128` with `ThresholdBitmaskError::IndexOutOfRange`;
  `contains`, `count` (`u128::count_ones`), ascending `positions()`
  iteration, and `check_capacity` for whole signer lists, which fails with
  `ThresholdBitmaskError::CapacityExceeded`).
- `SigningThreshold::judge(ThresholdBitmask)` returns a closed
  `ThresholdVerdict` (`Satisfied` | `Unsatisfied`) and is total: weighted
  clauses are summed exactly, in a `u128` fast path that falls back to
  arbitrary-precision limbs, so adding a signer never turns a satisfied
  threshold unsatisfied (keripy unbounded `Fraction` parity).
- [**breaking**] Weighted thresholds carry a named `Weight` (`numerator`,
  non-zero `denominator`, value in `[0, 1]`); `Weight::new` fails with
  `WeightError::{ZeroDenominator, ExceedsOne}`. `WeightedThreshold::from_nested`
  takes `Vec<Vec<Weight>>` and `clauses()` yields `&[Weight]`.
- [**breaking**] `SigningThreshold::check_well_formed` rejects a clause whose
  full weight sum is below one as `SigningThresholdError::UnsatisfiableClause`
  (keripy `Tholder._processWeighted`).
- Checked construction: `InceptionEvent::new(InceptionFields)`,
  `RotationEvent::new(RotationFields)`, `DelegatedInceptionEvent::new`,
  `DelegatedRotationEvent::new`, `RegistryInception::new(RegistryInceptionFields)`,
  `RegistryRotation::new(RegistryRotationFields)`, `BackedIssue::new` and
  `BackedRevoke::new` enforce every law that holds for one value without key
  state or serialization (witness/backer sets and deltas, exact witness
  threshold, well-formed `kt`/`nt`, inception identity, digestive delegated
  prefixes, event-seal backer anchors) and return typed errors:
  `InceptionError`, `RotationError`, `DelegatedPrefixError`,
  `RegistryInceptionError`, `BackedAnchorError`.
- `AcdcAttributes` (`Section` | `Aggregate`) and `AcdcFields`: an ACDC carries
  at most one attribute alternate by construction, so `Acdc::new` is
  infallible; `Acdc::attribute_alternate` exposes the closed choice.
- `test-utils` feature gating the unchecked constructors.

### Changed

- `SigningThresholdError` is `Clone` and `Copy`.
- [**breaking**] `RegistryInception::{config, backers}` and
  `RegistryRotation::{backer_cuts, backer_additions}` return slices
  (`&[T]`) instead of `&Vec<T>`.
- [**breaking**] `SigningThreshold::satisfied_by` and
  `SigningThreshold::satisfied_by_sorted_unique` are removed. Both returned
  `bool` and folded unrepresentable input into `false`; verifiers now build
  a `ThresholdBitmask` (which rejects positions `>= 128`) and call `judge`,
  which keeps every failure typed.
- Weighted satisfaction no longer overflows on legitimate sums whose
  unreduced product of denominators exceeds `u64` (for example two
  `1/u64::MAX` weights, previously `false` via overflow, are now judged
  exactly as `2/u64::MAX < 1`).
- [**breaking**] Every `new_unchecked` constructor (`InceptionEvent`,
  `RotationEvent`, `DelegatedInceptionEvent`, `DelegatedRotationEvent`,
  `RegistryInception`, `RegistryRotation`, `BackedIssue`, `BackedRevoke`) is
  compiled only under `cfg(test)` or the `test-utils` feature and takes the
  matching `*Fields` struct. A downstream build without `test-utils` cannot
  name them; `scripts/check_feature_matrix.py` proves it with isolated
  consumers that must fail with `E0599`.
- [**breaking**] `InteractionEvent::new_unchecked`, `Issue::new_unchecked` and
  `Revoke::new_unchecked` become infallible `const fn new` (they carry no
  structural law beyond their types).
- [**breaking**] `OpaqueSeal::new_unchecked` and `SadBlock::new_unchecked` are
  renamed `verbatim`: they carry the payload verbatim, and `keri-codec`
  validates it on both the write and the read path.
- [**breaking**] `Acdc::new` takes `AcdcFields`; `AlternateAttributesError`
  is removed (the both-alternates state is unrepresentable).

### Fixed

- Weighted-threshold clauses are bracketed on the `2^-64` fixed-point grid in
  one allocation-free pass before exact limb arithmetic, so
  `SigningThreshold::check_well_formed` rejects a long clause of tiny weights
  in linear time (20 000 weights: 0 allocations, versus 180 001 before).

## [0.6.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.5.0...keri-events-v0.6.0) - 2026-10-02

### Added

- implement corrected CESR V1 protocol foundation

### Other

- verify four proposed crate archives
- stage coordinated foundation crate versions
- keep CESR archive verification below KERI layer

### Fixed

- The signature/threshold composition test now runs in this layer with a
  versioned `cesr-rs` development dependency, including from the crate archive.

### Added

- `KeriEvent` and its five KEL event variants now implement `Clone`, `Debug`,
  `PartialEq`, and `Eq`, so consumers can inspect and compare parsed values.
- `SigningThreshold::satisfied_by_sorted_unique` accepts already deduplicated
  ascending verified indices without allocating or sorting them again. It
  rejects duplicate or unordered inputs; callers with arbitrary indices
  should continue to use `satisfied_by`.
- [**breaking**] `MemberSet` exposes shared ordered witness/backer membership
  checks and `MemberSetError`. KEL witnesses and witness deltas must be distinct
  nontransferable identifiers; TEL backers and deltas must be distinct, with
  transferable non-witness backers still permitted. Callers constructing typed
  events directly should validate these lists before use.
- [**breaking**] `InceptionIdentityError` and `InceptionEvent::check_identity`
  define the structural basic-prefix and non-transferable inception rules.
  `InceptionEvent::new` remains an unchecked constituent-field constructor;
  callers that construct events directly can call `check_identity`, while wire
  decoding and `KeyState` creation now call it automatically.

### Changed

- [**breaking**] The `internals` feature is removed. `SadBlock`, `Acdc`, all
  five KEL event types and all six TEL event types now expose explicit
  `new_unchecked(...)` constituent-field constructors in every feature
  profile. Replace `Type::new(...)` with `Type::new_unchecked(...)` when
  intentionally assembling unverified data. For checked construction use
  `keri-codec` builders or typed deserialization, then the appropriate
  `keri-rs` fold with evidence. No compatibility aliases are retained.
- [**breaking**] `Acdc` now requires its issuer `i`: `issuer()` returns
  `&Identifier` instead of `Option<&Identifier>`, and the `internals`
  constructor takes an `Identifier`. The constructor and model no longer
  carry top-level `p`, `E`, or `R`, which the pinned ACDC v1 reader rejects.
  Use `e` for credential-chain references. Callers with an optional issuer
  must resolve it before constructing a v1 credential; callers relying on
  those other fields must select a separately specified version/profile.

## [0.5.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.4.0...keri-events-v0.5.0) - 2026-09-17

### Added

- *(events)* TEL registry + ACDC v1.1 vocabulary, exn ilk ([#291](https://github.com/devrandom-labs/cesr/pull/291))

## [0.4.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.3.0...keri-events-v0.4.0) - 2026-07-30

### Added

- *(keri-codec)* [**breaking**] #82 typed rct receipts — Message sum, endorsement groups, keripy differential ([#264](https://github.com/devrandom-labs/cesr/pull/264))
- *(keri)* [**breaking**] #90 K4 — delegation validation over typed evidence ([#263](https://github.com/devrandom-labs/cesr/pull/263))
- *(keri)* [**breaking**] #89 K3 — duplicity + superseding-recovery judge ([#262](https://github.com/devrandom-labs/cesr/pull/262))

### Fixed

- *(keri-events)* [**breaking**] #259 widen seal identifier to basic-or-self-addressing ([#260](https://github.com/devrandom-labs/cesr/pull/260))

### Added

- #82 — typed receipt vocabulary: new `Receipt<'a>` type (the coordinate of
  a receipted event: prefix, sn, said) with a public constructor — no
  self-SAID to forge, hence no `internals` gate. NOT a `KeriEvent` variant:
  receipts never enter a KEL.
- [**breaking**] #82 — `MessageType` gains the `Rct` variant
  (`code() = "rct"`, accepted by `from_code`, non-establishment).
  Exhaustive matches on `MessageType` must add an arm. The enum's rustdoc
  now records the 1.0 ilk-scope decision: `qry`/`rpy`/`exn` are documented
  OUT (routing/protocol messages for the layer above) and stay rejected.
- #90 K4 — `KeriEvent::anchor_position`: position of the event-seal
  matching a delegated event's `(i, s, d)` within this event's seals,
  counted over the event-seal subsequence (keripy filtered-subsequence
  semantics, eventing.py:3455-3463). Additive; backs the keri-rs
  delegation evidence check.
- #89 K3 — unified `sn()`/`said()`/`prefix()`/`anchors()` accessors on
  `KeriEvent`, uniform across all five variants (delegated events read
  through their inner inception/rotation). Additive; supports the keri-rs
  duplicity judge's uniform event access.

### Changed

- [**breaking**] `Seal::Event.i` and `Seal::Last.i` widened from `BasicPrefix`
  to `Identifier` (basic or self-addressing): a keripy delegation-anchor seal
  carries the delegated dip prefix — a self-addressing SAID (`E…`) — which the
  `BasicPrefix` lift rejected, failing the whole event's deserialization.
  `Seal::Back.bi` stays `BasicPrefix` (backers are non-transferable basic by
  definition). Wire bytes are unchanged for existing basic-prefix seals.
  (#259)

## [0.3.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.2.0...keri-events-v0.3.0) - 2026-07-29

### Other

- *(keri-events)* [**breaking**] #242 Ilk → MessageType — clean-and-keep the wire tag ([#244](https://github.com/devrandom-labs/cesr/pull/244))
- *(keri-events)* [**breaking**] role-distinct primitive newtypes (VerifyingKey/Digest/Said/BasicPrefix) — #193 keri-events + cesr-stream passes ([#241](https://github.com/devrandom-labs/cesr/pull/241))
- [**breaking**] #193 P4+P5 — collapse SequenceNumber onto cesr::Number; relocate qb64↔qb2 into cesr::b64 ([#240](https://github.com/devrandom-labs/cesr/pull/240))

### Changed

- [**breaking**] removed `SequenceNumber`; event and seal sequence numbers are
  now `cesr::core::primitives::Number` (a `Copy` ordinal rendered as minimal
  hex at the codec layer). `SequenceNumber` was a codeless duplicate of
  `Number` — keripy renders the body `"s"` via `Number.numh`, not a separate
  type. (#193 P4)
- [**breaking**] event getters, `Identifier`, and `Seal` now use the
  role-distinct newtypes `VerifyingKey`/`Digest`/`Said`/`BasicPrefix` (new
  `primitive` module) instead of the cesr `Matter` aliases
  `Verfer`/`Diger`/`Saider`/`Prefixer`. Each wraps a `cesr::Matter` with
  `Deref` read-through, so a value's KERI role becomes a compile-time fact — a
  verification key can no longer be assigned where an AID prefix is expected,
  nor a SAID where a next-key digest is (same code family, previously the same
  type). Wire bytes are unchanged. (#193)

## [0.2.0](https://github.com/devrandom-labs/cesr/compare/keri-events-v0.1.0...keri-events-v0.2.0) - 2026-07-24

### Other

- *(keri-codec)* [**breaking**] split SerderError into per-domain enums, rename to CodecError ([#206](https://github.com/devrandom-labs/cesr/pull/206)) ([#219](https://github.com/devrandom-labs/cesr/pull/219))
- *(keri-events)* [**breaking**] P3 — opaque-anchor JSON validation moves to keri-codec ([#193](https://github.com/devrandom-labs/cesr/pull/193)) ([#200](https://github.com/devrandom-labs/cesr/pull/200))

### Changed

- [**breaking**] `OpaqueSeal` is now a pure verbatim wrapper (#193 P3):
  `OpaqueSeal::new` (validating) is replaced by `OpaqueSeal::new_unchecked`
  (no validation), and the compact-JSON scanner (`seal::scan_object`) plus
  `OpaqueSealError` are removed from this crate. The crate now honors its
  "pure data, no serialization" charter; compact-JSON validation of opaque
  anchors is owned by `keri-codec` on the read path (rejections surface as
  `keri_codec::SerderError::InvalidAnchor` carrying the new
  `keri_codec::OpaqueScanError`). Wire behavior is unchanged.

### Added

- Initial release. Carved from `cesr-rs`'s `keri` module (#192 phase 3) with no
  API change: `cesr::keri::X` is now `keri_events::X`. The KERI event vocabulary —
  key events (inception, rotation, interaction, delegation), seals, signing
  thresholds, `Identifier`, and `Toad`. Pure data over CESR core primitives; no
  serialization of its own (that is `keri-codec`). The `internals` feature (the
  all-field event constructors, consumed by `keri-codec`) moves here from `cesr`.
  The version starts at 0.1.0 because it is a new crate; the API is under active
  redesign in #193.
