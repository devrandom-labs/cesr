# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.12.0...keri-codec-v0.13.0) - 2026-12-31

### Added

- `AcdcBuilder::aggregate_attributes` emitting top-level `A` aggregate attributes (`AcdcAttributes::Aggregate`) and rejecting conflicting `subject_nonce` (`a.u`) configurations with `BuilderError::AggregateForbidsSubjectNonce`.

### Changed

- [**breaking**] `SchemaDisclosure::Graduated` now admits top-level `A` aggregate attributes (`credential.aggregate_attributes().is_some()`) in both `SaidPinnedSchema` and `VerifiedSchema`, while `SchemaDisclosure::ExpandedOnly` continues to reject `A` with `SchemaError::UnsupportedDisclosure`.
- [**breaking**] `BuilderError` gains `AggregateForbidsSubjectNonce`.

## [0.12.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.11.0...keri-codec-v0.12.0) - 2026-12-25

### Added

- [**breaking**] add AcdcBuilder, Blindable TEL framing, #![no_std] ACDC DAG verifier, and graduated IPEX ([#319](https://github.com/devrandom-labs/cesr/pull/319))

### Added

- `#![no_std]` + `alloc` `AcdcBuilder`, `AcdcDisclosure` (`Full`, `Compact`, `Metadata` emitting `"u":""` via `NoncerCode::Empty` and rejecting non-empty nonces with `BuilderError::MetadataForbidsNonEmptyNonce`, `Selective`), `SectionDisclosure`, `EdgeOperator` (`I2I`, `Di2I`, `Ni2I`), and `EdgeRule` for SAIDified targeted, untargeted, and dossier ACDC credentials (with `"u":""` wire encoding for `NoncerCode::Empty` in both top-level and `a` subject nonces).
- `SadCodes::verify_nested_block` (verifying a block's single governing SAID slot — `d` when present, or digest `$id` when `d` is absent), iterative depth-bounded `SadCodes::verify_saidified_map` for V1 expanded rule/SAD trees, and `MostCompactForm::verify_saidified_map` for compact-form rule/field maps.
- `CredentialSchema`, `#![no_std]` + `alloc` `SaidPinnedSchema` (`from_said`, `from_schema_bytes`), `SchemaError::CredentialSchemaMismatch`, `SchemaDisclosure` (`ExpandedOnly`, `Graduated`), and Draft 2020-12 support alongside Draft 7 in `VerifiedSchema` (gated behind `feature = "jsonschema"`, rejecting `$ref`, `$dynamicRef`, and `$recursiveRef` with `SchemaError::UnsupportedReference`).
- `#![no_std]` + `alloc` RFC 8259 whitespace-tolerant `JsonObjectView` and `JsonValueView` backed by `serde_json` (`alloc`) with a `DeserializeSeed` visitor enforcing `JsonLimits` (`max_fields` across the whole document and `max_depth` capped at `MostCompactForm::MAX_DEPTH = 128`) and post-unescape unique object keys.
- `SerializedExn::{frame_v1_with_pathed, frame_v2}`, `SerializedEvent::frame_tel_v1` (with `FrameError::NotTelEvent` guard), `SerializedAcdc::into_bytes`, and `ThresholdCodec::{encode_signing, decode_signing, encode_toad, decode_toad}`.
- Blindable TEL builders (`BlindableRegistryInceptionBuilder`, `BlindedStateUpdateBuilder`, `BoundStateUpdateBuilder`), `SerializedBlindableEvent::{registry, sn, frame_v2}`, `BlindableTelMessage`, and `Message::BlindableTel` dispatch.
- `IpexMessage::parse_any_revision` (KERI 1.0 and KERI 2.00 IPEX routes), `Exn::ipex_grant_blindable`, and `IpexGrant::blindable_iss`.

### Changed

- Moved `VerifiedSchema` from `feature = "std"` to opt-in `feature = "jsonschema"` (enabled by `default = ["std", "jsonschema"]`) so `#![no_std]` + `alloc` and `std`-only consumers do not compile the runtime JSON Schema validator; unified `SchemaDisclosure::ExpandedOnly` compact-section rejection (`a`, `e`, `r`) across `SaidPinnedSchema` and `VerifiedSchema`.

### Fixed

- ACDC nested-block SAID verification now blanks and verifies only each section's single governing SAID label (`$id` on `s` schemas, `d` on `ri`/`a`/`e`/`r` sections, and `d` before `$id` in `SadCodes::verify_nested_block`), and rejects non-string `d`/`$id` slots and non-empty non-digest `d` values with `SaidError::InvalidNestedSaid`.

## [0.11.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.10.0...keri-codec-v0.11.0) - 2026-12-22

### Added

- [**breaking**] CESR 2.00, post-quantum signatures, typestate stream scanner, zero-lifetime ParsedCesrFrame, blindable TEL & KRAM ([#313](https://github.com/devrandom-labs/cesr/pull/313))

### Other

- release

### Added

- Blindable registry codec: `Serialize` / `Deserialize` for
  `BlindableTelEvent` over keripy's ACDC protocol 2.00 bodies (`rip`
  `v,t,d,u,i,n,dt`; `bup` `v,t,d,rd,n,p,dt,b`; `upd` `v,t,d,rd,n,p,dt,td,ts`;
  `acdc/messaging.py`, pin `de59bc7d`), byte-identical to keripy in both
  directions. `n` must be lowercase hex without leading zeros; a `rip` off
  sequence 0 is `TelSequenceDomain { ilk: "rip" }`; an update at 0 is
  `CodecError::Blindable(InceptionSequence)`. `SerializedBlindableEvent`.
- BLID commitments (keripy `Blinder`): `BlidCommitment::{blid, verify_blid}`
  for `BlidAttributeBlock`, `BlindingSalt::{uuid, blind}` (keripy
  `makeUUID`: tier-low stretch along the hex sequence number, `Salt_256`)
  and `RevealCandidates::unblind` (keripy `unblind`'s search order,
  placeholders included). `BlidError` (`Mismatch`, `NoCandidate`, `State`,
  `BindingSequence`, `Placeholder`, `Digest`, `Salt`).
- `CodecError::Blindable(BlindableCodecError)` and
  `InternalError::SadConfiguration` (breaking: new variants on public
  enums).
- ACDC most-compact SAID (keripy `Compactor.compact` and
  `SerderACDC._compute`, pin `de59bc7d`): `MostCompactForm::of_map`
  compacts a field map leaf-first, reporting every nested block SAID by
  keripy path; `MostCompactForm::saidify_acdc` fills an expanded ACDC v2
  message's `d` with the SAID of its most compact form (schema `$id`, nested
  `a`/`e`/`r` blocks replaced by their SAIDs, compact size in `v`);
  `MostCompactForm::verify_acdc` verifies expanded or compact messages and
  returns the compact form. Byte-identical to keripy on nested, deep-edge,
  said-less and preset-code vectors. Stricter than keripy: a filled nested
  `d` must equal its computed SAID. `A` aggregates are unsupported.
  The walk is iterative: one pass over the validated source with an
  explicit stack of open maps, rendering into a single buffer in which a
  closed block is digested and cut back to its SAID. Nothing is rendered or
  digested twice and nesting never reaches the call stack.
  `MostCompactForm::MAX_DEPTH` (128) bounds nesting at all three entry
  points whatever `JsonLimits::max_depth` allows; a deeper body is
  `DeserializeError::JsonDepthLimit { limit: 128, .. }`.
  `MostCompactForm::leaves` returns `&[CompactLeaf]` (`path()`, `said()`).
  An ACDC message's `v` must be its first field
  (`CompactSaidError::VersionNotLeading`), and object keys may carry the
  canonical writer's escapes.
- `CompactSaidError` (`NestedSaidMismatch`, `NonDigestiveSaid`,
  `NonStringSaid`, `UnsupportedAggregate`, `NotCompactable`,
  `MissingField`, `VersionNotLeading`) and `CodecError::Compact` (breaking:
  new variant on a public enum).
- An ACDC v2 version string naming an unimplemented genus minor is
  `VersionGrammarError::UnsupportedGenusVersion`, and a non-JSON kind is
  `VersionGrammarError::InvalidVersionString("expected JSON, got …")`, in
  both the blindable registry reader and `MostCompactForm`. Both were
  reported as `UnsupportedProtocolVersion { protocol: Acdc, major: 2,
  minor: 0 }`, naming a version that is supported.

- `ExnDraft` and `Exn::from_draft`: the public write path for an exn
  envelope of either protocol version — keripy `eventing.exchange`'s
  argument list, with `ExnRevision::Keri20 { exchange }` writing
  `v,t,d,i,ri,x,p,dt,r,q,a`. The draft is rendered and read back through
  `Exn::deserialize`, so it is held to the read path's grammar and the
  returned envelope carries its computed SAID. Byte-identical to keripy on
  the KERI 2.00 exchange vectors.
- `parse_with_genus` on `Message`, `EventMessage`, `ReceiptMessage` and
  `TelMessage`: the stream scanner frames a KERI 1.0 or KERI 2.00 body with
  attachment groups counted under either code table, as `ExnMessage` and
  `RoutedMessage` already did. `Message::parse` remains the genus 1.00
  framer for KERI 1.0 bodies and refuses a KERI 2.00 body as
  `ParseError::UnsupportedVersion`; its documentation now says so.
  `MessageError::Scan` and `MessageError::BinaryAttachments` (breaking: new
  variants on a public enum).
- Genus 2.00 pathed material (`-P`) on `ExnMessage`: it was rejected as
  `InvalidPathedMaterial { reason: "genus 2.00 pathed material is not
  read" }`. `PathedAttachment::genus`; `controller_signatures` reads `-A`
  or `-K` by that genus.
- One `-L` / `-P` group may hold several `(path, attachments)` couples:
  `ExnMessage::pathed` and `ParsedCesrFrame::sad_paths` return one entry per
  couple, where a second path was `ParseError::NotACounter`. A couple is a
  path followed by at least one group; a path followed by another path or
  ending the group is `InvalidPathedMaterial { reason: "path has no
  material" }`, and a primitive after a couple's groups that is not a path
  is `InvalidPathedMaterial { reason: "path must be a CESR label" }`.
  keripy at the pin writes and reads one couple per group
  (`peer/exchanging.py`), so single-couple frames read as before.
- `ParsedFrameError::SadPathWithoutAttachments { path }` (breaking: new
  variant on a public enum): a SAD path whose groups count no signature,
  endorsement or first-seen couple — an empty `-V` / `-C` envelope or a
  zero-count signature group — was accepted with empty
  `TransposableAttachments`. `TransposableAttachments::is_empty`.

- Transposable and SAD-path attachments on `ParsedCesrFrame`.
  `transposable()` returns `TransposableAttachments`: controller and
  witness signatures, `EndorsementGroup`s (`-F` in genus 1.00, `-X` in
  genus 2.00: endorser, establishment coordinate and nested signatures as
  `TransferableReceipt`s) and `FirstSeenGroup`s (`-E` / `-O`:
  `FirstSeenReplay { ordinal, datetime }`). `sad_paths()` returns
  `SadPathAttachment`s (`-L` / `-P`: the path, its qb64, the material, and
  the transposed attachments the material carries). Every group records its
  exact `FrameSpan` in the frame's buffer, and qb2 spans map back 4:3. A
  group is read at the top level, inside one `-V` / `-C` enclosure, or
  inside one SAD path (plus one enclosure there). keripy vectors
  (`scripts/keripy_transposable_gen.py`, `tests/fixtures/keripy_transposable.json`:
  `cloneEvtMsg` replay, `messagize(source=SealEvent)` in both genera,
  `Hab.exchange(framed=True)` and `cloneMessage`-enclosed SAD paths) match
  span-for-span and value-for-value.
- `ParsedFrameError::Endorsements`, `MisalignedAttachment`,
  `AttachmentOffsetOverflow` and `FirstSeenWithoutDateTime`.
- `TransferableReceipt` is `Clone + PartialEq + Eq`.

- KERI 2.00 routed messages. `RoutedBody` parses and writes KERI 1.0 and
  KERI 2.00 `qry`/`rpy`. `RoutedRevision {Keri10, Keri20 {sender}}` carries
  the SAID-bound sender `i` that KERI 2.00 inserts after `d`
  (`RoutedBody::revision`). `Exn` reads and writes the KERI 2.00 order
  `v,t,d,i,ri,x,p,dt,r,q,a` through `ExnRevision {Keri10 {embeds},
  Keri20 {exchange}}` (`Exn::revision`/`protocol`/`exchange`), so a
  KERI 2.00 envelope cannot carry `e`. keripy's KERI 2.00 corpus
  (`scripts/keripy_keri20_routed_oracle.py`, `tests/corpus/discovery/v2.jsonl`)
  decodes and re-encodes byte-identically.
- `RoutedMessage::parse_with_genus` and `ExnMessage::parse_with_genus`
  frame one message with `CesrStreamScanner` under a chosen stream genus
  (`CesrFrameLimits`), so genus-2.00 `-X`/`-M`/`-K` attachments route to
  signers. A genus-2.00 exn frame carrying `-L` pathed material is
  `EventMessageError::InvalidPathedMaterial`.
- `SadCodes::saidify`/`verify` accept a 19-byte KERI 2.00 version field
  and backpatch its size through the version owner.

- KERI 2.00 JSON key events: every KEL reader (`KeriEvent`, `InceptionEvent`,
  `RotationEvent`, `InteractionEvent`, delegated variants) accepts the
  19-byte `KERICAACAAJSON<size>.` version string (protocol 2.00, genus 2.00),
  and the writer emits it for events built with `ProtocolGenusVersion::Keri20`
  — rot/drt with `c` between `ba` and `a`. The SAID is computed and verified
  over the V2 `v` field. keripy-generated bodies
  (`scripts/keripy_keri20_gen.py`, pin `de59bc7d`) decode and re-encode
  byte-identically, and the builders reproduce them from scratch.
- `InceptionBuilder`/`DelegatedInceptionBuilder::protocol`,
  `InteractionBuilder::protocol` and
  `RotationBuilder`/`DelegatedRotationBuilder::revision` (all default KERI
  1.0).
- `ParsedCesrFrame::parse_with_genus(raw, limits, CesrVersion)`: counts the
  attachment groups under the stream genus's code table (keripy
  `Parser.msgParsator` switches genus only on genus-version counters, never
  on a body's version string). `ParsedCesrFrame::parse` is this with
  `CesrVersion::V1`. New accessors `protocol()` (the body's
  `ProtocolGenusVersion`) and `genus()`.
- `VersionGrammarError::UnsupportedGenusVersion { major, minor }` for a V2
  version string naming a genus minor this codec does not implement.

- `ParsedCesrFrame::parse(Bytes, CesrFrameLimits)`: one complete key event
  message as an owned, lifetime-free, `Send + Sync + 'static` value. It frames
  the buffer with `cesr_stream::CesrStreamScanner` in end-of-input mode,
  decodes the body as canonical KERI 1.0 JSON with SAID verification, and
  routes text- or binary-domain attachments into controller and witness
  `Siger`s (`SmallVec<[_; 3]>`). Regions are validated `FrameSpan { offset:
  u32, len: u32 }`s into the shared buffer (`FrameSpan::slice` never
  panics); `AttachmentRegion` (`Absent` | `Text` | `Binary`) records the
  domain. Clones share the buffer and the decoded event (two reference-count
  increments). `sequence_no()` is the event's full 128-bit `Number` ordinal
  (keripy's `MaxON`), matching `EventMessage::parse`. Rejections are typed
  `ParsedFrameError` / `FrameSpanError` variants, including `TrailingBytes`,
  `BareAttachment`, `UnsupportedBody` and `UnroutedAttachmentBytes`.

### Changed

- **Breaking:** `ParsedCesrFrame` no longer rejects `-F`/`-X`, `-E`/`-O` or
  `-L`/`-P` groups as `EventMessageError::UnexpectedGroup`; it routes them
  (see Added). A SAD path nested in a SAD path, or an enclosure nested twice,
  is still `UnexpectedGroup`. `ParsedFrameError` gained four variants.

- **Breaking:** `VersionGrammarError::UnsupportedProtocolVersion::minor` is
  now `u16` (a V2 frame's minor is two Base64 characters, 0..=4095).
- **Breaking:** `VersionGrammarError` gained the `UnsupportedGenusVersion`
  variant.
- Receipts, TEL events, routed messages and `exn` keep their KERI 1.0 field
  domains: a KERI 2.00 body is still the typed
  `VersionGrammarError::UnsupportedCesrVersion(CesrVersion::V2)`.
  `EventMessage::parse` and `MessageFramer` remain V1-only.
- Serializing a key event allocates 20 times for the A13 fixture, down from 22
  (the allocation ceiling test is lowered to match).

- [**breaking**] Production event construction goes through the checked
  `keri-events` constructors; this crate no longer depends on any unchecked
  constructor outside its tests.
- [**breaking**] `DeserializeError::DelegatedPrefixNotDigestive` becomes
  `DeserializeError::DelegatedPrefix(DelegatedPrefixError)`;
  `BuilderError::NonEventBackerAnchor` becomes
  `BuilderError::BackedAnchor(BackedAnchorError)`; `BuilderError` gains
  `DelegatedPrefix(DelegatedPrefixError)`.
- [**breaking**] `BuilderError::AcdcAlternateAttributes` is removed: an ACDC
  holding both `a` and `A` is unrepresentable in `keri-events`, and the parser
  still rejects such bodies.
- `ParsedCesrFrame` implements `PartialEq`/`Eq`.
- `FrameSpan` requires the region's end, not only its offset and length, to
  fit in `u32`, so `offset + len` never exceeds `u32::MAX`.
- [**breaking**] `DeserializeError::UnknownEmbed` has named fields
  `{ route, embed }`.
- [**breaking**] New `DeserializeError::InvalidWeight { field, source:
  WeightError }`: a `kt`/`nt` weight with a zero denominator or a value above
  one (`"3/2"`) is rejected on read, as keripy `Tholder.weight` rejects it.

### Fixed

- A weighted `kt`/`nt` clause summing below one is rejected on read
  (`ThresholdOutOfRange` / `UnsatisfiableClause`), so the codec accepts
  exactly the thresholds keripy accepts and `decode(encode(x))` holds for
  every accepted threshold.

- Serialization validates opaque seal payloads and ACDC block payloads before
  splicing them: a non-canonical, truncated, non-object or duplicate-key
  payload is rejected with `BuilderError::InvalidOpaqueAnchor { index, source }`
  (events) or `DeserializeError::NonCanonical` (ACDC blocks) instead of
  emitting bytes the read path would refuse.

### Changed (breaking)

- `RoutedBody::write_query(draft, reply_route, limits)` and
  `RoutedBody::write_reply(draft, limits)` take a `RoutedDraft
  {revision, datetime, route, payload}` instead of positional strings.
  Text fields are written with the canonical JSON escaper, and the strict
  self-check reader still rejects any value that needs escaping.
- `EventMessageError` and `ReceiptMessageError` gain `Scan(FrameRejectReason)`
  and `BinaryAttachments(Base64Error)` for the genus-aware parsers.
- `IpexMessage::parse` rejects a KERI 2.00 envelope with
  `VersionGrammarError::UnsupportedCesrVersion(V2)`: the six IPEX shapes are
  pinned to KERI 1.0.
- An exn signature tally that overflows `usize` is now
  `ParseError::Overflow` instead of being capped.

## [0.10.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.9.0...keri-codec-v0.10.0) - 2026-10-02

### Added

- implement corrected CESR V1 protocol foundation
- *(keri)* registry state fold with Tevery dispositions ([#296](https://github.com/devrandom-labs/cesr/pull/296))
- *(codec)* ACDC codec + exn envelope with typed IPEX routes ([#295](https://github.com/devrandom-labs/cesr/pull/295))
- *(codec)* TEL codec for the six registry event ilks ([#293](https://github.com/devrandom-labs/cesr/pull/293))

### Fixed

- validate protocol authority and bounded attachments
- package codec-local tests without reverse dev edge

### Other

- verify five proposed crate archives
- stage coordinated foundation crate versions
- sample representative V1 message parsing

### Fixed

- Draft 7 credential validation now preserves arbitrary-precision JSON
  numbers in both schema and credential values. Previously, distinct integers
  above `u64::MAX` could collapse to one floating-point value and satisfy an
  incorrect `const`, `enum` or `maximum` constraint.
- `ExnMessage::parse` now applies the caller's group-element and total
  signature budgets to nested `-L` material before retaining a final copy, including
  signatures inside universal enclosures and across multiple paths.
- The source archive now retains only codec-local integration tests. Tests
  requiring the reverse `keri-rs` development edge stay in the repository's
  full workspace gate, and a versioned `cesr-stream` dev edge keeps the
  packaged async codec test buildable. Public APIs and wire bytes are unchanged.

### Added

- `ExnMessage` retains bounded `-L` pathed material alongside the outer
  controller signatures. `PathedAttachment::controller_signatures` exposes
  one nested `-A` group for protocol-level binding to an embedded SAD;
  malformed, extra or unsupported groups fail explicitly.
- `VerifiedSchema` is the opt-in standard-library Draft 7 credential adapter.
  It verifies canonical schema bytes and `$id` SAID, compiles without network
  or file resolution, and validates exact ACDC bytes against a matching `s`.
  Local `$ref`, aggregate/referenced attributes and unsupported schema forms
  return typed errors; document size and depth have hard ceilings. Hosts
  supply their own accepted registry and issuer evidence for validity.

### Changed

- [**breaking**] The codec no longer enables `keri-events/internals`; that
  feature was removed. Its internal event assembly calls the explicit
  `new_unchecked` constructors. Public checked builder, typed read, and
  signed wire behavior are unchanged.
- [**breaking**] Typed body reads now require an explicit `JsonLimits` argument:
  call `T::deserialize(raw, JsonLimits::new(max_fields, max_depth))`. Typed
  message reads now require `MessageLimits::new(frame_limits, json_limits)`:
  call `Message::parse(wire, limits)` (or the event, TEL, EXN, receipt-specific
  parser). `FrameLimits` bounds body and attachment bytes, groups, signatures
  and enclosures; `JsonLimits` bounds cumulative object members and open
  containers in the body. `IpexMessage::parse` also takes `JsonLimits`, and
  `Exn::ipex_offer`/`ipex_grant` take it to validate supplied embedded bodies.
  No legacy unlimited overload remains. One-shot EOF now reports typed
  `Truncated` instead of `NeedBytes` for an incomplete body or attachment.
  The internal canonical and opaque scanners share the budget, including
  fixed fields; opaque fallback restores both cursor and budget after a failed
  codex probe.

- Canonical KERI/ACDC/EXN/IPEX JSON writers now append quoted CESR primitives
  directly to the output buffer. Wire bytes are unchanged; the representative
  inception fixture serializes within a 22-allocation ceiling, down from 38.

### Fixed

- [**breaking**] Typed V1 message parsers now reject CBOR and MessagePack
  cold starts as `EventMessageError::Frame(UnsupportedColdStart)`; direct
  typed body readers return `UnsupportedSerializationKind` for CBOR,
  MessagePack and binary CESR. A valid V2 JSON version head returns
  `UnsupportedCesrVersion(V2)` on direct reads or the framer's
  `UnsupportedVersion(V2)` on framed reads. Route these forms to a future
  version/format-specific codec instead of treating them as malformed V1 JSON.
- [**breaking**] Typed KERI/ACDC V1 JSON readers now reject SAID-valid
  `KERI11`/`ACDC11` and other unimplemented protocol versions as
  `VersionGrammarError::UnsupportedProtocolVersion { protocol, major, minor }`.
  The generic version-string parser and `SadCodes` remain version-neutral.
  Hosts must route those messages to a version-specific codec when one exists;
  relabeling them as V1.0 would change signed bytes and is not a migration.
- [**breaking**] ACDC v1 typed reads now require issuer `i`, reject
  top-level `p`, `E`, and `R`, and reject the alternate `a` and `A` when
  both appear. The writer emits the required issuer and no longer exposes
  those invalid v1 fields through `Acdc`. Regenerate any previously accepted
  no-issuer or top-level-`p` credential: its SAID and signature change.
  Chaining belongs in the `e` section; aggregate commitment semantics and
  versioned forms remain subject to the A24/A27 profile decision.
- [**breaking**] V1 JSON SAD/ACDC/EXN/IPEX payloads now accept the pinned
  writer's escaped human strings and RFC 8259 finite-number syntax while
  preserving the original SAID and signature bytes. `Ipex*::message()` is
  no longer a `const fn`: it returns decoded text and can own an escaped
  value internally. Opaque anchors and nested payloads reject duplicate
  keys, including escaped aliases; opaque anchors allow exact large JSON
  numbers without an `f64` conversion. `OpaqueScanError::NumberOutOfRange`
  was removed because numeric magnitude no longer causes rejection. Clients
  relying on that variant should handle the remaining typed invalid-anchor
  errors. Existing malformed duplicate-key bodies must be treated as invalid.
- [**breaking**] All six public `Exn::ipex_*` constructors now return usable
  pending EXN values instead of failing while decoding a `#` SAID placeholder.
  Call `serialize()` to compute the envelope SAID and obtain its canonical
  bytes, then `Exn::deserialize()` or `Message::parse()` for a verified value.
  `Exn::said()` now returns `Option<&Said>`: `None` before serialization and
  `Some` only on a deserialized, SAID-verified envelope. Use
  `SerializedExn::said()` for the newly computed value. Builders validate
  supplied canonical payload maps and typed ACDC/TEL/KEL embed bodies before
  returning a message, so malformed caller-supplied blocks fail early. The
  constructors also emit the pinned V1 `"e":{}` field on apply, agree,
  admit and spurn; their computed SAIDs therefore change from the old
  shape-reproduction corpus. The regenerated seven-case corpus now compares
  byte-identically to actual pinned keripy `exchange`/`specialExchange`.
- [**breaking**] Framed TEL parsing now retains the last `-G` issuer KEL
  source couple and `-B` indexed backer receipts in `TelMessage`, with typed
  accessors and a typed out-of-range source-sn error. Hosts using
  `SignedTel::from(&TelMessage)` receive these attachments automatically;
  source-free historical fixtures remain parseable but require later KEL
  evidence before the fold can admit them.
- [**breaking**] Typed KEL/TEL decoding and establishment builders now reject
  duplicate witness/backer members, duplicate cut/add entries, overlapping
  deltas, and transferable KEL witnesses. New
  `DeserializeError::MemberSet` and `BuilderError::MemberSet` preserve the
  reason. Existing persisted events with those malformed lists must be
  treated as invalid; valid event bytes and witness index order are unchanged.
- [**breaking**] Typed inception decoding and `EventMessage::parse` now reject
  basic prefixes unrelated to their sole key, basic multi-key or non-one
  thresholds, and forbidden next keys, witnesses or anchors on non-transferable
  prefixes. Delegated `dip`/`drt` decoding and the delegated rotation builder
  reject basic prefixes. Callers that previously persisted these malformed
  events must treat them as invalid input; their SAIDs remain unchanged.

### Added

- *(codec)* TEL codec — public `TelEvent` deserialization, framed `TelMessage`
  dispatch in `Message::parse`, and six registry-event builders
  (`RegistryInceptionBuilder`, `RegistryRotationBuilder`, `IssueBuilder`,
  `RevokeBuilder`, `BackedIssueBuilder`, `BackedRevokeBuilder`) mirroring
  keripy's `vdr/eventing.py` factories, all over the generic SAD
  saidify/verify spine from #292. ACDC credential bodies ride the same
  generic path — no TEL-specific digest logic.
- *(codec)* keripy TEL differential corpus (`tests/corpus/tel/`, generated by
  `scripts/keripy_tel_gen.py`): 7 happy-path events, 7 issuer-signed
  messages, 10 parse-hardening rejects — hand-authored shape reproductions
  of the pinned keripy (partial; the pin requires Python >= 3.14), replayed
  byte-identically through the public API with verified indexed signatures
  by `tests/keripy_tel.rs`.
- *(parity)* lifted the `vcp`/`vrt`/`iss`/`rev`/`bis`/`brv` divergence
  markers in `tests/corpus/keripy/parity/codex.jsonl` — the ilk rows now
  assert in the codex sweep (`exn` stays marked until the IPEX lane).

## [0.9.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.8.0...keri-codec-v0.9.0) - 2026-09-17

### Added

- *(codec)* public generic SAD saidify/verify path ([#292](https://github.com/devrandom-labs/cesr/pull/292))
- *(events)* TEL registry + ACDC v1.1 vocabulary, exn ilk ([#291](https://github.com/devrandom-labs/cesr/pull/291))
- *(keri)* #94 K8 — direct-mode end-to-end proof example (native + wasm32 CI) ([#282](https://github.com/devrandom-labs/cesr/pull/282))
- *(keri)* #93 K7 — Custodian trait + SaltyCustodian salty derivation ([#271](https://github.com/devrandom-labs/cesr/pull/271))

### Other

- *(keri-codec)* #95 K9 — semantic differential corpus vs keripy ([#283](https://github.com/devrandom-labs/cesr/pull/283))

## [0.8.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.7.0...keri-codec-v0.8.0) - 2026-07-31

### Added

- *(keri)* [**breaking**] #91 K5 — witness receipts + TOAD accounting as pure judgments ([#265](https://github.com/devrandom-labs/cesr/pull/265))

## [0.7.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.6.1...keri-codec-v0.7.0) - 2026-07-30

### Added

- *(keri-codec)* [**breaking**] #82 typed rct receipts — Message sum, endorsement groups, keripy differential ([#264](https://github.com/devrandom-labs/cesr/pull/264))
- *(keri)* [**breaking**] #90 K4 — delegation validation over typed evidence ([#263](https://github.com/devrandom-labs/cesr/pull/263))
- *(keri)* [**breaking**] #89 K3 — duplicity + superseding-recovery judge ([#262](https://github.com/devrandom-labs/cesr/pull/262))

### Fixed

- *(keri-events)* [**breaking**] #259 widen seal identifier to basic-or-self-addressing ([#260](https://github.com/devrandom-labs/cesr/pull/260))

### Added

- #82 — receipt (`rct`) codec, both directions. Write: `Serialize` for
  `Receipt` producing `SerializedReceipt` (size-backpatched body, no SAID
  splice — `d` is the receipted event's SAID, carried as data) and
  `SerializedReceipt::frame_v1` (`-F`/`-B`/`-C` endorsement groups in
  keripy `messagize` order, ≥1 endorsement enforced, transferable couple
  prefixes refused). Read: `Deserialize` for `Receipt`,
  `ReceiptMessage::parse` (typed `ReceiptCouple`/`TransferableReceipt`
  lifts, ≥1 endorsement enforced, transferable couple prefixes refused —
  stricter than keripy's silent read-side skip, matching its write-side
  rule), and the `Message` sum (`Message::parse` dispatches mixed
  event/receipt streams on the body's `t`). New error enums
  `ReceiptMessageError`, `MessageError`; new `FrameError` variants
  `MissingEndorsement`/`TransferableCouple`; new `DeserializeError`
  variant `ReceiptNotKeyEvent`. keripy differential corpus
  (`receipts.jsonl`): bodies and framed streams round-trip
  byte-identically, all signatures verified over the receipted event's
  bytes.
- [**breaking**] #82 — the `Serialize` trait gains an associated
  `type Output` (`SerializedEvent` for key events, `SerializedReceipt`
  for receipts); an `rct` body through the key-event read path now fails
  with `DeserializeError::ReceiptNotKeyEvent` instead of
  `UnknownMessageType`.

### Fixed

- *(keri-codec)* [**breaking**] #259 seal `i` lift/encode route through
  `Identifier` — `Seal::Event.i`/`Seal::Last.i` widened `BasicPrefix` →
  `Identifier` in keri-events; fixes deserialization failure on keripy
  delegation-anchor seals whose `i` is the delegated self-addressing prefix
  (`E…`). The oracle (`seal_from_json`) parses seal `i` via
  `parse_qb64_identifier`, and the proptest seal strategy now generates both
  `Identifier` arms.

## [0.6.1](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.6.0...keri-codec-v0.6.1) - 2026-07-30

### Other

- *(keri-codec)* #170 extend event corpus with legal-but-unusual shapes ([#257](https://github.com/devrandom-labs/cesr/pull/257))

## [0.6.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.5.0...keri-codec-v0.6.0) - 2026-07-29

### Added

- *(keri)* [**breaking**] #133 D1 — filter invalid signatures (keripy verifySigs parity) ([#255](https://github.com/devrandom-labs/cesr/pull/255))

## [0.5.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.4.0...keri-codec-v0.5.0) - 2026-07-29

### Added

- *(keri)* [**breaking**] #132 rotation commitment — ondex-based exposure (partial rotation) ([#254](https://github.com/devrandom-labs/cesr/pull/254))
- *(keri)* [**breaking**] #250 D3 — accept abandoned inceptions, gate events on non-transferable state ([#252](https://github.com/devrandom-labs/cesr/pull/252))

## [0.4.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.3.0...keri-codec-v0.4.0) - 2026-07-29

### Added

- *(keri)* [**breaking**] #88 K2 escrow dispositions — Rejection::disposition, terminal vs awaiting-evidence ([#251](https://github.com/devrandom-labs/cesr/pull/251))
- *(keri)* #92 K6 — KeyStateSnapshot duality (owned carrier + trusted fold) ([#249](https://github.com/devrandom-labs/cesr/pull/249))

### Fixed

- *(keri-codec)* [**breaking**] #160 mixed-code SAID verify — dummy every digestive said field, per-field writer codes ([#248](https://github.com/devrandom-labs/cesr/pull/248))

### Other

- *(keri-codec)* [**breaking**] #243 event-model consolidation — rot/drt + icp/dip builder twins ([#246](https://github.com/devrandom-labs/cesr/pull/246))
- *(keri-events)* [**breaking**] #242 Ilk → MessageType — clean-and-keep the wire tag ([#244](https://github.com/devrandom-labs/cesr/pull/244))
- *(keri-events)* [**breaking**] role-distinct primitive newtypes (VerifyingKey/Digest/Said/BasicPrefix) — #193 keri-events + cesr-stream passes ([#241](https://github.com/devrandom-labs/cesr/pull/241))
- [**breaking**] #193 P4+P5 — collapse SequenceNumber onto cesr::Number; relocate qb64↔qb2 into cesr::b64 ([#240](https://github.com/devrandom-labs/cesr/pull/240))

### Changed

- Sequence-number rendering and parsing now flow through
  `cesr::core::primitives::Number` and `Ordinal::numh` (minimal lowercase hex),
  following the removal of `keri_events::SequenceNumber`. Wire bytes are
  unchanged. (#193 P4)
- [**breaking**] the read/lift layer (`parse_qb64_*`, `FromWire`), event
  construction, the `Encode` write path, the builders, and `SerializedEvent`
  now use the keri-events role newtypes `VerifyingKey`/`Digest`/`Said`/
  `BasicPrefix`. Wire output is byte-identical (keripy differential + spine
  byte-identity suites green). (#193)
- [**breaking**] `RotationBuilder`/`DelegatedRotationBuilder` and
  `InceptionBuilder`/`DelegatedInceptionBuilder` are now type aliases of one
  parameterized type-state chain per event family
  (`RotationChain<State, Kind>` / `InceptionChain<State, Kind>`), each alias
  pinning the `Direct`/`Delegated` delegation kind; validation-rule drift
  between a tag and its delegated twin is now a compile error. Wire output
  is byte-identical for all four tags (keripy differential corpus
  unchanged). (#243)
- [**breaking**] `DelegatedInceptionBuilder::new(delegator)` replaces the
  `.keys(..).delegator(..)` chain step (delegator still compile-time
  required, via the constructor). Its `Default` impl is removed. (#243)

## [0.3.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.2.0...keri-codec-v0.3.0) - 2026-07-25

### Other

- *(cesr-stream)* [**breaking**] resolve #212 low-severity API nits ([#237](https://github.com/devrandom-labs/cesr/pull/237))
- *(keri-codec)* [**breaking**] resolve #211 API nits + split InternalError ([#236](https://github.com/devrandom-labs/cesr/pull/236))
- *(cesr-stream)* [**breaking**] API polish — collapse Groups, rename from_sigers/qb2, copy-once docs ([#210](https://github.com/devrandom-labs/cesr/pull/210)) ([#234](https://github.com/devrandom-labs/cesr/pull/234))

### Added

- `keri_codec::InternalError` — a new error enum for broken codec invariants
  (never input-dependent), unioned at the boundary as `CodecError::Internal`
  (#211, part of #193). Variants: `EventLayout(&'static str)` (a slot/span
  layout inconsistent with the rendered or parsed bytes) and
  `PlaceholderPrimitive { source }` (a dummy primitive failed to construct).

### Changed

- **[breaking]** Internal-invariant errors are now a distinct domain from
  input-validation errors (#211). `DeserializeError::InvalidEventLayout` and
  `BuilderError::PlaceholderPrimitive` are **removed**; both move to the new
  [`InternalError`] enum (`EventLayout` and `PlaceholderPrimitive`
  respectively), reachable via `CodecError::Internal`. Callers matching on
  either variant switch from
  `CodecError::Deserialize(DeserializeError::InvalidEventLayout(_))` /
  `CodecError::Builder(BuilderError::PlaceholderPrimitive { .. })` to
  `CodecError::Internal(InternalError::EventLayout(_))` /
  `CodecError::Internal(InternalError::PlaceholderPrimitive { .. })`. The
  remediation differs: an input error means "fix the message", an internal
  error means "fix the codec".

### Documentation

- Documented three low-severity API nits (#211): `EventRef`'s single-lifetime
  coupling, `EventMessage`'s partial (body-only) zero-copy with copy-once
  signatures, and `#[doc(hidden)]` on the builder type-state markers.

## [0.2.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.1.1...keri-codec-v0.2.0) - 2026-07-24

### Other

- *(keri-codec,cesr-stream)* [**breaking**] demote pub mod, curated re-exports ([#209](https://github.com/devrandom-labs/cesr/pull/209)) ([#232](https://github.com/devrandom-labs/cesr/pull/232))

### Changed

- **[breaking]** Module-layout cleanup (#209, part of #193): the `builder`,
  `serialize`, `deserialize`, `said`, `message`, and `traits` modules are now
  private (`pub(crate) mod`). Every public item they held remains reachable at
  its curated crate-root re-export (`keri_codec::InceptionBuilder`,
  `keri_codec::SerializedEvent`, `keri_codec::EventMessage`,
  `keri_codec::{Serialize, Deserialize}`, …) — only the redundant second/third
  paths (`keri_codec::serialize::SerializedEvent`, etc.) are gone. `error`
  stays `pub mod`. Consumers importing via the deep paths must switch to the
  root re-exports.

### Removed

- **[breaking]** `keri_codec::said::DUMMY_CHAR` re-export dropped (#209). It
  was a single re-export of the foreign const already available at
  `cesr::core::matter::code::DUMMY_CHAR`; the `said` module is now private.

### Internal

- `EventBuilderState` is now a sealed marker trait (private `sealed::Sealed`
  supertrait, #209) — the type-state set is closed to this crate. No effect on
  callers, who never implemented it.

## [0.1.1](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.1.0...keri-codec-v0.1.1) - 2026-07-24

### Other

- updated the following local packages: cesr-stream

## [0.1.0](https://github.com/devrandom-labs/cesr/compare/keri-codec-v0.0.1...keri-codec-v0.1.0) - 2026-07-24

### Other

- *(cesr-stream)* [**breaking**] typed ParseError replaces the Malformed(String) sink ([#208](https://github.com/devrandom-labs/cesr/pull/208)) ([#223](https://github.com/devrandom-labs/cesr/pull/223))
- *(keri-codec)* [**breaking**] split SerderError into per-domain enums, rename to CodecError ([#206](https://github.com/devrandom-labs/cesr/pull/206)) ([#219](https://github.com/devrandom-labs/cesr/pull/219))
- *(keri-codec)* [**breaking**] remove dead public surface ([#207](https://github.com/devrandom-labs/cesr/pull/207)) ([#218](https://github.com/devrandom-labs/cesr/pull/218))
- *(keri-codec)* [**breaking**] SAID onto types, EventSpec trait, serialize_event→EventRef ([#193](https://github.com/devrandom-labs/cesr/pull/193)) ([#205](https://github.com/devrandom-labs/cesr/pull/205))
- *(keri-codec)* FromWire/Field lift layer — read path becomes a functional pipeline (#193 P6) ([#204](https://github.com/devrandom-labs/cesr/pull/204))
- *(keri-codec)* zero free-floating fns in codec/* — grammar entry points move onto their types (#193 polish) ([#203](https://github.com/devrandom-labs/cesr/pull/203))
- *(keri-codec)* [**breaking**] whole wire grammar in codec/*; json.rs + canonical.rs dissolve; Serialize/Deserialize rename (#193 step 3) ([#202](https://github.com/devrandom-labs/cesr/pull/202))
- *(keri-codec)* seal wire grammar stated once — Encode/Decode traits, codec/seal module (#193 step 2) ([#201](https://github.com/devrandom-labs/cesr/pull/201))
- *(keri-events)* [**breaking**] P3 — opaque-anchor JSON validation moves to keri-codec ([#193](https://github.com/devrandom-labs/cesr/pull/193)) ([#200](https://github.com/devrandom-labs/cesr/pull/200))
- move all crates into crates/ directory (#192 follow-up) ([#198](https://github.com/devrandom-labs/cesr/pull/198))

### Removed

- [**breaking**] Dead/speculative public surface removed (#207, part of #193):
  - `SerderError::MissingBuilderField` — never produced since the builders
    moved their required fields into the type-state (present by construction
    at `build()`), so the runtime re-check this variant guarded was
    unrepresentable.
  - `SerderError::CutAddOverlap` — the `cuts ∩ adds = ∅` witness-rotation
    check that produced it is provably implied by `cuts ⊆ prior` and
    `adds ∩ prior = ∅` (any overlapping add trips `adds ∩ prior` first), so
    the branch and variant are dropped rather than kept as an unreachable
    public variant.
  - `SerializedEvent`'s unused type parameter `E` (was `SerializedEvent<E = ()>`)
    and its `event()` / `into_event()` accessors — every construction set
    `event: ()` and no `E != ()` instantiation existed (YAGNI). The bare
    `SerializedEvent` name is unchanged.

### Changed

- **BREAKING:** `FrameError::Encode` now carries the typed `cesr-stream`
  variants `ParseError::Misaligned` and
  `ParseError::Overflow(SpanKind::QuadletCount)` in place of
  `ParseError::Malformed(String)` (#208).
- [**breaking**] `SerderError` is renamed and split into one error enum per
  failure domain (#206, part of #193). The banned keripy contraction "serder"
  is gone from the public surface, and the ~24-variant mega-enum is now four
  domain enums unioned at the crate boundary:
  - `CodecError` — the union every codec entry point (`build`, `serialize`,
    `deserialize`) returns, with one `#[from]` variant per domain:
    `Version`, `Said`, `Deserialize`, `Builder`.
  - `VersionGrammarError` — version-string parsing/construction and
    version-level rules (`Version`, `InvalidVersionString`,
    `UnsupportedSerializationKind`).
  - `SaidError` — `SaidMismatch`, `Digest`.
  - `DeserializeError` — read-path body grammar (`UnknownIlk`, `MissingField`,
    `UnexpectedField`, `InvalidPrimitive`, `UnparseablePrimitive`,
    `InvalidAnchor`, `NonCanonical`, `InvalidEventLayout`) plus the new
    `ThresholdOutOfRange`.
  - `BuilderError` — write-path validation (`Toad`, `EmptyKeys`,
    `DuplicatePrefixes`, `CutNotPriorWitness`, `AddAlreadyWitness`,
    `WitnessCountOverflow`, `SnBelowMinimum`, `SigningThresholdOutOfRange`,
    `MajorityOverflow`, `PlaceholderPrimitive`, `MixedThresholdForms`,
    `IntegerFormOverflow`).

  Migration: a match on a flat `SerderError::X` becomes a match on the nested
  `CodecError::<Domain>(<Domain>Error::X)`. Leaf helpers now return their bare
  domain enum (e.g. witness/key validation returns `BuilderError`, the scanner
  and the `Decode`/`FromWire` wire traits return `DeserializeError`), so those
  are matchable without unwrapping the union; `?` lifts them into `CodecError`
  at the entry points. `EventMessageError::Body` now wraps `CodecError`.

  New variant: `DeserializeError::ThresholdOutOfRange` is the read-path
  counterpart of `BuilderError::SigningThresholdOutOfRange` — the same
  well-formedness rule, reported in the domain that produced it, so the
  read-path `FromWire` traits stay single-domain. No wire behavior changed.
- [**breaking**] SAID surface moves onto types and reuses the cesr substrate (#193): the free fns `said::said_placeholder`, `said::compute_digest`, and `said::verify_said` are removed. Placeholder generation is now `DigestCode::placeholder()` (in cesr); digest construction reuses the existing `Diger::digest` / `Saider::digest` (in cesr); SAID verification is now inferred-code methods on the parsed views — `ParsedEvent::verify_said` dispatching to `ParsedIcp`/`ParsedRot`/`ParsedIxn::verify_said` — wired directly into the read path. The caller-supplied-code verification mode (which had no in-tree caller) is dropped: verification always infers the digest code from the SAID's own qb64 prefix. `said::DUMMY_CHAR` is now a re-export of `cesr::core::matter::code::DUMMY_CHAR` (path preserved). No wire behavior changed.
- [**breaking**] `SerderError::DigestError(String)` becomes `SerderError::Digest(#[from] cesr::crypto::error::DigestError)` — a typed source chain replacing the stringified message. Downstream matches on the old variant must rename and re-shape.
- Internal: test-only proptest support (`event_strategies`) folds its per-spec builders and strategies onto an `EventSpec` trait (`Spec::strategy()` to generate, `spec.build()` to realize); the write engine `serialize_event` becomes `EventRef::serialize`. The free-fn ratchet drops 49 → 34 — the remainder is dominated by the test-only tolerant differential oracle in `deserialize::reference` (19 fns), deliberately left as free functions to keep it an independent second implementation of the strict path it checks. No wire behavior changed.
- Internal: no free-floating functions remain in `codec/*` — every grammar
  entry point now lives on its type (`ParsedEvent::parse`,
  `ParsedIcp::parse`/`fields`/`body`, `ParsedRot::parse`/`parse_delegated`,
  `ParsedIxn::parse`, `ParsedDip::parse`, `EventRef::render`,
  `ParsedSeal::codex`/`opaque`, `ParsedTholder::weighted`,
  `ThresholdField::weight_clause`). The free-fn ratchet drops 58 → 51.
  No public API change; wire bytes unchanged.

- [**breaking**] The public serde traits drop the `Keri-` stutter (#193
  step 3, owner-decided): `KeriSerialize` → `Serialize` and
  `KeriDeserialize` → `Deserialize`. The contracts are unchanged
  (`serialize()` computes the SAID and backpatches the version size;
  `deserialize()` verifies the SAID); only the names move. The
  crate-internal wire-grammar traits keep `Encode`/`Decode` (der
  precedent) — they are a narrower, non-SAID contract.
- Internal: the whole canonical wire grammar now lives in `codec/*` (#193
  step 3) — `codec/scanner.rs` (the strict Reader + list combinators),
  `codec/threshold.rs` (`kt`/`nt`/`bt` both directions, with
  `ThresholdField`/`CountField` context wrappers), qb64/config array
  encodes on the slice types, and `codec/event.rs` (the five event
  grammars, writer and parser co-located). `serialize/json.rs` and
  `deserialize/canonical.rs` no longer exist. No public API change; wire
  bytes unchanged (differential and spine suites pass unmodified).
- Internal: the seal wire grammar is now stated once per direction — new
  crate-internal `Encode`/`Decode` traits (der-precedent, #193 step 2) with
  `Seal::encode` / `[Seal]::encode` and `ParsedSeal::decode` co-located in
  `codec/seal.rs`, replacing the duplicated enumeration in the writer
  (`write_seal`/`write_seal_array`) and the strict reader (`seal_codex`/
  `seal`/`seal_opaque`). The shared JSON escaper moved onto the new
  `JsonWriter` type in `codec`. No public API change; wire bytes unchanged
  (differential and spine suites pass unmodified). `serialize/json.rs` and
  the per-type grammar in `deserialize/canonical.rs` are slated to dissolve
  into `codec/*` in step 3.

- [**breaking**] Opaque-anchor validation moves into this crate (#193 P3): a
  new public `OpaqueScanError` (in `error`, re-exported at the crate root) is
  now the source type of `SerderError::InvalidAnchor`, replacing
  `keri_events::OpaqueSealError`. The compact-JSON object scanner lives here
  (crate-internal `OpaqueScan`), next to its strict-reader caller; the
  redundant re-validation on already-scanned anchor spans is removed. Wire
  behavior is unchanged — the keripy differential, spine byte-identity, and
  strict-vs-oracle property suites pass unmodified.

- workspace split phase 3 (#192) — `keri` moved out of `cesr` into the new
  `keri-events` crate; keri-codec now depends on `keri-events` (with its
  `internals` feature) and reaches vocabulary types as `keri_events::X` instead
  of `cesr::keri::X`. No API change to keri-codec's own surface.
- workspace split phase 2 (#192) — `stream` moved out of `cesr` into the new
  `cesr-stream` crate; keri-codec now depends on `cesr-stream` and reaches stream
  types as `cesr_stream::X` instead of `cesr::stream::X`. No API change to
  keri-codec's own surface.

### Added

- Initial release. Carved from `cesr-rs`'s `serder` module (#192 phase 1) with
  no API change: `cesr::serder::X` is now `keri_codec::X`. The KERI event codec —
  events to and from canonical JSON, SAID computation, and CESR message framing
  (`EventMessage::parse`, `SerializedEvent::frame_v1`). The version starts at
  0.1.0 because it is a new crate; the API is under active redesign in #193.
