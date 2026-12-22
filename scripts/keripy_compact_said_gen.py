#!/usr/bin/env python3
"""Generate keripy fixtures for the ACDC most-compact SAID algorithm.

keripy computes an ACDC v2 message's SAID over its most compact form
(``core/serdering.py`` ``SerderACDC._compute``): the schema section ``s``
becomes its ``$id`` and each attribute, edge and rule section (``a``,
``e``, ``r``) becomes the SAID ``core/mapping.py`` ``Compactor.compact``
computes leaf-first: every nested field map with a ``d`` whose own nested
maps carry no ``d`` is saidified and replaced by its SAID, repeatedly, until
the section itself is a leaf. The version string of the compact form
carries the compact size; the expanded message keeps its own size and the
compact SAID.

Fixture ``keripy_compact_said.json``:

  * ``acdcs`` — per case the expanded raw (``compactify=False``), the compact
    raw (``compactify=True``), the SAID and each section's compact SAID.
  * ``maps`` — per case a field map, its ``Compactor.compact`` leaf SAIDs by
    keripy path and its compact rendering.

Deterministic: fixed issuer, nonces and SAIDs.

Pin: keripy v2.0.0.dev5-1030-gde59bc7d (scripts/KERIPY_PIN).
"""
import argparse
import copy
import json
import sys
from pathlib import Path

KERIPY_VERSION = "v2.0.0.dev5-1030-gde59bc7d"
ISSUER = "EIkK95FWBAaBD_JkybsFFn5seJUPEo3ooOP5ZjoqK1-L"
NODE = "EGFf_NlB9g_yQ5rqHr_jTOJSZo3nMBVzpRRmo9g3Qj6A"


def dumps(mad):
    return json.dumps(mad, separators=(",", ":"), ensure_ascii=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keripy", type=Path, default=None)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()
    if args.keripy is not None:
        src = (args.keripy / "src").resolve()
        sys.path.insert(0, str(src if src.is_dir() else args.keripy.resolve()))

    from keri.acdc.messaging import acdcmap
    from keri.core.coring import DigDex, Diger, Noncer, NonceDex
    from keri.core.mapping import Compactor

    uuid = Noncer(raw=b"acdcuuid0000000000000000acdcuuid", code=NonceDex.Salt_256).qb64
    blake2b = Diger(ser=b"preset nested code", code=DigDex.Blake2b_256).qb64

    cases = {
        "nested_sections": dict(
            attribute=dict(d="", u=uuid, i=ISSUER, name="alice",
                           addr=dict(d="", city="goa", geo=dict(d="", lat="15")),
                           plain=dict(x="1")),
            edge=dict(d="", boss=dict(n=NODE, o="I2I")),
            rule=dict(d="", usage=dict(d="", l="ok")),
        ),
        "deep_edges": dict(
            attribute=dict(d="", i=ISSUER, score="9"),
            edge=dict(d="", chain=dict(d="", n=NODE, o="NI2I",
                                       inner=dict(d="", n=NODE, o="DI2I"))),
            rule=dict(d="", l="terms", sub=dict(x=dict(d="", l="nested"))),
        ),
        "section_without_said": dict(
            attribute=dict(i=ISSUER, inner=dict(d="", v="1")),
        ),
        "preset_code": dict(
            attribute=dict(d="", i=ISSUER, blob=dict(d=blake2b, v="2")),
        ),
    }

    acdcs = {}
    for name, kwargs in cases.items():
        expanded = acdcmap(ISSUER, uuid=uuid, compactify=False, **copy.deepcopy(kwargs))
        compact = acdcmap(ISSUER, uuid=uuid, compactify=True, **copy.deepcopy(kwargs))
        assert expanded.said == compact.said
        sections = {}
        for label in ("s", "a", "e", "r"):
            value = compact.sad.get(label)
            if isinstance(value, str):
                sections[label] = value
        acdcs[name] = {
            "expanded": expanded.raw.decode(),
            "compact": compact.raw.decode(),
            "said": expanded.said,
            "sections": sections,
        }

    maps = {}
    for name, kwargs in cases.items():
        for label, mad in (("a", kwargs.get("attribute")), ("e", kwargs.get("edge")),
                           ("r", kwargs.get("rule"))):
            if mad is None:
                continue
            compactor = Compactor(mad=copy.deepcopy(mad), makify=True, kind="JSON")
            compactor.compact()
            maps[f"{name}.{label}"] = {
                "map": dumps(mad),
                "leaves": {path: leaf.said for path, leaf in compactor.leaves.items()},
                "said": compactor.said,
                "compact": dumps(compactor.mad),
            }

    out = {"keripy": KERIPY_VERSION, "acdcs": acdcs, "maps": maps}
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / "keripy_compact_said.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
