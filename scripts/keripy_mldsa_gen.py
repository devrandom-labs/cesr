#!/usr/bin/env python3
"""Generate keripy-derived ML-DSA CESR code-table vectors (JSON).

keripy is the oracle for the ML-DSA Matter and indexed-signature codes that
keripy ``main`` defines but the scripts/KERIPY_PIN checkout predates. Run it
against a keripy source tree at (or after) commit 81712fba:

    git -C ~/Code/keripy archive origin/main src | tar -x -C <dir>
    python3 scripts/keripy_mldsa_gen.py --keripy <dir> \
        --out crates/cesr/tests/fixtures/keripy_mldsa_vectors.json

Raw payloads are deterministic: ``raw[i] = (seed + 31 * i) % 256``. Only the
qb64 is recorded; the generator asserts keripy's qb2 equals the Base64 decode of
that qb64 so the Rust side can derive the expected qb2 without a second blob.
"""
import argparse
import base64
import json
import sys
from pathlib import Path


def raw_bytes(seed, n):
    return bytes((seed + 31 * i) % 256 for i in range(n))


INDEXED = [
    # (code, index, ondex, seed)
    ("1A", 5, 9, 11),
    ("1B", 7, None, 12),
    ("G", 3, None, 13),
    ("H", 4, None, 14),
    ("4A", 300, 1000, 15),
    ("2G", 4095, 17, 16),
]

MATTER = [
    # (code, seed)
    ("2AAB", 21),
    ("3AAA", 22),
    ("3AAC", 23),
    ("1AAV", 24),
    ("2AAA", 25),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keripy", type=Path, required=True,
                    help="keripy source tree (directory containing src/keri)")
    ap.add_argument("--out", type=Path, required=True, help="output JSON path")
    args = ap.parse_args()
    src = args.keripy / "src"
    sys.path.insert(0, str(src if src.is_dir() else args.keripy.resolve()))

    from keri.core.coring import Matter
    from keri.core.indexing import Indexer

    rows = []
    for code, index, ondex, seed in INDEXED:
        rs = Indexer._rawSize(code)
        idx = Indexer(raw=raw_bytes(seed, rs), code=code, index=index, ondex=ondex)
        assert idx.qb2 == base64.urlsafe_b64decode(idx.qb64), code
        again = Indexer(qb64=idx.qb64)
        assert (again.code, again.index, again.ondex, again.raw) == (
            idx.code, idx.index, idx.ondex, idx.raw), code
        rows.append({
            "kind": "indexer", "code": code, "index": idx.index,
            "ondex": idx.ondex, "seed": seed, "raw_len": rs, "qb64": idx.qb64,
        })
    for code, seed in MATTER:
        rs = Matter._rawSize(code)
        mat = Matter(raw=raw_bytes(seed, rs), code=code)
        assert mat.qb2 == base64.urlsafe_b64decode(mat.qb64), code
        rows.append({
            "kind": "matter", "code": code, "seed": seed, "raw_len": rs,
            "qb64": mat.qb64,
        })

    args.out.write_text(json.dumps(rows, indent=1) + "\n")
    print(f"wrote {len(rows)} vectors to {args.out}")


if __name__ == "__main__":
    main()
