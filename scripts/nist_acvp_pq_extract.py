#!/usr/bin/env python3
"""Extract the compact NIST ACVP PQ fixture used by cesr's crypto KAT tests.

Selects, from usnistgov/ACVP-Server `gen-val/json-files/*/internalProjection.json`:

* ML-DSA-65/87 keyGen: the first two cases per parameter set (seed -> pk).
* ML-DSA-65/87 sigGen: the first deterministic, pure, external-interface case
  with an EMPTY context (keripy signs pure ML-DSA with an empty context),
  with its expanded secret key so deterministic signing is a byte-exact KAT.
* SLH-DSA-SHAKE-128s/192s/256s keyGen: the first two cases per set, with the
  seed recorded as skSeed || skPrf || pkSeed (the 3n-byte CESR seed raw).
* SLH-DSA-SHAKE-128s/192s/256s sigGen: the first deterministic, pure,
  external-interface, EMPTY-context case; the seed is the first 3n bytes of
  the 4n-byte FIPS 205 secret key.

    python3 scripts/nist_acvp_pq_extract.py --acvp <dir with the four json dirs> \
        --sha <ACVP-Server commit> --out crates/cesr/tests/fixtures/nist_acvp_pq_vectors.json
"""
import argparse
import json
from pathlib import Path

ML = ("ML-DSA-65", "ML-DSA-87")
SLH = ("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s")


def load(root, name):
    return json.loads((root / name / "internalProjection.json").read_text())["testGroups"]


def first_empty_ctx(group):
    return next(t for t in group["tests"] if len(t["context"]) == 0)


def pure_det(group, sets):
    return (group["parameterSet"] in sets and group["signatureInterface"] == "external"
            and group["preHash"] == "pure" and group["deterministic"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--acvp", type=Path, required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    out = {"source": f"https://github.com/usnistgov/ACVP-Server/tree/{a.sha}/gen-val/json-files",
           "ml_dsa_keygen": [], "ml_dsa_siggen": [], "slh_dsa_keygen": [], "slh_dsa_siggen": []}
    for g in load(a.acvp, "ML-DSA-keyGen-FIPS204"):
        if g["parameterSet"] in ML:
            out["ml_dsa_keygen"] += [{"parameter_set": g["parameterSet"], "tc_id": t["tcId"],
                                      "seed": t["seed"], "pk": t["pk"]} for t in g["tests"][:2]]
    for g in load(a.acvp, "ML-DSA-sigGen-FIPS204"):
        if pure_det(g, ML):
            t = first_empty_ctx(g)
            out["ml_dsa_siggen"].append({"parameter_set": g["parameterSet"], "tc_id": t["tcId"],
                                         "sk": t["sk"], "pk": t["pk"],
                                         "message": t["message"],
                                         "signature": t["signature"]})
    for g in load(a.acvp, "SLH-DSA-keyGen-FIPS205"):
        if g["parameterSet"] in SLH:
            out["slh_dsa_keygen"] += [{"parameter_set": g["parameterSet"], "tc_id": t["tcId"],
                                       "seed": t["skSeed"] + t["skPrf"] + t["pkSeed"],
                                       "pk": t["pk"]} for t in g["tests"][:2]]
    for g in load(a.acvp, "SLH-DSA-sigGen-FIPS205"):
        if pure_det(g, SLH):
            t = first_empty_ctx(g)
            n_hex = len(t["pk"]) // 2  # pk is 2n bytes = 4n hex chars
            out["slh_dsa_siggen"].append({"parameter_set": g["parameterSet"], "tc_id": t["tcId"],
                                          "seed": t["sk"][: 3 * n_hex], "pk": t["pk"],
                                          "message": t["message"], "signature": t["signature"]})
    a.out.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
