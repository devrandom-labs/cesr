#!/usr/bin/env python3
"""Generate keripy fixtures for blindable registry TEL events and BLIDs.

ACDC protocol v2 blindable registries (``acdc/messaging.py``): ``regcept``
builds the registry inception ``rip`` (fields ``v,t,d,u,i,n,dt``),
``blindate`` a blinded state update ``bup`` (``v,t,d,rd,n,p,dt,b``) whose
``b`` is a BLID, and ``update`` an unblinded update ``upd``
(``v,t,d,rd,n,p,dt,td,ts``).

A BLID is the SAID of a ``Blinder`` (``core/structing.py``): the
concatenated qb64 of ``BlindState(d,u,td,ts)`` or
``BoundState(d,u,td,ts,bn,bd)`` with ``d`` dummied, digested Blake3-256.
``u`` is ``Noncer(Salt_256)`` of ``Salter(salt).stretch(path=snh)`` at tier
low, ``td`` a ``Noncer`` (ACDC SAID or empty), ``ts`` a ``Labeler`` of the
state text, ``bn`` a ``Number`` and ``bd`` a ``Noncer``.

Fixture ``keripy_blindable_tel.json``:

  * ``events`` — a rip, a bup at sn 1 and an upd at sn 2, raw bodies.
  * ``uuids`` — ``Blinder.makeUUID`` per sn.
  * ``blinders`` — per (acdc, state, binding) the uuid, ``ts`` Labeler
    qb64, the Blinder qb64 and its SAID (the BLID).
  * ``labelers`` — ``Labeler(text=...)`` qb64 across the code boundaries.

Deterministic: fixed salts, nonces and datetimes.

Pin: keripy v2.0.0.dev5-1030-gde59bc7d (scripts/KERIPY_PIN).
"""
import argparse
import json
import sys
from pathlib import Path

KERIPY_VERSION = "v2.0.0.dev5-1030-gde59bc7d"
STAMP_RIP = "2026-10-01T00:00:00.000000+00:00"
STAMP_BUP = "2026-10-01T00:00:01.000000+00:00"
STAMP_UPD = "2026-10-01T00:00:02.000000+00:00"

LABEL_TEXTS = [
    "", "A", "ab", "issued", "abcdefghij", "abcdefghijk", "abcdefghijkl",
    "abcdefghijklm", "abcdefghijklmn", "Abcdefghijkl", "Abcdefghijklm",
    "-abcdefghijk", "_", "x y", "é", "a b", "revoked state", " ", "éé",
    "Abcdefghijklmno", "abcdefghijklmno", "AAAAAAAAAAAAAAA", "-",
    "a" * 16380, "a" * 16384, " " * 12285, " " * 12288,
]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keripy", type=Path, default=None)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()
    if args.keripy is not None:
        src = (args.keripy / "src").resolve()
        sys.path.insert(0, str(src if src.is_dir() else args.keripy.resolve()))

    from keri.acdc.messaging import blindate, regcept, update
    from keri.core.coring import Diger, Kinds, Labeler, Noncer, NonceDex
    from keri.core.eventing import incept
    from keri.core.signing import Salter
    from keri.core.structing import Blinder

    signers = Salter(raw=b"blindable0000001").signers(count=2, transferable=True, temp=True)
    nxt = [Diger(ser=signers[1].verfer.qb64b).qb64]
    issuer = incept(keys=[signers[0].verfer.qb64], ndigs=nxt, code="E", kind=Kinds.json).pre

    salt = Salter(raw=b"blindsalt0000001").qb64
    registry_nonce = Noncer(raw=b"registrynonce000registrynonce000", code=NonceDex.Salt_256).qb64
    acdc = Diger(ser=b"transaction event acdc").qb64
    bound_said = Diger(ser=b"issuee key event").qb64

    rip = regcept(issuer, uuid=registry_nonce, stamp=STAMP_RIP)
    blinder = Blinder.blind(salt=salt, sn=1, acdc=acdc, state="issued")
    bup = blindate(rip.said, rip.said, blinder.said, sn=1, stamp=STAMP_BUP)
    upd = update(rip.said, bup.said, acdc, "revoked", sn=2, stamp=STAMP_UPD)

    events = {
        "rip": rip.raw.decode(),
        "bup": bup.raw.decode(),
        "upd": upd.raw.decode(),
    }

    uuids = [
        {"sn": sn, "uuid": Blinder.makeUUID(salt=salt, sn=sn)}
        for sn in (1, 2, 15, 16, 255)
    ]

    blinders = []
    cases = [
        (1, "", "", None),
        (1, acdc, "", None),
        (1, "", "issued", None),
        (1, acdc, "issued", None),
        (2, acdc, "revoked state", None),
        (3, acdc, "Abcdefghijkl", None),
        (1, acdc, "issued", (0, "")),
        (2, acdc, "issued", (5, bound_said)),
        (16, "", "", (0, "")),
    ]
    for sn, said, state, binding in cases:
        if binding is None:
            b = Blinder.blind(salt=salt, sn=sn, acdc=said, state=state)
        else:
            b = Blinder.blind(salt=salt, sn=sn, acdc=said, state=state, bound=True,
                              bsn=binding[0], bd=binding[1])
        found = Blinder.unblind(b.said, uuid=b.uuid, acdc=said, states=[state],
                                bound=binding is not None,
                                bounds=None if binding is None else [binding])
        assert found is not None and found.said == b.said
        blinders.append({
            "sn": sn,
            "acdc": said,
            "state": state,
            "binding": None if binding is None else {"sn": binding[0], "said": binding[1]},
            "uuid": b.uuid,
            "state_qb64": Labeler(text=state).qb64,
            "qb64": b.qb64,
            "blid": b.said,
        })

    labelers = [{"text": text, "qb64": Labeler(text=text).qb64} for text in LABEL_TEXTS]

    out = {
        "keripy": KERIPY_VERSION,
        "issuer": issuer,
        "salt": salt,
        "registry_nonce": registry_nonce,
        "acdc": acdc,
        "events": events,
        "uuids": uuids,
        "blinders": blinders,
        "labelers": labelers,
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / "keripy_blindable_tel.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
