#!/usr/bin/env python3
"""Regenerate/check pinned keripy KERI 2.00 query, reply and exchange fixtures.

KERI 2.00 routed messages carry their sender in the body (keripy
``serdering.py`` ``Fields[Protocols.keri][Vrsn_2_0]``): ``qry`` is
``v,t,d,i,dt,r,rr,q``, ``rpy`` is ``v,t,d,i,dt,r,a`` and ``exn`` is
``v,t,d,i,ri,x,p,dt,r,q,a`` (no ``rp``, no ``e``). Every message is
signed and ``messagize``d with CESR genus 2.00 attachments
(``gvrsn=Vrsn_2_0``), so transferable signers ride ``-X`` groups with a
nested ``-K``, non-transferable signers ``-M`` couples and exchange
signatures a ``-K`` group, all inside a ``-C`` attachment group.

``sender_mismatch`` rows are keripy-valid bodies whose ``i`` names an
identifier other than the attached signer: the codec accepts them and the
authenticated paths must reject them.
"""

import argparse
import json
import os
from pathlib import Path

import keri
from keri.core import SerderKERI, Signer, eventing
from keri.core.structing import SealEvent
from keri.kering import Kinds, Vrsn_2_0


ROOT = Path(__file__).resolve().parents[1]
PIN = "de59bc7d834955c5b0273c62f6b8b6a0df150dc3"
CORPUS = ROOT / "crates/keri-codec/tests/corpus/discovery/v2.jsonl"
STAMP = "2026-10-01T00:00:00.000000+00:00"


def fixtures():
    signer = Signer(raw=bytes([0x34]) * 32, transferable=True)
    other = Signer(raw=bytes([0x36]) * 32, transferable=True)
    nontrans = Signer(raw=bytes([0x35]) * 32, transferable=False)
    inception = eventing.incept(
        keys=[signer.verfer.qb64], ndigs=[], nsith="0", toad="0", wits=[],
        kind=Kinds.json, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, code="E",
    )
    other_icp = eventing.incept(
        keys=[other.verfer.qb64], ndigs=[], nsith="0", toad="0", wits=[],
        kind=Kinds.json, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, code="E",
    )
    aid = inception.pre
    peer = other_icp.pre
    source = SealEvent(i=aid, s="0", d=inception.said)

    def query(pre, stamp):
        return eventing.query(
            pre=pre, route="/logs", replyRoute="/reply",
            query={"i": aid, "s": "0"}, stamp=stamp,
            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json,
        )

    def reply(pre, route, data, stamp):
        return eventing.reply(
            pre=pre, route=route, data=data, stamp=stamp,
            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json,
        )

    def exchange(sender, stamp):
        return eventing.exchange(
            sender=sender, receiver=peer, xid=inception.said,
            prior=other_icp.said, route="/ipex/apply",
            modifiers={}, attributes={"m": "keri20"}, stamp=stamp,
            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json,
        )

    end_role = {"cid": aid, "role": "witness", "eid": aid}
    data = [
        ("qry_kel", query(aid, STAMP), "trans"),
        ("rpy_end_add",
         reply(aid, "/end/role/add", end_role, "2026-10-01T00:00:01.000000+00:00"),
         "trans"),
        ("rpy_loc_nontrans",
         reply(nontrans.verfer.qb64, "/loc/scheme",
               {"eid": nontrans.verfer.qb64, "scheme": "https",
                "url": "https://example.com/nontrans"},
               "2026-10-01T00:00:02.000000+00:00"),
         "nontrans"),
        ("exn_apply", exchange(aid, "2026-10-01T00:00:03.000000+00:00"), "exn"),
        ("qry_sender_mismatch", query(peer, "2026-10-01T00:00:04.000000+00:00"), "trans"),
        ("rpy_sender_mismatch",
         reply(peer, "/end/role/add", end_role, "2026-10-01T00:00:05.000000+00:00"),
         "trans"),
        ("exn_sender_mismatch", exchange(peer, "2026-10-01T00:00:06.000000+00:00"), "exn"),
    ]

    rows = []
    for name, serder, auth in data:
        parsed = SerderKERI(raw=serder.raw)
        assert parsed.ked == serder.ked and parsed.said == serder.said, name
        assert parsed.pvrsn == Vrsn_2_0, name
        if auth == "nontrans":
            cigar = nontrans.sign(ser=serder.raw)
            assert nontrans.verfer.verify(cigar.raw, serder.raw), name
            message = bytes(eventing.messagize(serder, cigars=[cigar], gvrsn=Vrsn_2_0))
            signature = cigar.qb64
        elif auth == "trans":
            sig = signer.sign(ser=serder.raw, index=0)
            assert signer.verfer.verify(sig.raw, serder.raw), name
            message = bytes(eventing.messagize(serder, sigers=[sig], source=source,
                                               gvrsn=Vrsn_2_0))
            signature = sig.qb64
        else:
            sig = signer.sign(ser=serder.raw, index=0)
            assert signer.verfer.verify(sig.raw, serder.raw), name
            message = bytes(eventing.messagize(serder, sigers=[sig], gvrsn=Vrsn_2_0))
            signature = sig.qb64
        assert message.startswith(serder.raw), name
        rows.append(dict(
            case=name,
            ilk=serder.ked["t"],
            route=serder.ked["r"],
            sender=serder.ked["i"],
            receiver=serder.ked.get("ri"),
            exchange=serder.ked.get("x"),
            prior=serder.ked.get("p"),
            raw=serder.raw.decode(),
            signed=message.decode(),
            signature=signature,
            authorizer=nontrans.verfer.qb64 if auth == "nontrans" else aid,
            signer_est_raw=None if auth == "nontrans" else inception.raw.decode(),
        ))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert (ROOT / "scripts/KERIPY_PIN").read_text().strip() == PIN
    checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
    assert Path(keri.__file__).resolve().is_relative_to(checkout), keri.__file__
    rows = fixtures()
    encoded = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
    if args.write:
        CORPUS.parent.mkdir(parents=True, exist_ok=True)
        CORPUS.write_text(encoded)
    else:
        assert CORPUS.read_text() == encoded, "KERI 2.00 routed oracle corpus drift"
    print(json.dumps({"pin": PIN, "cases": [row["case"] for row in rows]}))


if __name__ == "__main__":
    main()
