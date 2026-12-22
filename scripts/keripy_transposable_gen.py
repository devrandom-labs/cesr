#!/usr/bin/env python3
"""Generate keripy fixtures for transposable and SAD-path attachments.

keripy moves an embedded message's attachments under a SAD path when it
embeds that message (``peer/exchanging.py`` ``exchange``: a
``PathedMaterialCouples`` counter, ``Pather(parts=["e", label])``, then the
embedded message's own attachments verbatim). The attachments that travel
this way are the ones ``Baser.cloneEvtMsg`` replays (controller signatures
and the ``-E`` first-seen replay couple) and the transferable signature
group ``messagize`` emits for a signer with an establishment seal (``-F``
in genus 1.00, ``-X`` in genus 2.00).

Frames written to ``keripy_transposable.json`` (each a KERI 1.0 JSON key
event followed by its attachments):

  * ``cloned_icp`` — ``cloneEvtMsg`` of an inception: ``-V`` enclosing
    ``-A`` and ``-E``.
  * ``endorsed_ixn_v1`` / ``endorsed_ixn_v2`` — ``messagize`` with
    ``source=SealEvent``: ``-F`` / ``-X`` carrying the signer's seal and a
    nested ``-A`` / ``-K``.
  * ``sad_path_v1`` / ``sad_path_v2`` — an interaction with its controller
    signatures plus the inception's replay attachments under the path
    ``e.anc`` (``-L`` / ``-P``), composed as ``Hab.exchange(framed=True)``
    composes them: ``messagize(..., framed=True)`` then the ``exchange``
    end bytes, all top level. With ``framed=False`` keripy's own parser
    takes the ``-V`` enclosure as the whole attachment set and the trailing
    ``-L`` as the start of the next message, so that shape is not one frame.
  * ``sad_path_enclosed_v1`` — the same groups inside one ``-V``, as
    ``exchanging.cloneMessage(framed=False)`` encloses them.

``spans`` are byte offsets into each message located by keripy's own
encodings, the oracle for the parser's frame spans.

Deterministic: fixed salt and first-seen datetime, no OS randomness.

Pin: keripy v2.0.0.dev5-1030-gde59bc7d (scripts/KERIPY_PIN).
"""
import argparse
import json
import sys
from pathlib import Path

KERIPY_VERSION = "v2.0.0.dev5-1030-gde59bc7d"
STAMP = "2026-10-01T00:00:00.000000+00:00"


def span(message, part):
    start = message.index(part)
    assert message.count(part) == 1, part
    return [start, len(part)]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keripy", type=Path, default=None)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()
    if args.keripy is not None:
        src = (args.keripy / "src").resolve()
        sys.path.insert(0, str(src if src.is_dir() else args.keripy.resolve()))

    from keri.core.coring import Diger, Kinds, NumDex, Number, Pather
    from keri.core.counting import Codens, Counter, Vrsn_1_0, Vrsn_2_0
    from keri.core.eventing import Kever, incept, interact, messagize
    from keri.core.signing import Salter
    from keri.core.structing import SealEvent
    from keri.db.basing import openDB
    from keri.db.dbing import dgKey
    from keri.core.coring import Dater

    signers = Salter(raw=b"transposable0001").signers(count=2, transferable=True, temp=True)
    nxt = [Diger(ser=s.verfer.qb64b).qb64 for s in signers]

    with openDB(name="transposable-gen", temp=True) as db:
        icp = incept(keys=[signers[0].verfer.qb64], ndigs=[nxt[1]], code="E",
                     kind=Kinds.json)
        pre = icp.pre
        icp_sigs = [signers[0].sign(icp.raw, index=0)]
        kever = Kever(serder=icp, sigers=icp_sigs, db=db)
        dater = Dater(dts=STAMP)
        db.dtss.pin(keys=dgKey(pre, icp.said), val=dater)
        cloned = bytes(db.cloneEvtMsg(pre=pre, fn=0, dig=icp.said))
        replay = cloned[icp.size:]

        ixn = interact(pre=pre, dig=icp.said, sn=1, kind=Kinds.json)
        ixn_sigs = [signers[0].sign(ixn.raw, index=0)]
        kever.update(serder=ixn, sigers=ixn_sigs)
        seal = SealEvent(i=pre, s="0", d=icp.said)

        endorsed_v1 = bytes(messagize(ixn, sigers=ixn_sigs, source=seal, gvrsn=Vrsn_1_0))
        endorsed_v2 = bytes(messagize(ixn, sigers=ixn_sigs, source=seal, gvrsn=Vrsn_2_0))

        path = Pather(parts=["e", "anc"]).qb64b
        ordinal = Number(num=0, code=NumDex.Huge).qb64b

        pathed_v1 = path + replay
        signed_v1 = bytes(messagize(ixn, sigers=ixn_sigs, gvrsn=Vrsn_1_0, framed=True))
        sad_v1 = signed_v1 + Counter(Codens.PathedMaterialCouples, count=len(pathed_v1) // 4,
                          version=Vrsn_1_0).qb64b + pathed_v1

        nested_v2 = bytearray()
        nested_v2.extend(Counter.enclose(qb64=b"".join(s.qb64b for s in icp_sigs),
                                         code=Codens.ControllerIdxSigs, version=Vrsn_2_0))
        nested_v2.extend(Counter.enclose(qb64=ordinal + dater.qb64b,
                                         code=Codens.FirstSeenReplayCouples,
                                         version=Vrsn_2_0))
        pathed_v2 = path + bytes(nested_v2)
        signed_v2 = bytes(messagize(ixn, sigers=ixn_sigs, gvrsn=Vrsn_2_0, framed=True))
        sad_v2 = signed_v2 + bytes(Counter.enclose(qb64=pathed_v2, code=Codens.PathedMaterialCouples,
                                        version=Vrsn_2_0))

    pathed_group_v1 = sad_v1[len(signed_v1):]
    enclosed_atc = signed_v1[ixn.size:] + pathed_group_v1
    sad_enclosed_v1 = bytes(ixn.raw) + Counter(Codens.AttachmentGroup,
                                               count=len(enclosed_atc) // 4,
                                               version=Vrsn_1_0).qb64b + enclosed_atc

    first_seen_v1 = Counter(Codens.FirstSeenReplayCouples, count=1,
                            version=Vrsn_1_0).qb64b + ordinal + dater.qb64b
    endorsement_v1 = endorsed_v1[ixn.size + 4:]
    endorsement_v2 = endorsed_v2[ixn.size + 4:]

    def text(raw):
        return raw.decode()

    frames = {
        "cloned_icp": {
            "genus": 1,
            "message": text(cloned),
            "spans": {
                "first_seen": span(text(cloned), text(first_seen_v1)),
            },
        },
        "endorsed_ixn_v1": {
            "genus": 1,
            "message": text(endorsed_v1),
            "spans": {"endorsements": span(text(endorsed_v1), text(endorsement_v1))},
        },
        "endorsed_ixn_v2": {
            "genus": 2,
            "message": text(endorsed_v2),
            "spans": {"endorsements": span(text(endorsed_v2), text(endorsement_v2))},
        },
        "sad_path_v1": {
            "genus": 1,
            "message": text(sad_v1),
            "spans": {
                "path": span(text(sad_v1), text(path)),
                "material": span(text(sad_v1), text(replay)),
                "pathed": span(text(sad_v1), text(sad_v1[len(signed_v1):])),
            },
        },
        "sad_path_enclosed_v1": {
            "genus": 1,
            "message": text(sad_enclosed_v1),
            "spans": {
                "path": span(text(sad_enclosed_v1), text(path)),
                "material": span(text(sad_enclosed_v1), text(replay)),
                "pathed": span(text(sad_enclosed_v1), text(pathed_group_v1)),
            },
        },
        "sad_path_v2": {
            "genus": 2,
            "message": text(sad_v2),
            "spans": {
                "path": span(text(sad_v2), text(path)),
                "material": span(text(sad_v2), text(bytes(nested_v2))),
                "pathed": span(text(sad_v2), text(sad_v2[len(signed_v2):])),
            },
        },
    }
    summary = {
        "keripy": KERIPY_VERSION,
        "prefix_qb64": pre,
        "icp_said_qb64": icp.said,
        "ixn_said_qb64": ixn.said,
        "icp_signature": icp_sigs[0].qb64,
        "ixn_signature": ixn_sigs[0].qb64,
        "first_seen_ordinal_qb64": ordinal.decode(),
        "first_seen_datetime_qb64": dater.qb64,
        "path_qb64": path.decode(),
        "frames": frames,
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    with (args.out_dir / "keripy_transposable.json").open("w") as out:
        json.dump(summary, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
