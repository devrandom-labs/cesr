#!/usr/bin/env python3
"""Generate keripy-signed KERI 2.00 JSON key event fixtures.

keripy is the oracle for the KERI 2.00 JSON field domains
(``serdering.py`` ``Fields[Protocols.keri][Vrsn_2_0]``): the 19-byte
``KERICAACAAJSON<size>.`` version string, and rot/drt carrying ``c``
between ``ba`` and ``a``.

  * ``keripy_keri20_kel_signed.cesr`` — icp -> rot (``c: ["EO"]``) -> ixn,
    each serialized as KERI 2.00 JSON, signed, and ``messagize``d with
    CESR genus 2.00 attachment counters (``gvrsn=Vrsn_2_0``), concatenated.
    The KEL is folded through keripy's ``Kever`` so acceptance is keripy's.

  * ``keripy_keri20_kel.json`` — each body, each messagized frame, and
    keripy's folded key state, read by ``crates/keri-codec/tests/keri20_kel.rs``.
    ``nested`` carries the ixn messagized in genus 2.00 with every nested
    attachment shape ``messagize`` emits: a transferable indexed-sig group
    (``-X`` enclosing the endorser seal and a nested ``-K``), witness
    indexed sigs (``-L``) and non-transferable receipt couples (``-M``).
    Every V2 group counter there counts quadlets (``Counter.enclose``).
    ``inception_only_rotation`` records what keripy made of that rot's
    ``c: ["EO"]``: ``Kever.config`` runs at inception only, so the rotation
    and the interaction after it are accepted and ``Kever.estOnly`` stays
    False. The KERI specification marks ``EO`` "Inception Only"; the Rust
    fold rejects that rotation, and this is the oracle side of the pin.
    ``delegated`` is a KERI 2.00 delegated KEL through one ``Kevery``: a
    delegator (icp, then one anchoring ixn per delegated establishment
    event) and its delegate (dip -> drt ``c: ["RB"]`` -> ixn -> drt
    ``c: ["NRB"]``). ``RB`` and ``NRB`` are the traits the specification
    lets a rotation declare. Each delegate establishment message carries
    its delegating-event source couple.

Deterministic: fixed salt, no wall-clock, no OS randomness.

Pin: keripy v2.0.0.dev5-1030-gde59bc7d (scripts/KERIPY_PIN).
"""
import argparse
import json
import sys
from pathlib import Path

KERIPY_VERSION = "v2.0.0.dev5-1030-gde59bc7d"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keripy", type=Path, default=None,
                    help="path to a keripy checkout (its <checkout>/src is prepended "
                         "to sys.path); omit if keripy is already importable")
    ap.add_argument("--out-dir", required=True, type=Path,
                    help="directory for the .cesr fixture (keri-codec/tests/fixtures)")
    args = ap.parse_args()

    if args.keripy is not None:
        src = (args.keripy / "src").resolve()
        sys.path.insert(0, str(src if src.is_dir() else args.keripy.resolve()))

    from keri.core.coring import Diger, Kinds, Number
    from keri.core.counting import Vrsn_2_0
    from keri.core.eventing import (Kever, Kevery, delcept, deltate, incept,
                                    interact, messagize, rotate)
    from keri.core.signing import Salter
    from keri.core.structing import SealEvent, SealSource
    from keri.db.basing import openDB

    salt = b"keri20-fixture01"
    signers = Salter(raw=salt).signers(count=4, transferable=True, temp=True)
    nxt = [Diger(ser=signer.verfer.qb64b).qb64 for signer in signers]

    with openDB(name="keri20-gen") as db:
        icp = incept(keys=[signers[0].verfer.qb64], ndigs=[nxt[1]], code="E",
                     pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
        pre = icp.pre
        icp_sigs = [signers[0].sign(icp.raw, index=0)]
        kever = Kever(serder=icp, sigers=icp_sigs, db=db)
        icp_msg = bytes(messagize(icp, sigers=icp_sigs, gvrsn=Vrsn_2_0))

        rot = rotate(pre=pre, keys=[signers[1].verfer.qb64], dig=icp.said,
                     ndigs=[nxt[2]], sn=1, cnfg=["EO"],
                     pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
        rot_sigs = [signers[1].sign(rot.raw, index=0)]
        kever.update(serder=rot, sigers=rot_sigs)
        rot_msg = bytes(messagize(rot, sigers=rot_sigs, gvrsn=Vrsn_2_0))

        ixn = interact(pre=pre, dig=rot.said, sn=2,
                       pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
        ixn_sigs = [signers[1].sign(ixn.raw, index=0)]
        kever.update(serder=ixn, sigers=ixn_sigs)
        ixn_msg = bytes(messagize(ixn, sigers=ixn_sigs, gvrsn=Vrsn_2_0))

        witnesses = Salter(raw=b"keri20-witness01").signers(
            count=2, transferable=False, temp=True)
        wigers = [w.sign(ixn.raw, index=i) for i, w in enumerate(witnesses)]
        cigars = [w.sign(ixn.raw) for w in witnesses]
        endorser = SealEvent(i=pre, s=f"{rot.sn:x}", d=rot.said)
        nested_msg = bytes(messagize(ixn, sigers=ixn_sigs, source=endorser,
                                     wigers=wigers, cigars=cigars,
                                     gvrsn=Vrsn_2_0))
        nested = {
            "message": nested_msg.decode(),
            "endorser": {"prefix_qb64": pre, "said_qb64": rot.said},
            "witness_signatures": [w.qb64 for w in wigers],
            "receipt_couples": [[c.verfer.qb64, c.qb64] for c in cigars],
        }

        final_state = {
            "prefix_qb64": kever.prefixer.qb64,
            "sn": kever.sner.num,
            "latest_said_qb64": kever.serder.said,
            "keys_qb64": [v.qb64 for v in kever.verfers],
        }
        inception_only_rotation = {
            "declared": rot.ked["c"],
            "accepted_sn": kever.sner.num,
            "est_only": kever.estOnly,
        }

    v2 = dict(pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
    bob = Salter(raw=b"keri20-delegator").signers(count=2, transferable=True,
                                                  temp=True)
    dels = Salter(raw=b"keri20-delegate1").signers(count=4, transferable=True,
                                                   temp=True)
    dnxt = [Diger(ser=signer.verfer.qb64b).qb64 for signer in dels]

    with openDB(name="keri20-delegated") as db:
        kvy = Kevery(db=db)

        bob_icp = incept(keys=[bob[0].verfer.qb64],
                         ndigs=[Diger(ser=bob[1].verfer.qb64b).qb64],
                         code="E", **v2)
        bob_pre = bob_icp.pre
        bob_events = [bob_icp]
        bob_sigs = [[bob[0].sign(bob_icp.raw, index=0)]]
        kvy.processEvent(serder=bob_icp, sigers=bob_sigs[0])

        def approve(delegated):
            """bob's next ixn anchors `delegated`; returns its source couple."""
            seal = SealEvent(i=delegated.pre, s=delegated.snh, d=delegated.said)
            ixn = interact(pre=bob_pre, dig=bob_events[-1].said,
                           sn=len(bob_events), data=[seal._asdict()], **v2)
            sigs = [bob[0].sign(ixn.raw, index=0)]
            kvy.processEvent(serder=ixn, sigers=sigs)
            bob_events.append(ixn)
            bob_sigs.append(sigs)
            return ixn

        dip = delcept(keys=[dels[0].verfer.qb64], delpre=bob_pre,
                      ndigs=[dnxt[1]], **v2)
        del_pre = dip.pre
        drt_rb = deltate(pre=del_pre, keys=[dels[1].verfer.qb64], dig=dip.said,
                         sn=1, ndigs=[dnxt[2]], cnfg=["RB"], **v2)
        del_ixn = interact(pre=del_pre, dig=drt_rb.said, sn=2, **v2)
        drt_nrb = deltate(pre=del_pre, keys=[dels[2].verfer.qb64],
                          dig=del_ixn.said, sn=3, ndigs=[dnxt[3]],
                          cnfg=["NRB"], **v2)

        del_events = [dip, drt_rb, del_ixn, drt_nrb]
        del_signers = [dels[0], dels[1], dels[1], dels[2]]
        del_sigs, del_msgs, anchors = [], [], []
        for serder, signer in zip(del_events, del_signers):
            sigs = [signer.sign(serder.raw, index=0)]
            if serder.estive:
                anchor = approve(serder)
                kvy.processEvent(serder=serder, sigers=sigs,
                                 delsner=Number(num=anchor.sn),
                                 delsger=Diger(qb64=anchor.said))
                bonds = [SealSource(s=anchor.snh, d=anchor.said)]
                anchors.append(anchor.sn)
            else:
                kvy.processEvent(serder=serder, sigers=sigs)
                bonds = None
                anchors.append(None)
            if kvy.kevers[del_pre].serder.said != serder.said:
                raise SystemExit(f"keripy did not accept {serder.ilk} sn={serder.sn}")
            del_sigs.append(sigs)
            del_msgs.append(bytes(messagize(serder, sigers=sigs, bonds=bonds,
                                            gvrsn=Vrsn_2_0)))

        def folded(kever):
            return {
                "prefix_qb64": kever.prefixer.qb64,
                "sn": kever.sner.num,
                "latest_said_qb64": kever.serder.said,
                "keys_qb64": [v.qb64 for v in kever.verfers],
                "delegator_qb64": kever.delpre,
            }

        delegated = {
            "delegator": {
                "bodies": [serder.raw.decode() for serder in bob_events],
                "signatures": [[sig.qb64 for sig in sigs] for sigs in bob_sigs],
                "final_state": folded(kvy.kevers[bob_pre]),
            },
            "delegate": {
                "bodies": [serder.raw.decode() for serder in del_events],
                "signatures": [[sig.qb64 for sig in sigs] for sigs in del_sigs],
                "messages": [msg.decode() for msg in del_msgs],
                "anchor_sns": anchors,
                "final_state": folded(kvy.kevers[del_pre]),
            },
        }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "keripy_keri20_kel_signed.cesr").write_bytes(
        icp_msg + rot_msg + ixn_msg)

    summary = {
        "keripy": KERIPY_VERSION,
        "bodies": [serder.raw.decode() for serder in (icp, rot, ixn)],
        "saids": [serder.said for serder in (icp, rot, ixn)],
        "signatures": [sigs[0].qb64 for sigs in (icp_sigs, rot_sigs, ixn_sigs)],
        "messages": [msg.decode() for msg in (icp_msg, rot_msg, ixn_msg)],
        "final_state": final_state,
        "nested": nested,
        "inception_only_rotation": inception_only_rotation,
        "delegated": delegated,
    }
    with (args.out_dir / "keripy_keri20_kel.json").open("w") as out:
        json.dump(summary, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
