#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify the COSE WG's own EdDSA examples with our Sig_structure, not our permit rules.

Why not just call `scitt_lite.verify`: that function also enforces our permit profile (content
type application/permit-v1+json). The official examples carry `ctyp: 0`, so calling it would fail
for a reason that has nothing to do with signatures. This checks the mathematical agreement:
same Sig_structure, same Ed25519 verification, on their bytes.

    python tools/cose_eddsa_check.py <dir-with-eddsa-examples>

Exit codes: 0 all verified, 1 any failed, 2 usage.
"""
from __future__ import annotations

import cbor2
import glob
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey

# The COSE WG's EdDSA family spans two curves. Supporting only Ed25519 would have marked their
# Ed448 vector as "not applicable", which reads like the vector is out of scope when in fact our
# implementation is narrower than the algorithm family.
CURVES = {"Ed25519": Ed25519PublicKey, "Ed448": Ed448PublicKey}

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def sig_structure(protected, payload):
    return cbor2.dumps(["Signature1", protected, b"", payload])


def check_one(path):
    doc = json.load(open(path, encoding="utf-8-sig"))
    inp = doc.get("input") or {}
    # COSE_Sign examples nest under `sign`; COSE_Sign1 examples under `sign0`.
    holder = inp.get("sign0") or inp.get("sign") or {}
    key = (holder or {}).get("key") or {}
    crv = key.get("crv")
    if crv not in CURVES:
        return None, "curve %r not in %s" % (crv, sorted(CURVES))
    pub = bytes.fromhex(key["x_hex"])
    raw = bytes.fromhex(doc["output"]["cbor"])
    env = cbor2.loads(raw)
    body = env.value if isinstance(env, cbor2.CBORTag) else env
    protected, unprot, payload, sig = body
    expected = doc.get("intermediates", {}).get("ToBeSign_hex")
    ours = sig_structure(protected, payload).hex()
    structure_matches = (expected is None) or (ours == expected.lower())
    try:
        CURVES[crv].from_public_bytes(pub).verify(sig, bytes.fromhex(ours))
        verified = True
    except Exception:
        verified = False
    return (verified, structure_matches, crv), None


def main():
    if len(sys.argv) < 2:
        print("usage: cose_eddsa_check.py <dir>")
        return 2
    files = sorted(glob.glob(os.path.join(sys.argv[1], "eddsa-examples__*.json")))
    if not files:
        print("no eddsa-examples__*.json in %s" % sys.argv[1])
        return 2
    bad = 0
    for p in files:
        name = os.path.basename(p)
        try:
            res, why = check_one(p)
        except Exception as exc:
            print("  FAIL %-34s %r" % (name, exc))
            bad += 1
            continue
        if res is None:
            print("  skip %-34s %s" % (name, why))
            continue
        verified, structure, crv = res
        ok = verified and structure
        if not ok:
            bad += 1
        print("  %s %-34s curve=%-8s signature=%s sig_structure_matches_reference=%s" % (
            "ok  " if ok else "FAIL", name, crv, verified, structure))
    print("%d file(s), %d failed" % (len(files), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
