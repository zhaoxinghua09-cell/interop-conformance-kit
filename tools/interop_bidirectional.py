#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bidirectional interop: have the *other* implementation verify a receipt we minted.

Everything up to this point had our verifier judging their bytes. That direction can be satisfied
by a verifier that is simply more lenient. The other direction cannot: their verifier has no reason
to accept our encoding unless we actually produce the shape it expects.

Requires `scitt-cose` (PyPI, pure-Python wheel) importable from the path given by --deps.

    python tools/interop_bidirectional.py --deps .tmp-py

Exit codes: 0 their verifier accepted our receipt, 1 it did not, 2 usage/missing dependency.
"""
from __future__ import annotations

import argparse
import cbor2
import hashlib
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from merkle_receipt import Log, make_inclusion_receipt  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deps", default=".tmp-py", help="directory holding the scitt_cose package")
    ap.add_argument("--index", type=int, default=3)
    a = ap.parse_args()

    if os.path.abspath(a.deps) not in sys.path:
        sys.path.insert(0, os.path.abspath(a.deps))
    try:
        import scitt_cose
    except Exception as exc:
        print("cannot import scitt_cose from %s: %r" % (a.deps, exc))
        return 2

    # one log, entries we chose, receipts minted by OUR code in both algorithm families
    entries = [("entry-%d" % i).encode() for i in range(7)]
    log = Log()
    for e in entries:
        log.append(e)
    entry = entries[a.index]

    keys = [("EdDSA/Ed25519", Ed25519PrivateKey.generate()),
            ("ES256/P-256", ec.generate_private_key(ec.SECP256R1()))]

    for label, key in keys:
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        receipt = make_inclusion_receipt(log, a.index, key, detached=True)
        print()
        print("== %s : our receipt %d bytes, detached" % (label, len(receipt)))
        print("   our root   : %s" % log.root().hex()[:32])
        print("   their leaf : %s" % scitt_cose.leaf_hash(entry.hex())[:32])
        print("   our leaf   : %s" % hashlib.sha256(b"\x00" + entry).hexdigest()[:32])
        try:
            result = scitt_cose.verify_receipt(receipt, leaf_entry_hex=entry.hex(),
                                               log_public_key_pem=pem)
        except Exception as exc:
            print("   THEIR VERIFIER RAISED: %r" % (exc,))
            return 1
        if not getattr(result, "ok", None):
            print("   REFUSED: %s" % (result,))
            return 1
        print("   their result: ok=True root=%s size=%s index=%s"
              % (result.root[:16], result.tree_size, result.leaf_index))

    print()
    # Negative control on the last family only: it exercises the same proof path.
    receipt = make_inclusion_receipt(log, a.index, keys[-1][1], detached=True)
    pem = keys[-1][1].public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


    # Negative control: a verifier that accepts everything would pass the check above too, so the
    # same receipt with one flipped proof byte must be refused by them.
    import cbor2
    env = cbor2.loads(receipt)
    protected, unprotected, payload, sig = env.value
    vdp = dict(unprotected[396])
    proofs = list(vdp[-1])
    size, index, path = cbor2.loads(proofs[0])
    tampered_path = [bytes(32)] + list(path)[1:]
    vdp[-1] = [cbor2.dumps([size, index, tampered_path])]
    bad = cbor2.dumps(cbor2.CBORTag(18, [protected, {396: vdp}, payload, sig]))
    try:
        bad_result = scitt_cose.verify_receipt(bad, leaf_entry_hex=entry.hex(),
                                               log_public_key_pem=pem)
        bad_ok = getattr(bad_result, "ok", None)
    except Exception:
        bad_ok = False
    print("negative     : tampered proof accepted by them = %r (must be False)" % (bad_ok,))
    if bad_ok:
        print("FAIL: their verifier accepted a tampered proof, so the positive result is suspect")
        return 1

    print("BIDIRECTIONAL: their verifier accepted our %s and %s receipts and refused a tampered one"
          % (keys[0][0], keys[1][0]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
