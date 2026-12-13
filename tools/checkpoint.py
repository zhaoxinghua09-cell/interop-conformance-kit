#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Signed log checkpoints with witness cosignatures.

Everything up to this file proves an inclusion/consistency proof relative to a *root*. That leaves
the real question untouched: why should anyone believe the root? A log that signs its own root
proves only that the log agrees with itself.

The standard answer is witnesses: independent parties re-sign the (size, root) pair, and a verifier
demands signatures from a threshold of them. This module implements that shape. It does NOT create
trust by itself — with zero independent witnesses the checkpoint is exactly as trustworthy as the
operator, which is what the report says plainly.

    python tools/checkpoint.py --selftest

Checkpoint fields: tree_size, root, and a list of signatures over the canonical
(size || root) statement. Signatures are Ed25519, each with a named key id.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def statement(tree_size: int, root: bytes) -> bytes:
    """The bytes every signer signs: size and root, canonically joined.

    Both fields are needed. A signature over the root alone lets a witness be replayed onto a
    different size claiming the same root; a signature over the size alone says nothing about
    content.
    """
    return b"xlgd-checkpoint-v1\x00" + str(tree_size).encode("ascii") + b"\x00" + root


def sign_checkpoint(tree_size: int, root: bytes, signers):
    """signers: list of (key_id, Ed25519PrivateKey). Returns a JSON-serialisable checkpoint."""
    msg = statement(tree_size, root)
    sigs = []
    for kid, priv in signers:
        sigs.append({"kid": kid, "sig": priv.sign(msg).hex()})
    return {"v": 1, "tree_size": tree_size, "root": root.hex(), "sigs": sigs}


def cosign(cp, kid, priv):
    cp = json.loads(json.dumps(cp))          # deep copy, keep the input untouched
    msg = statement(cp["tree_size"], bytes.fromhex(cp["root"]))
    cp["sigs"].append({"kid": kid, "sig": priv.sign(msg).hex()})
    return cp


def verify_checkpoint(cp, pubs, threshold=None, required_kids=None):
    """pubs: {kid: Ed25519PublicKey}. Returns (ok, notes)."""
    notes, errs = [], []
    if cp.get("v") != 1:
        errs.append("unsupported checkpoint version %r" % (cp.get("v"),))
    try:
        size = int(cp["tree_size"])
        root = bytes.fromhex(cp["root"])
    except Exception as exc:
        return False, ["checkpoint is malformed: %r" % (exc,)]
    msg = statement(size, root)

    good, seen = [], set()
    for s in cp.get("sigs") or []:
        kid = s.get("kid")
        if kid in seen:
            # The same key signing twice must not count twice toward a threshold.
            notes.append("duplicate signer %r ignored" % (kid,))
            continue
        seen.add(kid)
        pub = pubs.get(kid)
        if pub is None:
            notes.append("no public key for %r" % (kid,))
            continue
        try:
            pub.verify(bytes.fromhex(s["sig"]), msg)
            good.append(kid)
        except Exception:
            notes.append("bad signature from %r" % (kid,))

    need = threshold if threshold is not None else 1
    if required_kids:
        missing = [k for k in required_kids if k not in good]
        if missing:
            errs.append("required signer(s) missing: %s" % missing)
    if len(good) < need:
        errs.append("%d valid signature(s), threshold is %d" % (len(good), need))
    return (not errs), errs + (["valid signers: %s" % good] if good else [])


def cmd_build(a):
    """Write the checkpoint (and an inclusion bundle) an outside witness can consume.

    Without this, checkpoint.py was selftest-only: witness.py takes files, and no command produced
    them, so the four-step witness flow could not be run end to end.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    from merkle_receipt import Log

    with open(a.leaves, encoding="utf-8") as fh:
        leaves = [bytes.fromhex(l.strip()) for l in fh if l.strip()]
    if not leaves:
        print("no leaves in %s" % a.leaves)
        return 2
    log = Log()
    for data in leaves:
        log.append(data)
    root = log.root()
    priv = Ed25519PrivateKey.from_private_bytes(open(a.key, "rb").read())
    cp = sign_checkpoint(len(leaves), root, [(a.kid, priv)])
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(cp, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    if a.bundle:
        idxs = [int(x) for x in a.indices.split(",") if x.strip()]
        entries = []
        for i in idxs:
            if not (0 <= i < len(leaves)):
                print("index %d outside 0..%d" % (i, len(leaves) - 1))
                return 2
            entries.append({"leaf_hex": leaves[i].hex(), "leaf_index": i,
                            "proof": [p.hex() for p in log.inclusion_proof(i)]})
        with open(a.bundle, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"v": 1, "tree_size": len(leaves), "root": root.hex(),
                       "entries": entries}, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    print("wrote %s (size=%d root=%s)" % (a.out, len(leaves), root.hex()[:16]))
    if a.bundle:
        print("wrote %s (%d entr(ies))" % (a.bundle, len(idxs)))
    return 0


def selftest():
    log_priv = Ed25519PrivateKey.generate()
    w1, w2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pubs = {"log": log_priv.public_key(), "w1": w1.public_key(), "w2": w2.public_key()}

    root = hashlib.sha256(b"tree-root").digest()
    cp = sign_checkpoint(7, root, [("log", log_priv)])
    cp = cosign(cp, "w1", w1)

    ok = True
    # Cross-implementation guard: witness.py implements the signed statement independently (it is
    # written to be used by an outsider and does not import this module). If the two ever disagree
    # about the bytes, every cosignature becomes unverifiable for the other side - and nothing else
    # here would notice, because each side only checks itself.
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import witness
    agree = witness.statement(7, root.hex()) == statement(7, root)
    print("  %s witness.py and checkpoint.py sign the same statement bytes"
          % ("ok  " if agree else "FAIL"))
    ok &= agree

    res, notes = verify_checkpoint(cp, pubs, threshold=2)
    print("  %s 2-of-log+w1 verifies at threshold 2" % ("ok  " if res else "FAIL"))
    ok &= res

    res1, _ = verify_checkpoint(cp, pubs, threshold=3)
    print("  %s same checkpoint fails at threshold 3" % ("ok  " if not res1 else "FAIL"))
    ok &= (not res1)

    # a witness replayed onto a different root must not verify
    moved = json.loads(json.dumps(cp))
    moved["root"] = hashlib.sha256(b"other-root").hexdigest()
    res2, _ = verify_checkpoint(moved, pubs, threshold=2)
    print("  %s signatures do not carry over to a different root" % ("ok  " if not res2 else "FAIL"))
    ok &= (not res2)

    # a witness replayed onto a different size must not verify
    resized = json.loads(json.dumps(cp))
    resized["tree_size"] = 8
    res3, _ = verify_checkpoint(resized, pubs, threshold=2)
    print("  %s signatures do not carry over to a different tree size" % ("ok  " if not res3 else "FAIL"))
    ok &= (not res3)

    # the same key twice must not satisfy a 2-of threshold
    doubled = cosign(sign_checkpoint(7, root, [("log", log_priv)]), "log", log_priv)
    res4, _ = verify_checkpoint(doubled, pubs, threshold=2)
    print("  %s one key signing twice does not meet a 2-signature threshold"
          % ("ok  " if not res4 else "FAIL"))
    ok &= (not res4)

    # required signer absent
    res5, _ = verify_checkpoint(cp, pubs, threshold=1, required_kids=["w2"])
    print("  %s a required signer that is absent fails even above threshold"
          % ("ok  " if not res5 else "FAIL"))
    ok &= (not res5)

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    b = sub.add_parser("build")
    b.add_argument("--leaves", required=True, help="file with one hex leaf per line")
    b.add_argument("--key", required=True, help="raw Ed25519 private key file")
    b.add_argument("--kid", default="log")
    b.add_argument("--out", required=True, help="checkpoint JSON to write")
    b.add_argument("--bundle", help="also write an inclusion bundle for witness.py verify")
    b.add_argument("--indices", default="0", help="comma-separated leaf indices for the bundle")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "build":
        return cmd_build(a)
    print("usage: checkpoint.py --selftest")
    print("       checkpoint.py build --leaves leaves.txt --key log.key --out cp.json "
          "[--bundle bundle.json --indices 0,2]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
