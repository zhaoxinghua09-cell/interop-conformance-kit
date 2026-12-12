#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Witness kit: everything an independent party needs to vouch for a log, and nothing else.

A witness should not have to trust us, our repository, or this file's provenance to do its job.
The whole job is: given a checkpoint (size + root), the statements, and the inclusion proofs,
recompute the root from the proofs and sign the checkpoint. If our root is wrong, the recomputation
disagrees and the witness refuses - that refusal is the entire value of having a witness.

    # 1. the witness generates its own key, once
    python tools/witness.py keygen --name acme --out dir/

    # 2. it verifies what we published, using only the published files
    python tools/witness.py verify --checkpoint cp.json --bundle bundle.json

    # 3. if (and only if) it agrees, it cosigns and returns one small file
    python tools/witness.py cosign --checkpoint cp.json --name acme --key dir/acme.key --out acme.cosig.json

A cosignature says exactly one thing: "at this moment I independently recomputed root R for size N".
It does not say the statements are true, useful, or endorsed.

Exit codes: 0 ok, 1 verification failed, 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + a + b).digest()


def statement(tree_size: int, root_hex: str) -> bytes:
    return b"xlgd-checkpoint-v1\x00" + str(tree_size).encode("ascii") + b"\x00" + bytes.fromhex(root_hex)


def verify_inclusion(leaf_data: bytes, index: int, size: int, path, root: bytes) -> bool:
    """RFC 9162 §2.1.3.2 — implemented here rather than imported, so a witness does not have to
    trust any module of ours."""
    if not (0 <= index < size):
        return False
    fn, sn = index, size - 1
    r = leaf_hash(leaf_data)
    for p in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def cmd_keygen(a):
    os.makedirs(a.out, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    kp = os.path.join(a.out, a.name + ".key")
    pub = os.path.join(a.out, a.name + ".pub")
    with open(kp, "wb") as f:
        f.write(priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                   serialization.NoEncryption()))
    with open(pub, "wb") as f:
        f.write(priv.public_key().public_bytes(serialization.Encoding.Raw,
                                               serialization.PublicFormat.Raw))
    print("wrote %s (keep private) and %s (publish this)" % (kp, pub))
    print("key id to hand to the log operator:", a.name)
    return 0


def cmd_verify(a):
    cp = json.load(open(a.checkpoint, encoding="utf-8"))
    bundle = json.load(open(a.bundle, encoding="utf-8"))
    size, root_hex = int(cp["tree_size"]), cp["root"]
    root = bytes.fromhex(root_hex)

    entries = bundle.get("entries") or []
    if not entries:
        print("bundle carries no entries: nothing to recompute a root from")
        return 1

    bad = 0
    for e in entries:
        leaf = e["leaf_hex"]
        ok = verify_inclusion(bytes.fromhex(leaf), int(e["leaf_index"]), size,
                              [bytes.fromhex(p) for p in e["proof"]], root)
        if not ok:
            bad += 1
            print("  FAIL leaf at index %s does not reach the published root" % e["leaf_index"])
    print("%d entr(ies), %d failed" % (len(entries), bad))
    if bad:
        print("REFUSED: do not cosign this checkpoint")
        return 1
    print("AUTHORITATIVE-AGREEMENT: every entry recomputed to the published root for size %d" % size)
    return 0


def cmd_cosign(a):
    cp = json.load(open(a.checkpoint, encoding="utf-8"))
    key = open(a.key, "rb").read()
    priv = Ed25519PrivateKey.from_private_bytes(key)
    msg = statement(int(cp["tree_size"]), cp["root"])
    out = {
        "v": 1,
        "witness": a.name,
        "tree_size": int(cp["tree_size"]),
        "root": cp["root"],
        "sig": priv.sign(msg).hex(),
        "note": ("I independently recomputed the root above from the supplied inclusion proofs. "
                 "This signature is about that recomputation, not about the contents of any "
                 "statement, and it carries no opinion on them."),
    }
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("wrote %s" % a.out)
    return 0


def cmd_accept(a):
    """Operator side: verify one returned cosignature against the witness's public key."""
    cp = json.load(open(a.checkpoint, encoding="utf-8"))
    co = json.load(open(a.cosig, encoding="utf-8"))
    pub = Ed25519PublicKey.from_public_bytes(open(a.pub, "rb").read())
    errs = []
    if int(co["tree_size"]) != int(cp["tree_size"]) or co["root"] != cp["root"]:
        errs.append("cosignature is for a different (size, root) than this checkpoint")
    try:
        pub.verify(bytes.fromhex(co["sig"]), statement(int(co["tree_size"]), co["root"]))
    except Exception:
        errs.append("cosignature does not verify under %s" % a.pub)
    if errs:
        for e in errs:
            print("  - %s" % e)
        return 1
    print("ACCEPTED: witness %r vouches for size %s root %s" % (co.get("witness"),
                                                                co["tree_size"], co["root"][:16]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen")
    k.add_argument("--name", required=True)
    k.add_argument("--out", required=True)

    v = sub.add_parser("verify")
    v.add_argument("--checkpoint", required=True)
    v.add_argument("--bundle", required=True)

    c = sub.add_parser("cosign")
    c.add_argument("--checkpoint", required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--key", required=True)
    c.add_argument("--out", required=True)

    t = sub.add_parser("accept")
    t.add_argument("--checkpoint", required=True)
    t.add_argument("--cosig", required=True)
    t.add_argument("--pub", required=True)

    a = ap.parse_args()
    return {"keygen": cmd_keygen, "verify": cmd_verify, "cosign": cmd_cosign,
            "accept": cmd_accept}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
