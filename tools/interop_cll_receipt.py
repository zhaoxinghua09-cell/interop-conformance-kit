#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run the checkpointed-local-log receipt vectors (90 cases) against our verifier.

The vector file is self-describing: one pinned authority key, one leaf entry hash, and 90 receipts
each carrying `accept`, `tree_size` and `leaf_index`. A verifier is expected to accept exactly the
cases marked accept=true and, when it does, to report the same size and index.

    python tools/interop_cll_receipt.py <receipt-vectors.json>

Exit codes: 0 all cases agree, 1 any disagreement, 2 usage.
"""
from __future__ import annotations

import base64
import cbor2
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from merkle_receipt import verify_inclusion_receipt  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def load_pub(hexstr):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hexstr))


def receipt_shape(receipt_bytes):
    """Return (tree_size, leaf_index) from the first inclusion proof, or (None, None)."""
    env = cbor2.loads(receipt_bytes)
    body = env.value if isinstance(env, cbor2.CBORTag) else env
    vdp = body[1].get(396) or {}
    proofs = vdp.get(-1) or []
    if not proofs:
        return None, None
    try:
        size, index, _path = cbor2.loads(proofs[0])
        return size, index
    except Exception:
        return None, None


def main():
    if len(sys.argv) < 2:
        print("usage: interop_cll_receipt.py <receipt-vectors.json>")
        return 2
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    entry = bytes.fromhex(doc["entry_hash_hex"])
    pub = load_pub(doc["authority_public_key_hex"])

    agreed = disagreed = 0
    shape_checked = shape_bad = 0
    for case in doc["cases"]:
        name = case.get("name", "?")
        want = bool(case.get("accept"))
        try:
            receipt = base64.b64decode(case["receipt_b64"])
        except Exception as exc:
            print("  skip %-38s undecodable receipt: %r" % (name, exc))
            continue
        try:
            # this profile requires detached receipts; RFC 9942 does not, so the choice is
            # made here rather than inside the generic verifier
            errs = verify_inclusion_receipt(receipt, entry, pub, require_detached=True)
        except Exception as exc:
            errs = ["verifier raised %r" % (exc,)]
        got = not errs
        if got == want:
            agreed += 1
        else:
            disagreed += 1
            print("  FAIL %-38s expected=%-7s got=%-7s %s" % (
                name, "accept" if want else "reject",
                "accept" if got else "reject", ("; ".join(errs))[:70]))
            continue
        if want:
            size, index = receipt_shape(receipt)
            if size is None:
                shape_bad += 1
                print("  FAIL %-38s accepted but no inclusion proof to report" % name)
            elif size != case.get("tree_size") or index != case.get("leaf_index"):
                shape_bad += 1
                print("  FAIL %-38s reported size/index %s/%s, vector says %s/%s" % (
                    name, size, index, case.get("tree_size"), case.get("leaf_index")))
            else:
                shape_checked += 1

    print("%d case(s): %d agreed, %d disagreed; %d accepted with matching size/index, %d mismatch"
          % (len(doc["cases"]), agreed, disagreed, shape_checked, shape_bad))
    return 1 if (disagreed or shape_bad) else 0


if __name__ == "__main__":
    sys.exit(main())
