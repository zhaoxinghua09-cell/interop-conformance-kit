#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run the receipt-v1 vector set (receipt-only, 18 cases) against our verifier.

This set differs from `v1/`: there is no statement and no payload file, only a receipt, its log key
and a declared `leaf_entry_hex`. It exists to exercise two protected-header labels the RFC does not
define (iat = CWT claim 6, and a private grade label) and the profile rule that a receipt's payload
must be **detached**.

    python tools/interop_receipt_v1.py <dir-with-case-subdirs> [--strict-detached]

`--strict-detached` rejects an attached payload, which is what this vector set expects (their two
`fail-attached-payload*` cases). Without it the verifier accepts an attached payload whose value
matches the proof - correct per RFC 9942 (payload MAY be present) but not per this profile.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from merkle_receipt import verify_inclusion_receipt  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def load_pub(path):
    raw = open(path, "rb").read()
    if raw.startswith(b"-----BEGIN"):
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        return load_pem_public_key(raw)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    return Ed25519PublicKey.from_public_bytes(raw)


def payload_is_attached(receipt_bytes):
    import cbor2
    env = cbor2.loads(receipt_bytes)
    body = env.value if isinstance(env, cbor2.CBORTag) else env
    return body[2] is not None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--strict-detached", action="store_true")
    a = ap.parse_args()

    manifest_path = os.path.join(a.dir, "manifest.json")
    if os.path.exists(manifest_path):
        cases = json.load(open(manifest_path, encoding="utf-8"))["vectors"]
    else:
        cases = [{"id": d, "ok": None} for d in sorted(os.listdir(a.dir))
                 if os.path.isdir(os.path.join(a.dir, d))]

    agreed = disagreed = uncovered = 0
    problems = []
    for c in cases:
        case = c["id"]
        d = os.path.join(a.dir, case)
        exp_p = os.path.join(d, "expected.json")
        rec_p = os.path.join(d, "receipt.cose")
        pub_p = os.path.join(d, "log-key.pub")
        if not all(os.path.exists(p) for p in (exp_p, rec_p, pub_p)):
            print("  skip %-38s incomplete" % case)
            uncovered += 1
            continue
        exp = json.load(open(exp_p, encoding="utf-8-sig"))
        entry_hex = exp.get("leaf_entry_hex")
        if not entry_hex:
            print("  skip %-38s no leaf_entry_hex" % case)
            uncovered += 1
            continue
        entry = bytes.fromhex(entry_hex)
        receipt = open(rec_p, "rb").read()
        pub = load_pub(pub_p)

        want_valid = c.get("ok")
        if want_valid is None:
            want_valid = not case.startswith("fail-")

        errs = []
        if a.strict_detached and payload_is_attached(receipt):
            errs.append("profile requires a detached payload")
        try:
            errs += verify_inclusion_receipt(receipt, entry, pub)
        except Exception as exc:
            errs.append("verifier raised %r" % (exc,))

        got_valid = not errs
        agree = got_valid == want_valid
        if agree:
            agreed += 1
        else:
            disagreed += 1
            problems.append((case, want_valid, got_valid, errs))
        print("  %s %-38s expected=%-7s got=%-7s %s" % (
            "ok  " if agree else "FAIL", case,
            "VALID" if want_valid else "INVALID",
            "VALID" if got_valid else "INVALID",
            ("; ".join(errs))[:70]))

    print("%d case(s): %d agreed, %d disagreed, %d not covered"
          % (len(cases), agreed, disagreed, uncovered))
    return 1 if disagreed else 0


if __name__ == "__main__":
    sys.exit(main())
