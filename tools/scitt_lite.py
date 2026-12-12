#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The two things our passport was missing opposite the SCITT Permit profile.

Measured 2026-12-11 against draft-munoz-scitt-permit-profile-01: of the Permit's 13 fields our
passport covered 3 fully and 2 partially, and the two gaps that matter were

  1. `binding_request_hash` — a commitment to the *canonical bytes of the authorized request*,
     so that "authorized A, dispatched B" is detectable by a third party. We had nothing.
  2. a signature — the profile requires a COSE_Sign1 envelope (EdDSA). Our `self_sha256` is a
     digest, which our own threat model already said cannot stop an edit plus a recompute.

This module does both, in the shapes the draft names:

    python tools/scitt_lite.py bind --request req.json --out binding.json
    python tools/scitt_lite.py sign --payload permit.json --key kid.key --kid demo --out permit.cbor
    python tools/scitt_lite.py verify --envelope permit.cbor --pub kid.pub

What it does NOT do, said plainly: it is not the COSE_Sign1 profile's full conformance (no
countersignatures, no key manifest resolution, no window of validity). Canonicalisation is the
full RFC 8785 implementation in tools/jcs.py (6/6 official vectors); an earlier version of this
docstring described a sorted-compact subset that refused floats, which is no longer what runs.

Exit codes: 0 ok, 1 verification failed, 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

try:
    import cbor2
except ImportError:  # pragma: no cover
    print("cbor2 is required (COSE_Sign1 is CBOR)")
    raise SystemExit(2)

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import serialization

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# The draft's stripping step (sections 4 and 8.5): credential-bearing headers must never enter
# the committed bytes. Case-insensitive for HTTP header names.
SENSITIVE_KEYS = {"authorization", "apikey", "api-key", "x-api-key",
                  "proxy-authorization", "cookie", "set-cookie"}
# Volatile keys: they change between two dispatches of the same logical request.
VOLATILE_KEYS = {"request_id", "trace_id", "x-request-id", "x-trace-id", "date", "nonce"}
PERMIT_CT = "application/permit-v1+json"
ALG_EDDSA = -8                      # deprecated by IANA (RFC 9864); kept for the SCITT vectors
# IANA's COSE Algorithms registry (last updated 2026-11-13) marks -8 "EdDSA" and -7 "ES256" as
# Deprecated and recommends the fully-specified identifiers from RFC 9864. We emit -8 because the
# Permit profile and its published vectors use it, but we must at least *accept* the successors,
# or a migration by any peer silently stops verifying.
ALG_ED25519 = -19
ALG_ED448 = -53
ALG_ESP256 = -9
VERIFY_ALGS = {ALG_EDDSA, ALG_ED25519, ALG_ED448, ALG_ESP256}


def strip_keys(obj):
    """Remove sensitive and volatile keys, recursively. Returns (stripped, removed_names)."""
    removed = []

    def walk(v):
        if isinstance(v, dict):
            out = {}
            for k, val in v.items():
                if isinstance(k, str) and (k.lower() in SENSITIVE_KEYS or k.lower() in VOLATILE_KEYS):
                    removed.append(k)
                    continue
                out[k] = walk(val)
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    return walk(obj), removed


def _no_floats(v, path="$"):
    if isinstance(v, float):
        raise ValueError(
            "float at %s: this JCS subset refuses floats rather than guess a number rule "
            "(RFC 8785 needs ECMAScript shortest-round-trip formatting)" % path)
    if isinstance(v, dict):
        for k, val in v.items():
            _no_floats(val, path + "." + str(k))
    elif isinstance(v, list):
        for i, val in enumerate(v):
            _no_floats(val, "%s[%d]" % (path, i))


def canonical_json(doc):
    """RFC 8785 (JCS), via tools/jcs.py.

    This used to be a subset (sorted compact JSON, floats refused). A subset is safe but not
    interoperable: two implementations that disagree about how a number is written produce
    different digests for the same request, and then binding_request_hash proves nothing. The
    full implementation passes the official vectors 5/5 (see tools/jcs_conformance.py), including
    the two cases a compact-json shortcut gets wrong: ECMAScript number formatting and UTF-16
    code-unit key order.
    """
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    from jcs import canonicalize
    return canonicalize(doc)


def binding(requiest_doc):
    stripped, removed = strip_keys(requiest_doc)
    canon = canonical_json(stripped)
    return {
        "binding_request_hash": hashlib.sha256(canon).hexdigest(),
        "request_fingerprint": hashlib.sha256(canon).hexdigest()[:64],
        "canonical_bytes": len(canon),
        "stripped_keys": sorted(set(removed)),
        "note": ("binding_request_hash commits the canonical bytes of the authorized request "
                 "after stripping credential and volatile keys; a verifier that recomputes it "
                 "over the dispatched bytes detects any modification"),
    }


def _protected(kid, issuer=None, subject=None):
    hdr = {1: ALG_EDDSA, 3: PERMIT_CT, 4: kid.encode("utf-8")}
    if issuer is not None and subject is not None:
        # signed_statement.cddl makes CWT_Claims (label 15) required, with iss(1) and sub(2) as
        # text strings. Without it a COSE_Sign1 is a valid COSE object but not a SCITT Signed
        # Statement — measured 2026-12-11 with tools/cddl_check.py.
        hdr[15] = {1: issuer, 2: subject}
    return cbor2.dumps(hdr)


def sig_structure(protected, payload, aad=b""):
    """Sig_structure per RFC 9052 §4.4; `aad` is the external_aad slot.

    The COSE WG's sign-pass-02 vector signs a non-empty external AAD, so an implementation that
    hard-codes b"" cannot verify it — and, more importantly, cannot *produce* a statement that
    another implementation expects to be bound to context.
    """
    return cbor2.dumps(["Signature1", protected, aad, payload])


def sign(payload_doc, key_bytes, kid, issuer=None, subject=None, aad=b"", receipts=None,
         receipt_encoding="object"):
    payload = canonical_json(payload_doc)
    protected = _protected(kid, issuer, subject)
    to_sign = sig_structure(protected, payload, aad)
    priv = Ed25519PrivateKey.from_private_bytes(key_bytes)
    sig = priv.sign(to_sign)
    # Signed_Statement = #6.18(COSE_Sign1): the tag is part of SCITT's schema, not decoration.
    # signed_statement.cddl puts receipts in the *unprotected* header at label 394, as an array
    # of Receipt (each a tag-18 COSE_Sign1). They are deliberately not covered by this signature:
    # a receipt is added later by a log, so signing over them would make the statement immutable.
    unprotected = {}
    if receipts:
        # SCITT signed_statement.cddl says `394 => [+ Receipt]` (the tag-18 objects themselves);
        # RFC 9942 Figure 1 says `394 => [+ bstr .cbor Receipt]` (each receipt wrapped in a bstr).
        # These two are not the same wire format, so the choice is explicit rather than assumed.
        if receipt_encoding == "bstr":
            unprotected[394] = [cbor2.dumps(r) for r in receipts]
        else:
            unprotected[394] = list(receipts)
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, sig]))
    info = {"kid": kid, "alg": ALG_EDDSA, "receipts": len(receipts or []),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "signature_bytes": len(sig), "cwt_claims": bool(issuer and subject)}
    return envelope, info


def verify(envelope_bytes, pub_bytes, expected_kid=None, aad=b""):
    errs = []
    try:
        env = cbor2.loads(envelope_bytes)
        if isinstance(env, cbor2.CBORTag):
            if env.tag != 18:
                return ["CBOR tag is %r, SCITT Signed_Statement requires 18" % (env.tag,)]
            env = env.value
        protected, unprotected, payload, sig = env
    except Exception as exc:
        return ["envelope does not decode as COSE_Sign1: %r" % (exc,)]
    if not isinstance(protected, bytes):
        return ["protected header is not a bstr"]
    try:
        hdr = cbor2.loads(protected)
    except Exception as exc:
        return ["protected header is not CBOR: %r" % (exc,)]
    alg = hdr.get(1)
    if alg not in VERIFY_ALGS:
        errs.append("alg is %r, expected one of %s" % (alg, sorted(VERIFY_ALGS)))
    elif alg != ALG_EDDSA and alg != ALG_ED25519:
        # The identifier list and the key path are different things. Accepting -9 (ESP256) and
        # then verifying with Ed25519 is algorithm confusion: an Ed25519 signature under an
        # alg=-9 label verified VALID before this check existed. Every alg other than EdDSA /
        # Ed25519 needs a key type this function does not carry.
        errs.append("alg %r needs a key path this verifier does not have; it only carries "
                    "Ed25519 (use cose_sign1_check.py for ECDSA vectors)" % (alg,))
    if hdr.get(3) != PERMIT_CT:
        errs.append("content type is %r, expected %s" % (hdr.get(3), PERMIT_CT))
    kid = hdr.get(4)
    if expected_kid is not None and kid != expected_kid.encode("utf-8"):
        errs.append("kid is %r, expected %r" % (kid, expected_kid.encode("utf-8")))
    if not isinstance(payload, bytes):
        return errs + ["payload is detached; this tool only verifies attached payloads"]
    try:
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig, sig_structure(protected, payload, aad))
    except Exception as exc:
        errs.append("signature does not verify: %s" % type(exc).__name__)
    return errs


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("bind", help="compute binding_request_hash over a request")
    b.add_argument("--request", required=True)
    b.add_argument("--out")

    k = sub.add_parser("keygen", help="write an Ed25519 keypair (raw 32-byte files)")
    k.add_argument("--priv", required=True)
    k.add_argument("--pub", required=True)

    s = sub.add_parser("sign", help="wrap a JSON payload in a COSE_Sign1 envelope")
    s.add_argument("--payload", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--kid", required=True)
    s.add_argument("--issuer", help="CWT iss; required for a SCITT Signed Statement")
    s.add_argument("--subject", help="CWT sub; required for a SCITT Signed Statement")
    s.add_argument("--aad", help="external AAD as hex (default: empty)")
    s.add_argument("--receipt", action="append",
                   help="CBOR file holding one receipt; repeatable; embedded at header 394")
    s.add_argument("--receipt-encoding", choices=("object", "bstr"), default="object",
                   help="object = SCITT signed_statement.cddl ([+ Receipt]); "
                        "bstr = RFC 9942 Figure 1 ([+ bstr .cbor Receipt])")
    s.add_argument("--out", required=True)

    v = sub.add_parser("verify", help="verify a COSE_Sign1 envelope")
    v.add_argument("--envelope", required=True)
    v.add_argument("--pub", required=True)
    v.add_argument("--kid")
    v.add_argument("--aad", help="external AAD as hex (default: empty)")

    a = ap.parse_args()

    if a.cmd == "keygen":
        priv = Ed25519PrivateKey.generate()
        raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)
        open(a.priv, "wb").write(raw)
        open(a.pub, "wb").write(pub)
        print("wrote %s (private) and %s (public), both raw 32 bytes" % (a.priv, a.pub))
        return 0

    if a.cmd == "bind":
        doc = json.load(open(a.request, encoding="utf-8-sig"))
        out = binding(doc)
        text = json.dumps(out, ensure_ascii=False, indent=2)
        if a.out:
            open(a.out, "w", encoding="utf-8", newline="\n").write(text + "\n")
            print("wrote %s" % a.out)
        print(text)
        return 0

    if a.cmd == "sign":
        doc = json.load(open(a.payload, encoding="utf-8-sig"))
        key = open(a.key, "rb").read()
        aad = bytes.fromhex(a.aad) if a.aad else b""
        # Parse each receipt file into its CBOR form. Embedding the raw bytes put a bstr
        # where signed_statement.cddl wants [+ Receipt], which the check caught.
        rcs = [cbor2.loads(open(r, "rb").read()) for r in (a.receipt or [])]
        enc = a.receipt_encoding
        env, info = sign(doc, key, a.kid, a.issuer, a.subject, aad, rcs, enc)
        open(a.out, "wb").write(env)
        print(json.dumps(info, ensure_ascii=False))
        return 0

    if a.cmd == "verify":
        env = open(a.envelope, "rb").read()
        pub = open(a.pub, "rb").read()
        aad = bytes.fromhex(a.aad) if a.aad else b""
        errs = verify(env, pub, a.kid, aad)
        if errs:
            print("INVALID")
            for e in errs:
                print("  - %s" % e)
            return 1
        hdr_alg = None
        try:
            env2 = cbor2.loads(env)
            b2 = env2.value if isinstance(env2, cbor2.CBORTag) else env2
            hdr_alg = cbor2.loads(b2[0]).get(1)
        except Exception:
            pass
        # Report the identifier that is actually in the envelope, not the one we happen to emit:
        # printing "EdDSA" for an alg=-19 (Ed25519) envelope would hide which generation a peer
        # chose, which is exactly the thing a migration check needs to see.
        print("VALID   header alg=%r ct=%s" % (hdr_alg, PERMIT_CT))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
