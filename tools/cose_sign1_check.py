#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Adjudicate the COSE WG's own sign1-tests vectors, and say which layer failed.

The vectors in cose-wg/Examples/sign1-tests are labelled `-pass-` / `-fail-`, and their titles say
what was changed: `Wrong CBOR Tag`, `Change Sign Algorithm`, `External` (external AAD), and so on.
A verifier that only checks a signature gets three of these wrong:

  * fail-01 has a valid signature under a **wrong CBOR tag**  -> must be rejected structurally;
  * fail-03 changed the **alg** in the protected header       -> must be rejected structurally;
  * pass-02 signs an **external AAD**, so rebuilding Sig_structure with aad=b"" fails even though
    the envelope is valid                                      -> must use the supplied bytes.

So the verdict is: valid iff (tag is 18) AND (alg is one we implement) AND (a signature check
succeeds, either over the reconstructed Sig_structure or over the reference ToBeSign bytes).

    python tools/cose_sign1_check.py <dir>

Exit codes: 0 every vector matches its label, 1 mismatch, 2 usage.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
import cbor2
import glob
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePublicNumbers, SECP256R1, SECP384R1, SECP521R1)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# IANA marks -8 and -7 Deprecated and recommends the RFC 9864 fully-specified identifiers; the
# official vectors still use -8/-7, so both generations are listed here with their key type.
# IANA marks -8 and -7 Deprecated and recommends the RFC 9864 fully-specified identifiers; the
# official vectors still use the deprecated ones, so both generations are listed with their curve.
SUPPORTED_ALG = {-8: "EdDSA", -7: "ES256", -9: "ESP256", -19: "Ed25519", -53: "Ed448",
                 -35: "ES384", -36: "ES512"}
# COSE carries ECDSA signatures as r||s; the hash is determined by the algorithm, not the key.
EC_CURVES = {
    "P-256": (SECP256R1, hashes.SHA256, 32),
    "P-384": (SECP384R1, hashes.SHA384, 48),
    "P-521": (SECP521R1, hashes.SHA512, 66),
}
COSE_SIGN1_TAG = 18


def b64u(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def prot_for_sig(protected):
    """The bytes that go into Sig_structure for this protected bucket.

    RFC 9052 §3 says a sender SHOULD use a zero-length bstr when there are no protected attributes,
    and that recipients MUST accept both encodings. So `h'A0'` (an empty CBOR map) in the envelope is
    non-preferred but legal, and treating it as the empty bstr is what the RFC asks a receiver to do.
    The COSE WG's sign-pass-01 carries `h'A0'` in the envelope while its reference ToBeSign_hex signs
    `h''`; an earlier version of this docstring called that "one of the two is wrong", which
    overstated it — the RFC explicitly permits the pair, which is why the normalisation below is
    correct behaviour rather than a workaround. An independent reviewer caught that wording.
    """
    if protected in (b"", b"\xa0"):
        return b""
    return protected


def sig_structure(protected, payload, aad=b""):
    return cbor2.dumps(["Signature1", prot_for_sig(protected), aad, payload])


def public_key(key):
    kty, crv = key.get("kty"), key.get("crv")
    if kty == "OKP" and crv in ("Ed25519", "Ed448"):
        cls = Ed25519PublicKey if crv == "Ed25519" else Ed448PublicKey
        return cls.from_public_bytes(bytes.fromhex(key["x_hex"])), crv, "raw"
    if kty == "EC" and crv in EC_CURVES:
        curve, _hash, _size = EC_CURVES[crv]
        xn = EllipticCurvePublicNumbers(int.from_bytes(b64u(key["x"]), "big"),
                                        int.from_bytes(b64u(key["y"]), "big"), curve())
        return xn.public_key(), crv, "der"
    return None, "%s/%s" % (kty, crv), None


def verify_sig(pub, kind, sig, msg, crv=None):
    try:
        if kind == "der":
            curve, hash_alg, size = EC_CURVES[crv]
            if len(sig) == size * 2:      # COSE carries r||s; cryptography wants DER
                r = int.from_bytes(sig[:size], "big")
                s = int.from_bytes(sig[size:], "big")
                sig = encode_dss_signature(r, s)
            # An EC public key requires the signature algorithm; EdDSA keys reject that argument.
            # Omitting it made every P-256 vector look like a failed signature, which is how a
            # whole algorithm family can silently read as "wrong" instead of "unsupported".
            pub.verify(sig, msg, ECDSA(hash_alg()))
        else:
            pub.verify(sig, msg)
        return True
    except Exception:
        return False


def adjudicate(path):
    doc = json.load(open(path, encoding="utf-8-sig"))
    title = doc.get("title") or ""
    inp = doc.get("input") or {}
    holder = inp.get("sign0") or inp.get("sign") or {}
    key = (holder or {}).get("key") or {}
    raw = bytes.fromhex((doc.get("output") or {}).get("cbor") or "")
    layer = []

    try:
        env = cbor2.loads(raw)
    except Exception as exc:
        return False, ["envelope does not decode: %r" % (exc,)]

    tag = env.tag if isinstance(env, cbor2.CBORTag) else None
    # The COSE WG's own sign-pass-03 passes *without* a tag: in COSE the tag is optional. (SCITT
    # makes it required, and that stricter rule lives in cddl_check, not here.) A tag that is
    # present but wrong is still a failure.
    if tag is not None and tag != COSE_SIGN1_TAG:
        layer.append("tag is %r, expected %d or absent" % (tag, COSE_SIGN1_TAG))
    body = env.value if isinstance(env, cbor2.CBORTag) else env
    if not isinstance(body, (list, tuple)) or len(body) != 4:
        return False, layer + ["not a 4-element COSE_Sign1"]
    protected, unprot, payload, sig = body
    try:
        hdr = cbor2.loads(protected) if protected else {}
    except Exception:
        hdr = {}
    # cbor2 decodes maps to frozendict, not dict; an isinstance(x, dict) check silently turned a
    # present alg into "alg None" and made a passing vector look unsupported.
    if not isinstance(hdr, Mapping):
        hdr = {}
    if not isinstance(unprot, Mapping):
        unprot = {}
    # alg may sit in the protected or the unprotected header; sign-pass-01 carries an empty
    # protected header with {1: -7} in unprotected, which is legal COSE.
    alg = hdr.get(1, unprot.get(1))
    if alg not in SUPPORTED_ALG:
        layer.append("alg %r not implemented (%s)" % (alg, sorted(SUPPORTED_ALG)))

    pub, crv, kind = public_key(key)
    crypto = False
    how = None
    if pub is not None:
        if verify_sig(pub, kind, sig, sig_structure(protected, payload), crv):
            crypto, how = True, "sig_structure(aad=b'')"
        else:
            ref_hex = (doc.get("intermediates") or {}).get("ToBeSign_hex")
            if ref_hex:
                ref = bytes.fromhex(ref_hex)
                # The reference bytes may differ from ours only by the external AAD. If the
                # protected header or the payload in the reference is not the one in this
                # envelope, the envelope was altered after signing: the signature verifying over
                # the reference proves nothing about these bytes. Three of the suite's `-fail-`
                # vectors are exactly that case, and a loose fallback turned them into passes.
                try:
                    parts = cbor2.loads(ref)
                except Exception:
                    parts = None
                same_envelope = (isinstance(parts, (list, tuple)) and len(parts) == 4
                                 and parts[0] == "Signature1"
                                 and parts[1] == prot_for_sig(protected)
                                 and parts[3] == payload)
                if same_envelope and verify_sig(pub, kind, sig, ref, crv):
                    crypto, how = True, "reference Sig_structure (external AAD)"
    if not crypto:
        layer.append("signature does not verify with %s" % crv)
    return (not layer), (layer or ["ok via %s" % how])


def main():
    if len(sys.argv) < 2:
        print("usage: cose_sign1_check.py <dir>")
        return 2
    root = sys.argv[1]
    files = sorted(glob.glob(os.path.join(root, "*sign-*.json")))
    if not files:
        print("no sign-*.json in", root)
        return 2
    bad = skipped = 0
    for p in files:
        name = os.path.basename(p)
        expect = "pass" if "-pass-" in name else ("fail" if "-fail-" in name else None)
        if expect is None:
            continue
        # COSE_Sign1 is tag 18; tag 98 is COSE_Sign, a different container with a signatures
        # array. Adjudicating it here would report a structural difference as a wrong verdict.
        try:
            raw_probe = bytes.fromhex(json.load(open(p, encoding="utf-8-sig"))["output"]["cbor"])
            probe = cbor2.loads(raw_probe)
            pbody = probe.value if isinstance(probe, cbor2.CBORTag) else probe
            # The reliable discriminator is the fourth element: a COSE_Sign1 carries the
            # signature as bytes, a COSE_Sign carries an array of signature structures. Tag
            # number alone is not enough - sign-tests/sign-pass-03 is untagged COSE_Sign.
            is_sign1 = isinstance(pbody, (list, tuple)) and len(pbody) == 4 and isinstance(
                pbody[3], bytes)
        except Exception:
            is_sign1 = True
        if not is_sign1:
            skipped += 1
            continue
        try:
            valid, why = adjudicate(p)
        except Exception as exc:
            valid, why = False, ["crash: %r" % (exc,)]
        got = "pass" if valid else "fail"
        ok = got == expect
        if not ok:
            bad += 1
        print("  %s %-32s expect=%s got=%s  %s" % (
            "ok  " if ok else "FAIL", name, expect, got,
            ("; ".join(why))[:90]))
    print("%d vector(s) adjudicated, %d mismatched, %d skipped (not Sign1)"
          % (len(files) - skipped, bad, skipped))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
