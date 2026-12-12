#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check a COSE_Sign1 envelope against SCITT's `signed_statement.cddl` (targeted subset).

The CDDL in ietf-wg-scitt/draft-ietf-scitt-architecture is

    Signed_Statement = #6.18(COSE_Sign1)
    COSE_Sign1 = [ protected: bstr .cbor Protected_Header, unprotected: Unprotected_Header,
                   payload: bstr / nil, signature: bstr ]
    Protected_Header = { &(CWT_Claims: 15) => CWT_Claims, ?&(alg: 1) => int,
                         ?&(content_type: 3) => tstr / uint, ?&(kid: 4) => bstr, * label => any }
    CWT_Claims = { &(iss: 1) => tstr, &(sub: 2) => tstr, * label => any }

This is not a general CDDL engine: it implements exactly those rules, so that "our envelope is a
SCITT Signed Statement" becomes a check rather than an opinion. Everything outside the rules above
is not inspected and is reported as such.

    python tools/cddl_check.py --envelope permit.cbor

Exit codes: 0 conforms, 1 does not, 2 usage.
"""
from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping

import cbor2

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

TAG = 18
L_CWT_CLAIMS, L_ALG, L_CT, L_KID = 15, 1, 3, 4


def check(env):
    errs, notes = [], []
    if not isinstance(env, cbor2.CBORTag):
        if isinstance(env, (list, tuple)):
            return (["envelope is an untagged array; SCITT requires #6.18(COSE_Sign1)"],
                    ["tag 18 missing"])
        return ["envelope is neither a tag nor an array: %r" % type(env)], notes
    if env.tag != TAG:
        errs.append("tag is %r, SCITT requires 18" % env.tag)
    body = env.value
    if not isinstance(body, (list, tuple)) or len(body) != 4:
        return errs + ["COSE_Sign1 must be a 4-element array, got %r" % type(body)], notes
    protected, unprotected, payload, signature = body
    if not isinstance(protected, bytes):
        errs.append("protected header must be a bstr")
        return errs, notes
    if not isinstance(unprotected, Mapping):
        errs.append("unprotected header must be a map")
    if not (isinstance(payload, bytes) or payload is None):
        errs.append("payload must be bstr or nil")
    if not isinstance(signature, bytes):
        errs.append("signature must be bstr")

    try:
        hdr = cbor2.loads(protected)
    except Exception as exc:
        return errs + ["protected header does not decode as CBOR: %r" % (exc,)], notes
    if not isinstance(hdr, Mapping):
        return errs + ["protected header must be a map"], notes

    if L_CWT_CLAIMS not in hdr:
        errs.append("protected header lacks CWT_Claims (label 15), which the CDDL makes required")
    else:
        claims = hdr[L_CWT_CLAIMS]
        if not isinstance(claims, Mapping):
            errs.append("CWT_Claims must be a map")
        else:
            for label, name in ((1, "iss"), (2, "sub")):
                if label not in claims:
                    errs.append("CWT_Claims lacks %s (label %d)" % (name, label))
                elif not isinstance(claims[label], str):
                    errs.append("CWT_Claims %s must be a tstr" % name)
                else:
                    notes.append("%s=%r" % (name, claims[label]))

    # Unprotected_Header: ? &(receipts: 394) => [+ Receipt], each Receipt = #6.18(COSE_Sign1)
    if 394 in unprotected:
        rcs = unprotected[394]
        if not isinstance(rcs, (list, tuple)) or not rcs:
            errs.append("receipts (394) must be a non-empty array")
        else:
            wrapped = None
            for i, r in enumerate(rcs):
                # RFC 9942 Figure 1 wraps each receipt in a bstr; SCITT's CDDL does not.
                if isinstance(r, bytes):
                    if wrapped is None:
                        wrapped = True
                    try:
                        r = cbor2.loads(r)
                    except Exception:
                        errs.append("receipts[%d] is a bstr that does not decode" % i)
                        continue
                elif wrapped is None:
                    wrapped = False
                elif wrapped:
                    errs.append("receipts[%d] mixes wrapped and unwrapped receipts" % i)
                if not (isinstance(r, cbor2.CBORTag) and r.tag == TAG):
                    errs.append("receipts[%d] is not a tag-18 COSE_Sign1" % i)
                elif not (isinstance(r.value, (list, tuple)) and len(r.value) == 4):
                    errs.append("receipts[%d] is not a 4-element COSE_Sign1" % i)
                else:
                    notes.append("receipts[%d] present (tag 18)" % i)
            if wrapped is True:
                notes.append("394 uses the RFC 9942 bstr wrapping, not SCITT's object form")

    if L_ALG in hdr and not isinstance(hdr[L_ALG], int):
        errs.append("alg must be an int")
    if L_CT in hdr and not isinstance(hdr[L_CT], (str, int)):
        errs.append("content_type must be tstr or uint")
    if L_KID in hdr and not isinstance(hdr[L_KID], bytes):
        errs.append("kid must be bstr")
    return errs, notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--envelope", required=True)
    a = ap.parse_args()
    env = cbor2.loads(open(a.envelope, "rb").read())
    errs, notes = check(env)
    if errs:
        print("NOT A SCITT SIGNED STATEMENT")
        for e in errs:
            print("  - %s" % e)
        return 1
    print("CONFORMS to signed_statement.cddl (targeted subset)")
    for n in notes:
        print("  %s" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
