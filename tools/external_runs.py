#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Record outside runs so "blind" and "directed" cannot be averaged into one number.

A run is only checkable if it states who ran it (rail), whether the expectation was visible to the
runner (blind / directed), the commit and command, the digest of the output, and - the field most
often omitted - what the run does not establish. This tool refuses a record missing any of them.

    python tools/external_runs.py --file runs.json
    python tools/external_runs.py --selftest

Run shape:

    {"runs": [{"id": "...", "rail": "author|second-party|independent",
               "evidence": "blind|directed", "commit": "<40 hex>", "command": "...",
               "result_sha256": "<64 hex>", "doesNotEstablish": ["..."]}]}

`doesNotEstablish` must be a non-empty list of strings: a run whose limits are unstated is
indistinguishable from a run that claims everything.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

RAILS = ("author", "second-party", "independent")
EVIDENCE = ("blind", "directed")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def check(ledger) -> list:
    errs = []
    runs = ledger.get("runs") if isinstance(ledger, dict) else None
    if not isinstance(runs, list):
        return ["ledger must be an object with a runs list"]
    for i, r in enumerate(runs):
        where = "run %d" % i
        if not isinstance(r, dict):
            errs.append("%s is not an object" % where)
            continue
        if r.get("rail") not in RAILS:
            errs.append("%s: rail %r is outside %s" % (where, r.get("rail"), list(RAILS)))
        if r.get("evidence") not in EVIDENCE:
            errs.append("%s: evidence %r is outside %s" % (where, r.get("evidence"), list(EVIDENCE)))
        if not HEX40.match(str(r.get("commit", ""))):
            errs.append("%s: commit must be 40 hex characters" % where)
        if not HEX64.match(str(r.get("result_sha256", ""))):
            errs.append("%s: result_sha256 must be 64 hex characters" % where)
        d = r.get("doesNotEstablish")
        if not (isinstance(d, list) and d and all(isinstance(x, str) and x.strip() for x in d)):
            errs.append("%s: doesNotEstablish must be a non-empty list of non-empty strings" % where)
        if not str(r.get("command", "")).strip():
            errs.append("%s: command is required" % where)
    return errs


def counts(ledger) -> dict:
    out = {("%s/%s" % (rail, ev)): 0 for rail in RAILS for ev in EVIDENCE}
    for r in ledger.get("runs") or []:
        key = "%s/%s" % (r.get("rail"), r.get("evidence")) if isinstance(r, dict) else None
        if key in out:
            out[key] += 1
    return out


def selftest() -> int:
    ok = True
    good = {"runs": [{"id": "r1", "rail": "independent", "evidence": "blind", "commit": "a" * 40,
                      "command": "python tools/compat_selfcheck.py", "result_sha256": "b" * 64,
                      "doesNotEstablish": ["not a conformance claim"]}]}
    cases = [
        ("clean run passes", good, 0),
        ("missing doesNotEstablish refused", {"runs": [dict(good["runs"][0], doesNotEstablish=[])]}, 1),
        ("directed is allowed but must be labelled",
         {"runs": [dict(good["runs"][0], evidence="directed")]}, 0),
        ("unknown rail refused", {"runs": [dict(good["runs"][0], rail="vendor")]}, 1),
        ("missing command refused", {"runs": [dict(good["runs"][0], command="  ")]}, 1),
    ]
    for label, ledger, want in cases:
        got = len(check(ledger))
        fine = got == want
        ok &= fine
        print("  %s %-42s errors=%d want=%d" % ("ok  " if fine else "FAIL", label, got, want))
    c = counts(good)
    print("  counts: " + ", ".join("%s=%d" % (k, v) for k, v in sorted(c.items())))
    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.file:
        ap.error("--file is required (or use --selftest)")
    with open(a.file, encoding="utf-8") as fh:
        ledger = json.load(fh)
    errs = check(ledger)
    for k, v in sorted(counts(ledger).items()):
        print("%s=%d" % (k, v))
    for e in errs:
        print("REFUSED " + e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
