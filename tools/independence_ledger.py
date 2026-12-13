#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Count independent implementations without letting the count flatter itself.

W3C's exit criteria call two implementations independent only when they are produced by different
parties and do not share, reuse or derive from one another. A file that merely says "3
implementations" cannot be checked; this one reads a ledger and refuses entries that lack the
field the claim depends on.

    python tools/independence_ledger.py --file ledger.json
    python tools/independence_ledger.py --selftest

Ledger shape:

    {"entries": [{"name": "...", "role": "author|second-party|independent",
                  "commit": "<40 hex>", "command": "...", "result_sha256": "<64 hex>",
                  "evidence": "<url or path>"}]}

Rules: role must be one of the three; `independent` requires `evidence` (a receipt someone else
produced); `commit` must be 40 hex; `result_sha256` must be 64 hex. Anything else is refused, not
counted. The tool prints the three counts including zeros, because "0 independent" is a result.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

ROLES = ("author", "second-party", "independent")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def check(ledger) -> list:
    errs = []
    entries = ledger.get("entries") if isinstance(ledger, dict) else None
    if not isinstance(entries, list):
        return ["ledger must be an object with an entries list"]
    for i, e in enumerate(entries):
        where = "entry %d" % i
        if not isinstance(e, dict):
            errs.append("%s is not an object" % where)
            continue
        role = e.get("role")
        if role not in ROLES:
            errs.append("%s: role %r is outside %s" % (where, role, list(ROLES)))
        if not HEX40.match(str(e.get("commit", ""))):
            errs.append("%s: commit must be 40 hex characters" % where)
        if not HEX64.match(str(e.get("result_sha256", ""))):
            errs.append("%s: result_sha256 must be 64 hex characters" % where)
        if role == "independent" and not e.get("evidence"):
            # The whole point of the role: someone else's artefact, not our claim about it.
            errs.append("%s: independent requires evidence (a receipt the other party produced)"
                        % where)
    return errs


def counts(ledger) -> dict:
    out = {r: 0 for r in ROLES}
    for e in ledger.get("entries") or []:
        if isinstance(e, dict) and e.get("role") in out:
            out[e["role"]] += 1
    return out


def selftest() -> int:
    ok = True
    good = {"entries": [{"name": "ours", "role": "author", "commit": "a" * 40,
                         "result_sha256": "b" * 64},
                        {"name": "theirs", "role": "independent", "commit": "c" * 40,
                         "result_sha256": "d" * 64, "evidence": "https://example/receipt"}]}
    cases = [
        ("clean ledger passes", good, 0),
        ("independent without evidence is refused", {"entries": [dict(good["entries"][1], evidence="")]}, 1),
        ("bad commit length is refused", {"entries": [dict(good["entries"][0], commit="abc")]}, 1),
        ("unknown role is refused", {"entries": [dict(good["entries"][0], role="vendor")]}, 1),
    ]
    for label, ledger, want in cases:
        got = len(check(ledger))
        good_case = got == want
        ok &= good_case
        print("  %s %-42s errors=%d want=%d" % ("ok  " if good_case else "FAIL", label, got, want))
    c = counts(good)
    print("  counts: author=%d second-party=%d independent=%d" % (c["author"], c["second-party"], c["independent"]))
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
    c = counts(ledger)
    print("author=%d second-party=%d independent=%d"
          % (c["author"], c["second-party"], c["independent"]))
    for e in errs:
        print("REFUSED " + e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
