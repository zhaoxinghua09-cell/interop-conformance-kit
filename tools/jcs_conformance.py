#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run the RFC 8785 conformance vectors from cyberphone/json-canonicalization.

Layout: <dir>/input/<name>.json and <dir>/output/<name>.json, where the output file is the
canonical form of the input. Files present in input/ without an output pair are reported, not
silently skipped.

    python tools/jcs_conformance.py .tmp-jcs

Exit codes: 0 all paired vectors match, 1 any mismatch, 2 usage.
"""
from __future__ import annotations

import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from jcs import canonicalize  # noqa: E402


def main():
    if len(sys.argv) < 2:
        print("usage: jcs_conformance.py <dir>")
        return 2
    root = sys.argv[1]
    ind = os.path.join(root, "input")
    outd = os.path.join(root, "output")
    if not (os.path.isdir(ind) and os.path.isdir(outd)):
        print("need %s and %s" % (ind, outd))
        return 2

    passed = failed = 0
    unpaired = []
    for name in sorted(os.listdir(ind)):
        if not name.endswith(".json"):
            continue
        op = os.path.join(outd, name)
        if not os.path.exists(op):
            unpaired.append(name)
            continue
        doc = json.load(open(os.path.join(ind, name), encoding="utf-8-sig"))
        got = canonicalize(doc)
        want = open(op, "rb").read()
        # the vectors are stored with a trailing newline in some files; compare trimmed
        want = want.rstrip(b"\r\n")
        if got == want:
            passed += 1
            print("  ok   %-16s %d bytes" % (name, len(got)))
        else:
            failed += 1
            print("  FAIL %-16s" % name)
            print("       want: %r" % want[:200])
            print("       got : %r" % got[:200])
    print("%d passed, %d failed, %d unpaired" % (passed, failed, len(unpaired)))
    if unpaired:
        print("  unpaired inputs:", unpaired)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
