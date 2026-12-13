#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One command that runs every external-conformance suite we have data for.

The point is to stop claiming compatibility in prose. Each row either runs and reports a number,
or says why it could not be judged. No non-judged row is ever counted as a pass — the same discipline the rest
of this workspace uses, applied to our own claims about standards compatibility.

    python tools/compat_selfcheck.py [--data <dir containing .tmp-jcs/.tmp-vc/.tmp-keel>]

Suites:
  RFC 8785 JCS        official vectors from cyberphone/json-canonicalization
  W3C VC 2.0 syntax   the suite's own -ok/-fail vectors, judged by tools/vc2_lite_check.py
  SCITT CDDL          our own signed envelope, judged by tools/cddl_check.py
  Permit §2 fields    the reference implementation's examples, judged by permit_lite_check.py
"""
from __future__ import annotations

import argparse
import re
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable


def run(cmd):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=ROOT)
    ap.add_argument("--json", dest="json_out",
                    help="also write the rows and summary as JSON (machine-readable artifact)")
    a = ap.parse_args()
    D = a.data

    rows = []

    def suite(name, cmd, ok_note):
        """A suite that skips must not read as a suite that verified.

        The audit on 2026-12-11 caught this: `PASS if rc == 0` meant a suite which skipped half
        its files - or all of them - still printed PASS, and the summary line then said
        "0 skipped" while eleven official vectors had in fact been skipped. So the state is
        derived from the output, not from the exit code alone. The state vocabulary is a closed
        set and each name carries exactly one axis (the same rule APS states for verdicts):
          FAIL          non-zero exit
          BLOCKED       a prerequisite is missing (no data, no dependency) - says nothing about the spec
          INCONCLUSIVE  the input is present but nothing in it can be judged (no ok line, no count)
          PASS*         exit 0, some checks passed, some were skipped (the note carries the split)
          PASS          exit 0 and every enumerated item was checked
        "skipped" used to carry both BLOCKED and INCONCLUSIVE at once; a reader could not tell
        "we lack the data" from "the published text does not decide this".
        """
        rc, out = run(cmd)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        tail = lines[-1] if lines else ""
        def _skips(line):
            if line.startswith("skip "):
                return 1
            m = re.search(r"(\d+)\s+skipped", line.lower())
            if m and int(m.group(1)) > 0:
                return 1
            m = re.search(r"(\d+)\s+unpaired", line.lower())
            if m and int(m.group(1)) > 0:
                return 1
            return 0

        skipped = sum(_skips(l) for l in lines)
        checked = sum(1 for l in lines if l.startswith("ok ") or l.startswith("  ok "))
        # A run that produced neither an ok line nor a skip line proved nothing. Before this
        # guard it fell through to PASS, so an empty data directory reported
        # "vectors=0 agree=0 disagree=0 PASS" - an independent review found exactly that, and it
        # contradicted this file's own promise that absent data is never counted as a pass.
        # "Nothing was checked" must be judged from the tool's own numbers, not from an "ok "
        # prefix: most tools summarise as "6 passed" or "vectors=90 agree=90" and never print an
        # ok-prefixed line. Take every integer on the tail line; if the largest is 0, or there is
        # no number at all, the run proved nothing.
        tail_numbers = [int(x) for x in re.findall(r"\d+", tail)]
        # Only a tail that DOES carry numbers and where they are all zero counts as "nothing was
        # checked". A suite whose summary is prose (e.g. "present created_at") carries no count and
        # must not be flipped - that would turn an honest pass into a skip.
        produced_nothing = (checked == 0 and skipped == 0
                            and bool(tail_numbers) and max(tail_numbers) == 0)
        if rc != 0:
            state = "FAIL"
        elif produced_nothing:
            state = "INCONCLUSIVE"
        elif checked == 0 and skipped > 0:
            state = "BLOCKED"
        elif skipped > 0:
            state = "PASS*"
        else:
            state = "PASS"
        note = ("no ok line and no skip line: nothing was checked" if produced_nothing
                else (tail or (lines[0][:70] if lines else "")))
        if state == "PASS*":
            note = "%s  [%d ok, %d skip line(s)]" % (note, checked, skipped)
        rows.append((name, state, note))

    jcs = os.path.join(D, ".tmp-jcs", "input")
    if os.path.isdir(jcs):
        suite("RFC 8785 JCS", [PY, os.path.join(HERE, "jcs_conformance.py"),
                               os.path.join(D, ".tmp-jcs")], "")
    else:
        rows.append(("RFC 8785 JCS", "BLOCKED", "no .tmp-jcs/input: fetch the official vectors"))

    vc = os.path.join(D, ".tmp-vc", "input")
    if os.path.isdir(vc):
        suite("W3C VC 2.0 syntax", [PY, os.path.join(HERE, "vc2_lite_check.py"), vc], "")
    else:
        rows.append(("W3C VC 2.0 syntax", "BLOCKED", "no .tmp-vc/input: fetch the suite vectors"))

    env = os.path.join(D, ".tmp-r1", "scitt", "permit-scitt.cbor")
    if os.path.exists(env):
        suite("SCITT CDDL", [PY, os.path.join(HERE, "cddl_check.py"), "--envelope", env], "")
    else:
        rows.append(("SCITT CDDL", "BLOCKED", "no signed envelope at .tmp-r1/scitt/permit-scitt.cbor"))

    cose = os.path.join(D, ".tmp-cose")
    if os.path.isdir(cose):
        suite("COSE sign1 vectors", [PY, os.path.join(HERE, "cose_sign1_check.py"), cose], "")
        suite("COSE EdDSA family", [PY, os.path.join(HERE, "cose_eddsa_check.py"), cose], "")
    else:
        rows.append(("COSE sign1 vectors", "BLOCKED", "no .tmp-cose: fetch cose-wg/Examples vectors"))
        rows.append(("COSE EdDSA family", "BLOCKED", "no .tmp-cose: fetch cose-wg/Examples vectors"))

    # In-repo suite: needs no downloaded data, so it always runs.
    suite("Merkle receipts", [PY, os.path.join(HERE, "merkle_receipt.py"), "--selftest"], "")
    suite("Log checkpoints", [PY, os.path.join(HERE, "checkpoint.py"), "--selftest"], "")
    interop = None
    for cand in (os.path.join(D, ".tmp-interop-clean", "v1"),
                 os.path.join(D, ".tmp-scittcose", "v1")):
        if os.path.isdir(cand):
            interop = cand
            break
    if interop:
        suite("Third-party interop", [PY, os.path.join(HERE, "interop_scitt_cose.py"), interop], "")
    else:
        rows.append(("Third-party interop", "BLOCKED", "no .tmp-scittcose/v1 vectors"))

    rv1 = os.path.join(D, ".tmp-interop-receipt")
    if os.path.isdir(rv1):
        suite("Receipt-v1 vectors", [PY, os.path.join(HERE, "interop_receipt_v1.py"),
                                     rv1, "--strict-detached"], "")
    else:
        rows.append(("Receipt-v1 vectors", "BLOCKED", "no .tmp-interop-receipt vectors"))

    enc = os.path.join(D, ".tmp-interop-encoding", "cases.json")
    if os.path.exists(enc):
        suite("CBOR encoding", [PY, os.path.join(HERE, "cbor_preferred.py"), "--cases", enc], "")
    else:
        rows.append(("CBOR encoding", "BLOCKED", "no .tmp-interop-encoding/cases.json"))

    cll = os.path.join(D, ".tmp-interop-cll", "receipt-vectors.json")
    if os.path.exists(cll):
        suite("CLL receipt vectors", [PY, os.path.join(HERE, "interop_cll_receipt.py"), cll], "")
    else:
        rows.append(("CLL receipt vectors", "BLOCKED", "no .tmp-interop-cll/receipt-vectors.json"))

    deps = os.path.join(D, ".tmp-py")
    if os.path.isdir(deps):
        suite("Their verifier on ours", [PY, os.path.join(HERE, "interop_bidirectional.py"),
                                         "--deps", deps], "")
    else:
        rows.append(("Their verifier on ours", "BLOCKED", "scitt-cose not installed at .tmp-py"))

    allow = os.path.join(D, ".tmp-keel", "files", "examples__permit-allow.json")
    if os.path.exists(allow):
        suite("Permit §2 fields", [PY, os.path.join(HERE, "permit_lite_check.py"),
                                   "--permit", allow], "")
    else:
        rows.append(("Permit §2 fields", "BLOCKED", "no keel-permit examples downloaded"))

    width = max(len(r[0]) for r in rows)
    print("=" * 78)
    for name, state, note in rows:
        print("%-*s  %-8s %s" % (width, name, state, note[:60]))
    print("=" * 78)
    bad = sum(1 for _, s, _ in rows if s == "FAIL")
    blocked = sum(1 for _, s, _ in rows if s == "BLOCKED")
    inconclusive = sum(1 for _, s, _ in rows if s == "INCONCLUSIVE")
    partial = sum(1 for _, s, _ in rows if s == "PASS*")
    passed = len(rows) - blocked - inconclusive - partial - bad
    print("%d suite(s): %d pass, %d pass-with-skips, %d blocked, %d inconclusive, %d failed"
          % (len(rows), passed, partial, blocked, inconclusive, bad))
    print("(BLOCKED = a prerequisite is missing; INCONCLUSIVE = input present, nothing judgeable;"
          " neither is a pass. PASS* = some items skipped - read the note)")
    if a.json_out:
        import json as _json
        with open(a.json_out, "w", encoding="utf-8", newline="\n") as fh:
            _json.dump({"rows": [{"suite": n, "state": s, "note": note} for n, s, note in rows],
                        "summary": {"total": len(rows), "pass": passed, "pass_with_skips": partial,
                                    "blocked": blocked, "inconclusive": inconclusive,
                                    "failed": bad}},
                       fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
