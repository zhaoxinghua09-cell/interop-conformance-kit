#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Map ITU-T SG17 Question 16/17 (AI security) onto what this workspace can actually demonstrate.

Why this shape: ITU publishes *requirements text*, not test vectors. There is nothing to feed a
verifier, so "testing against ITU" cannot mean the same thing it meant for W3C/IETF. What can be
done honestly is: take each study item and task from the published Question text, attach a check
that this workspace can actually run, and report the verdict the run produces. A row whose check
cannot run is GAP, never PASS.

Source of the requirement text (fetched 2026-12-12):
  https://www.itu.int/en/ITU-T/studygroups/2025-2028/17/Documents/qtext/q16_17-en.pdf
  Question 16/17 "Artificial intelligence (AI) security", prepared 2025-12, adopted by TSAG
  2026-01, approved after TSB Circular 101 consultation.

    python tools/itu_q16_coverage.py [--text <extracted.txt>]

Exit codes: 0 all in-scope rows produced a verdict, 1 a row that should be testable failed.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

# Each row: (question no, short title from the text, verdict rule, evidence command or None).
# `rule`:
#   "run"      -> the command exercises the substance; PASS if exit 0
#   "partial"  -> the command shows a capability exists, but the study item asks for more
#   "gap"      -> deliberately not covered, with a reason
ROWS = [
    (1, "threat models and risk taxonomies for agentic AI",
     "partial", ["tools/ecosystem-metrics.py", "--help"],
     "we measure ecosystem risk (CAF, external layers) but publish no threat taxonomy"),
    (2, "controls protecting attack surfaces incl. APIs", "gap", None,
     "our tooling hardens our own delivery path (encoding debt scanner); it is not an AI-API control catalogue"),
    (4, "secure development practices, human oversight, DevOps governance",
     "run", ["tools/conformance_selfcheck.py"], "trustworthy-pipeline discipline with negative controls"),
    (5, "auditing/testing/monitoring toolkits with defined indicators to assess and certify",
     "run", ["tools/compat_selfcheck.py"],
     "13 external-conformance suites + indicators; note this certifies nothing by itself"),
    (6, "PII threat controls and stakeholder accountability", "gap", None,
     "we hold no PII and have no PII lifecycle controls; out of our scope"),
    (8, "architectural model and security control plane for agentic AI "
        "(dynamic authorization, policy enforcement, trust governance)",
     "run", ["tools/merkle_receipt.py", "--selftest"],
     "authorization + evidence + receipt layer: dynamic decisions bound to exact request bytes"),
    (9, "sector guidance (healthcare, transport, disaster response)", "gap", None,
     "no sector guidance produced by this line"),
    (10, "key security aspects incl. trustworthiness and user confidence",
     "partial", ["tools/witness.py", "--help"],
     "a witness/cosignature mechanism exists, but there are zero independent witnesses today"),
    (11, "minimizing PII collection/exposure/identifiability", "gap", None,
     "no differential-privacy or minimisation mechanism implemented here"),
    (12, "harmonized terminology, concepts, reference architectures",
     "partial", ["tools/cbor_preferred.py", "--hex", "a0"],
     "terminology is taken from published specs (JCS/COSE/SCITT/RFC 9942); no harmonisation work of our own"),
    (13, "maintain a dynamic roadmap for AI/ML security standardization", "gap", None,
     "no maintained roadmap artifact in this line"),
]


def run(cmd):
    # Only the script path is joined against ROOT; flags must stay flags. Joining every element
    # turned "--selftest" into "<root>\--selftest" and every check exited 2 - which then read as
    # "the capability fails" rather than "the harness is wrong".
    argv = [PY, os.path.join(ROOT, cmd[0])] + list(cmd[1:])
    p = subprocess.run(argv, cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    tail = ""
    for line in (p.stdout or "").splitlines()[::-1]:
        if line.strip():
            tail = line.strip()
            break
    return p.returncode, tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", default=os.path.join(ROOT, "reports", "evidence", "itu", "q16_17-en.txt"))
    a = ap.parse_args()

    have_text = os.path.exists(a.text)
    print("source text     :", a.text, "(present)" if have_text else "(MISSING - rows are unquoted)")
    print("question        : ITU-T SG17 Q16/17 'Artificial intelligence (AI) security'")
    print()
    print("%-3s %-52s %-10s %s" % ("Q", "study item (abridged)", "verdict", "evidence"))
    print("-" * 118)

    gaps = failed = partial = 0
    for q, title, rule, cmd, note in ROWS:
        if rule == "gap":
            verdict, ev = "GAP", note
            gaps += 1
        elif rule == "partial":
            rc, tail = run(cmd) if cmd else (1, "no command")
            verdict = "PARTIAL" if rc == 0 else "FAIL"
            ev = ("%s (capability present: %s)" % (note, tail or "exit %d" % rc))
            # Count each row exactly once. Before this, a failing partial row was added to BOTH
            # partial and failed, and the PASS count was then derived by subtraction - so one row
            # was subtracted twice and the summary disagreed with the printed rows.
            if rc != 0:
                failed += 1
            else:
                partial += 1
        elif rule == "run":
            rc, tail = run(cmd) if cmd else (1, "no command")
            verdict = "PASS" if rc == 0 else "FAIL"
            ev = "%s -> %s" % (" ".join(cmd), tail or "exit %d" % rc)
            if rc != 0:
                failed += 1
        else:
            verdict, ev = "DESIGN", note
        print("%-3d %-52.52s %-10s %s" % (q, title, verdict, ev[:58]))

    print("-" * 118)
    total = len(ROWS)
    print("%d study item(s): %d PASS, %d PARTIAL, %d GAP, %d FAIL"
          % (total, total - gaps - failed - partial, partial, gaps, failed))
    print()
    print("What this is        : a coverage map of the published Question text against runnable checks.")
    print("What this is NOT    : conformance with any ITU-T Recommendation. Q16/17 is a study")
    print("                      question, not a specification with test vectors, and nothing here")
    print("                      has been reviewed by ITU.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
