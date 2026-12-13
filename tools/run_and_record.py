#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run someone else's verifier and emit the record that C8/C7 ask for, in one step.

The kit already has the contract (`third_party_harness.py`) and the validator
(`external_runs.py`). What was missing is the glue: after a run, the operator should not have to
hand-write a receipt, and a hand-written receipt should not be accepted on trust.

    python tools/run_and_record.py --cmd "mytool {vector}" --vectors cases.txt \
        --commit <40 hex> --rail independent --evidence blind --out run.json
    python tools/run_and_record.py --selftest

The record's `result_sha256` is taken over the harness results (sorted JSON), so editing the
record after the fact is detectable by rerunning the same command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import external_runs  # noqa: E402
import third_party_harness  # noqa: E402

DOES_NOT_ESTABLISH = [
    "that the verifier is independent of the author (the caller declares the rail)",
    "that a PASS is correct: only that this verifier said PASS on these bytes",
    "that the vector list is complete for the suite",
]


def build_record(cmd, vectors, commit, rail, evidence, timeout=120):
    results = [third_party_harness.run_one(cmd, v, timeout) for v in vectors]
    payload = {"command": cmd, "results": results}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False)
                            .encode("utf-8")).hexdigest()
    return {"runs": [{
        "id": "run_" + digest[:12],
        "rail": rail,
        "evidence": evidence,
        "commit": commit,
        "command": cmd,
        "result_sha256": digest,
        "doesNotEstablish": list(DOES_NOT_ESTABLISH),
    }]}, results


def selftest() -> int:
    ok = True
    import tempfile
    tmp = os.path.join(HERE, ".tmp-run-record")
    os.makedirs(tmp, exist_ok=True)
    stub = os.path.join(tmp, "stub.py")
    with open(stub, "w", encoding="utf-8") as fh:
        fh.write("import json,sys\nprint(json.dumps({'verdict': 'PASS', 'vector': sys.argv[1]}))\n")
    vec = os.path.join(tmp, "v.json")
    with open(vec, "w", encoding="utf-8") as fh:
        fh.write("{}")
    cmd = '"%s" "%s" "{vector}"' % (sys.executable, stub)
    rec, results = build_record(cmd, [vec], "a" * 40, "independent", "blind")
    checks = [
        ("record validates", not external_runs.check(rec)),
        ("one PASS recorded", results[0]["verdict"] == "PASS"),
        ("blind is recorded, not assumed", rec["runs"][0]["evidence"] == "blind"),
        ("limits are non-empty", bool(rec["runs"][0]["doesNotEstablish"])),
    ]
    bad = dict(rec["runs"][0], commit="abc")
    checks.append(("bad commit refused", bool(external_runs.check({"runs": [bad]}))))
    for label, fine in checks:
        ok &= bool(fine)
        print("  %s %s" % ("ok  " if fine else "FAIL", label))
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--cmd")
    ap.add_argument("--vectors")
    ap.add_argument("--commit")
    ap.add_argument("--rail", choices=external_runs.RAILS)
    ap.add_argument("--evidence", choices=external_runs.EVIDENCE)
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not (a.cmd and a.vectors and a.commit and a.rail and a.evidence and a.out):
        ap.error("--cmd --vectors --commit --rail --evidence --out are all required")
    with open(a.vectors, encoding="utf-8") as fh:
        vectors = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    rec, results = build_record(a.cmd, vectors, a.commit, a.rail, a.evidence)
    errs = external_runs.check(rec)
    for e in errs:
        print("REFUSED " + e)
    if errs:
        return 1
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rec, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    passed = sum(1 for r in results if r["verdict"] == "PASS")
    print("%d vector(s), %d PASS; record written to %s" % (len(results), passed, a.out))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
