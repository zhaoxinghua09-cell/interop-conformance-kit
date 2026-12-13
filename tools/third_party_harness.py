#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Third-party harness: run someone else's verifier against our vectors and keep the answer.

The missing half of a conformance kit is the contract that lets an outsider plug their own
implementation in. Without it, "another implementation agrees" can only be asserted, never shown.
This harness fixes the interface and nothing else:

    verifier <vector-file>        # exit code ignored for the verdict, kept in the report
    last stdout line              # JSON object with at least {"verdict": "PASS|FAIL|INCONCLUSIVE"}

A command that cannot be started, or that prints no JSON, is recorded as BLOCKED or
INCONCLUSIVE - never as a pass. The report names ``rail: "external"`` so a reader can tell whose
execution produced it, and lists every vector it refused to judge.

    python tools/third_party_harness.py --selftest
    python tools/third_party_harness.py --cmd "mytool {vector}" --vectors cases.txt --out report.json
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import shlex
import subprocess
import sys

VERDICTS = {"PASS", "FAIL", "INCONCLUSIVE"}


def run_one(cmd_template: str, vector: str, timeout: int) -> dict:
    # The command runs through the platform shell so a third party can use pipes and its own
    # quoting. That is the same latitude `wpt run` and AEE's external-verifier contract give.
    cmd = cmd_template.replace("{vector}", vector)
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"vector": vector, "verdict": "BLOCKED", "reason": str(exc)}
    lines = [l for l in (p.stdout or "").splitlines() if l.strip()]
    last = lines[-1] if lines else ""
    try:
        payload = json.loads(last)
    except Exception:
        err = (p.stderr or "").lower()
        if not last and (p.returncode in (127, 9009) or "not recognized" in err
                         or "not found" in err):
            return {"vector": vector, "verdict": "BLOCKED", "exit": p.returncode,
                    "reason": "command not found or not executable"}
        return {"vector": vector, "verdict": "INCONCLUSIVE", "exit": p.returncode,
                "reason": "last stdout line is not JSON", "stdout_tail": last[:200]}
    if not isinstance(payload, dict) or "verdict" not in payload:
        return {"vector": vector, "verdict": "INCONCLUSIVE", "exit": p.returncode,
                "reason": "JSON has no verdict member"}
    verdict = str(payload["verdict"]).upper()
    if verdict not in VERDICTS:
        return {"vector": vector, "verdict": "INCONCLUSIVE", "exit": p.returncode,
                "reason": "verdict %r is outside the closed set" % payload["verdict"]}
    return {"vector": vector, "verdict": verdict, "exit": p.returncode, "payload": payload}


def selftest() -> int:
    ok = True
    # A workspace-local scratch dir: the DSH sandbox denies writes to the OS temp dir.
    tmp = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       ".tmp-harness-selftest")
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    stub = os.path.join(tmp, "stub.py")
    with open(stub, "w", encoding="utf-8") as fh:
        fh.write("import json,sys\n"
                 "v = sys.argv[1] if len(sys.argv)>1 else 'INCONCLUSIVE'\n"
                 "print(json.dumps({'verdict': v, 'vector': sys.argv[2] if len(sys.argv)>2 else ''}))\n")
    vec = os.path.join(tmp, "v.json")
    with open(vec, "w", encoding="utf-8") as fh:
        fh.write("{}")
    py = '"%s"' % sys.executable
    cases = [
        ('%s "%s" PASS "{vector}"' % (py, stub), "PASS"),
        ('%s "%s" FAIL "{vector}"' % (py, stub), "FAIL"),
        ('%s -c "print(1)" "{vector}"' % py, "INCONCLUSIVE"),
        ("definitely-not-a-command-xyz \"" + vec + '"', "BLOCKED"),
    ]
    for template, want in cases:
        got = run_one(template, vec, 30)["verdict"]
        good = got == want
        ok &= good
        print("  %s %-28s -> %s" % ("ok  " if good else "FAIL", want, got))
    shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--cmd", help="command template; {vector} is replaced by the case path")
    ap.add_argument("--vectors", help="file with one vector path per line")
    ap.add_argument("--out", help="write the report here (JSON)")
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not (a.cmd and a.vectors and a.out):
        ap.error("--cmd, --vectors and --out are required (or use --selftest)")
    with open(a.vectors, encoding="utf-8") as fh:
        vectors = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    results = [run_one(a.cmd, v, a.timeout) for v in vectors]
    executed = sum(1 for r in results if r["verdict"] != "BLOCKED")
    refusals = [r for r in results if r["verdict"] in ("BLOCKED", "INCONCLUSIVE")]
    report = {
        "schema": "xlgd-third-party-run/1",
        "rail": "external",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "command": a.cmd,
        "vectors_executed": executed,
        "vectors_refused": len(refusals),
        "refusals": refusals,
        "results": results,
        "does_not_establish": [
            "that the verifier is independent of the author (the caller declares who ran it)",
            "that a PASS is correct: only that this verifier said PASS on these bytes",
        ],
    }
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    print("%d vector(s): %d executed, %d refused (BLOCKED/INCONCLUSIVE), report %s"
          % (len(vectors), executed, len(refusals), a.out))
    return 1 if any(r["verdict"] == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
