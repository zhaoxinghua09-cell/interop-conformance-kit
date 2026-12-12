#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate an evidence record against xlgd-evidence/1, without third-party dependencies.

Why a hand-written validator instead of jsonschema: the contract has to be checkable on a
machine that has nothing installed. A contract only a pip user can verify is a contract that
half the ecosystem cannot verify.

    python tools/validate_evidence.py <record.json> [<record.json> ...]
    python tools/validate_evidence.py --adapt <artifact.json> --tool <name>   # show what is missing

Exit codes: 0 all records valid, 1 any invalid, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
VERDICTS = {"PASS", "FAIL", "INCONCLUSIVE", "BLOCKED", "SKIPPED", "NOT_APPLICABLE"}

REQUIRED_TOP = ("schema", "subject", "instrument", "verdict", "coverage", "artifacts")
MAX_E = {"E0": 0, "E1": 1, "E2": 2, "E3": 3, "E4": 4}


def _check_e_level(rec, errs):
    """The five evidence levels must not be mixed: each one has a condition a tool can check.

    E0/E1 are the author judging their own work; a PASS there is legitimate but must admit in
    coverage.not_checked that nothing external happened. E3 is the W3C notion of independence
    (different party, no shared or derived code) and must name who and why. E4 is a formal
    certification and must carry the body's resolution id, because "adopted" without a
    resolution number is what the governance rules forbid calling adoption.
    """
    lvl = rec.get("e_level")
    if lvl is None:
        return
    if lvl not in MAX_E:
        errs.append("e_level: %r not in E0..E4" % lvl)
        return
    x = rec.get("x") if isinstance(rec.get("x"), dict) else {}
    cov = rec.get("coverage") if isinstance(rec.get("coverage"), dict) else {}
    verdict = (rec.get("verdict") or {}).get("value")
    if verdict == "PASS" and lvl in ("E0", "E1") and not cov.get("not_checked"):
        errs.append("e_level %s: a PASS on internal evidence must say in coverage.not_checked "
                    "that it has not been externally verified" % lvl)
    if lvl in ("E3", "E4") and not x.get("independence"):
        errs.append("e_level %s: x.independence must name who implemented it and why the code "
                    "is not shared" % lvl)
    if lvl == "E4" and not x.get("resolution_id"):
        errs.append("e_level E4: x.resolution_id is required (a discussion is not an adoption)")


def _check_subject(v, errs):
    if not isinstance(v, dict):
        return errs.append("subject: not an object")
    for k in ("kind", "id", "commit", "dirty"):
        if k not in v:
            errs.append("subject.%s: missing" % k)
    if v.get("kind") not in {"repository", "package", "skill", "service"}:
        errs.append("subject.kind: %r not in the enum" % v.get("kind"))
    if not isinstance(v.get("id"), str) or not v.get("id"):
        errs.append("subject.id: empty")
    c = v.get("commit")
    if c is not None and not (isinstance(c, str) and HEX40.match(c)):
        errs.append("subject.commit: not a 40-hex commit and not null")
    if v.get("kind") == "repository" and not (isinstance(c, str) and HEX40.match(c)):
        errs.append("subject.commit: required when kind=repository (a path is not a tree)")
    if not isinstance(v.get("dirty"), (bool, type(None))):
        errs.append("subject.dirty: must be boolean or null")


def _check_instrument(v, errs):
    if not isinstance(v, dict):
        return errs.append("instrument: not an object")
    if not v.get("name"):
        errs.append("instrument.name: empty")
    if not v.get("version"):
        errs.append("instrument.version: empty")
    h = v.get("sha256")
    if h is not None and not HEX64.match(str(h)):
        errs.append("instrument.sha256: not 64 hex")


def _check_verdict(v, errs):
    if not isinstance(v, dict):
        return errs.append("verdict: not an object")
    if v.get("value") not in VERDICTS:
        errs.append("verdict.value: %r not in the enum" % v.get("value"))
    rc = v.get("exit_code")
    if not isinstance(rc, int) or isinstance(rc, bool) or not (0 <= rc <= 6):
        errs.append("verdict.exit_code: must be an int 0..6")
    # The pairing the project learned to check: a non-zero exit with a PASS value (or the
    # reverse) is exactly the disagreement two consumers would read differently.
    if isinstance(rc, int) and v.get("value") in VERDICTS:
        if v["value"] == "PASS" and rc != 0:
            errs.append("verdict: value PASS with exit_code %d" % rc)
        if v["value"] in {"FAIL", "INCONCLUSIVE"} and rc == 0:
            errs.append("verdict: value %s with exit_code 0" % v["value"])


def _check_coverage(v, errs):
    if not isinstance(v, dict):
        return errs.append("coverage: not an object")
    for k in ("checked", "not_checked"):
        if not isinstance(v.get(k), list):
            errs.append("coverage.%s: must be a list" % k)
    if isinstance(v.get("checked"), list) and isinstance(v.get("not_checked"), list):
        if not v["checked"] and not v["not_checked"]:
            errs.append("coverage: both lists empty says nothing was considered")


def _check_artifacts(v, errs):
    if not isinstance(v, list) or not v:
        return errs.append("artifacts: must be a non-empty list")
    for i, a in enumerate(v):
        if not isinstance(a, dict):
            errs.append("artifacts[%d]: not an object" % i)
            continue
        if not a.get("path"):
            errs.append("artifacts[%d].path: empty" % i)
        if not HEX64.match(str(a.get("sha256"))):
            errs.append("artifacts[%d].sha256: not 64 hex" % i)


def validate(rec):
    errs = []
    if not isinstance(rec, dict):
        return ["record: not a JSON object"]
    for k in REQUIRED_TOP:
        if k not in rec:
            errs.append("%s: missing" % k)
    if rec.get("schema") != "xlgd-evidence/1":
        errs.append("schema: must be 'xlgd-evidence/1'")
    extra = set(rec) - set(REQUIRED_TOP) - {"at", "e_level", "x"}
    if extra:
        errs.append("unknown top-level keys: %s (tool data belongs under 'x')" % ", ".join(sorted(extra)))
    _check_e_level(rec, errs)
    if "subject" in rec:
        _check_subject(rec["subject"], errs)
    if "instrument" in rec:
        _check_instrument(rec["instrument"], errs)
    if "verdict" in rec:
        _check_verdict(rec["verdict"], errs)
    if "coverage" in rec:
        _check_coverage(rec["coverage"], errs)
    if "artifacts" in rec:
        _check_artifacts(rec["artifacts"], errs)
    return errs


def describe_gap(artifact, tool):
    """Say what an existing artefact would need, rather than pretending it already conforms."""
    keys = sorted(artifact) if isinstance(artifact, dict) else []
    mapping = {
        "uibc-bench/summary.json": {
            "subject.kind": "repository",
            "subject.commit": "summary.subject_commit (added 2026-12-11)",
            "verdict.value": "derived from totals",
            "coverage": "group names",
            "artifacts": "results.junit.xml / report.html",
        },
        "lgd-gate/evidence.json": {
            "subject": "inputs",
            "instrument": "engine_version",
            "verdict.value": "grade + safety_veto",
            "coverage": "dims",
            "artifacts": "fingerprint (a digest, but no per-file list)",
        },
        "orb/probe.selftest": {
            "subject": "absent (a selftest measures the instrument, not a subject)",
            "verdict.value": "ok=true",
            "coverage": "the 29 check names",
        },
    }
    return {"tool": tool, "keys_present": keys, "would_need": mapping.get(tool, "unknown tool")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("records", nargs="*")
    ap.add_argument("--adapt")
    ap.add_argument("--tool")
    a = ap.parse_args()
    if a.adapt:
        art = json.load(open(a.adapt, encoding="utf-8-sig"))
        print(json.dumps(describe_gap(art, a.tool or ""), ensure_ascii=False, indent=2))
        return 0
    if not a.records:
        print("give at least one record, or --adapt <artifact>")
        return 2
    bad = 0
    for p in a.records:
        with open(p, encoding="utf-8-sig") as f:
            rec = json.load(f)
        errs = validate(rec)
        if errs:
            bad += 1
            print("INVALID %s" % p)
            for e in errs:
                print("   - %s" % e)
        else:
            print("VALID   %s" % p)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
