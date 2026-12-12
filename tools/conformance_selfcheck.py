#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One command that re-checks every claim the R2/R3 contracts make.

The claims are only worth anything if a stranger can re-run them without trusting the person
who wrote them. This suite imports the two validators and exercises the positive and negative
cases directly, so there is no shell quoting, no temp files to prepare, and no "it worked on my
machine" left in the loop.

Cases (each has an expected outcome; a mismatch fails the suite):

  evidence  E1 PASS without a boundary admission           -> must be invalid
            E1 PASS with an admission                      -> must be valid
            E2 (external reproduction, same instrument)    -> must be valid
            E3 (independent implementation, unnamed)       -> must be invalid
            E4 (certification, no resolution id)           -> must be invalid
            E4 with both fields                            -> must be valid
            repository subject with a null commit          -> must be invalid
            PASS verdict carrying exit 1                   -> must be invalid
  passport  well-formed, authorized, in date               -> must be valid
            field edited without recomputing the digest    -> must be invalid
            expired (digest recomputed, so only expiry bites) -> must be invalid
            revoked                                        -> must be refused
            registered but not granted                     -> must be refused
            scope does not include the requested one       -> must be refused
            granted without a named grantor                -> must be invalid

    python tools/conformance_selfcheck.py [-v]

Exit codes: 0 all as expected, 1 any mismatch.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NOW = dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EV = load("validate_evidence", os.path.join(HERE, "validate_evidence.py"))
PP = load("trust_passport", os.path.join(HERE, "trust_passport.py"))

GOOD_EV = {
    "schema": "xlgd-evidence/1",
    "subject": {"kind": "repository", "id": "UIBC/uibc-core",
                "commit": "42df78b51188b16c032a0f8e9d1ed3895befeb17", "dirty": False},
    "instrument": {"name": "uibc-bench", "version": "0.4.33"},
    "verdict": {"value": "FAIL", "exit_code": 1, "reason": "3 core regressions"},
    "coverage": {"checked": ["s03"], "not_checked": ["s01 (endpoint 503)"]},
    "artifacts": [{"path": "runs/x/results.junit.xml", "sha256": "0" * 64, "bytes": 1}],
}
PASS_EV = copy.deepcopy(GOOD_EV)
PASS_EV["verdict"] = {"value": "PASS", "exit_code": 0}
PASS_EV["coverage"] = {"checked": ["s03"], "not_checked": []}


def passport(**over):
    p = {
        "schema": "xlgd-passport/1",
        "id": "skill:demo@1",
        "subject": {"kind": "skill", "name": "demo", "commit": None, "dirty": None},
        "versions": {"protocol": "uibc/0.5.8", "implementation": "0.5.8", "engine": None},
        "evaluations": [{"instrument": "lgd-gate/1.1.0", "verdict": "PASS",
                         "evidence_sha256": "1" * 64, "at": "2026-12-11T00:00:00+00:00"}],
        "evidence": [{"path": "ev.json", "sha256": "1" * 64}],
        "authorization": {"granted": True, "scope": ["read", "write"], "granted_by": "steven",
                          "valid_until": "2027-01-01T00:00:00Z", "revoked": False},
    }
    p.update(over)
    body = {k: v for k, v in p.items() if k != "self_sha256"}
    p["self_sha256"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()
    return p


def sealed(p):
    """Recompute the digest after a deliberate edit, so the edit is not caught by the digest."""
    body = {k: v for k, v in p.items() if k != "self_sha256"}
    p["self_sha256"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()
    return p


def evidence_cases():
    e1 = copy.deepcopy(PASS_EV); e1["e_level"] = "E1"
    e1_ok = copy.deepcopy(PASS_EV); e1_ok["e_level"] = "E1"
    e1_ok["coverage"] = {"checked": ["s03"], "not_checked": ["external verification"]}
    e2 = copy.deepcopy(GOOD_EV); e2["e_level"] = "E2"
    e3 = copy.deepcopy(GOOD_EV); e3["e_level"] = "E3"
    e4_bad = copy.deepcopy(GOOD_EV)
    e4_bad["e_level"] = "E4"
    e4_bad["x"] = {"independence": "Acme Ltd, clean room"}   # independence given, resolution missing
    e4_ok = copy.deepcopy(GOOD_EV)
    e4_ok["e_level"] = "E4"
    e4_ok["x"] = {"independence": "Acme Ltd, clean room", "resolution_id": "JTC1 N1234"}
    null_commit = copy.deepcopy(GOOD_EV)
    null_commit["subject"] = {"kind": "repository", "id": "x", "commit": None, "dirty": False}
    bad_pair = copy.deepcopy(GOOD_EV)
    bad_pair["verdict"] = {"value": "PASS", "exit_code": 1}

    return [
        ("E1 PASS without admission", e1, EV.validate, False),
        ("E1 PASS with admission", e1_ok, EV.validate, True),
        ("E2 external reproduction", e2, EV.validate, True),
        ("E3 unnamed independence", e3, EV.validate, False),
        ("E4 without resolution id", e4_bad, EV.validate, False),
        ("E4 with independence + resolution", e4_ok, EV.validate, True),
        ("repository subject with null commit", null_commit, EV.validate, False),
        ("PASS verdict with exit 1", bad_pair, EV.validate, False),
    ]


def passport_cases():
    ok = passport()
    edited = passport()
    edited["versions"]["implementation"] = "9.9.9"

    expired = passport()
    expired["authorization"]["valid_until"] = "2026-01-01T00:00:00Z"
    sealed(expired)

    revoked = passport()
    revoked["authorization"]["revoked"] = True
    sealed(revoked)

    ungranted = passport()
    ungranted["authorization"]["granted"] = False
    sealed(ungranted)

    narrow = passport()
    narrow["authorization"]["scope"] = ["read"]
    sealed(narrow)

    no_grantor = passport()
    no_grantor["authorization"]["granted_by"] = None
    sealed(no_grantor)

    return [
        ("passport well-formed and in date", ok, lambda p: PP.verify(p, NOW), True),
        ("field edited without recomputing digest", edited, lambda p: PP.verify(p, NOW), False),
        ("expired, digest recomputed", expired, lambda p: PP.verify(p, NOW), False),
        ("revoked -> authorize", revoked, lambda p: PP.authorizes(p, "write", NOW), False),
        ("registered but not granted -> authorize", ungranted,
         lambda p: PP.authorizes(p, "write", NOW), False),
        ("scope without write -> authorize", narrow,
         lambda p: PP.authorizes(p, "write", NOW), False),
        ("granted without named grantor", no_grantor, lambda p: PP.verify(p, NOW), False),
    ]


def main():
    verbose = "-v" in sys.argv
    total = bad = 0
    for group, cases in (("evidence", evidence_cases()), ("passport", passport_cases())):
        print("== %s ==" % group)
        for name, subject, fn, expect_ok in cases:
            total += 1
            try:
                out = fn(copy.deepcopy(subject))
            except Exception as exc:  # a crash is a failure of the suite, not a pass
                out = ["suite error: %r" % (exc,)]
            # authorizes() returns a reason string (or None); validate()/verify() return a
            # list. Normalise before deciding, so a string is never sliced as a list.
            if isinstance(out, str):
                out = [out]
            got_ok = not out
            mark = "ok  " if got_ok == expect_ok else "FAIL"
            if got_ok != expect_ok:
                bad += 1
            detail = "" if got_ok else out[0][:96]
            print("  %s %-46s expect=%s got=%s %s" % (
                mark, name, "valid" if expect_ok else "invalid",
                "valid" if got_ok else "invalid", detail))
            if verbose and out:
                for line in out:
                    print("        - %s" % line)
    print("\n%d cases, %d mismatched" % (total, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
