#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trust passport: build, self-digest, and verify. Stdlib only.

A passport asserts nothing on its own. Every verdict it carries names the instrument that
produced it and the digest of that instrument's evidence record, so a reader can go and check
the measurement instead of trusting the summary. The passport's own integrity is a
self-digest, which detects editing without needing a key; a signature is a separate layer
(`docs/outsider-rerun-receipt.json.ots`, cosmosign bundles) and is not pretended here.

    python tools/trust_passport.py build --out p.json --subject skill:demo --commit <sha> \
        --protocol uibc/0.5.8 --implementation 0.5.8 --instrument lgd-gate/1.1.0 \
        --verdict PASS --evidence ev.json --artifact <path>
    python tools/trust_passport.py verify p.json [--at 2026-12-11T00:00:00Z]
    python tools/trust_passport.py authorize p.json --scope write --at <now>

Exit codes: 0 ok, 1 verification failed, 2 usage.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys

SCHEMA = "xlgd-passport/1"
VERDICTS = {"PASS", "FAIL", "INCONCLUSIVE", "BLOCKED"}


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_at(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    d = dt.datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def build(args):
    ev_path = args.evidence
    ev_sha = file_digest(ev_path)
    passport = {
        "schema": SCHEMA,
        "id": args.id or ("%s@%s" % (args.subject, args.commit or "nocommit")),
        "subject": {
            "kind": args.subject.split(":")[0],
            "name": args.subject.split(":", 1)[1] if ":" in args.subject else args.subject,
            "commit": args.commit,
            "dirty": args.dirty,
        },
        "versions": {"protocol": args.protocol, "implementation": args.implementation,
                     "engine": args.engine},
        "evaluations": [{
            "instrument": args.instrument,
            "verdict": args.verdict,
            "evidence_sha256": ev_sha,
            "at": args.at or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }],
        "evidence": [{"path": ev_path.replace("\\", "/"), "sha256": ev_sha}],
        "authorization": {
            "granted": bool(args.granted),
            "scope": [s for s in (args.scope or "").split(",") if s],
            "granted_by": args.granted_by,
            "valid_until": args.valid_until,
            "revoked": bool(args.revoked),
        },
    }
    body = {k: v for k, v in passport.items() if k != "self_sha256"}
    passport["self_sha256"] = digest(body)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(passport, f, ensure_ascii=False, indent=2, sort_keys=True)
    print("built %s  self_sha256=%s" % (args.out, passport["self_sha256"]))
    return 0


def verify(p, at=None):
    """Return a list of problems; empty means the record is internally consistent."""
    errs = []
    if not isinstance(p, dict):
        return ["passport: not an object"]
    if p.get("schema") != SCHEMA:
        errs.append("schema: must be %r" % SCHEMA)
    body = {k: v for k, v in p.items() if k != "self_sha256"}
    if p.get("self_sha256") != digest(body):
        errs.append("self_sha256: does not match the body (the record was edited)")
    subj = p.get("subject") or {}
    if subj.get("kind") not in {"agent", "skill", "package", "service"}:
        errs.append("subject.kind: invalid")
    if not subj.get("name"):
        errs.append("subject.name: empty")
    vers = p.get("versions") or {}
    for k in ("protocol", "implementation"):
        if not vers.get(k):
            errs.append("versions.%s: empty (a passport without versions cannot be pinned)" % k)
    evs = p.get("evaluations") or []
    if not evs:
        errs.append("evaluations: a passport with no evaluation is a claim, not a record")
    for i, e in enumerate(evs):
        if e.get("verdict") not in VERDICTS:
            errs.append("evaluations[%d].verdict: invalid" % i)
        if not (isinstance(e.get("evidence_sha256"), str) and len(e["evidence_sha256"]) == 64):
            errs.append("evaluations[%d].evidence_sha256: not a 64-hex digest" % i)
        if not e.get("instrument"):
            errs.append("evaluations[%d].instrument: unnamed instrument" % i)
    arts = p.get("evidence") or []
    if not arts:
        errs.append("evidence: a passport must point at the bytes it speaks for")
    for i, a in enumerate(arts):
        if not (isinstance(a.get("sha256"), str) and len(a["sha256"]) == 64):
            errs.append("evidence[%d].sha256: not a 64-hex digest" % i)
    auth = p.get("authorization") or {}
    for k in ("granted", "scope", "granted_by", "valid_until", "revoked"):
        if k not in auth:
            errs.append("authorization.%s: missing" % k)
    if auth.get("granted") and not auth.get("granted_by"):
        errs.append("authorization: granted without a named grantor")
    vu = auth.get("valid_until")
    if vu and at:
        try:
            if parse_at(vu) < at:
                errs.append("authorization.valid_until: expired at %s" % vu)
        except ValueError:
            errs.append("authorization.valid_until: unparseable")
    return errs


def authorizes(p, scope, at):
    """Registration is not authorization: separate function, separate failure."""
    auth = p.get("authorization") or {}
    if not auth.get("granted"):
        return "not granted (registered is not authorized)"
    if auth.get("revoked"):
        return "revoked"
    vu = auth.get("valid_until")
    if not vu:
        return "granted without an expiry (refusing a standing grant)"
    if parse_at(vu) < at:
        return "expired at %s" % vu
    if scope not in (auth.get("scope") or []):
        return "scope %r not in %s" % (scope, auth.get("scope"))
    return None


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)

    b = sp.add_parser("build")
    b.add_argument("--out", required=True)
    b.add_argument("--id")
    b.add_argument("--subject", required=True, help="kind:name, e.g. skill:demo")
    b.add_argument("--commit")
    b.add_argument("--dirty", action="store_true")
    b.add_argument("--protocol", required=True)
    b.add_argument("--implementation", required=True)
    b.add_argument("--engine")
    b.add_argument("--instrument", required=True)
    b.add_argument("--verdict", required=True, choices=sorted(VERDICTS))
    b.add_argument("--evidence", required=True)
    b.add_argument("--artifact", action="append")
    b.add_argument("--at")
    b.add_argument("--granted", action="store_true")
    b.add_argument("--scope")
    b.add_argument("--granted-by")
    b.add_argument("--valid-until")
    b.add_argument("--revoked", action="store_true")

    v = sp.add_parser("verify")
    v.add_argument("path")
    v.add_argument("--at")

    z = sp.add_parser("authorize")
    z.add_argument("path")
    z.add_argument("--scope", required=True)
    z.add_argument("--at", required=True)

    a = ap.parse_args()
    if a.cmd == "build":
        return build(a)
    p = json.load(open(a.path, encoding="utf-8-sig"))
    if a.cmd == "verify":
        errs = verify(p, parse_at(a.at) if a.at else None)
        if errs:
            print("INVALID %s" % a.path)
            for e in errs:
                print("   - %s" % e)
            return 1
        print("VALID   %s  self_sha256=%s" % (a.path, p["self_sha256"]))
        return 0
    if a.cmd == "authorize":
        why = authorizes(p, a.scope, parse_at(a.at))
        if why:
            print("REFUSED scope=%s: %s" % (a.scope, why))
            return 1
        print("ALLOWED scope=%s" % a.scope)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
