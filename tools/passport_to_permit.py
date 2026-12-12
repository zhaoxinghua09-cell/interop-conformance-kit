#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Carry what a passport actually has into a Permit-shaped record, and say what it cannot carry.

This is deliberately an *adapter with refusals*: every field it cannot fill is left absent and
named in `_gaps`, rather than filled with a plausible default. A Permit with an invented
`project_id` would pass a field-presence check and mean nothing.

    python tools/passport_to_permit.py --passport p.json [--binding b.json] [--out permit.json]
"""
from __future__ import annotations

import argparse
import json
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def convert(pp, binding=None):
    gaps = []
    out = {}

    if isinstance(pp.get("id"), str) and pp["id"]:
        out["id"] = pp["id"]
    else:
        gaps.append("id: passport has none")

    # Tenancy is not a concept our passport has. Inventing one would make the record look
    # complete and mean nothing, so it is left out and named.
    gaps.append("project_id: our model has no tenancy scope")

    auth = pp.get("authorization") or {}
    if isinstance(auth.get("granted"), bool):
        # boolean grant -> allow/deny. `challenge` has no equivalent in our model.
        out["decision"] = "allow" if auth["granted"] else "deny"
        gaps.append("decision: mapped from authorization.granted; our model has no 'challenge'")
    else:
        gaps.append("decision: no authorization.granted")

    subj = pp.get("subject") or {}
    if subj.get("kind") and subj.get("name"):
        out["subject_type"] = subj["kind"]
        out["subject_id"] = "%s%s" % (subj["name"], ("@" + subj["commit"][:12]) if subj.get("commit") else "")
        if subj.get("commit"):
            out["subject_commit"] = subj["commit"]
    else:
        gaps.append("subject_type/subject_id: passport subject incomplete")

    x = pp.get("x") or {}
    for src, dst in (("action_name", "action_name"),
                     ("resource_provider", "resource_provider"),
                     ("resource_model", "resource_model")):
        if isinstance(x.get(src), str):
            out[dst] = x[src]
    if "action_name" not in out:
        gaps.append("action_name: our passport records no per-action model")
    if "resource_provider" not in out:
        gaps.append("resource_provider: same")

    if isinstance(x.get("policy_id"), str) and isinstance(x.get("policy_version"), str):
        out["policy_id"] = x["policy_id"]
        out["policy_version"] = x["policy_version"]
    else:
        gaps.append("policy_id/policy_version: we record instrument versions, not policy versions")

    if binding:
        out["request_fingerprint"] = binding.get("request_fingerprint")
        out["binding_request_hash"] = binding.get("binding_request_hash")
    else:
        gaps.append("request_fingerprint: no request bytes were supplied to bind")
        gaps.append("binding_request_hash: same")

    evs = pp.get("evaluations") or []
    if evs and isinstance(evs[0].get("at"), str):
        out["created_at"] = evs[0]["at"]
    else:
        gaps.append("created_at: no evaluation timestamp")

    if isinstance(x.get("parent_permit_id"), str):
        out["parent_permit_id"] = x["parent_permit_id"]
        out["delegation_depth"] = x.get("delegation_depth")
    else:
        gaps.append("parent_permit_id: our authorization.scope has no parent link")

    out["_gaps"] = gaps
    out["_source"] = {"passport_schema": pp.get("schema"), "passport_self_sha256": pp.get("self_sha256")}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--passport", required=True)
    ap.add_argument("--binding")
    ap.add_argument("--out")
    a = ap.parse_args()
    pp = json.load(open(a.passport, encoding="utf-8-sig"))
    b = json.load(open(a.binding, encoding="utf-8-sig")) if a.binding else None
    out = convert(pp, b)
    text = json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True)
    if a.out:
        open(a.out, "w", encoding="utf-8", newline="\n").write(text + "\n")
        print("wrote %s" % a.out)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
