#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check a Permit-shaped record against the minimum field list in the SCITT Permit draft.

Source of the list: draft-munoz-scitt-permit-profile-01 §2 "Background: The Permit Object",
which enumerates what a Permit records at minimum. This tool turns that paragraph into a
checkable list and runs it against (a) the reference implementation's own examples and (b) our
passport, so the gap between "we read the draft" and "we match the artifact" is measured rather
than asserted.

    python tools/permit_lite_check.py --permit <file.json>
    python tools/permit_lite_check.py --passport <file.json>

Exit codes: 0 all required fields present, 1 missing fields, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# §2 minimum list, expressed as (label, predicate). "resource + action" and "policy id + version"
# are pairs in the draft, so each pair is one requirement.
REQUIRED = [
    ("identifier", lambda d: isinstance(d.get("id"), str) and d["id"]),
    ("project / tenancy scope", lambda d: isinstance(d.get("project_id"), str) and d["project_id"]),
    ("decision allow|deny|challenge",
     lambda d: d.get("decision") in ("allow", "deny", "challenge")),
    ("subject_type + subject_id",
     lambda d: isinstance(d.get("subject_type"), str) and isinstance(d.get("subject_id"), str)),
    ("action label", lambda d: isinstance(d.get("action_name"), str) and d["action_name"]),
    ("resource identifier",
     lambda d: isinstance(d.get("resource_provider"), str) or isinstance(d.get("resource_id"), str)),
    ("policy id + version",
     lambda d: isinstance(d.get("policy_id"), str) and isinstance(d.get("policy_version"), str)),
    ("request_fingerprint",
     lambda d: isinstance(d.get("request_fingerprint"), str) and len(d["request_fingerprint"]) == 64),
    # Only an *allow* commits to request bytes: a deny or challenge is never dispatched, and the
    # reference implementation's own examples/permit-deny.json omits the field. Requiring it
    # unconditionally would have marked their correct artifact wrong.
    ("binding_request_hash (allow only)",
     lambda d: (d.get("decision") != "allow") or
     (isinstance(d.get("binding_request_hash"), str) and len(d["binding_request_hash"]) == 64)),
    ("created_at", lambda d: isinstance(d.get("created_at"), str) and d["created_at"]),
]

# Our passport's fields, mapped onto the same requirement labels. `None` means we have no
# equivalent; a dotted path means "look it up".
PASSPORT_MAP = {
    "identifier": "id",
    "project / tenancy scope": None,
    "decision allow|deny|challenge": None,          # we carry authorization.granted (boolean)
    "subject_type + subject_id": "subject",
    "action label": None,
    "resource identifier": None,
    "policy id + version": None,
    "request_fingerprint": None,
    "binding_request_hash": None,
    "created_at": "evaluations",
}


def has_path(doc, path):
    if path is None:
        return False
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return bool(cur)


def report(name, doc, mapper=None):
    rows = []
    for label, pred in REQUIRED:
        if mapper is None:
            ok = bool(pred(doc))
        else:
            ok = has_path(doc, mapper.get(label))
        rows.append((label, ok))
    present = sum(1 for _, ok in rows if ok)
    print("%s: %d/%d" % (name, present, len(rows)))
    for label, ok in rows:
        print("  %s %s" % ("present " if ok else "MISSING ", label))
    return present, len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--permit")
    ap.add_argument("--passport")
    a = ap.parse_args()
    if not (a.permit or a.passport):
        print("usage: --permit <file> and/or --passport <file>")
        return 2
    rc = 0
    if a.permit:
        doc = json.load(open(a.permit, encoding="utf-8-sig"))
        p, n = report("permit  " + a.permit.split("\\")[-1], doc)
        rc = 0 if p == n else 1
    if a.passport:
        doc = json.load(open(a.passport, encoding="utf-8-sig"))
        p, n = report("passport " + a.passport.split("\\")[-1], doc, mapper=PASSPORT_MAP)
        rc = 0 if p == n else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
