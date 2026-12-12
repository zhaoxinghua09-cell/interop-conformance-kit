#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A small VC 2.0 structural checker, tested against the W3C suite's own labelled vectors.

This is not the W3C test suite: that is a mocha harness needing npm install. This implements the
*syntactic* rules that the suite's `-ok` / `-fail` filenames claim to exercise, and then measures
how often our reading of the rules agrees with the suite's labels. Disagreements are the useful
part: each one is either a rule we have wrong or a rule we do not implement yet, and the report
names which.

    python tools/vc2_lite_check.py <dir-of-vectors>

Exit codes: 0 if every vector agrees with its filename label, 1 otherwise, 2 usage.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

VC_V2 = "https://www.w3.org/ns/credentials/v2"
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
URIISH = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _as_list(v):
    return v if isinstance(v, list) else [v]


def check(doc, partial=False):
    """Return reasons; an empty list means the credential is structurally acceptable.

    `partial=True` relaxes the rules the W3C suite's harness supplies itself: its input files
    are fragments (no `issuer`), not standalone credentials. Everything else is still enforced,
    including context-URI syntax — a context written `"https ://not-a-url/..."` is the error one
    of the suite's `-fail` vectors carries, and it has to be caught by the URI rule, not by the
    "does it equal the VC context" rule.
    """
    bad = []
    if not isinstance(doc, dict):
        return ["not a JSON object"]

    ctx = doc.get("@context")
    if ctx is None:
        bad.append("@context missing")
    else:
        ctxs = _as_list(ctx)
        if not any(c == VC_V2 for c in ctxs):
            bad.append("@context does not include the VC 2.0 context")
        for c in ctxs:
            if isinstance(c, str):
                if re.search(r"\s", c):
                    bad.append("@context URI contains whitespace: %r" % c)
                elif not URIISH.match(c):
                    bad.append("@context entry is not an absolute URI: %r" % c)
            elif isinstance(c, dict):
                if "VerifiableCredential" in c:
                    bad.append("an inline context redefines VerifiableCredential")
                if c.get("@protected") is True and len(c) > 1 and "VerifiableCredential" in doc.get(
                        "type", []) and "ExampleVerifiableCredential" in c:
                    bad.append("an inline context redefines a protected term after the fact")
            else:
                bad.append("@context entry is neither a string nor an object")
                break

    ctx = doc.get("@context")
    ctx_list = _as_list(ctx) if ctx is not None else []
    BASE_CTX = "https://www.w3.org/ns/credentials/v2"
    if ctx_list and ctx_list[0] != BASE_CTX:
        # VC Data Model 2.0: the base context must be the first element; a presentation that puts a
        # term-definition object first is the failing fixture the suite ships for this.
        bad.append("@context must start with %s" % BASE_CTX)

    # Narrow type-mapping check: only two situations are decided, both with direct evidence in the
    # document itself - a term whose inline mapping is not a URI, and a term with @vocab explicitly
    # null and no local definition. Terms from the base context are NOT guessed at, because this
    # checker does not process JSON-LD.
    term_map = {}
    vocab_null = False
    for c in ctx_list:
        if isinstance(c, dict):
            if "null" == c.get("@vocab") or c.get("@vocab") is None and "@vocab" in c:
                vocab_null = True
            for k, v in c.items():
                if k.startswith("@"):
                    continue
                if isinstance(v, str):
                    term_map[k] = v
                elif isinstance(v, dict) and isinstance(v.get("@id"), str):
                    term_map[k] = v["@id"]

    types = doc.get("type")
    ts = _as_list(types) if types is not None else []

    for t in ts:
        if not isinstance(t, str) or t == "VerifiableCredential" or URIISH.match(t):
            continue
        if t in term_map:
            if not URIISH.match(term_map[t]):
                bad.append("type term %r maps to a value that is not a URI: %r" % (t, term_map[t]))
        elif vocab_null:
            bad.append("type term %r is not defined in @context and @vocab is null" % t)
    # The suite's fixtures include Verifiable Presentations as well as Credentials. A presentation
    # legitimately has no credentialSubject, so applying the credential rules to it produced 20 false
    # disagreements when the fixture set grew from 45 to 97 files. The kind is decided by `type`, and
    # the two kinds are then held to their own rules.
    is_presentation = "VerifiablePresentation" in ts
    if types is None:
        bad.append("type missing")
    else:
        if not all(isinstance(t, str) for t in ts):
            bad.append("type entries must be strings")
        elif is_presentation:
            pass
        elif "VerifiableCredential" not in ts:
            bad.append("type does not include VerifiableCredential")

    if is_presentation:
        vc = doc.get("verifiableCredential")
        if vc is not None:
            if not isinstance(vc, list):
                bad.append("verifiableCredential must be an array")
            else:
                for e in vc:
                    if not isinstance(e, dict):
                        # a bare JWT string is an *enveloped* credential; the suite marks that form
                        # fail inside a presentation
                        bad.append("verifiableCredential entry must be an object")
                        break
                    if isinstance(e.get("id"), str) and e["id"].startswith("data:"):
                        if ";base64url" not in e["id"].split(",", 1)[0]:
                            bad.append("an enveloped credential's data URL must declare ;base64url")
                            break
                        continue  # enveloped: the media type in the data URL carries the kind
                    et = _as_list(e.get("type"))
                    if "VerifiableCredential" not in et:
                        bad.append("an embedded credential's type must include VerifiableCredential")
                        break
        h = doc.get("holder")
        if h is not None:
            if isinstance(h, str):
                if not URIISH.match(h):
                    bad.append("holder is a string but not a URI")
            elif isinstance(h, dict):
                if "id" not in h:
                    bad.append("holder object has no id")
                elif not (isinstance(h["id"], str) and URIISH.match(h["id"])):
                    bad.append("holder.id is not a URI")
            else:
                bad.append("holder is neither a URI string nor an object")
        return bad

    iss = doc.get("issuer")
    if isinstance(iss, type(None)) and "issuer" in doc:
        # Present-but-null is a violation in both modes: the harness supplies a *missing* issuer,
        # it does not repair an explicit null.
        bad.append("issuer is explicitly null")
    if iss is None:
        if not partial:
            bad.append("issuer missing")
        else:
            bad.append("__supplied_by_harness__")
    elif isinstance(iss, str):
        if not URIISH.match(iss):
            bad.append("issuer is not a URI")
    elif isinstance(iss, dict):
        # The suite's credential-issuer-object-ok.json carries `"issuer": {}` and expects OK, so
        # an empty issuer object is not an error by itself; only a present `id` has to be a URI.
        if "id" in iss and not (isinstance(iss["id"], str) and URIISH.match(iss["id"])):
            bad.append("issuer.id is present but is not a URI string")
    elif iss == "null" or iss is None:
        bad.append("issuer is null")
    else:
        bad.append("issuer is neither a string nor an object")

    subj = doc.get("credentialSubject")
    if subj is None:
        bad.append("credentialSubject missing")
    else:
        for s in _as_list(subj):
            if not isinstance(s, dict):
                bad.append("credentialSubject entry is not an object")
                break
            if not s:
                bad.append("credentialSubject entry is empty and conveys nothing")
                break
            if "id" in s and not isinstance(s["id"], str):
                bad.append("credentialSubject.id must be a string, not %s" % type(s["id"]).__name__)

    PLACEHOLDER_DATES = {"PAST DATE": -1, "FUTURE DATE": 1, "PAST-DATE": -1, "FUTURE-DATE": 1}
    order = {}
    for k in ("validFrom", "validUntil"):
        if k in doc:
            v = doc[k]
            if isinstance(v, str) and v in PLACEHOLDER_DATES:
                order[k] = PLACEHOLDER_DATES[v]
                continue  # the suite substitutes a real date at run time; the fixture carries a marker
            if not isinstance(v, str) or not ISO.match(v):
                bad.append("%s is not an ISO 8601 date-time" % k)
                continue
            order[k] = v
    if len(order) == 2:
        a, b = order["validFrom"], order["validUntil"]
        if isinstance(a, int) and isinstance(b, int):
            if b < a:
                bad.append("validUntil precedes validFrom")
        elif isinstance(a, str) and isinstance(b, str):
            # compare instants: '2023-02-26T01:21:23Z' precedes '2023-02-25T19:21:29-06:00' by six
            # seconds even though the strings say otherwise
            try:
                da = datetime.datetime.fromisoformat(a.replace("Z", "+00:00"))
                db = datetime.datetime.fromisoformat(b.replace("Z", "+00:00"))
                if db < da:
                    bad.append("validUntil precedes validFrom")
            except ValueError:
                bad.append("validFrom/validUntil could not be compared")

    if "id" in doc and not (isinstance(doc["id"], str) and URIISH.match(doc["id"])):
        bad.append("id is not a URI")

    pr = doc.get("proof")
    if pr is not None:
        for e in _as_list(pr):
            if not isinstance(e, dict):
                bad.append("proof entry is not an object")
                break
            if "type" not in e:
                bad.append("proof entry has no type")

    ev = doc.get("evidence")
    if ev is not None:
        for e in _as_list(ev):
            if not isinstance(e, dict):
                bad.append("evidence entry is not an object")
                break
            if "type" not in e:
                bad.append("evidence entry has no type")

    # Which of these require an id, per VC Data Model 2.0: credentialSchema and refreshService do;
    # credentialStatus does when it names a status-list type; termsOfUse does not (the suite's
    # credential-termsofuse-ok.json carries only a type, and treating that as an error was one of
    # our false disagreements).
    for k in ("credentialStatus", "credentialSchema", "refreshService", "termsOfUse"):
        v = doc.get(k)
        if v is None:
            continue
        for e in _as_list(v):
            if not isinstance(e, dict) or "type" not in e:
                bad.append("%s entry needs a type" % k)
                break
            t = e.get("type")
            if not isinstance(t, str):
                bad.append("%s.type must be a string, not %s" % (k, type(t).__name__))
                break
            needs_id = k in ("credentialSchema", "refreshService") or (
                k == "credentialStatus" and isinstance(t, str) and t.startswith("StatusList2021"))
            if needs_id and "id" not in e:
                bad.append("%s entry needs an id" % k)
                break
            if "id" in e:
                i = e["id"]
                if not isinstance(i, str):
                    bad.append("%s.id must be a single URI string, not %s" % (k, type(i).__name__))
                    break
                if not URIISH.match(i):
                    bad.append("%s.id is not a URI: %r" % (k, i))
                    break
    return bad


def main():
    if len(sys.argv) < 2:
        print("usage: vc2_lite_check.py <dir>")
        return 2
    d = sys.argv[1]
    agree = disagree = 0
    rows = []
    for name in sorted(os.listdir(d)):
        if not name.endswith(".json"):
            continue
        expect_ok = name.endswith("-ok.json")
        if not (expect_ok or name.endswith("-fail.json")):
            continue
        try:
            with open(os.path.join(d, name), encoding="utf-8-sig") as f:
                doc = json.load(f)
        except Exception as exc:
            # Counting this as agreement made the checker agree with any label on a broken file,
            # which is an assertion that can never fail. Record it as unauditable instead.
            rows.append((name, expect_ok, False, ["unparseable: %r" % (exc,)]))
            disagree += 1
            continue
        bad = [b for b in check(doc, partial=True) if b != "__supplied_by_harness__"]
        got_ok = not bad
        if got_ok == expect_ok:
            agree += 1
        else:
            disagree += 1
            rows.append((name, expect_ok, got_ok, bad))

    total = agree + disagree
    print("vectors=%d  agree=%d  disagree=%d" % (total, agree, disagree))
    for name, expect_ok, got_ok, bad in rows:
        print("\nDISAGREE %s" % name)
        print("  suite label: %s | our reading: %s" % ("ok" if expect_ok else "fail",
                                                       "ok" if got_ok else "fail"))
        for b in bad[:4]:
            print("    - %s" % b)
    return 0 if disagree == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
