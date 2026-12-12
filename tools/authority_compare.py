#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Execute a published authority-comparator registry against a parent/child authority pair.

The registry files come from keelapi/keel-permit `comparator_registry/`. They are data, not code:
each field names an `order` and a `canonicalization`. This tool interprets the orders that appear
in the versions published on 2026-12-11 and refuses anything it does not understand — a comparator
that guesses an unknown order is exactly the "comparator ambiguity is a privilege-amplification
risk" the SCITT Permit draft warns about in §8.8.

    python tools/authority_compare.py --registry v0.json --parent p.json --child c.json
    python tools/authority_compare.py --registry v2.json --parent p.json --child c.json --values

Exit codes: 0 attenuated (child no broader), 1 refused, 2 usage / unsupported order.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SUPPORTED = {
    "exact", "subset", "less_than_or_equal",
    "exact_when_value_binding_is_monetary", "exact_when_authority_bound",
    "less_than_or_equal_available_uses",
    "less_than_or_equal_available_customer_value_when_monetary",
    "inside_not_before_and_expires_at",
}


def get(doc, dotted):
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def as_set(v):
    if isinstance(v, (list, tuple)):
        return {str(x) for x in v}
    if isinstance(v, str):
        return {v}
    return None


def parse_ts(v):
    if not isinstance(v, str):
        return None
    try:
        return dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def compare_field(name, spec, parent, child):
    """Return (ok, reason). ok=False means the child is not attenuated."""
    order = spec.get("order")
    if order not in SUPPORTED:
        return False, "UNSUPPORTED ORDER %r for %s (refusing rather than guessing)" % (order, name)
    pc, has_p = get(parent, name)
    cc, has_c = get(child, name)

    if order in ("subset",):
        ps, cs = as_set(pc), as_set(cc)
        if cs is None:
            return False, "%s: child value is not a set" % name
        if ps is None:
            return False, "%s: parent value is not a set" % name
        extra = cs - ps
        if extra:
            return False, "%s: child adds %s not present in the parent" % (name, sorted(extra))
        return True, "%s: subset ok (%d of %d)" % (name, len(cs), len(ps))

    if order in ("exact", "exact_when_authority_bound"):
        if order == "exact_when_authority_bound" and not has_p and not has_c:
            return True, "%s: not authority-bound on either side, skipped" % name
        if not has_p or not has_c:
            return False, "%s: exact order but one side lacks the field" % name
        if pc != cc:
            return False, "%s: %r != parent %r" % (name, cc, pc)
        return True, "%s: exact match" % name

    if order == "exact_when_value_binding_is_monetary":
        vb, _ = get(child, "value_binding")
        if vb != "declared_bounded" and vb != "provider_verified":
            return True, "%s: value_binding=%r is not monetary, skipped" % (name, vb)
        if pc != cc:
            return False, "%s: monetary lane requires exact match (%r != %r)" % (name, cc, pc)
        return True, "%s: exact match (monetary lane)" % name

    if order == "less_than_or_equal":
        a, b = parse_ts(cc), parse_ts(pc)
        if a and b:
            if a <= b:
                return True, "%s: %s <= parent %s" % (name, cc, pc)
            return False, "%s: %s is later than the parent's %s" % (name, cc, pc)
        if isinstance(cc, (int, float)) and isinstance(pc, (int, float)):
            return ((True, "%s: %s <= %s" % (name, cc, pc)) if cc <= pc
                    else (False, "%s: %s > parent %s" % (name, cc, pc)))
        return False, "%s: neither comparable timestamps nor numbers" % name

    if order == "less_than_or_equal_available_uses":
        if not isinstance(cc, (int, float)) or not isinstance(pc, (int, float)):
            return False, "%s: use counts must be numbers" % name
        return ((True, "%s: %s <= %s" % (name, cc, pc)) if cc <= pc
                else (False, "%s: child asks %s uses, parent allows %s" % (name, cc, pc)))

    if order == "less_than_or_equal_available_customer_value_when_monetary":
        vb, _ = get(child, "value_binding")
        if vb not in ("declared_bounded", "provider_verified"):
            return True, "%s: non-monetary lane, skipped" % name
        if not isinstance(cc, (int, float)) or not isinstance(pc, (int, float)):
            return False, "%s: amounts must be numbers" % name
        return ((True, "%s: %s <= %s" % (name, cc, pc)) if cc <= pc
                else (False, "%s: %s exceeds parent %s" % (name, cc, pc)))

    if order == "inside_not_before_and_expires_at":
        t = parse_ts(cc)
        nb = parse_ts(parent.get("not_before")) if isinstance(parent.get("not_before"), str) else None
        ex = parse_ts(parent.get("expires_at")) if isinstance(parent.get("expires_at"), str) else None
        if t is None:
            return False, "%s: requested_at is not a timestamp" % name
        if nb and t < nb:
            return False, "%s: %s is before the parent's not_before %s" % (name, cc, parent.get("not_before"))
        if ex and t > ex:
            return False, "%s: %s is after the parent's expires_at %s" % (name, cc, parent.get("expires_at"))
        return True, "%s: inside the parent's window" % name

    return False, "%s: order %r not implemented" % (name, order)


def evaluate(reg, parent, child):
    problems, notes = [], []
    compared = 0
    fields = reg.get("fields") or {}
    for name, spec in fields.items():
        _, has_p = get(parent, name)
        _, has_c = get(child, name)
        required = bool(spec.get("required"))
        if not has_c:
            if required:
                problems.append("MISSING REQUIRED %s -> %s" %
                                (name, reg.get("missing_required_field_rule", "refused")))
            continue
        compared += 1
        ok, why = compare_field(name, spec, parent, child)
        (notes if ok else problems).append(why)

    # A field the child carries but the registry does not define is an unverifiable scope: no
    # published rule says what it means, so it cannot be shown to be no broader.
    # A registry may name dotted paths (`resource_scope.type`), while the envelope carries the
    # parent object (`resource_scope`). Treat a top-level key as known when the registry defines
    # it or any path beneath it — otherwise a correct child is refused for carrying the very
    # object the registry's rules are about.
    known_roots = set()
    for name in fields:
        known_roots.add(name.split(".")[0])
    HELPER = {"not_before", "expires_at"}
    # Comparing nothing is not the same as comparing and finding no broadening. An empty child
    # used to reach "ATTENUATED (0 field(s))" with exit 0 because every absent field was skipped,
    # which turns a delegation check into a rubber stamp.
    if compared == 0:
        problems.append("no field of the registry could be compared: an empty or unfamiliar "
                        "child is unverifiable, not attenuated")
    unknown = [k for k in child if k not in fields and k not in known_roots
               and k not in HELPER and not k.startswith("_")]
    if unknown:
        problems.append("UNKNOWN FIELDS %s -> %s" %
                        (sorted(unknown), reg.get("unknown_field_rule", "refused")))
    return problems, notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--parent", required=True)
    ap.add_argument("--child", required=True)
    ap.add_argument("--values", action="store_true", help="print per-field notes too")
    a = ap.parse_args()

    reg = json.load(open(a.registry, encoding="utf-8-sig"))
    parent = json.load(open(a.parent, encoding="utf-8-sig"))
    child = json.load(open(a.child, encoding="utf-8-sig"))

    problems, notes = evaluate(reg, parent, child)
    print("registry: %s (%s)" % (reg.get("version"), reg.get("title")))
    if a.values:
        for n in notes:
            print("  ok   %s" % n)
    if problems:
        print("REFUSED")
        for p in problems:
            print("  - %s" % p)
        return 1
    print("ATTENUATED  (%d field(s) checked, no broadening)" % len(notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
