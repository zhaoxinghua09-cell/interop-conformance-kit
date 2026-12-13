"""gen_expected.py — add or refresh a case in the fixed, hashed example set.

The set is only useful if a stranger can ADD a case without re-deriving the conventions.
This script does the mechanical part: it takes the exact payload bytes and the rule, computes
the digest, decides the verdict with the same judge() the checker uses, and writes case.json.

    python gen_expected.py --case C5-new --payload path/to/payload.json \
        --salt-supplied --salt-held --digest-match --age 2 --freshness 168

    python gen_expected.py --refresh --all      # recompute every existing case.json/result.json
    python gen_expected.py --tamper C1-allow    # negative control: flip one byte and show it fails

Rules live in the file, not in this docstring: salt_supplied / salt_held / digest_match are booleans,
age and freshness are hours. Order is REFUSE > NOT EVALUABLE > STALE > ALLOW.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from check_fixed import judge, sha256_bytes  # noqa: E402


def write_case(case, payload_bytes, rule, why=""):
    cdir = os.path.join(HERE, case)
    os.makedirs(cdir, exist_ok=True)
    with open(os.path.join(cdir, "payload.json"), "wb") as f:
        f.write(payload_bytes)
    digest = sha256_bytes(payload_bytes)
    verdict = judge(payload_bytes, rule)
    spec = {
        "schema": "fixed-example/1",
        "case": case,
        "payload_sha256": digest,
        "rule": rule,
        "expected_verdict": verdict,
        "why": why,
        "resolution_order": ["REFUSE", "NOT EVALUABLE", "STALE", "ALLOW"],
        "not_claimed": [
            "that the judged values are correct in any wider sense",
            "any endorsement by a third party",
            "any statement about payloads outside this directory",
        ],
    }
    with open(os.path.join(cdir, "case.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(spec, f, ensure_ascii=False, indent=1)
        f.write("\n")
    return digest, verdict


def refresh_all():
    names = sorted(d for d in os.listdir(HERE) if os.path.isdir(os.path.join(HERE, d)) and d[:1] == "C")
    for case in names:
        spec_path = os.path.join(HERE, case, "case.json")
        if not os.path.exists(spec_path):
            print("skip (no case.json):", case)
            continue
        spec = json.load(open(spec_path, encoding="utf-8"))
        payload = open(os.path.join(HERE, case, "payload.json"), "rb").read()
        digest, verdict = write_case(case, payload, spec["rule"], spec.get("why", ""))
        print("%-18s %s %s" % (case, digest[:16], verdict))


def tamper(case):
    p = os.path.join(HERE, case, "payload.json")
    spec = json.load(open(os.path.join(HERE, case, "case.json"), encoding="utf-8"))
    raw = open(p, "rb").read()
    if not raw:
        print("FAIL: empty payload"); return 1
    bad = bytearray(raw)
    bad[-1] = (bad[-1] + 1) % 256
    bad = bytes(bad)
    ok = sha256_bytes(bad) == spec["payload_sha256"]
    print("untouched digest matches:", sha256_bytes(raw) == spec["payload_sha256"])
    print("tampered  digest matches:", ok)
    print("negative control:", "PASS (byte flip is detected)" if not ok else "FAIL (flip not detected)")
    return 0 if not ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case")
    ap.add_argument("--payload")
    ap.add_argument("--salt-supplied", action="store_true")
    ap.add_argument("--salt-held", action="store_true")
    ap.add_argument("--digest-match", action="store_true")
    ap.add_argument("--age", type=float, default=2)
    ap.add_argument("--freshness", type=float, default=168)
    ap.add_argument("--why", default="")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--tamper")
    a = ap.parse_args()

    if a.refresh and a.all:
        refresh_all(); return 0
    if a.tamper:
        return tamper(a.tamper)
    if not (a.case and a.payload):
        ap.error("need --case and --payload (or --refresh --all, or --tamper <case>)")
    payload = open(a.payload, "rb").read()
    rule = {"salt_supplied": a.salt_supplied, "salt_held": a.salt_held,
            "digest_match": a.digest_match, "report_age_h": a.age, "freshness_h": a.freshness}
    digest, verdict = write_case(a.case, payload, rule, a.why)
    print("wrote", a.case, "| sha256:", digest, "| expected:", verdict)
    return 0


if __name__ == "__main__":
    sys.exit(main())
