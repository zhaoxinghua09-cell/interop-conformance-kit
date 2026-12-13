"""Fixed, hashed example set — 4 cases, self-describing.

Why this exists: a "fixed, hashed example set" means the bytes AND the expected verdict are
published together, each with a SHA-256, so a stranger can recompute the verdict without
asking us anything. This directory is that set, minimal but real.

Each case directory holds:
  payload.json   the exact input bytes (UTF-8, no trailing newline added here)
  case.json      expected verdict + sha256(payload) + the rule that maps payload to verdict
  result.json    written by --record, so the published digest is auditable

Run:
    python check_fixed.py            # verify every case, exit 0 only if all agree
    python check_fixed.py --record   # rewrite result.json from a real run (maintainer only)
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

def _discover():
    """A case is any directory holding both payload.json and case.json.

    Discovery is deliberate: a set that only a maintainer can extend is not a fixed set a
    stranger can add to (see gen_expected.py).
    """
    out = []
    for name in sorted(os.listdir(HERE)):
        d = os.path.join(HERE, name)
        if os.path.isdir(d) and os.path.exists(os.path.join(d, "payload.json")) \
                and os.path.exists(os.path.join(d, "case.json")):
            out.append(name)
    return tuple(out)


CASES = _discover()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def read_payload(case):
    p = os.path.join(HERE, case, "payload.json")
    with open(p, "rb") as f:
        return f.read()


def judge(payload_bytes, rule):
    """The four-value decision, deliberately small.

    rule fields:
      salt_supplied: bool   -- the report states a salt was supplied
      salt_held:     bool   -- the verifier holds the salt
      digest_match:  bool   -- recomputed digest equals the claimed one
      report_age_h:  number -- hours since the report was issued
      freshness_h:   number -- the reporter's freshness rule

    Order, as published: REFUSE > NOT EVALUABLE > STALE > ALLOW.
    """
    if rule["salt_supplied"] and not rule["digest_match"]:
        return "REFUSE"
    if not rule["salt_supplied"] or not rule["salt_held"]:
        return "NOT EVALUABLE"
    if rule["report_age_h"] > rule["freshness_h"]:
        return "STALE"
    return "ALLOW"


def verify():
    ok = bad = 0
    rows = []
    for case in CASES:
        cdir = os.path.join(HERE, case)
        spec = json.load(open(os.path.join(cdir, "case.json"), encoding="utf-8-sig"))
        prov = spec.get("provenance") or {}
        if not prov.get("reproduced_by_checker") or not prov.get("supplied_as_input"):
            print("%-18s MISSING-PROVENANCE: case.json must say what was reproduced and what was supplied" % case)
            bad += 1
            continue
        payload = read_payload(case)
        digest = sha256_bytes(payload)
        digest_ok = digest == spec["payload_sha256"]
        verdict = judge(payload, spec["rule"]) if digest_ok else "DIGEST-MISMATCH"
        want = spec["expected_verdict"]
        passed = verdict == want
        ok += passed
        bad += (not passed)
        rows.append((case, digest_ok, verdict, want, passed))
        print("%-18s digest_ok=%-5s judged=%-14s expected=%-14s %s"
              % (case, digest_ok, verdict, want, "PASS" if passed else "FAIL"))
    print("-- %d case(s): %d pass, %d fail" % (len(CASES), ok, bad))
    return 0 if bad == 0 else 1


def record():
    for case in CASES:
        cdir = os.path.join(HERE, case)
        spec = json.load(open(os.path.join(cdir, "case.json"), encoding="utf-8-sig"))
        payload = read_payload(case)
        digest = sha256_bytes(payload)
        verdict = judge(payload, spec["rule"])
        out = {
            "case": case,
            "payload_sha256": digest,
            "expected_verdict": spec["expected_verdict"],
            "judged_verdict": verdict,
            "agrees": verdict == spec["expected_verdict"],
            "verdict_sha256": sha256_bytes(verdict.encode()),
        }
        with open(os.path.join(cdir, "result.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
            f.write("\n")
        print("recorded", case, digest[:16])


if __name__ == "__main__":
    sys.exit(record() if "--record" in sys.argv else verify())
