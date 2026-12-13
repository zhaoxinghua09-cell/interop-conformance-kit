#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Forcing ratchet: weaken one rule on purpose and require the self-test to go red.

C2 says a negative control must fail when its rule is disabled. Owning a negative control is not
the same claim as that control still working after the next edit. This tool copies a checker,
replaces one exact line with a permissive one, runs the checker's own --selftest, and requires a
non-zero exit. If a weakened rule still passes its own tests, the tests are decoration.

    python tools/forcing_ratchet.py
    python tools/forcing_ratchet.py --keep     # leave the mutated copies for inspection

Exit 0 only when every mutation is caught. A mutation whose target text is no longer present is
reported SKIPPED, not passed: the ratchet must not silently lose a tooth.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# (name, file, exact text to replace, replacement, expected: "red")
MUTATIONS = [
    ("checkpoint-root-not-compared", "merkle_receipt.py",
     "if trusted_root is not None and effective != trusted_root:",
     "if False:"),
    ("checkpoint-size-not-checked", "merkle_receipt.py",
     "if trusted_size is not None and csize > trusted_size:",
     "if False:"),
    ("vds-registry-not-checked", "merkle_receipt.py",
     "elif hdr[L_VDS] not in VDS_REGISTRY:",
     "elif False:"),
    ("blocked-counted-as-pass", "third_party_harness.py",
     'return {"vector": vector, "verdict": "BLOCKED", "exit": p.returncode,',
     'return {"vector": vector, "verdict": "INCONCLUSIVE", "exit": p.returncode,'),
    ("checkpoint-statement-prefix-drift", "checkpoint.py",
     'return b"xlgd-checkpoint-v1\\x00"',
     'return b"xlgd-checkpoint-v2\\x00"'),
    ("checkpoint-threshold-ignored", "checkpoint.py",
     "need = threshold if threshold is not None else 1",
     "need = 1"),
    ("external-run-limits-optional", "external_runs.py",
     "if not (isinstance(d, list) and d and all(isinstance(x, str) and x.strip() for x in d)):",
     "if False:"),
    ("independent-without-evidence", "independence_ledger.py",
     'if role == "independent" and not e.get("evidence"):',
     "if False:"),
]


def run_selftest(path) -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = HERE + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    p = subprocess.run([sys.executable, path, "--selftest"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env)
    return p.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    tmp = os.path.join(HERE, ".tmp-forcing")
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    caught = skipped = survived = 0
    for name, fname, old, new in MUTATIONS:
        src = os.path.join(HERE, fname)
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        if old not in text:
            print("%-6s %s: target text gone; ratchet tooth lost" % ("SKIP", name))
            skipped += 1
            continue
        dst = os.path.join(tmp, name + "_" + fname)
        with open(dst, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text.replace(old, new))
        rc = run_selftest(dst)
        if rc != 0:
            print("%-6s %s: selftest went red as required (rc=%d)" % ("ok", name, rc))
            caught += 1
        else:
            print("%-6s %s: weakened rule STILL PASSES its own selftest" % ("FAIL", name))
            survived += 1
    print("FORCING caught=%d survived=%d skipped=%d" % (caught, survived, skipped))
    if not a.keep:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0 if survived == 0 and skipped == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
