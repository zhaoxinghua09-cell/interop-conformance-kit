#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch the four vector sets that are *not* published by the SCITT project.

`fetch_interop_vectors.py` covers the SCITT/COSE receipts vectors. Four other suites read data that
comes from four different repositories, and before this script existed those directories were
populated by hand - which meant the kit could not honestly claim "run it and get the same numbers".

    python tools/fetch_local_vectors.py                 # into .tmp-jcs / .tmp-vc / .tmp-cose / .tmp-keel
    python tools/fetch_local_vectors.py --root .tmp-v2  # elsewhere, for comparison

Every source is pinned by recording the commit it was fetched at, and every file by its sha256, in
`<dest>/manifest.json`. Re-running later and diffing the manifests is how a silent upstream change
becomes visible instead of silently changing a score.

Requires an authenticated `gh` (GH_TOKEN in the environment).

    jcs   cyberphone/json-canonicalization     testdata/input + testdata/output -> <dest>/input, <dest>/output
    vc    w3c/vc-data-model-2.0-test-suite     tests/input/                    -> <dest>/input
    cose  cose-wg/Examples                     five example dirs + KeySet.txt  -> flat <dir>__<file>
    keel  keelapi/keel-permit                  registry/example dirs           -> flat <dir>__<file>
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SPECS = {
    "jcs": {
        "repo": "cyberphone/json-canonicalization",
        "dest": ".tmp-jcs",
        "layout": "keep",          # testdata/input -> input, testdata/output -> output
        "dirs": ["testdata/input", "testdata/output"],
        "files": [],
    },
    "vc": {
        "repo": "w3c/vc-data-model-2.0-test-suite",
        "dest": ".tmp-vc",
        "layout": "keep",
        "dirs": ["tests/input"],
        "files": [],
    },
    "cose": {
        "repo": "cose-wg/Examples",
        "dest": ".tmp-cose",
        "layout": "flat",          # <dir>__<file>, which is what cose_sign1_check globs for
        "dirs": ["ecdsa-examples", "eddsa-examples", "rsa-pss-examples", "sign-tests", "sign1-tests"],
        "files": ["KeySet.txt"],
    },
    "keel": {
        "repo": "keelapi/keel-permit",
        "dest": ".tmp-keel/files",
        "layout": "flat",
        "dirs": ["artifact-manifests", "claim_registry", "comparator_registry",
                 "consequence_registry", "examples", "fact_profiles"],
        "files": [],
    },
}


def gh_json(*args, attempts=4):
    last = None
    for i in range(attempts):
        p = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8")
        if p.returncode == 0:
            return json.loads(p.stdout)
        last = (p.stderr or p.stdout or "")[:160]
        time.sleep(1.5 * (i + 1))
    raise RuntimeError(last)


def blob(repo, path):
    meta = gh_json("api", "repos/%s/contents/%s" % (repo, path))
    return base64.b64decode(gh_json("api", "repos/%s/git/blobs/%s" % (repo, meta["sha"]))["content"])


def head_commit(repo, attempts=4):
    last = None
    for i in range(attempts):
        try:
            return gh_json("api", "repos/%s/commits?per_page=1" % repo)[0]["sha"]
        except Exception as exc:
            last = exc
            time.sleep(2 * (i + 1))
    raise RuntimeError(last)


def list_dir(repo, path):
    try:
        entries = gh_json("api", "repos/%s/contents/%s" % (repo, path))
    except Exception:
        return []
    return [e for e in entries if e["type"] == "file"]


def fetch_one(name, spec, root):
    dest = os.path.join(root, spec["dest"])
    os.makedirs(dest, exist_ok=True)
    commit = head_commit(spec["repo"])
    rec = {"repo": spec["repo"], "commit": commit, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "layout": spec["layout"], "files": [], "failed": []}

    for d in spec["dirs"]:
        entries = list_dir(spec["repo"], d)
        if not entries:
            rec["failed"].append(d)
            continue
        for e in entries:
            data = blob(spec["repo"], e["path"])
            if spec["layout"] == "keep":
                rel = "/".join(e["path"].split("/")[-2:])       # testdata/input/x -> input/x
                out = os.path.join(dest, *rel.split("/"))
            else:
                base = d.split("/")[-1]
                out = os.path.join(dest, "%s__%s" % (base, e["name"]))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as f:
                f.write(data)
            rec["files"].append({"path": os.path.relpath(out, dest).replace("\\", "/"),
                                 "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    for f in spec["files"]:
        try:
            data = blob(spec["repo"], f)
        except Exception:
            rec["failed"].append(f)
            continue
        out = os.path.join(dest, f)
        with open(out, "wb") as fh:
            fh.write(data)
        rec["files"].append({"path": f, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})

    mp = os.path.join(dest, "manifest.json")
    with io.open(mp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rec, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print("  %-6s %3d file(s)  %s @ %s%s"
          % (name, len(rec["files"]), spec["repo"], commit[:12],
             "" if not rec["failed"] else "  FAILED: %s" % rec["failed"]))
    return len(rec["files"]), len(rec["failed"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=ROOT, help="where to place the .tmp-* directories")
    ap.add_argument("--only", nargs="*", default=None, help="subset of: jcs vc cose keel")
    ap.add_argument("--check", action="store_true",
                    help="offline: report what is on disk and which commit each manifest records")
    a = ap.parse_args()
    root = a.root if os.path.isabs(a.root) else os.path.join(ROOT, a.root)

    if a.check:
        # Offline counterpart of fetch_interop_vectors.py --check. Prints the pinned commit each
        # manifest recorded, because a directory that exists but has no commit is exactly the
        # situation that made the old VC snapshot irreplaceable.
        bad = 0
        total_bad = [0]
        for name, spec in SPECS.items():
            if a.only and name not in a.only:
                continue
            dest = os.path.join(root, spec["dest"])
            if not os.path.isdir(dest):
                print("  %-6s MISSING  %s" % (name, spec["dest"]))
                bad += 1
                continue
            mp = os.path.join(dest, "manifest.json")
            commit = "NO MANIFEST"
            n = 0
            bad = 0
            if os.path.exists(mp):
                try:
                    m = json.load(io.open(mp, encoding="utf-8"))
                    commit = (m.get("commit") or "NO COMMIT")[:12]
                    n = len(m.get("files") or [])
                    # --check used to count files and print the commit but never re-hash, so a file
                    # edited after the fetch looked fine forever. Hash every recorded path.
                    for rec_f in (m.get("files") or []):
                        rel = rec_f.get("path")
                        want = rec_f.get("sha256")
                        fp = os.path.join(dest, rel.replace("/", os.sep))
                        if not os.path.exists(fp) or not want:
                            bad += 1
                            continue
                        if hashlib.sha256(open(fp, "rb").read()).hexdigest() != want:
                            bad += 1
                except Exception:
                    commit = "UNREADABLE"
            print("  %-6s %3d file(s)  %s%s" % (name, n, commit,
                  "" if bad == 0 else "   %d MISMATCH/MISSING" % bad))
            if bad:
                total_bad[0] += bad
        return 1 if (bad or total_bad[0]) else 0

    total = failed = 0
    for name, spec in SPECS.items():
        if a.only and name not in a.only:
            continue
        try:
            n, f = fetch_one(name, spec, root)
        except Exception as exc:
            print("  %-6s FAILED: %s" % (name, exc))
            failed += 1
            continue
        total += n
        failed += f
    print("%d file(s) fetched, %d directory/file problem(s)" % (total, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
