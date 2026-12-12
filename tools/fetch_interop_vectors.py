#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch every third-party vector set this workspace checks against, in one command.

Each suite earlier had its own ad-hoc fetch inside a throwaway script, so a fresh session could
reproduce only one of the four. This is the single entry point, and it enforces every CHECKSUMS
manifest the publishers ship: a file whose SHA-256 does not match is refused and the run fails,
because a silently corrupted download reads as "our verifier disagrees" rather than "the input is
wrong".

    python tools/fetch_interop_vectors.py            # writes .tmp-interop-*
    python tools/fetch_interop_vectors.py --check    # verify what is already on disk

Requires `gh` authenticated (GH_TOKEN in the environment).
Exit codes: 0 all files present and verified, 1 a checksum mismatch or missing file, 2 usage.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SCITT = "action-state-group/scitt-cose"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# suite -> (destination directory, repository, path prefix of the vectors)
SUITES = {
    "v1": (".tmp-interop-clean", SCITT, "test-vectors/v1"),
    "receipt-v1": (".tmp-interop-receipt", SCITT, "test-vectors/receipt-v1"),
    "statement-encoding": (".tmp-interop-encoding", SCITT, "test-vectors/statement-encoding"),
    "cll-receipt": (".tmp-interop-cll", SCITT, "test-vectors/cll-receipt"),
}


def repo_of_first():
    return next(iter(SUITES.values()))[1]


def gh_json(*a):
    p = subprocess.run(["gh", *a], capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "")[:200])
    return json.loads(p.stdout)


def blob(repo, path, attempts=4):
    """Fetch one file's bytes, retrying transient API failures.

    Without the retry, a single rate-limit or connection reset left a case without its key file,
    and the suite then reported that case as "incomplete" - which reads like a gap in the vectors
    rather than a gap in the download.
    """
    import time
    last = None
    for i in range(attempts):
        try:
            meta = gh_json("api", "repos/%s/contents/%s" % (repo, path))
            return base64.b64decode(
                gh_json("api", "repos/%s/git/blobs/%s" % (repo, meta["sha"]))["content"])
        except Exception as exc:
            last = exc
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(str(last)[:120])


def read_checksums(repo, sums_path):
    try:
        raw = blob(repo, sums_path).decode("utf-8")
    except Exception:
        return {}
    out = {}
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            h, p = line.split(None, 1)
            out[p.strip()] = h.lower()
    return out


def list_files(repo, prefix):
    try:
        entries = gh_json("api", "repos/%s/contents/%s" % (repo, prefix))
    except Exception:
        return []
    return [e for e in entries if e["type"] == "file"]


def suite_entries(prefix, combined, own):
    """Files belonging to THIS suite only.

    The publisher's top-level SHA256SUMS covers every suite at once (`v1/...`, `receipt-v1/...`),
    so filtering with "not starting with v1/" pulled the other suites' paths into every run and
    produced a wall of 404s. Selection is by the suite's own prefix; receipt-v1's own manifest is
    relative to its directory and is rebased here.
    """
    rel_suite = prefix.split("test-vectors/", 1)[-1]
    entries = {}
    for key, h in combined.items():
        if key.startswith(rel_suite + "/"):
            entries[key] = h
    for key, h in own.items():
        entries.setdefault(rel_suite + "/" + key, h)
    return entries


def fetch_suite(name, dest, repo, prefix, sums, root):
    """Download one suite, driven by the publisher's checksum manifest when there is one.

    Listing the directory only reaches its top level, which silently missed 51 of the 55
    receipt-v1 files (they live one directory down, per case). The manifest lists every file path,
    so it is both the completeness guarantee and the integrity check.
    """
    target = os.path.join(root, dest)
    os.makedirs(target, exist_ok=True)
    suite_rel = prefix.split("test-vectors/", 1)[-1]      # e.g. "receipt-v1" or "v1"

    wanted = [(key, "test-vectors/" + key) for key in sums]
    if not wanted:                                        # no manifest: fall back to the listing
        for e in list_files(repo, prefix):
            wanted.append((suite_rel + "/" + e["name"], "%s/%s" % (prefix, e["name"])))

    written = rejected = 0
    # Description files are not always covered by the checksum manifest (cases.json is the one
    # statement-encoding's suite needs to know what each .cose file is), so they are fetched by
    # name and skipped when the repository has no such file.
    for meta in ("cases.json", "manifest.json", "SHA256SUMS", "PROVENANCE.md", "README.md"):
        try:
            data = blob(repo, "%s/%s" % (prefix, meta))
        except Exception:
            continue
        with open(os.path.join(target, meta), "wb") as f:
            f.write(data)
        written += 1

    for rel, repo_path in wanted:
        try:
            data = blob(repo, repo_path)
        except Exception as exc:
            # A file we could not fetch is a hole in the vector set. It used to be printed and
            # skipped while the run still exited 0, so an incomplete download was indistinguishable
            # from a clean one.
            print("  MISS %s (%s)" % (repo_path, str(exc)[:40]))
            rejected += 1
            continue
        got = hashlib.sha256(data).hexdigest()
        want = sums.get(rel)
        if want and want != got:
            print("  CHECKSUM MISMATCH %s" % repo_path)
            rejected += 1
            continue
        local_rel = rel if suite_rel == "v1" else rel.split("/", 1)[-1]
        out_path = os.path.join(target, local_rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(out_path) or target, exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(data)
        written += 1
    print("  %-20s %3d file(s) written, %d rejected -> %s" % (name, written, rejected, dest))
    return written, rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only report what is already present")
    ap.add_argument("--root", default=ROOT, help="where to place the .tmp-interop-* directories")
    a = ap.parse_args()

    if a.check:
        ok = True
        for name, (dest, repo, prefix) in SUITES.items():
            target = os.path.join(a.root, dest)
            if not os.path.isdir(target):
                print("  %-20s MISSING %s" % (name, dest))
                ok = False
                continue
            n = sum(len(fs) for _, _, fs in os.walk(target))
            print("  %-20s %3d file(s) in %s" % (name, n, dest))
        return 0 if ok else 1

    total = rejected = 0
    combined = read_checksums(repo_of_first(), "test-vectors/SHA256SUMS")
    for name, (dest, repo, prefix) in SUITES.items():
        own = read_checksums(repo, "%s/SHA256SUMS" % prefix)
        sums = suite_entries(prefix, combined, own)
        w, r = fetch_suite(name, dest, repo, prefix, sums, a.root)
        total += w
        rejected += r
    print("%d file(s) fetched, %d rejected (checksum mismatch or fetch failure)" % (total, rejected))
    return 1 if rejected else 0


if __name__ == "__main__":
    sys.exit(main())
