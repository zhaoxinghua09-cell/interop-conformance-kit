#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Find every subprocess call that decodes text without pinning the encoding.

The bug this guards against: `subprocess.run(..., text=True)` decodes the child's output
with the console code page. On a cp936 host the decode throws inside the reader thread,
`proc.stdout` becomes `None`, and the caller dies somewhere else with
`AttributeError: 'NoneType' ...` or `TypeError: ... not NoneType`.

Found three times in one day, in three repositories, once inside a shipped release
artifact. A memory is not a control; this is.

    python tools/check-subprocess-encoding.py <dir> [<dir> ...]
    python tools/check-subprocess-encoding.py <dir> --fail-on-findings   # CI gate
    python tools/check-subprocess-encoding.py <dir> --json out.json

Exit codes: 0 clean or report-only, 1 findings with --fail-on-findings, 2 usage.
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

FUNCS = {"run", "Popen", "check_output", "call", "check_call", "getoutput", "getstatusoutput"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}


def scan_file(path):
    try:
        src = io.open(path, encoding="utf-8", newline="").read()
    except (OSError, UnicodeDecodeError):
        return []
    if "subprocess" not in src or "text=True" not in src:
        return []
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and f.attr in FUNCS
                and isinstance(f.value, ast.Name) and f.value.id == "subprocess"):
            continue
        kws = {k.arg: k for k in node.keywords if k.arg}
        t = kws.get("text") or kws.get("universal_newlines")
        if not t:
            continue
        v = t.value
        if not (isinstance(v, ast.Constant) and v.value is True):
            continue
        if "encoding" in kws:
            continue
        found.append({"line": node.lineno, "func": "subprocess." + f.attr})
    return found


def scan_tree(root):
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            p = os.path.join(dirpath, name)
            for f in scan_file(p):
                f["file"] = os.path.relpath(p, root).replace("\\", "/")
                hits.append(f)
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--fail-on-findings", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()

    allhits = {}
    for root in a.roots:
        if not os.path.isdir(root):
            print("skip (not a dir): %s" % root)
            continue
        hits = scan_tree(root)
        allhits[os.path.abspath(root)] = hits
        print("%s  unencoded text-mode calls: %d" % (root, len(hits)))
        by_dir = {}
        for h in hits:
            d = h["file"].split("/")[0] if "/" in h["file"] else "."
            by_dir[d] = by_dir.get(d, 0) + 1
        for d, n in sorted(by_dir.items(), key=lambda kv: -kv[1])[:6]:
            print("    %-24s %d" % (d, n))
        for h in hits[:5]:
            print("      %s:%d  %s" % (h["file"], h["line"], h["func"]))
        if len(hits) > 5:
            print("      … %d more" % (len(hits) - 5))

    total = sum(len(v) for v in allhits.values())
    print("TOTAL unencoded text-mode calls: %d" % total)
    if a.json:
        json.dump(allhits, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print("OUT=" + a.json)
    if a.fail_on_findings and total:
        print("FAIL: pin encoding= on these calls, or the suite depends on the console code page")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
