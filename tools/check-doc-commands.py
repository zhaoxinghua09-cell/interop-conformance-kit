#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check that every `tool.py --flag` a document mentions is a flag the tool really accepts.

Why: twice in one night a claim in my own handoff turned out to be unverifiable - one named a flag
(`--render`) on a tool that has no such flag, another lumped an offline check in with a network
operation. Both had been repeated for rounds without ever being run. A document is not evidence;
this tool makes the cheap half of that check mechanical.

    python tools/check-doc-commands.py                 # scan the default document set
    python tools/check-doc-commands.py --docs a.md b.md
    python tools/check-doc-commands.py --strict        # exit 1 when any reference is unknown

What it checks, and what it does not:
  * checks   - does `--flag` appear anywhere in the tool's source? (argparse or hand-rolled argv)
  * checks   - does the tool path exist?
  * does not - whether the flag would succeed, or whether the sentence describes it correctly.
A tool whose flags are read from another module is reported as UNCHECKED rather than guessed.
"""
from __future__ import annotations

import argparse
import io
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFAULT_DOCS = [
    "reports/HANDOFF-20261212.md",
    "reports/INTEROP-DOSSIER-20261212.md",
    "reports/ITU-DOSSIER-20261212.md",
    "reports/itu-first-test-20261212.md",
    "reports/fg-tida-coverage-20261212.md",
    "AGENTS.md",
]

# `tools/foo.py --flag`, `foo.py --flag`, `python tools/foo.py --flag`
REF = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:py|mjs|js))((?:\s+--[a-z0-9-]+)+)")


def scan_doc(path):
    try:
        text = io.open(path, encoding="utf-8", errors="replace").read()
    except FileNotFoundError:
        return []
    out = []
    for m in REF.finditer(text):
        tool = m.group(1).replace("\\", "/")
        flags = re.findall(r"--[a-z0-9-]+", m.group(2))
        for f in flags:
            out.append((tool, f))
    return out


EXTRA = []


def resolve(tool):
    """Find the tool in this workspace first, then in any --extra clone.

    A document may legitimately cite a script that lives in another repository (the ORB tools do).
    That is not an error, but it is not a check either - so it is reported as EXTERNAL, and only
    becomes verified when a clone is supplied with --extra.
    """
    cands = [os.path.join(ROOT, tool), os.path.join(ROOT, "tools", os.path.basename(tool))]
    for c in cands:
        if os.path.isfile(c):
            return c
    for base in EXTRA:
        for c in (os.path.join(base, tool),
                  os.path.join(base, os.path.basename(tool)),
                  os.path.join(base, "tools", os.path.basename(tool))):
            if os.path.isfile(c):
                return c
    return None


def flag_known(src_path, flag):
    try:
        src = io.open(src_path, encoding="utf-8", errors="replace").read()
    except Exception:
        return None
    # a literal occurrence is enough: argparse strings, hand-rolled argv comparisons, help text
    if flag in src:
        return True
    # argparse adds -h/--help itself, so those never appear as literals. Reporting them as unknown
    # would make the checker cry wolf on almost every tool it is pointed at.
    if flag in ("--help", "-h") and "argparse" in src:
        return True
    # if the file delegates parsing wholesale, we cannot decide from here
    if "argparse" not in src and "argv" not in src and "sys.argv" not in src:
        return None
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", nargs="*", default=DEFAULT_DOCS)
    ap.add_argument("--all-reports", action="store_true",
                    help="scan every reports/*.md instead of the current handoff set")
    ap.add_argument("--strict", action="store_true")
    # action="append" so two --extra flags accumulate; with nargs="*" the second one silently
    # replaced the first, and every tool from the first clone was then reported as EXTERNAL.
    ap.add_argument("--extra", action="append", default=[],
                    help="extra directory to search for tools cited from another repository (repeatable)")
    a = ap.parse_args()
    EXTRA.extend(a.extra)
    if a.all_reports:
        rdir = os.path.join(ROOT, "reports")
        a.docs = sorted("reports/" + f for f in os.listdir(rdir) if f.endswith(".md"))

    unknown, checked, unchecked = [], 0, 0
    for doc in a.docs:
        p = os.path.join(ROOT, doc) if not os.path.isabs(doc) else doc
        refs = scan_doc(p)
        if not refs:
            continue
        print("%s (%d reference(s))" % (doc, len(refs)))
        seen = set()
        for tool, flag in refs:
            if (tool, flag) in seen:
                continue
            seen.add((tool, flag))
            src = resolve(tool)
            if src is None:
                print("  EXTERNAL      %-34s %s (not in this workspace; pass --extra)" % (tool, flag))
                unknown.append((doc, tool, flag, "tool not found locally"))
                continue
            known = flag_known(src, flag)
            if known is True:
                checked += 1
            elif known is None:
                unchecked += 1
                print("  UNCHECKED     %-34s %s (parsing delegated)" % (tool, flag))
            else:
                print("  UNKNOWN FLAG  %-34s %s" % (tool, flag))
                unknown.append((doc, tool, flag, "flag not in source"))
    print()
    print("%d reference(s) verified, %d unchecked, %d unknown" % (checked, unchecked, len(unknown)))
    if unknown and a.strict:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
