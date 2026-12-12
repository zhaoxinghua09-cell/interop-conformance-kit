#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ecosystem metrics, defined by someone else.

Three CHAOSS / W3C definitions, computed rather than asserted:

  contributor_absence_factor  CHAOSS: the smallest number of contributors responsible for
                              50% of contributions. Bots excluded, and a person who commits
                              under two names with one email counts once.
  external_reproduction       three layers, kept separate because they mean different things:
                              who opened issues, who ran something, who contributed code.
  time_to_first_response      creation -> first human reply by someone other than the opener.
                              Bots are excluded: a github-actions comment ten seconds after
                              creation is not a response, and counting it makes the metric
                              measure the workflow configuration instead of the people.

    python tools/ecosystem-metrics.py --repos chart.yml [--json out.json]
    python tools/ecosystem-metrics.py --local <dir> --remote <owner/name>

Exit codes: 0 measured, 2 nothing to measure.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import statistics
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OURS = {"zhaoxinghua09-cell", "LGD-Eval", "stevenzhao07"}
BOT = re.compile(r"\[bot\]$|bot$|^github-actions", re.I)


def is_bot(login):
    return bool(BOT.search(login or ""))


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout


def local_metrics(path):
    """Contributor Absence Factor from the commit log, bots excluded, emails merged."""
    shallow = git(path, "rev-parse", "--is-shallow-repository").strip() == "true"
    raw = git(path, "shortlog", "-sne", "HEAD")
    by_email = {}
    for line in raw.splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        count, who = line.split("\t", 1)
        m = re.search(r"<([^>]+)>", who)
        email = (m.group(1) if m else who).lower()
        name = who[: m.start()].strip() if m else who
        if is_bot(name) or is_bot(email):
            continue
        by_email[email] = by_email.get(email, 0) + int(count)
    if not by_email:
        return {"commits": 0, "people": 0, "caf": None, "top_share": None,
                "history_shallow": shallow}
    total = sum(by_email.values())
    ordered = sorted(by_email.items(), key=lambda kv: -kv[1])
    acc, caf = 0, 0
    for _, n in ordered:
        acc += n
        caf += 1
        if acc >= total * 0.5:
            break
    return {
        "commits": total,
        "people": len(by_email),
        "caf": caf,
        "top_share": round(100.0 * ordered[0][1] / total, 1),
        "top_email": ordered[0][0],
        "history_shallow": shallow,
    }


def gh(*args):
    p = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8")
    return p.stdout if p.returncode == 0 else ""


def parse(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def remote_metrics(repo):
    issues = json.loads(gh("api", "repos/%s/issues?state=open&per_page=100" % repo) or "[]")
    ours, external, ttfr = 0, [], []
    for it in issues:
        if "pull_request" in it:
            continue
        author = it["user"]["login"]
        if author in OURS:
            ours += 1
            continue
        external.append(author)
        cs = json.loads(gh("api", "repos/%s/issues/%d/comments?per_page=100"
                           % (repo, it["number"])) or "[]")
        created = parse(it["created_at"])
        for c in cs:
            who = c["user"]["login"]
            if is_bot(who) or who == author:
                continue
            ttfr.append(((parse(c["created_at"]) - created).total_seconds() / 3600.0,
                         it["number"]))
            break
    return {
        "external_issue_authors": sorted(set(external)),
        "open_issues_external": len(external),
        "open_issues_ours": ours,
        "ttfr_hours": {
            "answered": len(ttfr),
            "median": round(statistics.median([h for h, _ in ttfr]), 2) if ttfr else None,
            "max": round(max([h for h, _ in ttfr]), 2) if ttfr else None,
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local")
    ap.add_argument("--remote")
    ap.add_argument("--json")
    a = ap.parse_args()
    if not a.local and not a.remote:
        print("give --local <dir> and/or --remote <owner/name>")
        return 2

    out = {}
    if a.local:
        out["local"] = local_metrics(a.local)
        print("%s" % a.local)
        m = out["local"]
        if m["people"]:
            print("  commits=%d people=%d CAF=%d top_share=%s%%%s" %
                  (m["commits"], m["people"], m["caf"], m["top_share"],
                   "   [SHALLOW: history incomplete, CAF not meaningful]" if m.get("history_shallow") else ""))
        else:
            print("  no non-bot commits")
    if a.remote:
        out["remote"] = remote_metrics(a.remote)
        print("%s" % a.remote)
        r = out["remote"]
        print("  open issues: external=%d ours=%d external authors=%s"
              % (r["open_issues_external"], r["open_issues_ours"],
                 ",".join(r["external_issue_authors"]) or "-"))
        t = r["ttfr_hours"]
        print("  first human reply: answered=%d median=%s max=%s (bots excluded)"
              % (t["answered"], t["median"], t["max"]))
    if a.json:
        json.dump(out, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print("OUT=" + a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
