#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Map every Key-findings bullet from the SG17 workshop report onto this workspace.

Source: SG17-TD261/PLEN, "Draft report of ITU Workshop on Trustable and Interoperable Digital
Identities for Human and Agentic AI" (Geneva, 30-31 March 2026). The report has **nine** Key
findings blocks across the two days, **36 bullets** in total.

An earlier version of the ITU report quoted only the six bullets of Day 2 Session 2 and reported
"0 GAP". That was half the document. This tool takes all 36 - the sixteen from Day 1 (human digital
identity, mostly outside this line) included - so the summary line cannot flatter us again.

    python tools/itu_workshop_coverage.py

Exit codes: 0 no FAIL rows, 1 a command-backed row failed.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

# (id, abridged finding, rule, evidence argv or None, note)
ROWS = [
    # Day 1 - human digital identity
    ("1.1", "no single model for digital identity; interop and use cases key", "gap", None,
     "human identity models; outside this line"),
    ("1.2", "human-centric models (wallets, VCs) need accessibility, consent", "gap", None,
     "no wallet or human-credential work here"),
    ("1.3", "trust frameworks and interoperable foundations needed at scale", "gap", None,
     "no trust-framework contribution made"),
    ("2.1", "cross-jurisdiction interoperability remains a central challenge", "gap", None,
     "no jurisdictional work"),
    ("2.2", "trust frameworks, roles and accountability differ across regions", "gap", None,
     "no cross-region mapping"),
    ("2.3", "practical, widely accepted use cases support adoption", "gap", None,
     "no use-case programme in this line"),
    ("2.4", "successful systems depend on accessibility, usability, trust", "gap", None,
     "no usability work"),
    ("3.1", "trust management spans governance, lifecycle, runtime verification, revocation",
     "partial", ["tools/trust_passport.py", "--help"],
     "runtime verification and revocation exist in the passport; governance is a charter only"),
    ("3.2", "trust evaluation is distributed across actors; stronger cooperation needed",
     "gap", None, "single-operator model; no multi-actor cooperation arrangement"),
    ("3.3", "conceptual tools (e.g. 'vectors of trust') structure trust requirements",
     "gap", None, "no such conceptual tool produced"),
    ("4.1", "wallet security capabilities vary widely", "gap", None, "wallet domain"),
    ("4.2", "hardware-backed protection and certification for wallets", "gap", None, "wallet domain"),
    ("4.3", "tension between privacy protection and auditability", "partial", None,
     "we provide auditability (receipts); we do no privacy work - the tension is unaddressed"),
    ("5.1", "interoperability needs policy, legal and trust alignment", "gap", None,
     "technical only here"),
    ("5.2", "practical tools to compare frameworks and find policy gaps", "gap", None,
     "our comparator compares authority scopes, not policy frameworks"),
    ("5.3", "comparative analysis identifies barriers; multi-stakeholder governance matters",
     "gap", None, "no comparative analysis produced"),
    # Day 2 - agentic AI digital identity
    ("6.1", "identity stacks (attestation, identification, authn, delegation, authz)",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "attestation (receipts) and authorization (passport); no identification or discovery layer"),
    ("6.2", "existing Internet infrastructure was not designed for interacting agents",
     "partial", ["tools/cddl_check.py", "--help"],
     "we add a receipt/authorization layer above existing COSE primitives rather than change them"),
    ("6.3", "security and governance built in: cert lifecycle, threat modelling, mutual auth",
     "partial", None,
     "access control and authorization are present; no certificate lifecycle or threat model"),
    ("6.4", "scalable registration, metadata updates, high-performance resolution",
     "gap", None, "no registry or resolution mechanism"),
    ("7.1", "autonomous agents create an accountability gap", "partial", None,
     "we do not assign legal personality; we keep responsibility with the grantor"),
    ("7.2", "traceability, delegation records and verifiable evidence of authority and execution",
     "pass", ["tools/merkle_receipt.py", "--selftest"],
     "this is exactly the receipt + request-binding + checkpoint stack"),
    ("7.3", "stronger authentication, authorization and permission models needed",
     "partial", ["tools/authority_compare.py", "--help"],
     "authorization and attenuation are implemented; authentication is out of scope"),
    ("7.4", "delegated authority models using token-based on-behalf-of mechanisms",
     "partial", None,
     "we execute attenuation rules, but authority is a passport field, not a transferable token"),
    ("7.5", "implementation across human, machine, workload and application layers",
     "partial", None, "we cover the machine side only"),
    ("7.6", "shared collaboration and testing environments needed",
     "pass", ["tools/compat_selfcheck.py"],
     "13 external-conformance suites, one-command vector fetch, bidirectional interop"),
    ("8.1", "current models cannot enforce user intent across multi-step workflows",
     "partial", None,
     "we bind the authorized request bytes, which pins intent at request granularity, not across steps"),
    ("8.2", "shift to intent-based identity and dynamic authorization at execution time",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "authorization is evaluated per action and receipted; no intent model"),
    ("8.3", "visibility into agent behaviour; prompt injection and over-permissioning risks",
     "gap", None, "no behavioural monitoring"),
    ("8.4", "AI-specific security frameworks (MITRE ATT&CK style)", "gap", None,
     "no threat catalogue"),
    ("9.1", "trust depends on governance, jurisdictional accountability, enforceability",
     "gap", None, "our governance body has zero external members and is not constituted"),
    ("9.2", "lessons from certificate governance and identifier management", "gap", None,
     "no certificate-governance analysis"),
    ("9.3", "new trust models combining decentralized identity and multi-party evaluation",
     "partial", ["tools/checkpoint.py", "--selftest"],
     "witness/cosignature threshold exists; zero independent witnesses today"),
    ("9.4", "internet governance analogies for scalable trust", "gap", None,
     "no governance-analogy analysis"),
    ("9.5", "certificates, cryptographic binding, domain-based verification against impersonation",
     "partial", None, "cryptographic binding yes; no certificate or domain verification"),
    ("9.6", "delegation, policy-aligned authorization, auditability, accountability frameworks",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "delegation and auditability yes; no accountability framework"),
]


def run(cmd):
    argv = [PY, os.path.join(ROOT, cmd[0])] + list(cmd[1:])
    p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    tail = next((l.strip() for l in reversed((p.stdout or "").splitlines()) if l.strip()), "")
    return p.returncode, tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", default=os.path.join(ROOT, "reports", "evidence", "itu", "sg17-update-4.txt"))
    a = ap.parse_args()
    have = os.path.exists(a.text)
    print("source   :", a.text, "(present)" if have else "(MISSING)")
    print("document : SG17-TD261/PLEN, ITU Workshop report, 9 Key-findings blocks / 36 bullets")
    if have:
        try:
            blocks = json.load(open(os.path.join(ROOT, "reports", "evidence", "itu", "key-findings.json"),
                                    encoding="utf-8"))
            print("extracted: %d blocks / %d bullets (agree: %s)"
                  % (len(blocks), sum(len(b["bullets"]) for b in blocks),
                     sum(len(b["bullets"]) for b in blocks) == len(ROWS)))
        except Exception:
            print("extracted: key-findings.json missing")
    print()
    counts = {"PASS": 0, "PARTIAL": 0, "GAP": 0, "FAIL": 0}
    for rid, title, rule, cmd, note in ROWS:
        if rule == "gap":
            verdict = "GAP"
        elif cmd is None:
            verdict = "PARTIAL" if rule == "partial" else "GAP"
        else:
            rc, tail = run(cmd)
            verdict = ("PASS" if rule == "pass" else "PARTIAL") if rc == 0 else "FAIL"
            if verdict == "FAIL":
                note = "%s -> %s" % (" ".join(cmd), tail or "exit %d" % rc)
        counts[verdict] += 1
        print("  %-4s %-9s %-66.66s %s" % (rid, verdict, title, note[:44]))
    print()
    print("%d finding(s): %d PASS, %d PARTIAL, %d GAP, %d FAIL"
          % (len(ROWS), counts["PASS"], counts["PARTIAL"], counts["GAP"], counts["FAIL"]))
    print("These are workshop findings, not requirements, and nothing here was submitted to ITU.")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
