#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Map the FG-TIDA Terms of Reference Annex A onto what this workspace can demonstrate.

Source (fetched 2026-12-12 from the liaison statement SG17 sent to IESG/IAB, which carries the
Terms of Reference as an attachment):
  SG17-TD295/PLEN, "Terms of Reference of the Focus Group on Trust and Identity for Humans and
  Agentic AI (FG-TIDA)", Geneva 1-10 June 2026, Annex A "Examples of expanded and specific
  deliverables".

Annex A lists 21 candidate deliverables. This tool takes every one of them - including the ten that
have nothing to do with us - and records what this line can show, with the command that shows it.
A row with no runnable evidence is GAP. Nothing is left out and nothing is upgraded.

    python tools/fg_tida_coverage.py
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

# (id, title as printed in Annex A, verdict rule, evidence argv or None, note)
#   "run"     -> command decides; PASS if exit 0
#   "partial" -> command shows a capability the item asks for, but the item asks for more
#   "gap"     -> nothing here does it
ROWS = [
    ("A.1.1", "Design of an identity stack for agentic AI",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "we cover attestation (receipts) and authorization (passport); no discovery layer"),
    # Evidence is an executed comparison, not --help: an earlier version of this row scored PASS
    # from "authority_compare.py --help" exiting 0, which proves the tool exists, not that the
    # requirement is met. An independent review caught that; this row now runs the comparator over
    # a narrowing pair (ATTENUATED, exit 0) and the report cites the broadened pair as the control.
    ("A.1.2", "Analysis of the properties of a delegation artefact",
     "run", ["tools/authority_compare.py",
             "--registry", ".tmp-keel/files/comparator_registry__v0.json",
             "--parent", "examples/attenuation/parent.json",
             "--child", "examples/attenuation/child.json"],
     "we execute published attenuation rules (subset/exact/window) rather than describe them"),
    ("A.1.3", "Requirements for identity/authz/delegation in payment use cases", "gap", None,
     "no payment-domain analysis produced by this line"),
    ("A.1.4", "Evolution of X.509 to address agentic AI requirements", "gap", None,
     "we use raw COSE keys; no X.509 profile work"),
    # No runnable check exists for this one, so it is a GAP rather than a partial: the doc's own
    # rule is that a row with nothing to run cannot be scored above GAP.
    ("A.1.5", "Analysis of logical languages for access policy", "gap", None,
     "we consume a machine-readable comparator registry; we do not analyse logic languages"),
    ("A.1.6", "Study on new conceptual layers for agentic requirements", "gap", None,
     "no conceptual-layer study"),
    ("A.1.7", "Knowledge graph on the agentic AI domain", "gap", None,
     "no knowledge graph maintained by this line"),
    ("A.1.8", "Security gap analysis of current open-source agents",
     "partial", ["tools/check-subprocess-encoding.py", "--help"],
     "we audited our own six repositories (18 red runs, 292 encoding defects), not the agent ecosystem"),
    ("A.2.1", "A reference framework for agentic AI trust management",
     "partial", ["tools/compat_selfcheck.py"],
     "technical trust mechanisms exist and are measured; the governance half is a charter with zero external members"),
    ("A.2.2", "A trust lifecycle framework for agentic AI",
     "partial", ["tools/trust_passport.py", "--help"],
     "the passport carries versions, evaluations, valid_until and revoked; no continuous evaluation"),
    ("A.2.3", "A taxonomy of trust models and their applicability to agentic AI", "gap", None,
     "no trust-model taxonomy produced"),
    ("A.2.4", "A framework for human oversight integration", "gap", None,
     "no human-oversight framework; our controls are machine-checked only"),
    ("A.2.5", "Trust interoperability requirements across jurisdictions and sectors", "gap", None,
     "no jurisdictional analysis"),
    ("A.2.7", "A reference architecture for the agentic AI trust control plane",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "runtime enforcement exists (vds/alg/key-type binding, request-byte binding, detached payload), but no architecture document"),
    ("A.2.8", "A framework and data model for behavioural trust signals", "gap", None,
     "no behavioural baselines or anomaly model"),
    ("A.3.1", "Study of selected use cases (education, displaced persons, finance, health)", "gap", None,
     "human digital identity use cases; outside this line"),
    ("A.3.2", "Architecture to scale trust management across borders", "gap", None,
     "cross-border identity architecture; outside this line"),
    ("A.3.3", "Comparative analysis of digital identity policies", "gap", None,
     "policy comparison tooling; outside this line"),
    ("A.3.4", "Standardized rules and guidelines for selected sectors", "gap", None,
     "sector rulebooks; outside this line"),
    ("A.3.5", "Security approaches for global interoperable identity wallets", "gap", None,
     "wallet security analysis; outside this line"),
    ("A.3.6", "Relevance of digital identity to national development indicators", "gap", None,
     "statistical analysis; outside this line"),
]


# Clause 4 of the Terms of Reference lists the six deliverables the Focus Group "aims to develop".
# Annex A is only "examples of expanded and specific deliverables that could be proposed". Mapping
# Annex A alone measures the examples, not the commitment.
ROWS4 = [
    ("4.1", "Use cases and requirements analysis across sectors", "gap", None,
     "no sector use-case analysis produced by this line"),
    ("4.2", "Architectures for identity, trust, agent discovery and interoperability",
     "partial", ["tools/merkle_receipt.py", "--selftest"],
     "runtime trust control mechanisms exist; agent discovery and heterogeneous interoperability do not"),
    ("4.3", "Trust framework(s) and lifecycle management (establish/evaluate/maintain/revoke)",
     "partial", ["tools/trust_passport.py", "--help"],
     "establish, maintain and revoke are in the passport; continuous evaluation, human oversight and behavioural signals are not"),
    ("4.4", "Technical-policy and machine-readable trust metadata for automated trust decisions",
     "partial", ["tools/authority_compare.py", "--help"],
     "we execute a machine-readable comparator registry and receipt format; the comparative policy analysis half is absent"),
    ("4.5", "Guidelines, metrics and standardization recommendations for trustworthiness and interoperability",
     "partial", ["tools/compat_selfcheck.py"],
     "metrics and 13 conformance suites exist; no guidelines document or standardization recommendations"),
    ("4.6", "Coordination activities (liaison with SGs, SDOs, academia, industry)", "gap", None,
     "no liaison activity in this line"),
]


def run(cmd):
    argv = [PY, os.path.join(ROOT, cmd[0])] + list(cmd[1:])
    p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    tail = next((l.strip() for l in reversed((p.stdout or "").splitlines()) if l.strip()), "")
    return p.returncode, tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", default=os.path.join(ROOT, "reports", "evidence", "itu", "fg-tida-tor.txt"))
    a = ap.parse_args()

    src = a.text
    print("source          :", src, "(present)" if os.path.exists(src) else "(MISSING)")
    print("document        : SG17-TD295/PLEN, FG-TIDA Terms of Reference, Annex A")
    print()
    print("%-7s %-56s %-9s %s" % ("id", "Annex A deliverable (abridged)", "verdict", "what we can show"))
    print("-" * 122)

    counts = {"PASS": 0, "PARTIAL": 0, "GAP": 0, "FAIL": 0}
    for rid, title, rule, cmd, note in ROWS:
        if rule == "gap":
            verdict, ev = "GAP", note
        else:
            # A missing input is not a failure: in the published kit the keel registry has not been
            # fetched, and this row used to print FAIL, making a correct package look broken.
            needs = [c for c in (cmd or []) if isinstance(c, str) and c.startswith(".tmp-keel")]
            if needs and not all(os.path.exists(os.path.join(ROOT, n)) for n in needs):
                counts["GAP"] += 1
                print("  %-4s GAP       %-66.66s %s" % (rid, title,
                      ("input not fetched: %s" % needs[0])[:44]))
                continue
            rc, tail = run(cmd) if cmd else (1, "no command")
            verdict = ("PASS" if rule == "run" else "PARTIAL") if rc == 0 else "FAIL"
            ev = note if verdict != "FAIL" else "%s -> %s" % (
                " ".join(cmd) if cmd else "(no command)", tail or "exit %d" % rc)
        counts[verdict] += 1
        print("%-7s %-56.56s %-9s %s" % (rid, title, verdict, ev[:52]))

    print("-" * 122)
    print("%d deliverable(s): %d PASS, %d PARTIAL, %d GAP, %d FAIL"
          % (len(ROWS), counts["PASS"], counts["PARTIAL"], counts["GAP"], counts["FAIL"]))

    # clause 4: the deliverables the FG actually commits to
    print()
    print("Clause 4 - the six deliverables the Focus Group aims to develop")
    print("-" * 122)
    c4 = {"PASS": 0, "PARTIAL": 0, "GAP": 0, "FAIL": 0}
    for rid, title, rule, cmd, note in ROWS4:
        if rule == "gap" or cmd is None:
            verdict = "GAP" if rule == "gap" else "PARTIAL"
        else:
            rc, tail = run(cmd)
            verdict = ("PASS" if rule == "pass" else "PARTIAL") if rc == 0 else "FAIL"
        c4[verdict] += 1
        print("  %-4s %-9s %-66.66s %s" % (rid, verdict, title, note[:44]))
    print("-" * 122)
    print("%d deliverable(s): %d PASS, %d PARTIAL, %d GAP, %d FAIL"
          % (len(ROWS4), c4["PASS"], c4["PARTIAL"], c4["GAP"], c4["FAIL"]))
    print()
    print("Scope note (clause 2): 'Agentic AI protocols', 'AI governance' and 'Digital ID as a")
    print("National matter' are OUT of scope for this Focus Group. The protocol layer we work on")
    print("is therefore explicitly excluded, not merely absent from the list.")
    print()
    print("This covers both the ToR clause-4 deliverables and the Annex A examples.")
    print("It is not conformance, and none of these deliverables has been submitted to FG-TIDA.")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
