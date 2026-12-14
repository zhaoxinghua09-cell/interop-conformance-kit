# Interop conformance kit

Quick start: `pip install -r requirements.txt`, then `python tools/compat_selfcheck.py`.

Judging **someone else's** corpus (what to run, what the numbers do not mean):
`reports/JUDGE-THIRD-PARTY-CORPUS-20261213.md`.

Want to be the first outside run? Bring your own verifier and one command produces the record:

```bash
python tools/run_and_record.py --cmd "your-tool {vector}" --vectors cases.txt     --commit <40 hex> --rail independent --evidence blind --out run.json
```

`rail` is who ran it, `evidence` says whether you saw the expected result (`blind`/`directed`), and
`doesNotEstablish` is required. The record is validated by `tools/external_runs.py` before it is
written; an unsupported claim is refused rather than stored.

Apache-2.0. Xinghua Zhao (Steven Zhao), working in a personal capacity; nothing here
represents, or has been endorsed by, any organisation.

CI runs on every push: open the **Actions** tab of this repository and pick `verify`.

There is no badge image and no link here. A self-link in a README adds nothing a reader needs,
and the badge SVG and `/actions` pages could not be fetched reliably from the machine that builds
the kit - connection resets and timeouts on repeated attempts. A document should not contain a
link its author cannot check every time.

A set of offline checks that compare this project's implementations against **published third-party
test vectors** (W3C/IETF) and against **published ITU documents** (coverage mapping, not conformance).

## What it is

- One entry point: `python tools/compat_selfcheck.py`. It runs every suite and prints one summary
  line. A suite whose data is absent reports `BLOCKED` with the reason; a suite whose input exists
  but nothing in it can be judged reports `INCONCLUSIVE`. **Neither is ever counted as a pass.**
- **What is shipped:** our own signed envelope (`.tmp-r1/scitt/permit-scitt.cbor`) and the text
  extracted from three ITU documents (`reports/evidence/itu/`). Nothing else. An earlier version of
  this README said "no data is vendored here", which was false; an independent review caught it.
- The test vectors themselves are downloaded from their publishers by `python tools/fetch_interop_vectors.py`,
  which verifies each file against the publisher's `SHA256SUMS` and refuses on a mismatch. No data
  is vendored here: the vectors belong to the projects that publish them.
- Each result is reproduced on your machine by your own run. That is the whole claim.

## What it is not

- **Not a certification.** Nothing here has been reviewed or endorsed by W3C, IETF, ITU or anyone
  else.
- **Not full conformance with any specification.** The dossiers name what was tested, what was
  skipped, and what was never attempted.
- **Not a claim about the ecosystem.** The ecosystem metrics (external contribution share, external
  reproductions, witnesses) are not in this kit, and that is where the project is weakest.
- The ITU material is a **coverage map of requirement text**, not a conformance result: ITU
  publishes requirements, not test vectors, so "GAP" means "we did not do it", not "we failed a test".

## Run it

```bash
pip install cbor2 cryptography          # the only third-party imports
python tools/fetch_interop_vectors.py   # 163 files, SCITT/COSE: verifies the publisher's SHA256SUMS
python tools/fetch_local_vectors.py     # 241 files, four other repositories, each pinned by commit
python tools/compat_selfcheck.py
```

The reverse-direction suite (`interop_bidirectional.py`, "their verifier on ours") additionally
needs `pip install --target .tmp-py scitt-cose` - the `--target .tmp-py` matters: `compat_selfcheck`
only looks for `<root>/.tmp-py`, so a plain `pip install` leaves that row SKIPPED and it looks like
the same "correct" skip for the wrong reason.

Expected output, measured on 2026-12-12 in a clean temp copy of this kit:

| what you ran | result |
|---|---|
| nothing (straight after unpacking) | `3 pass, 0 pass-with-skips, 10 skipped, 0 failed` |
| after both fetchers | `9 pass, 3 pass-with-skips, 1 skipped, 0 failed` |

The single remaining skip is the reverse-direction suite ("their verifier on ours"), which needs
`pip install scitt-cose`. That one is deliberately not vendored: the claim is that *their* package
accepts *our* receipts, so shipping their code here would defeat it.

The author's own workspace reports `10 pass, 3 pass-with-skips, 0 skipped`. The one-row difference
is exactly that suite. Every other row is reproduced from this kit with no hand-waving:

```bash
pip install cbor2 cryptography
python tools/fetch_interop_vectors.py   # 163 files, SCITT/COSE receipts vectors
python tools/fetch_local_vectors.py     # 241 files, four other repositories, each pinned by commit
python tools/compat_selfcheck.py
```

`PASS*` means the suite exited 0 while some of its items were skipped; the note beside it says how
many and why. Read the note. A suite reporting SKIPPED is the honest outcome, not a failure.

## Where to look

| file | what it answers |
|---|---|
| `INTEROP-DOSSIER-20261212.md` | both directions, the 13 suites, what was ruled out, and the six classes of silent bug found on the way |
| `ITU-DOSSIER-20261212.md` | three ITU documents, 68 adjudicated units, and the scope note that excludes the protocol layer we work on |
| `MANIFEST.json` | sha256 of every shipped file except `MANIFEST.json` itself and the root `MANIFEST.sha256` (which covers this file) |
| `MANIFEST.sha256` | sha256 of every shipped file except `MANIFEST.sha256` itself — which means it does cover `MANIFEST.json`. Verify with `sha256sum -c MANIFEST.sha256` |

A file cannot contain its own hash, so exactly one file in this kit (`MANIFEST.sha256`) is
uncovered by construction. That file is the root: it is what a signature or a release note
would name. Everything else is covered by it.

One packaging quirk worth knowing before you extract: the kit ships two directories whose names
differ only in case - `examples/` (lower case: the attenuation and other worked examples) and
`EXAMPLES/` (upper case: the fixed four-case demo). On Linux these are two separate directories.
On Windows and macOS, where the filesystem is case-insensitive, they merge into one, and a
case-sensitive glob over one of the two names will see only part of the tree. The manifest does
not depend on the distinction: the three attenuation paths were corrected to `examples/` on
2026-12-14, which is also why `sha256sum -c` now passes on Linux.

## References (all verified reachable on 2026-12-12)

Each URL below returned HTTP 200 from the machine that built this kit. Links are given as
plain URLs rather than prose so that a reader can check them without trusting this file.

- RFC 9942, COSE Receipts - https://www.rfc-editor.org/rfc/rfc9942.txt
- RFC 9943, Transparent Digital Supply Chains - https://www.rfc-editor.org/rfc/rfc9943.txt
- RFC 9052, COSE structures and process - https://www.rfc-editor.org/rfc/rfc9052.txt
- RFC 9162, Certificate Transparency 2.0 - https://www.rfc-editor.org/rfc/rfc9162.txt
- IANA COSE registries (header parameters, algorithms, VDS) - https://www.iana.org/assignments/cose/cose.xhtml
- W3C Verifiable Credentials Data Model 2.0 - https://www.w3.org/TR/vc-data-model-2.0/

