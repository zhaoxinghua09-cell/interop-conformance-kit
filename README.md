# Interop conformance kit

CI runs on every push: open the **Actions** tab of
[this repository](https://github.com/zhaoxinghua09-cell/interop-conformance-kit) and pick `verify`.

The link points at the repository rather than at the workflow or a badge image, because only
this URL returned HTTP 200 from the machine that builds the kit; the `/actions` pages and the
badge SVG returned connection resets or timeouts on repeated attempts. A link that we cannot
verify is a link we do not put in a document.

A set of offline checks that compare this project's implementations against **published third-party
test vectors** (W3C/IETF) and against **published ITU documents** (coverage mapping, not conformance).

## What it is

- One entry point: `python tools/compat_selfcheck.py`. It runs every suite and prints one summary
  line. A suite whose data is absent reports `SKIPPED` with the reason; **it is never counted as a
  pass**.
- The vectors are downloaded from their publishers by `python tools/fetch_interop_vectors.py`,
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
needs `pip install scitt-cose`; without it that row reports SKIPPED, which is the correct outcome.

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
| `MANIFEST.json` | sha256 of every shipped file except `MANIFEST.json` itself |
| `MANIFEST.sha256` | sha256 of every shipped file except `MANIFEST.sha256` itself — which means it does cover `MANIFEST.json`. Verify with `sha256sum -c MANIFEST.sha256` |

A file cannot contain its own hash, so exactly one file in this kit (`MANIFEST.sha256`) is
uncovered by construction. That file is the root: it is what a signature or a release note
would name. Everything else is covered by it.
