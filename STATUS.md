# Status: what is verified, and what is not

Checksum root: `MANIFEST.sha256`. That file lists every shipped file with its
sha256; verify it with `sha256sum -c MANIFEST.sha256` (or `Get-FileHash` on
Windows). **No hash of the checksum file itself is printed here**: that number
changes on every rebuild, and a page that quotes it is stale the next time the
package is generated. Earlier versions of this file did quote one, and it went
stale within a day - which is exactly the failure this page exists to name.

A package that only advertises its passes is not checkable. What follows is what
the shipped checks can and cannot say, in the same shape as their output.

## What the suites report

The suites do not report "all green". They report four states, and only one of
them is a pass:

| state | meaning |
|---|---|
| `pass` | the suite ran against real input and every case agreed |
| `pass-with-skips` | it ran, but some vectors were absent - read the note column |
| `blocked` | a prerequisite is missing (no data, no tool), so **nothing was judged** |
| `inconclusive` | input was present but no case was judgeable |

So the same package prints different totals depending on what was fetched:

```
# fresh checkout, no vectors fetched
python tools/compat_selfcheck.py
-> 13 suite(s): 3 pass, 0 pass-with-skips, 10 blocked, 0 failed

# after the two fetchers (this is the reading the reports cite)
python tools/fetch_interop_vectors.py
python tools/fetch_local_vectors.py
python tools/compat_selfcheck.py
-> 13 suite(s): 10 pass, 3 pass-with-skips, 0 failed
```

Neither line is "everything passes". The first is the honest output for a
package that has no data; the second is what the numbers in the reports refer to.

## What this package does NOT claim

- Not a certification, and not a third-party assessment.
- No external human has signed anything, and no external-AI receipt exists.
- The ITU material is the author's reading of public documents; no ITU body took
  part.
- A suite that reports `blocked` has judged nothing. It must not be quoted as a
  pass.

## Reproduce the numbers

```bash
pip install -r requirements.txt
python tools/compat_selfcheck.py        # absent data is BLOCKED, never PASS
python tools/fetch_interop_vectors.py
python tools/fetch_local_vectors.py
python tools/compat_selfcheck.py        # then 10 pass / 3 pass-with-skips / 0 failed
```
