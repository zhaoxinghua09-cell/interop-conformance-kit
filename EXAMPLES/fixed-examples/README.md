# Fixed, hashed example set

A "fixed, hashed example set" means: **the bytes and the expected verdict are published together, each with a
SHA-256, at a pinned revision** — so a stranger can recompute the verdict without asking us for anything.
This directory is that set. It is deliberately small: four cases, one per outcome value.

## The four cases

| case | payload | rule | expected |
|---|---|---|---|
| `C1-allow` | salt supplied and held, digest matches | report age 2 h ≤ freshness 168 h | **ALLOW** |
| `C2-refuse` | salt supplied, digest does **not** reproduce | — | **REFUSE** |
| `C3-not-evaluable` | report never states whether a salt was supplied | — | **NOT EVALUABLE** |
| `C4-stale` | identical bytes to C1 | report age 300 h > freshness 168 h | **STALE** |

`C1` and `C4` share the same payload bytes **on purpose**: the same bytes must be able to yield a different
verdict when the *report* ages, because the address never ages but the report does. If a checker returns ALLOW
for `C4`, it is treating "old report" as "verified today".

## Resolution order

`REFUSE` > `NOT EVALUABLE` > `STALE` > `ALLOW`. A withheld salt in an old report is NOT EVALUABLE (refreshing the
date would not make the check runnable); a proven mismatch stays REFUSE however old it is.

## Run it

```bash
python check_fixed.py            # verify; exit 0 only if all four agree
python check_fixed.py --record   # maintainer only: rewrite result.json from a real run
```

Expected output:

```
C1-allow           digest_ok=True  judged=ALLOW          expected=ALLOW          PASS
C2-refuse          digest_ok=True  judged=REFUSE         expected=REFUSE         PASS
C3-not-evaluable   digest_ok=True  judged=NOT EVALUABLE  expected=NOT EVALUABLE  PASS
C4-stale           digest_ok=True  judged=STALE          expected=STALE          PASS
-- 4 case(s): 4 pass, 0 fail
```

## Negative control (prove the checker can fail)

Change one byte of `C1-allow/payload.json` (e.g. `Alice` → `Aljce`) and re-run. The digest stops matching and the
case is reported as `DIGEST-MISMATCH`, **not** ALLOW. Verified 2026-12-13:

```
untouched -> ALLOW
tampered  -> DIGEST-MISMATCH (digest_ok=False)
```

## What this set does and does not establish

**Does**: that these four payload/rule/verdict triples are frozen and self-describing; that the checker refuses
tampered bytes; that "not evaluated" and "stale" are reachable answers rather than being folded into pass/fail.

**Does not**: that the four cases cover the format, that the verdicts are correct in any wider sense, or that any
third party endorses them. Each `case.json` carries the same `not_claimed` list.

## Adding a case

1. put the exact bytes in `<case>/payload.json` (no reformatting — bytes are the contract);
2. write `<case>/case.json` with `payload_sha256`, `rule`, `expected_verdict`, `why`;
3. add the case name to `CASES` in `check_fixed.py`;
4. run `--record`, then `python check_fixed.py` and require exit 0.

## Adding a case without reading the code

```bash
python gen_expected.py --case C5-<name> --payload <file> \
    --salt-supplied --salt-held --digest-match --age 2 --freshness 168
python check_fixed.py        # the new case is discovered automatically
```

`gen_expected.py` writes `payload.json` + `case.json` (digest, rule, expected verdict) using the **same
`judge()` the checker uses**, so a contributor cannot hand-write an expectation that disagrees with the
implementation. `--refresh --all` recomputes every existing case; `--tamper <case>` is the negative control
(flip the last byte, expect a digest mismatch).

Case discovery is by directory: any folder holding `payload.json` **and** `case.json` is run. A fixed set that
only its maintainer can extend is not a fixed set.
