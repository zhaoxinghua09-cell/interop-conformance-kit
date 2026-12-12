# no-empty-pass

A GitHub Action (and a standalone script) that enforces one rule:

> **A check that could not run must never be reported as a pass.**

Most CI proves that the code it ran succeeded. Almost none of them notice when the
thing that was supposed to be checked was **absent**. A suite with zero cases exits
`0`. An empty evidence file passes every linter. A template with `TODO` in it renders
fine. This action treats all three as failures.

## Prior art, stated plainly

`bounded-research/evidence-gate` (May 2026) describes itself as catching "green CI
verdicts whose audit trail is missing, late, or unclear" - the same problem. It is a
Python library for evidence bundles; this is a composite action with a narrower
rule and one addition: it runs five controls on itself before judging anything,
three of which must fail. Anyone choosing between them should read both.

## What it rejects

| Failure | Why it matters |
|---|---|
| required file **missing** | the check never had input |
| file **empty** or shorter than 40 bytes | exists, says nothing |
| file is **only a heading** | a title is not a finding |
| **unfilled template** (`TODO`, `TBD`, `待补`, `待填`, `status: PENDING`, `placeholder`) | a placeholder is an instruction, not evidence |
| evidence cites a **different 40-char commit** than the one under assessment | the evidence proves something about another build |

It also refuses to run when `require` is empty: a checker with nothing to check must
not exit 0.

## Usage

```yaml
- uses: zhaoxinghua09-cell/missing-evidence-action@v1
  with:
    dir: work/my-submission
    require: research.md,redteam.md,outsider-test.md,links.json
    commit: ${{ github.sha }}
```

Standalone, no action runner needed:

```bash
node check.mjs --selftest
node check.mjs --dir work/my-submission --require research.md,links.json --commit "$(git rev-parse HEAD)"
```

## The self-test is not optional

`--selftest` runs five controls, three of which **must fail**:

```
N1 missing file        -> must produce findings
N2 empty file          -> must produce findings
N3 placeholder         -> must produce findings
N4 real evidence       -> must not produce findings
N5 stale commit        -> must produce findings
```

The action runs this before it judges anything. If the negative controls stop
failing, the checker is decoration and the action fails rather than reporting a
green on a broken check.

## Exit codes

`0` every required file present and substantive · `1` a finding · `2` usage/config error

## Scope

This does not judge whether evidence is *true*, only whether it is **present,
substantive, and about the build it claims**. Truth needs a human or a second
independent party; presence is checkable, and it is where most "green but empty"
failures start.

## Licence

Apache-2.0, same as the author's other packages. No dependencies.
