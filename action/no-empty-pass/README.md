# no-empty-pass

A native GitHub Action (`runs.using: node24`, no shell, no dependencies).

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

## Blast radius, measured from the source

A consumer's real question is "if this is wrong, what happens to me?". Here is the answer,
counted from `check.mjs` rather than asserted in prose:

| | |
|---|---|
| files | 4 (action.yml, check.mjs, README.md, RULES-CHANGELOG.md) |
| lines of code | 132 |
| dependencies | none - only `node:fs` and `node:path` |
| network calls | none |
| child processes | none |
| writes | one temporary directory, created by `--selftest` and removed before exit |
| reads | the directory you pass, read-only |
| worst case | your build goes red |
| removal | delete the step |

It cannot reach the network, cannot start a process, and does not modify your tree.

## Run the self-test before you install it

Two seconds, five controls, three of which must fail:

```bash
node check.mjs --selftest
```

```
  ok   N1 missing file - findings: 1
  ok   N2 empty file - findings: 1
  ok   N3 placeholder - findings: 1
  ok   N4 real evidence - clean
  ok   N5 stale commit - findings: 1
5 negative/positive control(s), 0 not as required
```

You should watch it fail on three of those before deciding to trust it on anything of yours.
An action that only knows how to say "clean" is worse than no action.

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

## What makes it a native action

| | |
|---|---|
| runtime | `runs.using: node24` - no bash step, no shell quoting, works on Windows runners too |
| annotations | findings are emitted as `::error file=...,title=...::`, so they land on the file in the review UI |
| outputs | `findings`, `checked` |
| job summary | writes a table to `$GITHUB_STEP_SUMMARY`, visible on the run page |
| branding | `shield` / `red` |
| dependencies | none - node builtins plus the workflow-command protocol |

The logic lives in `check.mjs`, which is still runnable on its own (`node check.mjs --selftest`);
`index.js` adds only the GitHub plumbing.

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

## What a blind test found (2026-12-12)

A reviewer who had never seen these rules was asked to produce six evidence sets that look
complete but are not, plus one that is genuinely complete.

| Result | |
|---|---|
| deficient sets caught | **1 of 6** |
| complete set wrongly rejected | 0 of 1 |

The one it caught was the unfilled template. It missed: a document of promises with no run
recorded, a claim with no denominator, headings with no body, borrowed conclusions with no
traceable location, and a version/date mismatch.

That is the honest shape of this gate: it checks whether evidence **exists and is not a
placeholder**, not whether it is **true**. The first attempt to widen it (a stricter
"headings without a body" rule) broke the self-test's own positive control and still missed
its target, so it was reverted and the failure is recorded in `RULES-CHANGELOG.md`.

If you need the semantic checks, this action is not the tool. It is the cheap first filter
that stops an empty or templated evidence directory from being reported as green.

## Scope

This does not judge whether evidence is *true*, only whether it is **present,
substantive, and about the build it claims**. Truth needs a human or a second
independent party; presence is checkable, and it is where most "green but empty"
failures start.

## Licence

Apache-2.0, same as the author's other packages. No dependencies.
