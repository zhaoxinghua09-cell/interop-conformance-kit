# Status: what is verified, and what is not

Snapshot at commit `656fdead6332`. Checksum root: `MANIFEST.sha256`
(sha256 of that file: `25981b41ac2252871c3d09dc7da5b01a75d8c8d719b4bf811d5be7c7dfa1b403`).

A package that only advertises its passes is not checkable. The two lists below
are the actual output of the author's pre-release gate on this snapshot, not a
summary written to look good.

## Nine participation requirements: 7 / 9 met

| id | status | basis |
|---|---|---|
| B1 | FAIL | 无对口专家签署 |
| B2 | PASS | process.md |
| B3 | PASS | research.md |
| B4 | PASS | redteam.md |
| B5 | PASS | outsider-test.md |
| B6 | FAIL | 无与本次发布绑定的外部 AI 回执 |
| B7 | PASS | links.json |
| B8 | PASS | visual.md |
| B9 | PASS | github-outsider.md |

## Pre-release gate: 22 gates, 4 not met (BLOCKED)

Passing: P2, P3, P4, P6, P7, P8, P9, P10, P11, P12, P17, P16, P15, P22, P14, P18, P19, P20

Not met:

- **P1** 专家走流程/账号对表
- **P5** 外部 AI 全量实跑
- **P21** 九项基本要求对账
- **P13** 专家签署与流程留痕

## What this package does NOT claim

- Not a certification, and not a third-party assessment.
- The four fresh-context reviewers were AI agents started by the author, not
  external people; no external human has signed anything.
- No external-AI receipt exists. Six providers were tried; every attempt failed
  (region block, expired key, unknown model, unpaid account, a small local model
  that misread the README, a key file that no longer exists).
- The ITU material is the author's reading of public documents; no ITU body took
  part.

## Reproduce the numbers

```bash
pip install -r requirements.txt
python tools/compat_selfcheck.py        # absent data is SKIPPED, never PASS
python tools/fetch_interop_vectors.py
python tools/fetch_local_vectors.py
python tools/compat_selfcheck.py        # then 9 pass / 3 pass-with-skips / 1 skipped
```
