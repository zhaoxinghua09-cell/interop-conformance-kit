# Rule changelog

Every change to what this gate **rejects** is listed here, with who triggered it.
A rule added because the author's own repository tripped over it is a rule shaped
around one repository's file layout. That is how a gate becomes a mirror, so the
trigger column is the point of this file.

| Date | Change | Triggered by | Why |
|---|---|---|---|
| 2026-12-12 | Initial rule set: missing file, empty/tiny file, heading-only file, unfilled template, stale 40-char commit, empty `require` | self | Built while auditing the author's own package; every rule came from a failure seen there |
| 2026-12-12 | Kept `require`-empty as a hard failure | self | A checker with nothing to check returning 0 is the defect the gate exists to catch; refused to allow an "all clean" empty run |
| 2026-12-12 | Attempted: tighten 「heading only」 to 「non-heading body < 2 lines」. **Reverted the same hour.** | external-blind (case3 of the blind test) | The tightened rule rejected the self-test's own positive control (N4, a legitimate two-line evidence file) and still did not catch case3, whose headings each carry a status word. A rule that breaks a correct case to chase a wrong one is worse than the gap it closes |
| 2026-12-12 | Did **not** add: "must contain a URL", "must contain a date" | self | Considered and rejected — both would have been shaped to the author's own documents rather than to the rule |

## Reading this table

- **Triggered by: self** means the change came from the author's own material. Treat such a rule as
  possibly overfitted; test it on something the author did not write before trusting it.
- **Triggered by: external** means a third party's artefact exposed the gap. Those rules are worth
  more, there is currently one: the blind-test row below.

## What has not been measured

The gate's **false-negative rate** — how often a deficient evidence set slips through — has not been
measured by anyone who did not know the rules. Until it is, the self-test below proves only that the
gate rejects the failures the author thought of.

```
node check.mjs --selftest   # 5 controls, 3 of which must fail
```

Those controls are an exam the author wrote and knows the answers to.
