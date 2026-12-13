# Governance and dispositions (C10) — 2026-12-13

> C10 asked for a governance file and a record of rejected opinions. Both are one page here so a
> reader can see who decides, how a change is announced, and where a disagreement ended.

## Roles

| Role | Who | Can decide |
|---|---|---|
| Author | Xinghua Zhao (individual, no organisation) | edits code and docs, opens PRs |
| Reviewer | anyone who runs the suite and reports a result | nothing; their finding is evidence |
| Rights holder | the author, for licence and publication | publication, licence, external statements |

There is no committee. Saying so is the point: a governance page that implies a body would be a
false claim about who can be held to what.

## Change classes

| Class | Example | Notice |
|---|---|---|
| editorial | wording, links | none |
| behaviour | verdict, error code | CHANGELOG entry + version bump |
| breaking | field removed/renamed | CHANGELOG entry + version bump + note in `docs/API-ADDITIONS.md` |
| claim | any sentence about conformance/adoption | must point at a registry entry with evidence |

## Dispositions (rejected opinions, kept on purpose)

| # | Raised | Disposition | Reason |
|---|---|---|---|
| D1 | "call it a standard" | **rejected** | no adoption; registry stays E3=0 |
| D2 | "sign the receipt and skip the checkpoint" | **rejected** | RFC 9942 errata 9316/9317: size/index are not signed |
| D3 | "treat UNKNOWN as VALID when offline" | **rejected** | the failure mode this project exists to refuse |
| D4 | "merge the two repos automatically" | **rejected** | unrelated histories; cherry-pick first (see `docs/CANONICAL.md`) |
| D5 | "use a generic runner for all 99 AEE suites" | **rejected** | generic drivers score 3,076/4,206 in our own measurement |

Each rejected item names what would change the decision, so the record is reviewable rather than
ceremonial.

## What this page does not establish

- That any outside party has reviewed these dispositions (none has).
- That the author speaks for any organisation (he does not).
