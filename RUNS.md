# Report wall

Every run against this kit that we know about is listed here: who ran what, the
verdict, and where the receipt lives. **Missing evidence is not a pass**, and a
defect found in the kit counts as a result.

## Outside records on this kit: 0

As of 2026-12-12 there is no public record of anyone outside this repository
running this kit, in whole or in part. That is the number this page reports.

It is zero even though the kit has been run many times, because **the runs below
were performed by the author**. They are recorded so that the difference between
"this works" and "someone else checked it" stays visible.

## Runs we performed ourselves (not outside records)

| Date | What | Command | Result | Where |
|---|---|---|---|---|
| 2026-12-12 | CI on every push | `.github/workflows/verify.yml` | `13 suite(s): 9 pass, 3 pass-with-skips, 1 skipped, 0 failed` | GitHub Actions, 6 consecutive green |
| 2026-12-12 | Anonymous re-run at a pinned commit | `git clone` + `python tools/compat_selfcheck.py` | `checked=51 mismatch=0`, negative control fails as required | `work/.../github-outsider.md` |
| 2026-12-12 | Clean-copy run, no credentials | `python tools/compat_selfcheck.py` | `3 pass / 10 skipped / 0 failed` (absent data is SKIPPED, never PASS) | `work/.../outsider-test.md` |
| 2026-12-12 | Reverse direction: their verifier, our receipts | `interop_bidirectional.py --deps .tmp-py` | EdDSA and ES256 both accepted; a tampered receipt rejected | `work/.../evidence.md` |

## What would count as an outside record

One of these, with a public URL:

1. an issue or PR from an account that is not the author's, containing the output
   of `python tools/compat_selfcheck.py` and the commit it was run against;
2. a fork that carries a change, with the diff visible;
3. a third-party re-run recorded somewhere we can link to (a blog post, a CI log
   on their infrastructure) naming the commit and the command.

A "looks good" comment, a star, or a clone without a transcript does not count.
Neither does a run performed on our behalf by an AI agent we started.

## Corrections stay on this page

If a previous version of this page counted something as an outside record and
that count was wrong, the correction is stated here rather than the number being
quietly edited. A page that silently changes a number teaches a reader to trust
it less.

- No corrections yet. The count has been zero since this page was created.

## Related, and separate

The author's other project, `open-review-bench`, keeps its own report wall and
its own outside-record count. Runs recorded there are **not** runs of this kit
and do not move any number on this page.
