# Track U: Contract with pkcs11-check — Plan

> **For agentic workers:** this track spans two repositories. Tool-side items are **requests
> to the owner** (who maintains pkcs11-check), drafted here; an executor never files issues
> or pushes to the tool repo without the owner's go-ahead. Action-side tasks use
> superpowers:executing-plans with TDD like every other plan.

**Goal:** the action depends on a documented, versioned tool interface instead of text
matching and assumptions, and tool releases can't silently break action users.

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md`, RU.1-RU.7. The
coupling list (about 17 points) is in the upstream review report
`.superpowers/reviews/2026-12-04/upstream.md` (git-ignored). The owner may want it copied
into the tool's docs as part of RU.2.

## Global Constraints

- **New issues:** tool-side drafts are written into this file and posted only by the owner,
  or with their explicit go-ahead.
- **Feature detection:** the action keeps working with tool versions between the floor and the
  cap. It detects each new tool feature (by `pkcs11-check <cmd> --help` or `schema_version`),
  never by comparing version numbers.
- **Action-side commands:** the task-done command is `bash -c "pytest -q && ruff check scripts tests"`.

## Order (value to action users)

| Step | Where | What | Unblocks |
|---|---|---|---|
| U1 | tool | Publish 0.3.5. It includes the fixes for #113, #121, #123 and #135, which are already on main | Phase 0 Task 4 |
| U2 | tool | Contract:<br>• `schema_version` in `results.json` (start at `1`);<br>• exit codes documented;<br>• the stability promise updated from `0.1.x` to cover the CLI flags and the fields the action reads | U2-A below |
| U3 | tool | #139: `compare-results --output json` with fixed keys (`regressions`, `fixed`, `new`, `lost`, `summary`). Internal errors exit 2. No rich markup on stdout | U3-A below |
| U4 | tool | The release workflow runs this action (`uses: mingulov/pkcs11-check-action@v1`) against each release candidate before PyPI | — |
| U5 | tool | A lock file per release (`pkcs11-check-<v>-requirements.txt`, hash-pinned) as a release asset | Phase 3 Task 2 |
| U6 | tool | #140 expected-failures file, then #134 JUnit | U6-A below |
| U7 | tool | The skip text fix for `--destructive`. A decision on the `hardware` marker (implement it or remove it from the tool's docs). Lost passes and skips counted by `compare-results` | Gating on lost coverage |
| U8 | tool | A `ci` profile, and a gate-and-summary command (D7) | v2 planning |

## Action-side tasks

### U2-A: Check `schema_version`

**Files:** `scripts/report.py` (`schema_major(results_path) -> int | None`; the summary warns
`results schema <n> is newer than this action knows (1): update the action` when the major is
above 1); `tests/test_report_summary.py`.

- [ ] **Steps:** failing tests `test_unknown_schema_major_warns` and
  `test_missing_schema_is_v0_silent` → implement → suite → commit `Report: warn on an unknown results schema`.

### U3-A: Use `compare-results --output json` when available

**Files:**
- `scripts/baseline.sh`: detect `--output` in `compare-results --help`. If present, run with
  `--output json > compare.json` and set `regressions` from `json["regressions"] > 0` or
  `json["lost"] > 0`. Otherwise keep today's text match.
- `compare/action.yml`: the same.
- Tests: `tests/test_shell.py`, with a fake tool that supports and doesn't support `--output`.

- [ ] **Steps:** failing tests `test_baseline_uses_json_when_supported`,
  `test_baseline_text_fallback` and `test_lost_counts_as_regression_with_json` → implement →
  suite → commit `Baseline: machine-readable compare when the tool offers it`.

### U6-A: `expected-failures` and `junit` inputs (written when the tool ships them)

This placeholder plan becomes a full plan when U6 is released. It will cover:
- inputs `expected-failures` (a repo path) and `junit` (`true`/`false`);
- passing them on as the tool's flags;
- a summary section "now passing" for expected failures that pass;
- a decision-table refactor of `decide()` (Track M, RM.6) in the same change.

## Drafts for the owner (not posted)

Short issue bodies for U2, U4, U5, U7 and U8 go here when the owner asks. Each one cites the
action's coupling point (file:line) and the acceptance check above.
