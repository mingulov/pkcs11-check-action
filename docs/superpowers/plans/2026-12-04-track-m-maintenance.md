# Track M: Maintenance — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** keep the owner's weekly maintenance under 30 minutes and each PR's wait short,
without losing coverage.

**Architecture:** only CI and test changes; no change in the action's behavior.

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md`, RM.1-RM.7. Tasks 1-4
can start any time after Phase 0. Task 5 waits for Track U, U6.

## Global Constraints

The spec's "Constraints for all phases", plus:
- **Coverage:** every assertion an existing CI job makes still runs somewhere, on PRs or on
  the schedule. Record each moved assertion in the ledger.
- **Workflow pushes:** they need SSH.
- **Commands:** the task-done command is `bash -c "pytest -q && ruff check scripts tests"`.

## Review Focus

1. **A merged CI job whose first half fails:** its later assertions still report. Use
   `if: always()` on each assertion step, with separate step names. Pinned in Task 1.
2. **Schedule-only fork legs breaking without anyone noticing:** the schedule run opens or
   updates one tracking issue on failure. Its body holds the job URL and no logs. Pinned in
   Task 2.
3. **Bash 3.2 tests on macOS that depend on GNU tools** (`sed -i`, `date -d`): they are
   caught, not skipped. Pinned in Task 3.
4. **Examples using inputs from a sub-action (`compare`, `attach`):** the drift test checks
   each `uses:` against the matching `action.yml`. Pinned in Task 4.
5. **README inputs table rows with escaped pipes or code spans:** they are parsed correctly.
   Pinned in Task 4.

---

### Task 1: About 14 jobs per PR (RM.1)

**Files:** `.github/workflows/ci.yml`, `tests/test_workflows.py`.

- **Merge** `matrix-names` and `matrix-names-distinct` into `matrix-names`, and `vectors-warm`
  and `vectors-reuse` into `vectors` (two steps in one job).
- **Merge** `hostile-inputs` and `no-evidence` into `usage-errors`.
- **Keep** `context-probe` only under `workflow_dispatch`.

- [ ] **Step 1: Failing test:** `test_ci_pr_job_count_at_most_14` counts the jobs whose `if:`
  doesn't exclude `pull_request`. Also `test_every_old_assertion_present`: a list of assertion
  marker strings, one per former job, must each appear in a run body.
- [ ] **Steps 2-5:** run → restructure → suite and actionlint → push, confirm green and record
  the PR job count from `gh api` → commit `CI: fewer, larger jobs per PR`.

### Task 2: Fork legs on the schedule; one weekly window (RM.1, RM.2)

**Files:** `.github/workflows/provider-matrix.yml`, `ci.yml`, `tool-canary.yml`, a new
`.github/workflows/scheduled-failure.yml` (a reusable workflow that opens or updates the issue
"Scheduled run failing" with the run URL; it needs `issues: write` only in that job),
`tests/test_workflows.py`.

- **Fork legs:** `include` entries for the forks get `if: github.event_name != 'pull_request'`,
  through a matrix flag and a job-level `if` on a step guard.
- **Schedules:** all three workflows run on the same cron, `17 5 * * 2`.

- [ ] **Step 1: Failing tests:**
  - `test_single_weekly_cron`;
  - `test_fork_legs_not_on_pull_request`;
  - `test_scheduled_failure_reports_to_issue`.
- [ ] **Steps 2-5:** run → implement → suite → push → commit `CI: one weekly window, fork legs scheduled, failures tracked in one issue`.

### Task 3: Shell unit tests under Bash 3.2 (RM.3)

**Files:** `.github/workflows/ci.yml` (job `unit-macos`: `macos-latest`, runs
`pytest -q tests/test_shell.py` with `P11CA_TEST_BASH=/bin/bash`), `tests/conftest.py` (shell
tests run scripts through `os.environ.get("P11CA_TEST_BASH", "bash")`).

- [ ] **Step 1: Failing test:** `test_shell_tests_honor_test_bash` (a fake bash that records
  its arguments is used).
- [ ] **Steps 2-5:** run → implement → push, and fix anything Bash 3.2 or BSD tools reveal
  (one ledger line per fix) → commit `CI: shell tests under macOS Bash 3.2`.

### Task 4: Drift tests for docs and examples (RM.4) and YAML-text test cleanup (RM.5)

**Files:** `tests/test_docs_drift.py` (new). Edit the tests listed by the maintainer review
(MNT-9) that assert exact YAML text.

- **What the drift test parses:**
  - every `uses: ./`, `uses: ./compare`, `uses: ./attach` and
    `uses: mingulov/pkcs11-check-action[/sub]@...` in `examples/*.yml` and in README code
    blocks;
  - their `with:` keys, which must be inputs of that action;
  - the README Inputs table, which must match `action.yml` inputs: names and defaults.
- **What replaces the YAML-text tests:** each becomes a structural assertion over the parsed
  YAML (step ids, `if:` conditions as parsed strings, env keys).

- [ ] **Step 1: Failing tests:**
  - `test_examples_inputs_exist`;
  - `test_readme_blocks_inputs_exist`;
  - `test_readme_inputs_table_matches_action`;
  - `test_table_parser_handles_escaped_pipes`.

  They fail first if drift exists today; otherwise prove them with a temporary bad fixture.
- [ ] **Steps 2-5:** run → implement and fix any drift found → suite → commit `Tests: docs and examples drift; structure over YAML text`.

### Task 5: `decide()` as a rule table (RM.6) — with Track U, U6-A

When the expected-failures input lands, `decide()` becomes an ordered list of
`(predicate, code, message)` rules. Every existing policy test stays unchanged, and each new
input adds rules, not branches.

- [ ] **Steps:**
  1. Add a parametrized test over all current policy cases, built from today's tests.
  2. Refactor with it green.
  3. Add the U6-A rules red-first.
  4. Commit `Policy: rule table`.

### Task 6: Routine (RM.7)

**Files:** `CONTRIBUTING.md` (a "Maintenance routine" section):
- **Weekly (Tuesday):** read the schedule's tracking issue. Merge Dependabot PRs that are
  green; one combined PR per ecosystem is configured in `.github/dependabot.yml` with
  `groups`.
- **Monthly:** cut a minor release when `main` has user-visible changes. The checklist is in
  CONTRIBUTING.
- **On each tool release:** run the canary, and lift the `latest` cap in a minor release when
  green.

- [ ] **Steps:**
  - failing test `test_dependabot_groups_configured`;
  - implement the groups and the CONTRIBUTING section;
  - suite;
  - commit `Maintenance: grouped Dependabot, documented routine`.
