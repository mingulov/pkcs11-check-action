# Phase 1: Every Red Explains Itself — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A person who sees a red (or quietly green) pkcs11-check step knows why from the
annotation and the first lines of the job summary, without opening logs.

**Architecture:**
- **`report.py`:** most of the work is here: `build_summary`, `_summarize` and
  `failing_nodeids`.
- **`action.yml`:** gives the report step the step outcomes and a log-tail file for each phase.
- **`reference.py`:** classifies why no reference was found.

**Tech Stack:** Bash 3.2; stdlib Python; pytest.

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md`, R1.1-R1.8. Starts
after Phase 0 is merged.

## Global Constraints

The spec's "Constraints for all phases", plus:
- **Size:** the summary stays under 1 MiB.
- **Annotations:** each is one line, escaped with `escape_annotation`.
- **New outputs:** documented in the README Outputs table, in the same PR.
- **Commands:** the task-done command is `bash -c "pytest -q && ruff check scripts tests"`.

## Review Focus

1. **A phase log missing or empty** (the step was skipped): the summary says the phase did not
   run; nothing crashes. Pinned in Task 2.
2. **Huge failing-test lists** (10,000 failures in one function): the summary stays bounded.
   Pinned in Task 3.
3. **Lookup failure kinds:**
   - an HTTP 403 caused by the rate limit, which is `X-RateLimit-Remaining: 0`, not a missing
     permission;
   - a 403 caused by a missing permission.

   Each gets the right `reference` value. Pinned in Task 4.
4. **Two calls with the same module in one job:** both headers are still distinct, because of
   the call number. Pinned in Task 5.
5. **Markdown or HTML in tool output tails:** they are fenced, so they can't break the summary
   or inject links. Pinned in Task 2.

---

### Task 1: Verdict line first (R1.1)

**Files:**
- Modify: `scripts/report.py` (`SummaryContext`, `build_summary`, `_summarize`)
- Modify: `action.yml` (the report step gets `P11CA_FAIL_ON_FINDINGS` and
  `P11CA_TOOL_VERSION` if missing)
- Test: `tests/test_report_summary.py`

**Interfaces:**
- **Produces:** a `SummaryContext.verdict: tuple[int, str]`, computed by calling the same
  `decide()` that `_policy` uses. Factor the shared argument building into
  `_decide_from_env(env) -> tuple[int, str]`. `_policy` and `_summarize` both call it.
- **First summary line:** `### pkcs11-check: PASS` or `### pkcs11-check: FAIL`, followed by
  `— <reason>`.

- [ ] **Step 1: Failing tests:**
  - `test_summary_first_line_is_verdict_pass`: a clean run gives a first line starting with
    `### pkcs11-check: PASS`.
  - `test_summary_first_line_is_verdict_fail_with_reason`: findings with `true` give a line
    with `FAIL` and `findings (fail-on-findings is true)`.
  - `test_policy_and_summary_agree`: for 6 parametrized env combinations, the summary's verdict
    code equals `report.main(["policy"])`.
- [ ] **Step 2: Run the tests.** Run: `pytest -q tests/test_report_summary.py -k verdict`.
  Expected: FAIL.
- [ ] **Step 3: Implement `_decide_from_env` and the verdict line.**
- [ ] **Step 4: Run the suite.** Expected: PASS.
- [ ] **Step 5: Commit:** `Summary: verdict and reason first`.

### Task 2: The failed phase names itself (R1.2)

**Files:**
- Modify: `action.yml`:
  - the install, vfetch, doctor and test steps write their combined output to
    `$work_dir/logs/<phase>.log` (`2>&1 | tee`, keeping each step's exit status through
    `PIPESTATUS`);
  - the report step gets `P11CA_OUTCOME_<PHASE>: ${{ steps.<id>.outcome }}` for install,
    vfetch, doctor and test.
- Modify: `scripts/run.sh`, `scripts/install.sh` (tee into the log path passed as
  `P11CA_LOG`)
- Modify: `scripts/report.py` (`failed_phase(env) -> str | None`,
  `log_tail(path: Path, lines: int = 20) -> str`, summary block, annotation)
- Test: `tests/test_report_summary.py`, `tests/test_shell.py`, `tests/test_action_yml.py`

**Interfaces:**
- **`failed_phase(env)`:** returns the first of `install`, `vectors`, `doctor`, `test` whose
  outcome is `failure`. It returns `selection` when the test log contains `0 tests` (written
  by run.sh when the tool selected none). Otherwise it returns `None`.
- **Annotation:** `::error title=pkcs11-check <phase>::<first meaningful line of the tail>`.
- **Summary block:** placed right after the verdict:
  `**Failed in: <phase>**` + a fenced tail of 20 lines. For `selection`, it reads
  `0 tests selected: check \`marker\` and \`match\``.

- [ ] **Step 1: Failing tests:**
  - `test_failed_phase_order`: each phase is recognized, given its outcome.
  - `test_failed_phase_selection_zero_tests`.
  - `test_summary_shows_install_tail` uses a log containing `ERROR: No matching distribution`.
  - `test_summary_tail_is_fenced_and_bounded`: 500 lines in gives 20 out. A log line with
    triple backticks can't close the fence (use a longer fence).
  - `test_summary_missing_log_says_not_run`.
  - `test_action_yml_report_gets_phase_outcomes`.
  - `test_run_sh_tees_and_keeps_exit_code`: the fake tool exits 3; run.sh outputs
    `exit-code=3` and the log file has the output.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.** Keep `pristine.sh` wrapping unchanged; the tee goes outside it.
- [ ] **Step 4: Run the suite.** After pushing, CI's `fail-fast` job asserts that the
  annotation names `install` for a bad version.
- [ ] **Step 5: Commit:** `Report: the failed phase and its log tail lead the summary`.

### Task 3: Failing tests grouped by function (R1.3)

**Files:**
- Modify: `scripts/report.py` (`failing_groups(report_jsonl, results_path, limit=20) -> list[tuple[str, int, str]]`
  returning (function nodeid without parameters, count, worst status); `build_summary` uses
  it in place of the flat list)
- Test: `tests/test_report_summary.py`

- [ ] **Step 1: Failing tests:**
  - `test_failing_groups_strip_parameters`: `t.py::test_a[1]` and `t.py::test_a[2]` give
    `("t.py::test_a", 2, "failed")`.
  - `test_failing_groups_crashes_first`.
  - `test_failing_groups_bounded`: 10,000 failures in 1,000 functions give 20 groups plus a
    "… and 980 more functions" line.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.** Streaming over report.jsonl, constant memory per function.
- [ ] **Step 4: Run the suite.** Expected: PASS.
- [ ] **Step 5: Commit:** `Summary: failing tests grouped by function, crashes first`.

### Task 4: `reference` output with the reason (R1.4, R1.5)

**Files:**
- Modify: `scripts/reference.py`:
  - `resolve()` writes `status=<value>`;
  - new `classify(exc_or_reason) -> str`;
  - new `identity_changed(api, repo, run_id, identity) -> bool`, true when the run has
    artifacts with the same `pkcs11-check-<job>-<os>-<arch>-` prefix but another cfg8.
- Modify: `action.yml`:
  - new output `reference`, from `steps.ref.outputs.status`, or `compared`, `unusable` or
    `mismatch` set by the report step;
  - the report step decides the final value.
- Modify: `scripts/report.py` (final `reference` value; `::error::` for `none-no-permission`)
- Modify: `README.md` (an Outputs row and a table of values)
- Test: `tests/test_reference.py`, `tests/test_report_summary.py`, `tests/test_action_yml.py`

- [ ] **Step 1: Failing tests:**
  - `test_status_first_run`: no matching artifacts at all.
  - `test_status_identity_changed`: same prefix, another cfg8.
  - `test_status_no_permission_403`.
  - `test_status_rate_limited_403_with_remaining_0`.
  - `test_status_error_on_unexpected_exception`.
  - `test_report_reference_compared_and_unusable`.
  - `test_missing_actions_read_is_error_annotation_but_exit_0`.
  - `test_action_output_reference_declared`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the suite.** In the CI `reference` job, assert that the `own` call has
  `reference == compared` on `schedule` and `workflow_dispatch`.
- [ ] **Step 5: Commit:** `Reference: a reason output (first run, identity changed, no permission, rate limited)`.

### Task 5: PIN-less notice and distinct headers (R1.6, R1.7)

**Files:**
- Modify: `scripts/report.py` (summary header
  `#### pkcs11-check call <n>: <artifact-name or module basename>`; a PIN-less notice when
  `P11CA_PIN_SET` is not `true` and `P11CA_JOB_PIN_SET` is not `true`)
- Modify: `action.yml` (report step env: `P11CA_PIN_SET: ${{ inputs.pin != '' }}`; the job's
  `P11TEST_PIN` presence is checked in the step with `[ -n "${P11TEST_PIN+x}" ]` and passed on)
- Test: `tests/test_report_summary.py`

- [ ] **Step 1: Failing tests:**
  - `test_header_has_call_number_and_name`.
  - `test_two_calls_same_module_distinct_headers`.
  - `test_pinless_notice`.
  - `test_no_pinless_notice_when_job_pin_set`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the suite.** Expected: PASS.
- [ ] **Step 5: Commit:** `Summary: per-call headers and a PIN-less notice`.

### Task 6: Consumer and PQC examples, profiles table (R1.8)

**Files:**
- Create: `examples/provider-upgrade.yml`:
  1. one job installs provider version A, runs the action with `artifact-name: provider-old`;
  2. it installs version B, runs the action with `artifact-name: provider-new`;
  3. it runs `./compare` with the two report dirs.

  SoftHSM from the distro versus SoftHSM from a PPA or a source tag is the worked case.
- Create: `examples/pqc.yml`: `runs-on: ubuntu-26.04`, `marker: pqc`, and a comment on which
  providers implement PKCS#11 3.2 PQC mechanisms.
- Modify: `README.md`:
  - a "Profiles" table, with the name, what it runs and its typical duration (smoke 133 tests,
    about 3 s);
  - a "Coming from pkcs11test" note;
  - a Scenarios row for each new example.
- Modify: `.github/workflows/ci.yml` (validate job: every marker named in the README Profiles
  table exists in `pkcs11-check list-markers` output)
- Test: `tests/test_workflows.py`

- [ ] **Step 1: Failing tests:**
  - `test_provider_upgrade_example_compares_two_reports`.
  - `test_pqc_example_uses_pqc_marker`.
  - `test_readme_profiles_table_lists_smoke_and_pqc`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Write the examples and the README sections.** Run actionlint.
- [ ] **Step 4: Run the suite.** Push, and confirm the CI marker check is green.
- [ ] **Step 5: Commit:** `Examples: provider upgrade comparison, PQC; README profiles`.
