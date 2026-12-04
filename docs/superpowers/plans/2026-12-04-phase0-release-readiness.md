# Phase 0: Release Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make everything that cannot change after the first tag correct, so the owner can
release v1.0.0. This covers the default gate, the report identity, `attach` with immutable
releases, the tool version floor and cap, the wrong docs, and the project files.

**Architecture:**
- **Code changes:** all in existing files: `scripts/report.py` (policy), `scripts/prepare.sh`
  (identity, input validation), `scripts/attach.py` (release lookup), `scripts/install.sh`
  (version spec), `action.yml`.
- **New files:** documentation only (`SECURITY.md`, `CONTRIBUTING.md`).
- **Owner-only steps:** repository settings and the release itself are a checklist (Task 8).
  An executor never performs them.

**Tech Stack:** a composite GitHub Action; Bash 3.2; stdlib-only Python 3.12+; pytest; ruff;
shellcheck; actionlint.

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md` (R0.1-R0.11) and `docs/superpowers/specs/2026-12-04-roadmap-release-and-after.md`, section 2
(decisions D1-D7, taken as recommended) and section 3, Phase 0. Finding IDs (ADO, SEC, MNT,
UPS, OPS) refer to the git-ignored reports in `.superpowers/reviews/2026-12-04/`. If those are
gone, the roadmap's one-line summaries are enough.

## Global Constraints

- **Values reach shells only through env** (`P11CA_*`). No `${{ }}` inside `run:` bodies.
- **Third-party actions are SHA-pinned** with a version comment, in `action.yml`, sub-actions
  and CI.
- **Code style:** Bash 3.2 compatible; stdlib-only Python in `scripts/`; network work runs
  under `scripts/pristine.sh`.
- **Red-first:** every behavior change gets its failing test first. The task-done command is
  `bash -c "pytest -q && ruff check scripts tests"`.
- **Commit and PR text:** no attribution lines.
- **Privacy:** never name the owner's private repositories. Never put the owner's email into
  any external request.
- **Owner-only:** tags, releases, Marketplace, repository settings and merging. An executor
  prepares; it never performs these.
- **Pushing:** workflow files need SSH: `git push git@github.com:mingulov/pkcs11-check-action.git`.
- **One branch, one PR** against `main`.
- **No release yet:** breaking changes are free until the v1.0.0 tag. Say so in the CHANGELOG,
  not as a deprecation.

## Review Focus

1. **Windows module paths:** `GITHUB_WORKSPACE=D:\a\r\r` with module `D:/a/r/r/lib/x.dll` or
   `D:\a\r\r\lib\x.dll` gives the same identity as Linux would for `lib/x.dll`. Pinned in
   Task 2.
2. **System paths:** a module outside the workspace and `RUNNER_TEMP`, such as
   `/usr/lib/softhsm/libsofthsm2.so`, keeps the absolute path in the key and is stable across
   runners. Pinned in Task 2.
3. **`auto` gate edges:** a run with only crashes, only timeouts, only xpassed, or failures plus
   a baseline with no regressions each gets the expected verdict. Pinned in Task 1.
4. **Draft and published releases for one tag:** when both exist (drafts can share tag names),
   `attach` uses the draft. Pinned in Task 3.
5. **Old references:** a reference made before `identity.txt` existed is compared as before,
   with no mismatch claimed. Pinned in Task 2.

---

### Task 1: Default gate `auto` (D1)

**Files:**
- Modify: `scripts/report.py` (`decide`, `_policy`, summary wording)
- Modify: `scripts/prepare.sh:16,27` (accept `auto`)
- Modify: `action.yml` (`fail-on-findings` description and default)
- Modify: `README.md` (Inputs row, Failure policy table, Quick start sentence)
- Modify: `CHANGELOG.md`
- Test: `tests/test_report_policy.py`, `tests/test_shell.py`, `tests/test_action_yml.py`

**Interfaces:**
- **Produces:**
  `decide(exit_code: str, fail_on_findings: bool | str, baseline_set: bool, baseline_exit: str, evidence_ok: bool, lost: bool, *, crashed: bool = False, reference_missing=False, version_mismatch=False, from_reference=False) -> tuple[int, str]`.
- **Modes:** `fail_on_findings` is normalized to `"true" | "false" | "auto"`; `True` and `False`
  still work. `crashed` is true when the results have any unit with status `crashed`,
  `timeout` or `crash_limited` (use `_BAD_UNIT_STATUSES`).
- **Meaning of `auto`:**
  - **With a baseline:** exactly like `"true"`.
  - **Without a baseline:** `lost` or `crashed` fails (exit 1). Plain test failures pass with
    the message `findings, not gating without a baseline (fail-on-findings: auto)`.
  - **`reference_missing`:** the existing rule is unchanged (it never gates).

- [ ] **Step 1: Write the failing tests** in `tests/test_report_policy.py`:

```python
def test_auto_without_baseline_findings_pass():
    code, msg = report.decide("1", "auto", False, "", True, False)
    assert code == 0 and "not gating without a baseline" in msg

def test_auto_without_baseline_crash_or_timeout_fails():
    assert report.decide("1", "auto", False, "", True, False, crashed=True)[0] == 1

def test_auto_without_baseline_lost_evidence_fails():
    assert report.decide("1", "auto", False, "", True, True)[0] == 1

def test_auto_with_baseline_regressions_fail():
    assert report.decide("1", "auto", True, "1", True, False)[0] == 1

def test_auto_with_baseline_no_regressions_pass():
    assert report.decide("1", "auto", True, "0", True, False)[0] == 0

def test_auto_xpassed_only_passes():
    assert report.decide("0", "auto", False, "", True, False)[0] == 0

def test_bool_modes_still_accepted():
    assert report.decide("1", True, False, "", True, False)[0] == 1
    assert report.decide("1", False, False, "", True, False)[0] == 0
```

  In `tests/test_shell.py`:
  - `test_prepare_accepts_fail_on_findings_auto`: prepare.sh with `P11CA_FAIL_ON_FINDINGS=auto`
    exits 0.
  - `test_prepare_rejects_fail_on_findings_maybe`: `maybe` exits 2, and the `::error::` names
    `true, false or auto`.

  In `tests/test_action_yml.py`: `test_fail_on_findings_default_is_auto` checks
  `inputs["fail-on-findings"]["default"] == "auto"`.

  In `tests/test_report_policy.py`:
  `test_main_policy_auto_crash_in_results_fails(monkeypatch, tmp_path, write_run)` writes one
  unit with `"status": "crashed"` and expects `report.main(["policy"]) == 1` with
  `P11CA_FAIL_ON_FINDINGS=auto`.

- [ ] **Step 2: Run them to see them fail.**
  Run: `pytest -q tests/test_report_policy.py tests/test_shell.py tests/test_action_yml.py -k "auto or bool_modes"`
  Expected: FAIL (`decide()` has no `crashed`; `auto` is rejected).

- [ ] **Step 3: Implement.**
  - **`report.py`:** in `decide`, normalize the mode, then add the `auto` branch before the
    no-baseline `code == "1"` rule. In `_policy`, compute `crashed` from results.json units and
    pass the raw env value (default `"auto"` when unset).
  - **`prepare.sh`:** add `auto` to the fail-on-findings check only; other boolean inputs keep
    `true | false`.
  - **`action.yml`:** set the default to `"auto"`. Description: `"auto, true or false. auto
    (default): crashes, timeouts and lost evidence fail; findings fail only as regressions
    against a baseline. true: any finding fails. false: findings never fail. Setup and usage
    errors always fail."`
  - **`README.md`:** add `auto` rows to the Failure policy table.
  - **`CHANGELOG.md`:** add a line under v1.0.0 "Changed".

- [ ] **Step 4: Run the suite.**
  Run: `bash -c "pytest -q && ruff check scripts tests"`
  Expected: all pass.

- [ ] **Step 5: Commit:** `Gate: fail-on-findings auto by default (crashes, timeouts and lost evidence fail; findings gate against a baseline)`.

### Task 2: Freeze the report identity (D5)

**Files:**
- Modify: `scripts/prepare.sh:69-90` (module key, explicit-name validation, `identity.txt`)
- Modify: `scripts/report.py` (reference mismatch check in `_policy` and the summary)
- Modify: `README.md` (Same check bullet, line 145 claim), `CHANGELOG.md`
- Modify: `.github/workflows/ci.yml` (reference job: on `schedule` events the `own` call must have compared, `OWN_REG` non-empty; a scheduled run follows a push run of the same code, so a miss means the identity drifted)
- Test: `tests/test_shell.py`, `tests/test_report_policy.py`, `tests/test_report_summary.py`
  plus `tests/test_workflows.py::test_scheduled_reference_must_compare`

**Interfaces:**
- **Module key** (prepare.sh): what goes into the hash instead of the raw module path.
  - Separators are normalized first (backslashes become `/`).
  - A path under `$GITHUB_WORKSPACE/` becomes `ws:<relative>`.
  - A path under `$RUNNER_TEMP/` becomes `tmp:<relative>`.
  - A relative path becomes `ws:<path>`.
  - Anything else stays as given.
- **`config` hash:** the 8-hex cfg hash from the current identity code. It is now computed for
  explicit artifact names too.
- **`$report_dir/identity.txt`:** written by prepare.sh as two lines, `identity=<identity>` and
  `config=<cfg8>`.
- **Explicit `artifact-name`:** must match `^[A-Za-z0-9._-]{1,200}$`. Otherwise prepare.sh
  prints `::error::artifact-name may only contain letters, digits, '.', '_' and '-'` and exits
  2. (GitHub rewrites other characters in release-asset names.)
- **New function** in report.py:
  `reference_mismatch(baseline_dir: Path, report_dir: Path) -> str | None`.
  - When both directories have an `identity.txt` and their `config` lines differ, it returns
    `"the reference report is from a different check (same artifact-name, different matrix leg or inputs)"`.
  - Otherwise, including a missing file on either side, it returns `None`.
- **How `_policy` and the summary use it:** when `P11CA_BASELINE_SPEC` is set and
  `reference_mismatch` returns a reason, treat the run as `reference_missing=True`. The reason
  becomes the reference note.

- [ ] **Step 1: Write the failing tests:**
  - `test_identity_same_for_workspace_relative_and_absolute_module`: absolute
    `$GITHUB_WORKSPACE/lib/x.so` and relative `lib/x.so` give equal identities. Two different
    workspace roots with the same relative module also give equal identities.
  - `test_identity_windows_workspace_paths`: `GITHUB_WORKSPACE='D:\a\r\r'` with module
    `D:/a/r/r/lib/x.dll`, with `D:\a\r\r\lib\x.dll`, and with `lib/x.dll` all give equal
    identities.
  - `test_identity_runner_temp_module`: two different `RUNNER_TEMP` roots with
    `<temp>/sh/libsofthsm2.so` give equal identities.
  - `test_identity_system_path_kept`: `/usr/lib/softhsm/libsofthsm2.so` gives a different
    identity from `/usr/lib/other.so`.
  - `test_identity_golden`: fixed env (GITHUB_JOB=build, RUNNER_OS=Linux, RUNNER_ARCH=X64,
    module `/usr/lib/softhsm/libsofthsm2.so`, slot 0, marker smoke, everything else empty,
    first call) gives an identity equal to a literal string. Record the literal from the first
    green run of the new code, and add a comment that changing it is a breaking change.
  - `test_explicit_artifact_name_rejects_space`: `P11CA_ARTIFACT_NAME="my check"` exits 2 with
    the message above. Also `test_explicit_artifact_name_accepts_dots_dashes`.
  - `test_prepare_writes_identity_txt`: the file holds the two lines, and with an explicit
    name, `config=` is 8 hex characters.
  - In `tests/test_report_policy.py`:
    - `test_reference_mismatch_detects_other_leg` (different config) gives a string.
    - `test_reference_mismatch_old_reference_without_file` gives `None`.
    - `test_main_policy_mismatched_reference_not_gating`: findings, `P11CA_BASELINE_SPEC=branch`,
      a baseline dir whose identity.txt has another config. Expects 0, with "different check"
      in the output.

- [ ] **Step 2: Run them to see them fail.**
  Run: `pytest -q tests/test_shell.py tests/test_report_policy.py -k "identity or artifact_name or mismatch"`
  Expected: FAIL.

- [ ] **Step 3: Implement** prepare.sh's module key, validation and identity.txt, and report.py's
  `reference_mismatch` and its wiring.
  - **README:** the Same-check bullet says the module path is hashed relative to the
    workspace or temp dir. Line 145 says that a shared explicit name is detected when the
    reference came from another leg.
  - **CHANGELOG:** add a line under v1.0.0.

- [ ] **Step 4: Run the suite** (as in Task 1). Expected: all pass.

- [ ] **Step 5: Commit:** `Identity: workspace-relative module key, strict explicit names, leg mismatch never pairs (frozen with a golden test)`.

### Task 3: `attach` works with immutable releases (D2)

**Files:**
- Modify: `scripts/attach.py` (`upload`)
- Modify: `examples/release-evidence.yml`, `README.md` (Release evidence section)
- Test: `tests/test_attach.py`, `tests/test_workflows.py`

**Interfaces:**
- **Finding the release:** `upload()` first lists `GET {base}/repos/{repo}/releases?per_page=100`
  and picks the release whose `tag_name == tag`. If several match, it prefers `draft: true`,
  then the newest `created_at`. Only when none matches does it fall back to
  `GET /releases/tags/{tag}`. The 404 message stays the same.
- **Upload refused:** if the upload returns 422, `AttachError` says:
  `"the release for {tag} refuses new assets (published immutable releases cannot change): attach while the release is a draft, then publish it"`.
- **The example:** job `check` (`contents: read`, `persist-credentials: false`) runs the action
  and uploads its artifact. Job `evidence` (`needs: check`, `contents: write`):
  1. downloads the artifact;
  2. runs `gh release create "$TAG" --draft --verify-tag`, adding `--prerelease` when the tag
     contains `-`;
  3. runs `attach` with `identity` from `needs.check.outputs.identity`;
  4. runs `gh release edit "$TAG" --draft=false`.

- [ ] **Step 1: Write the failing tests:**
  - `test_attach_prefers_a_draft_release`: the fake lists two releases for `v1.0.0`, one draft
    (id 7) and one published (id 8). The POST goes to release 7's upload URL.
  - `test_attach_uses_listing_when_tag_endpoint_404s`: there is only a draft, which
    `/releases/tags/` does not return. The attach succeeds.
  - `test_attach_immutable_422_message`: the upload returns 422; the exit is 2 and the message
    contains `attach while the release is a draft`.
  - In `tests/test_workflows.py`, `test_release_evidence_example_least_privilege`:
    - job `check` has no `contents: write`, and its checkout has
      `persist-credentials: false`;
    - job `evidence` has `contents: write` and `needs: check`;
    - its run bodies contain `--draft` and `--prerelease`, and no `${{`.

- [ ] **Step 2: Run them to see them fail.**
  Run: `pytest -q tests/test_attach.py tests/test_workflows.py -k "draft or 422 or least_privilege or listing"`
  Expected: FAIL.

- [ ] **Step 3: Implement** `upload()` and the example; update the README Release evidence
  section (draft first, then publish).

- [ ] **Step 4: Run the suite and actionlint on examples/.** Expected: all pass, actionlint clean.

- [ ] **Step 5: Commit:** `attach: draft-first for immutable releases; release-evidence example split by privilege`.

### Task 4: Tool floor 0.3.5 and a capped `latest` (D3, D4)

**Blocked until pkcs11-check 0.3.5 is on PyPI.** That is an owner action in the tool's repo.
Check with `pip index versions pkcs11-check`. If it is still blocked when every other task is
done, ledger it and continue to Task 8.

**Files:**
- Modify: `scripts/install.sh` (`MIN_TOOL_VERSION=0.3.5`, `MAX_TOOL_VERSION_EXCL=0.4`; `latest`
  installs `pkcs11-check>=0.3.5,<0.4`)
- Modify: `.github/workflows/ci.yml` (new job `tool-floor`)
- Modify: `examples/*.yml` (re-pin `0.3.2` to `0.3.5`), `README.md` (Versioning: what `latest`
  means and the cap), `CHANGELOG.md`
- Test: `tests/test_shell.py`, `tests/test_workflows.py`

**Interfaces:**
- **`tool-floor` job:** runs the action once with `pkcs11-check-version` equal to
  `MIN_TOOL_VERSION` against the shared SoftHSM token, and asserts `tool-version` equals it.
- **Explicit versions:** an explicit version above the cap is still allowed (users opt in).

- [ ] **Step 1: Write the failing tests:**
  - `test_install_latest_spec_is_capped`: the fake python records the pip args; they contain
    `pkcs11-check>=0.3.5,<0.4`.
  - `test_install_rejects_0_3_4`: an install that reports 0.3.4 exits 2 with
    `older than the minimum supported 0.3.5`.
  - `test_ci_has_tool_floor_job`: the job's action call uses a version equal to the
    `MIN_TOOL_VERSION` parsed from install.sh.
  - `test_examples_pin_minimum`: every example's `pkcs11-check-version` is `0.3.5` or absent.

- [ ] **Step 2: Run them to see them fail.**
  Run: `pytest -q tests/test_shell.py tests/test_workflows.py -k "capped or 0_3_4 or tool_floor or pin_minimum"`
  Expected: FAIL.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run the suite.** Push, then confirm the `tool-floor` job is green in CI.

- [ ] **Step 5: Commit:** `Tool: minimum 0.3.5, latest capped below 0.4, CI leg at the floor`.

### Task 5: `no-leaks` checks reports for the PIN

**Files:**
- Modify: `.github/workflows/ci.yml` (`no-leaks` job)
- Test: `tests/test_workflows.py`

**Interfaces:**
- **Canary PIN:** the job's token is initialized with user PIN `p11ca-canary-4711` (SoftHSM
  accepts 4-255 characters), and both invocations use it.
- **New final step:** `grep -rIl -- "p11ca-canary-4711"` over both calls' `report-dir`
  outputs. The paths are passed in through env. Any hit gives `::error::PIN found in report
  files` and exit 1.

- [ ] **Step 1: Write the failing test** `test_no_leaks_scans_reports_for_canary_pin`: the
  job's env or `with:` values use the canary PIN, and some run body greps the report dirs for
  it.
- [ ] **Step 2: Run it.** Run: `pytest -q tests/test_workflows.py -k canary`. Expected: FAIL.
- [ ] **Step 3: Implement**, then run actionlint.
- [ ] **Step 4: Run the suite.** After pushing, confirm the `no-leaks` job is green.
- [ ] **Step 5: Commit:** `CI: no-leaks also scans report files for the PIN`.

### Task 6: Correct the docs that are wrong today

**Files:**
- Modify: `README.md`, `examples/self-hosted-hsm.yml`, `examples/multi-os.yml:56`,
  `examples/smoke.yml` (pin fallback)
- Test: `tests/test_workflows.py`

**Required content (exact facts):**
- **The `hardware` advice:** replace it. On real HSMs, start with `marker: smoke` and review the
  test list first (`pkcs11-check list-tests -m <marker>`). Destructive tests need
  `--destructive` in `args`, not `--p11-destructive`. Some tests log in with a wrong PIN on
  purpose: on a token with a low retry limit, use a dedicated test token.
- **The `|| '1234'` fallback:** remove it from every example. Say that an unset secret gives a
  PIN-less run.
- **`self-hosted-hsm.yml`:**
  - remove `so-pin`;
  - add `timeout-minutes: 60` and `concurrency: { group: hsm-${{ github.repository }}, cancel-in-progress: false }`;
  - set `environment: hsm` with a comment about environment-scoped secrets.
- **Failure policy table:** remove "lost coverage" from the regression description. Say that
  tests moving from passed to skipped are not counted as regressions yet (upstream).
- **`multi-os.yml`:** stop downloading `.github/scripts/init_softhsm_token.py` from a ref.
  Initialize the token inline with `softhsm2-util` where available. On Windows, keep the
  download but pin it to a full commit SHA, with a comment saying to update it together with
  the action pin.
- **Quick start:** a complete PR job:
  - `permissions: { contents: read, actions: read }`;
  - `baseline: branch`;
  - a pinned `pkcs11-check-version`;
  - one sentence on why each line is there.
- **Until the tag exists:** a line under the title: "Not yet released: use `@main` or a commit
  SHA until v1.0.0 is tagged." Task 8 removes it at release.
- **New section "Security":**
  - PINs are passed as env and masked only when they come from secrets;
  - reports of public repositories are public (findings included);
  - use environment-scoped secrets for real HSMs;
  - never run the action from `pull_request_target`.

- [ ] **Step 1: Write the failing tests** in `tests/test_workflows.py`:
  - `test_examples_have_no_pin_fallback`: no example contains `|| '1234'`.
  - `test_readme_has_no_hardware_marker_advice`: `README.md` doesn't contain
    `` `hardware` marker`` or `--p11-destructive`.
  - `test_self_hosted_example_bounds_time_and_concurrency`.
  - `test_multi_os_example_pins_helper_by_sha`: any `raw.githubusercontent.com` URL holds a
    40-hex segment.
  - `test_readme_quick_start_has_permissions`: the Quick start block contains `actions: read`.
- [ ] **Step 2: Run them.** Run: `pytest -q tests/test_workflows.py`. Expected: the new tests
  FAIL.
- [ ] **Step 3: Edit the docs and examples.** Run actionlint on `examples/`.
- [ ] **Step 4: Run the suite.** Expected: all pass.
- [ ] **Step 5: Commit:** `Docs: correct real-HSM advice, PIN fallback, coverage claim; complete Quick start; Security section`.

### Task 7: Project files for a public release

**Files:**
- Create: `SECURITY.md`, `CONTRIBUTING.md`
- Modify: `action.yml` (description), `CHANGELOG.md`, `README.md` (Versioning section)
- Test: `tests/test_action_yml.py`, `tests/test_workflows.py`

**Required content:**
- **`SECURITY.md`:**
  - report privately through GitHub's private vulnerability reporting (the owner turns it on
    in Task 8);
  - supported versions: the latest `v1.x`;
  - tool bugs go to pkcs11-check.
- **`CONTRIBUTING.md`:**
  - the design rules (env-only, Bash 3.2, stdlib-only, SHA pins, pristine.sh, red-first);
  - how to run the tests;
  - where test logic belongs (the tool).
- **Versioning policy** (README "Versioning"):
  - inputs, outputs, artifact names and the identity format are the public interface;
  - removing or renaming any of them needs a major version;
  - deprecations warn for at least one minor release;
  - `v1` moves to each `v1.x.y`.
- **`action.yml` description:** under 125 characters:
  `"Test a PKCS#11 module (HSM, token, KMS, PQC) in CI with pkcs11-check: report, gate on regressions, compare."`.
  Recount it after writing.
- **CHANGELOG:** merge "v1.1.0 (unreleased)" into one section, "v1.0.0 (unreleased)". Drop the
  "Breaking changes" heading, since nothing was released before. Keep one "Changed since the
  prototype" list for people who used `@main`.

- [ ] **Step 1: Write the failing tests:**
  - `test_description_under_125_chars`.
  - `test_security_and_contributing_exist`: both files exist and are non-empty.
  - `test_changelog_single_unreleased_section`: exactly one `(unreleased)` heading.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Write the files.**
- [ ] **Step 4: Run the suite.** Expected: all pass.
- [ ] **Step 5: Commit:** `Project: SECURITY, CONTRIBUTING, versioning policy, Marketplace description, one v1.0.0 changelog`.

### Task 8: Hand-off: owner checklist and release (no code)

The executor only prepares this checklist and checks each item that can be read
(`gh api ... GET`). Every action below is the owner's.

Before tagging:
1. Merge the Phase 0 PR.
2. Settings → Code security: turn on private vulnerability reporting.
3. Rulesets:
   - `main`: no force-push or deletion, PR required, status checks required;
   - tags `v*`: only the owner may create, update or delete.
4. Settings → General → turn on immutable releases. Keep `v1` as a plain moving tag, not a
   release.
5. Add the repo description and topics: `pkcs11`, `hsm`, `github-actions`, `testing`,
   `post-quantum`, `softhsm`.
6. Delete the merged branches `v1-small-action-smart-tool`, `v1.1-ci-cd-moments` and
   `roadmap-2026-12-04`.

Release:

7. Remove the "Not yet released" line, and date the CHANGELOG section.
8. Create a draft release `v1.0.0` with notes from the CHANGELOG. Its own report is attached
   by the example flow if the owner wants dogfooding. Then publish it with the Marketplace
   checkbox; categories are Testing and Security.
9. Run `git tag -f v1 v1.0.0 && git push -f origin v1`.

After release:

10. Switch the dogfood repo from `@main` to `@v1`, with an SSH push.
11. Check that `uses: mingulov/pkcs11-check-action@v1` resolves in a fresh workflow.

- [ ] **Step 1:** Run the read-only checks:
  - `gh api repos/mingulov/pkcs11-check-action/rulesets`;
  - `.../private-vulnerability-reporting`;
  - `gh repo view --json description,repositoryTopics`.

  Record each result in the ledger.
- [ ] **Step 2:** Put this checklist, with each check's current status, into the PR
  description and into the final message.
