# Phase 3: Scale and Supply Chain — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** large matrices stay within the GitHub API budget, and what the action installs and
compares against can be verified.

**Architecture:**
- `reference.py` gets bounded lookups, a rate-limit floor and a ref-type check.
- `install.sh` gets a hash-locked path.
- `vectors.py` re-verifies on restore.
- `attach` and the release lookup gain attestations.
- New sub-action `rollup/`.

**Tech Stack:** stdlib Python; Bash 3.2; GitHub REST; `gh attestation` (optional at runtime).

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md`, R3.1-R3.7. Starts
after Phase 2. Task 2 is blocked until the tool publishes lock files (Track U, RU.4).

## Global Constraints

The spec's "Constraints for all phases", plus:
- **Cost cap:** no new feature may raise the API calls per leg beyond R3.1's caps.
- **Verification is additive:** an unverified reference is reported as unverified, and it
  never fails the run.
- **Commands:** the task-done command is `bash -c "pytest -q && ruff check scripts tests"`.

## Review Focus

1. **The API answers 403 with `X-RateLimit-Remaining: 0` mid-lookup:** the lookup stops,
   reports `none-rate-limited`, and is never retried in a loop. Pinned in Task 1.
2. **A tag and a branch with the same name, where the tag's run is newer:** the branch lookup
   ignores it. Pinned in Task 4.
3. **Lock file absent for an explicit older tool version:** the install falls back to an
   unlocked install with a warning, and the pin still works. Pinned in Task 2.
4. **A restored vector cache with one tampered file:** that source is fetched again and the
   others are kept. Pinned in Task 3.
5. **A rollup over legs where some uploaded nothing** (setup failure): those legs are listed
   as "no report". Pinned in Task 6.

---

### Task 1: Bounded reference lookup (R3.1)

**Files:**
- Modify: `scripts/reference.py`:
  - `GitHubApi` counts calls and exposes `calls: int`;
  - `get_json` raises `RateLimited` when `X-RateLimit-Remaining` is below 100 (checked from
    each response's headers, before the next call);
  - `_newest_match` uses `?name=<exact>` for exact matchers and follows `Link: next` for
    prefixes, up to 5 pages.
- Test: `tests/test_reference.py`

- [ ] **Step 1: Failing tests:**
  - `test_call_budget_not_found_le_6`: a fake with 50 identities, 10 runs, nothing matching.
    Assert `api.calls <= 6`.

    Ruling: today's design inspects up to 10 runs. To meet the cap, inspect only the 3 newest
    trusted runs and use `name=` filtering where possible. Ledger it.
  - `test_call_budget_found_le_4`.
  - `test_rate_limit_floor_stops`.
  - `test_prefix_pagination_follows_link_up_to_5`.
  - `test_exact_uses_name_query`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.** Update the README: the per-leg cost is now stated.
- [ ] **Step 4: Run the suite.** Expected: PASS.
- [ ] **Step 5: Commit:** `Reference: bounded API calls, name filter, pagination, rate-limit floor`.

### Task 2: Hash-locked install for pinned versions (R3.2) — blocked on RU.4

**Files:**
- Modify: `scripts/install.sh`. When `pkcs11-check-version` is an explicit version, it
  downloads `pkcs11-check-<v>-requirements.txt` from the tool's GitHub Release with
  `pristine.sh` curl, and installs with
  `--require-hashes --only-binary :all: -r <file>`.
  - **When the asset is missing:** print
    `::warning::no lock file for <v>: installing unlocked` and install as before.
  - **In every case:** write `pip freeze` to `$report_dir/environment.txt`.
- Test: `tests/test_shell.py`

- [ ] **Step 1: Failing tests:**
  - `test_pinned_uses_lock_file`.
  - `test_missing_lock_warns_and_installs`.
  - `test_environment_txt_written`.
  - `test_latest_never_uses_lock`.
- [ ] **Steps 2-5:** run → implement → suite → commit `Install: hash-locked dependencies for pinned tool versions`.

### Task 3: Vectors verified on every restore (R3.3)

**Files:**
- Modify: `scripts/vectors.py`. A new `verify(data_dir, source, manifest) -> bool` checks the
  manifest's SHA-256 values. The `_plan` step runs after restore, re-verifies each source, and
  adds failing sources to the fetch list with a `::warning::`.
- Test: `tests/test_vectors.py`

- [ ] **Steps 1-5:**
  - failing tests: `test_tampered_source_refetched_others_kept` and
    `test_verify_uses_manifest_hashes`;
  - run → implement → suite → commit `Vectors: verify on restore, refetch only what changed`.

### Task 4: Branch references are branches (R3.4)

**Files:**
- Modify: `scripts/reference.py`. `find_branch_reference` checks each candidate run with
  `GET /repos/{repo}/compare/{branch}...{head_sha}`. It accepts the run when `status` is
  `identical` or `behind`, which means the commit is on the branch. Otherwise it skips the
  run with the reason `run is not on branch <b>`. That costs one extra call per accepted
  candidate, within R3.1's budget.
- Test: `tests/test_reference.py`

- [ ] **Steps 1-5:**
  - failing tests: `test_tag_named_like_branch_ignored` and `test_branch_commit_accepted`;
  - run → implement → suite → commit `Reference: only commits on the branch count`.

### Task 5: Attested release evidence (R3.5)

**Files:**
- Modify: `attach/action.yml`:
  - new input `attest` (default `"false"`);
  - when `true`, a step `actions/attest-build-provenance` (SHA-pinned) runs over the zip
    before the upload;
  - it needs `id-token: write` and `attestations: write`, as the README states.
- Modify: `scripts/reference.py`. After `download_asset`, when `gh` is on `PATH`, it runs
  `gh attestation verify <zip> --repo <repo>`. The result goes into the reference description
  (`verified` or `unverified`). A failed verification counts as `unusable`, never as a
  failure.
- Modify: `examples/release-evidence.yml` (`attest: true`, permissions)
- Test: `tests/test_reference.py`, `tests/test_attach.py`, `tests/test_workflows.py`

- [ ] **Steps 1-5:**
  - failing tests:
    - `test_attest_step_gated_by_input`;
    - `test_reference_verified_when_gh_ok` (fake `gh` on `PATH`);
    - `test_reference_unusable_when_verify_fails`;
    - `test_unverified_without_gh`;
  - run → implement → suite → commit `Release evidence: optional build-provenance attestation, verified on lookup`.

### Task 6: Smaller reference extraction and the `rollup` sub-action (R3.6, R3.7)

**Files:**
- Modify: `scripts/reference.py`. `safe_extract(zip_path, dest, keep={"results.json","identity.txt","report.jsonl"}, cap=2 GiB)`
  streams entries and skips the rest.
- Create:
  - `rollup/action.yml`: inputs `pattern` (default `pkcs11-check-*`) and `fail-on`
    (default `"fail"`); outputs `worst` and `legs`;
  - `scripts/rollup.py`: downloads matching artifacts of this run with download-artifact
    `pattern:` and `merge-multiple: false`, reads each `results.json`, `identity.txt` and the
    summary verdict file, and writes one table to the job summary. Legs listed by the `legs`
    input without an artifact appear as "no report".
- Modify: `scripts/report.py`. Writes `verdict.json` (code, message, reference status) into
  the report dir for rollup to read.
- Modify: `.github/workflows/provider-matrix.yml` (a final `needs: provider` job that uses
  `./rollup`), `README.md`
- Test: `tests/test_reference.py`, `tests/test_rollup.py` (new), `tests/test_workflows.py`

- [ ] **Steps 1-5:**
  - failing tests:
    - `test_extract_keeps_only_needed`;
    - `test_rollup_table_and_worst`;
    - `test_rollup_missing_leg_listed`;
    - `test_verdict_json_written`;
  - run → implement → suite → push and confirm green → commit `Rollup sub-action; references keep only what is compared`.
