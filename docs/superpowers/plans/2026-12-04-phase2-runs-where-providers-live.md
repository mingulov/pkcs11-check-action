# Phase 2: Runs Where Providers Live — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:**
- **Where it runs:** the action works in `container:` jobs, on non-Ubuntu Linux and on
  self-hosted runners without a tool cache.
- **Cost:** it stops paying the tool install and the vector fetch again on every call.

**Architecture:**
- **New script `scripts/python.sh`:** picks the interpreter. The setup-python step becomes
  conditional on it.
- **`install.sh`:** gains venv reuse and an actions/cache restore and save around it, with the
  key built by a new `scripts/toolcache.py`.
- **`vectors.py`:** gains per-source cache keys with a stable path, and a data-dir lock.

**Tech Stack:** Bash 3.2; stdlib Python; actions/cache (owner approved, including the tool
install); uv as the last-resort Python.

**Spec:** `docs/superpowers/specs/2026-12-04-requirements-all-phases.md`, R2.1-R2.6. Starts
after Phase 1 is merged.

## Global Constraints

The spec's "Constraints for all phases", plus:
- **The caller's Python is never modified:** no `GITHUB_PATH` or `GITHUB_ENV` writes for
  Python.
- **uv:** downloaded only as a pinned version with a SHA-256 checked before it runs.
- **Cache keys:** contain no absolute paths.
- **Commands:** the task-done command is `bash -c "pytest -q && ruff check scripts tests"`.

## Review Focus

1. **Alpine or musl containers:** no glibc, so setup-python and uv's standalone Python fail.
   The action reports "unsupported: musl" clearly instead of a stack trace. Pinned in Task 1.
2. **Self-hosted runners that do have setup-python but an old system python3 (3.9):** the
   choice falls through correctly. Pinned in Task 1.
3. **Cache restore that reports a hit, but the venv's interpreter no longer exists** (runner
   image update): detected, rebuilt and reported. Pinned in Task 2.
4. **Two jobs on one self-hosted host sharing a data dir:** the second waits for the lock and
   then reuses the data. If it is still locked after the timeout, it fails with the lock
   path. Pinned in Task 3.
5. **Windows paths in cache paths:** the restore path is built from `RUNNER_TEMP` with forward
   slashes, and the key holds no path. Pinned in Task 2.

---

### Task 1: Interpreter selection (R2.1, R2.2)

**Files:**
- Create: `scripts/python.sh`. Outputs `python=<path>` and
  `source=setup-python|system|uv|input`, or an `::error::` with exit 2.
- Modify: `action.yml`:
  - new input `python` (default `""`): a path to a Python 3.12+ interpreter;
  - new step `pick-python` before setup-python;
  - setup-python runs only when
    `steps.pick-python.outputs.source == 'setup-python'`;
  - the install step uses `steps.pick-python.outputs.python || steps.py.outputs.python-path`.
- Modify: `README.md` ("Where it runs" table; the `python` input)
- Test: `tests/test_shell.py`, `tests/test_action_yml.py`

**Interfaces:**
- **Decision in `python.sh`:**
  1. `P11CA_PYTHON` is set: it must run and report 3.12 or newer, or exit 2.
  2. Use `setup-python` when the runner can run it: `RUNNER_ENVIRONMENT=github-hosted`, and
     not inside a container (no `/.dockerenv`, and `/proc/1/cgroup` doesn't mention docker or
     containerd).
  3. Use `python3`, then `python`, if either is 3.12 or newer.
  4. Use uv: download a pinned uv release for the OS and architecture into
     `$RUNNER_TEMP/p11ca-uv`, verify its SHA-256 from a table in the script, and run
     `uv python install 3.13`.
  5. On a musl libc (`ldd --version 2>&1 | grep -qi musl`), print
     `::error::unsupported: musl libc (Alpine); use a glibc-based image` and exit 2.

- [ ] **Step 1: Failing tests** (fake interpreters on `PATH`, fake files for the container
  detection):
  - `test_python_input_wins`.
  - `test_python_input_too_old_exits_2`.
  - `test_hosted_uses_setup_python`.
  - `test_container_uses_system_python_312`.
  - `test_system_39_falls_to_uv`. Uses a fake uv download through a `P11CA_UV_URL` override
    pointing at a local file, with a SHA from the test.
  - `test_uv_sha_mismatch_exits_2`.
  - `test_musl_unsupported`.
  - `test_action_setup_python_conditional`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the suite.** Expected: PASS.
- [ ] **Step 5: Commit:** `Python: setup-python, else system 3.12+, else pinned uv; containers supported`.

### Task 2: Tool venv reuse and cache (R2.3)

**Files:**
- Create: `scripts/toolcache.py`, with:
  - `cache_key(os, arch, py_version, tool_spec, resolved_hash) -> str`, which gives
    `p11ca-tool-<os>-<arch>-py<maj.min>-<sha256(tool_spec + resolved_hash)[:16]>`;
  - `venv_ok(venv: Path) -> bool`, true when the interpreter runs and
    `importlib.metadata.version("pkcs11-check")` matches.
- Modify: `scripts/install.sh`:
  - the venv path is `$RUNNER_TEMP/p11ca-venv/<key>`;
  - an existing venv that passes `venv_ok` is reused, and the step prints
    `install: reused`;
  - outputs: `cache-key`, `venv`, `reused=true|false`.
- Modify: `action.yml`:
  - new input `cache` (default `"true"`);
  - an `actions/cache/restore` step before install and a `save` step after it (when
    `reused == 'false'`), both with `path: ${{ runner.temp }}/p11ca-venv` and
    `key: steps.install-plan.outputs.cache-key`;
  - an `install-plan` step that computes the key without installing.
- Test: `tests/test_toolcache.py` (new), `tests/test_shell.py`, `tests/test_action_yml.py`

- [ ] **Step 1: Failing tests:**
  - `test_key_has_no_path`.
  - `test_key_changes_with_tool_version`.
  - `test_key_changes_with_python_minor`.
  - `test_venv_ok_false_when_interpreter_missing`.
  - `test_install_reuses_valid_venv`: the fake pip is not called the second time.
  - `test_install_rebuilds_broken_venv`.
  - `test_action_cache_steps_present_and_gated_by_input`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.** The resolved hash for `latest` is the hash of the pip `--dry-run
  --report` output, run inside `pristine.sh`. If pip is too old for `--report`, the hash is
  the tool spec plus the date (YYYY-MM-DD), so the cache is daily.
- [ ] **Step 4: Run the suite.** In CI, assert that the second call in `vectors-reuse` prints
  `install: reused`.
- [ ] **Step 5: Commit:** `Install: reuse the tool venv within a job and cache it across jobs`.

### Task 3: Per-source vector cache and data-dir lock (R2.4)

**Files:**
- Modify: `scripts/vectors.py`:
  - `cache_key(runner_os, source, pin) -> str` for one source;
  - the plan outputs one key per source as JSON;
  - `data_lock(path: Path, timeout_s: int = 600)`, a context manager around an atomic
    `mkdir` lock with a pid file and stale-lock detection (dead pid on the same host).
- Modify: `action.yml`: the restore and save steps loop over the sources. Each source keeps a
  single cache step with a multi-line `path`, because composite actions can't loop. The plan
  emits newline-joined paths, and the key is the combined per-source keys joined by `+`, so a
  change in one source leaves the others' entries valid. Rule: when the combined approach
  can't keep per-source validity, keep one cache step per known source (the manifest has 3),
  each gated on whether the source was requested.
- Test: `tests/test_vectors.py`

- [ ] **Step 1: Failing tests:**
  - `test_per_source_key_independent_of_other_sources`.
  - `test_key_has_no_absolute_path`.
  - `test_lock_waits_then_proceeds`: uses a thread.
  - `test_lock_timeout_message_names_path`.
  - `test_stale_lock_with_dead_pid_is_taken`.
- [ ] **Step 2: Run the tests.** Expected: FAIL.
- [ ] **Step 3: Implement.** Use one cache step per source (three steps, each gated).
  Ledger the ruling.
- [ ] **Step 4: Run the suite.** CI's `vectors-warm` and `vectors-reuse` jobs stay green, and
  the cache list shows one entry per source.
- [ ] **Step 5: Commit:** `Vectors: per-source cache entries with stable paths, data-dir lock`.

### Task 4: Time limits and concurrency in HSM docs (R2.5)

**Files:**
- Modify: `examples/network-hsm.yml`, `examples/self-hosted-hsm.yml`, `README.md` ("Time
  limits" note: composite steps can't time out, so set `timeout-minutes` on the job, use
  `--timeout` in `args` for each test file, and use `concurrency` for each shared HSM)
- Test: `tests/test_workflows.py::test_hsm_examples_bound_time_and_concurrency`

- [ ] **Steps 1-5:** failing test → run → edit → suite → commit:
  `Docs: time limits and concurrency for HSM examples`.

### Task 5: CI legs for containers and a bare self-hosted shape (R2.6)

**Files:**
- Modify: `.github/workflows/ci.yml`:
  - new job `containers`, a matrix over `fedora:latest`, `debian:12` and `almalinux:9`, each
    with `container:`:
    1. install `softhsm` and `python3` from the distro;
    2. init a token;
    3. run the action;
    4. assert `result` and that `pick-python.source` is `system` or `uv`;
  - new job `no-toolcache`: ubuntu, with `RUNNER_TOOL_CACHE` pointed at an empty directory
    and `python: /usr/bin/python3` given explicitly, to simulate a self-hosted runner.
- Test: `tests/test_workflows.py::test_ci_has_container_legs`

- [ ] **Steps 1-5:** failing test → run → add jobs → push and confirm green →
  `CI: container and bare-runner legs`.
