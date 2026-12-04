# pkcs11-check-action v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn pkcs11-check-action into a small, safe, tested composite action. It must:
- handle any input value safely;
- have no side effects on the caller's job;
- report accurately;
- cache KAT vectors automatically;
- support baseline gating, plus a `compare` sub-action for two-backend parity.

**Architecture:** `action.yml` only wires steps together. Logic lives in shipped scripts, each
with an env-only interface:
- `scripts/report.py` and `scripts/vectors.py`: stdlib Python, unit-tested.
- `scripts/*.sh`: small bash helpers, shellcheck-clean.

Behavior is proven by end-to-end CI jobs on a pull request, each regression test pushed red
before its fix.

**Tech Stack:** GitHub composite actions; bash (Git Bash on Windows); Python 3.12+ stdlib;
pytest and ruff (dev only); actionlint, shellcheck and zizmor (CI only); pkcs11-check from PyPI.

**Spec:** `docs/superpowers/specs/2026-12-03-pkcs11-check-action-v1-design.md`.

## Global Constraints

- **Inputs:** exactly these 13 on the main action: `module`, `pin` (`1234`), `so-pin` (`""`),
  `slot` (`0`), `marker` (`smoke`), `match` (`""`), `fetch-data` (`""`), `args` (`""`),
  `baseline` (`""`), `fail-on-findings` (`true`), `upload-artifacts` (`true`),
  `artifact-name` (`""`), `pkcs11-check-version` (`latest`).
- **Outputs:**
  - Existing: `exit-code`, `result`, `report-dir`, `passed`, `failed`, `crashed`, `timeout`,
    `xfailed`, `skipped`, `total`.
  - New: `xpassed`, `error`, `incomplete`, `regressions`, `vectors`, `tool-version`,
    `artifact-name`, `artifact-url`.
- **No `${{ … }}` inside any `run:` body** in `action.yml` or `compare/action.yml`. Values reach
  scripts only through step `env:` with the `P11CA_` prefix.
- **Never write to `GITHUB_ENV` or `GITHUB_PATH`.**
- **Pristine environment for network work.** Install and fetch run with `LD_LIBRARY_PATH`,
  `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `PYTHONPATH` and `PYTHONHOME` *unset*
  (not set to empty). Proxy and CA-bundle variables are kept.
- **Python:** `actions/setup-python` with `python-version: "3.13"` and
  `update-environment: false`. The tool lives in a venv under
  `$RUNNER_TEMP/pkcs11-check-action/<n>/venv`.
- **Report dir:** `$RUNNER_TEMP/pkcs11-check-action/<n>/report`. `<n>` is the first free
  integer, starting at 1, claimed with `mkdir`.
- **Vector cache key:** `pkcs11-check-vectors-v1-<os lowercased>-<sorted sources joined by
  "-">-<first 16 hex of sha256(sources.toml bytes)>`.
- **Boolean inputs** accept only `true` or `false`. Anything else fails in the prepare step with
  exit 2.
- **Tool facts relied on:** exit codes 0/1/2/3; `--interface` is CLI-only; the data dir comes
  from `PKCS11_CHECK_DATA_DIR`, else `~/.local/share/pkcs11-check/data`; `sources.toml` lives
  at `pkcs11_check/testcases/data/sources.toml`; `fetch-data` takes one source per call and
  accepts `--data-dir`.
- **Git:** commits carry no attribution trailers. All work is on branch
  `v1-small-action-smart-tool`, in a PR to `main`.

## Review Focus

1. **Non-ASCII nodeids or reasons under a Windows console code page.** Annotation printing
   must not raise `UnicodeEncodeError`. Test: `test_main_summarize_non_ascii_cp1252` (Task 2).
2. **Module path with a space, or a relative `./build/x.so`.** Doctor and test must receive it
   as one argv word. Test: `test_run_sh_module_with_space` (Task 4) and the hostile-inputs CI
   job (Task 5).
3. **Truncated or partial artifacts after a cancelled run:**
   - `results.json` that is invalid JSON gives zeros, `result=error` and no crash;
   - a `report.jsonl` whose last line is cut off still yields the failing tests before it.
   Tests: `test_load_counts_invalid_json`, `test_failing_nodeids_truncated_last_line` (Task 1).
4. **Windows layout.** The venv executable is `Scripts/pkcs11-check.exe`, and report paths
   contain backslashes. The Windows matrix leg asserts that `tool-version` is non-empty and
   `report-dir/results.json` exists (Task 5).
5. **`baseline` as a relative path, or as the directory `download-artifact` produced.** It
   resolves against `GITHUB_WORKSPACE`, and a directory means `<dir>/results.json`. Tests:
   `test_resolve_results_path_dir`, `test_prepare_baseline_relative` (Tasks 2 and 4), and the
   directory form in the baseline CI job (Task 8).

---

### Task 1: `report.py` parsing core and test tooling

**Files:**
- Create: `scripts/report.py`, `tests/conftest.py`, `tests/test_report_parse.py`,
  `tests/fixtures/apt-smoke/results.json`, `tests/fixtures/apt-smoke/quality.json`,
  `pyproject.toml`
- Move: `scripts/init_softhsm_token.py` → `.github/scripts/init_softhsm_token.py`;
  `scripts/create-test-mirror.sh` → `.github/scripts/create-test-mirror.sh`. Update the
  references in `.github/workflows/provider-matrix.yml`, `.github/workflows/ci.yml` and
  `README.md`. In `create-test-mirror.sh`, `ACTION_REPO` becomes `../..`.
- Modify: `.github/workflows/ci.yml`. Add a `unit` job (Python 3.12 and 3.13 matrix) running
  `pip install pytest ruff pkcs11-check`, `ruff check scripts tests` and `pytest -q`. Change the
  syntax step to run `python -m py_compile` on `.github/scripts/init_softhsm_token.py`.

**Interfaces:**
- Produces (`scripts/report.py`, stdlib only):
  - `COUNT_KEYS = ("passed", "failed", "crashed", "timeout", "xfailed", "xpassed", "skipped", "error", "total")`
  - `load_counts(results_path: Path) -> tuple[dict[str, int], bool]`: the counts for every
    COUNT_KEY (0 when absent or not an int), and `incomplete`. `incomplete` is
    `summary.incomplete is True`, or any unit with `completion_verified is False`. A missing or
    invalid file gives all zeros and `False`.
  - `result_from_exit(exit_code: str) -> str`: `"0"` gives `pass`, `"1"` gives `findings`,
    anything else gives `error`.
  - `failing_nodeids(report_jsonl: Path, results_path: Path) -> list[str]`
  - `escape_annotation(text: str) -> str`
  - `escape_cell(text: str) -> str`
  - `read_quality(quality_path: Path) -> tuple[list[tuple[int, str, str]], list[str]]`: up to 5
    skip rows `(count, category, reason[:120])` and up to 10 warnings (each `[:200]`). Any
    surprise gives `([], [])`.
- `tests/conftest.py` puts `scripts/` on `sys.path`. It provides
  `write_run(tmp_path, summary: dict, units: list[dict], records: list[dict | str]) -> Path`,
  which writes `results.json` and `report.jsonl` (string records are written raw) and returns
  the directory.

- [ ] **Step 1: Copy fixtures.** Take `results.json` and `quality.json` from the
  `matrix-softhsm2-apt` artifact of provider-matrix run 47084642722
  (`gh run download 47084642722 -R mingulov/pkcs11-check-action -n matrix-softhsm2-apt`).

- [ ] **Step 2: Write the failing tests** in `tests/test_report_parse.py`:
  - `test_load_counts_real_fixture`: counts `passed == 122`, `skipped == 11`, `total == 133`,
    `xpassed == 0`, `error == 0`; incomplete is `False`.
  - `test_load_counts_missing_file`: all COUNT_KEYS are 0; incomplete is `False`.
  - `test_load_counts_invalid_json`: file content `{"summary": {` gives all zeros.
  - `test_load_counts_unverified_unit`: a unit with `"completion_verified": false` gives
    incomplete `True`.
  - `test_result_from_exit`: `"0"` gives `pass`, `"1"` gives `findings`, `"2"`, `"3"` and `""`
    give `error`.
  - `test_failing_nodeids_dedup_and_filter`. Records:
    - `TestReport` setup failed `a::x`;
    - `TestReport` call failed `a::x`;
    - `TestReport` call failed `b::y`;
    - `CollectReport` failed `c`;
    - `TestReport` call passed `d::z`.

    Units: `{"target": "e.py", "status": "crashed"}` and `{"target": "f.py", "status": "passed"}`.
    Result: `["a::x", "b::y", "e.py [crashed]"]`.
  - `test_failing_nodeids_unit_statuses`: `timeout` and `crash_limited` units are included with
    their status suffix.
  - `test_failing_nodeids_truncated_last_line`: valid failed `a::x`, then the raw line
    `{"$report_type": "TestReport", "nodeid": "b` gives `["a::x"]`.
  - `test_escape_annotation`: `"50% a\r\nb"` gives `"50%25 a%0D%0Ab"`.
  - `test_escape_cell`: `"a|b\nc"` gives `"a\\|b c"`.
  - `test_read_quality_real_fixture`: returns lists. Every skip row is a 3-tuple whose first
    element is an int.
  - `test_read_quality_garbage`: file content `[1, 2]` gives `([], [])`.

- [ ] **Step 3: Run them.** `pytest -q tests/test_report_parse.py`. Expected: FAIL with
  `ModuleNotFoundError: report`.

- [ ] **Step 4: Implement the Task 1 functions** in `scripts/report.py`. Port the existing
  inline logic from `action.yml` lines 180–283. Stream `report.jsonl` line by line and never
  read it whole. Filter on `record.get("$report_type") == "TestReport"`. Deduplicate with an
  ordered dict.

- [ ] **Step 5: Run them.** `pytest -q && ruff check scripts tests`. Expected: all pass, no
  lint errors.

- [ ] **Step 6: Commit.** `git add -A && git commit -m "report.py: parsing core extracted from action.yml, unit tests, CI unit job"`

### Task 2: `report.py` summary, policy and CLI

**Files:**
- Modify: `scripts/report.py`
- Create: `tests/test_report_policy.py`, `tests/test_report_summary.py`

**Interfaces:**
- Consumes: everything from Task 1.
- Produces:
  - `resolve_results_path(path: Path) -> Path`: a directory means `path / "results.json"`.
  - `baseline_shape_ok(path: Path) -> bool`: true only for a JSON object with a dict
    `summary` and a list `units`.
  - `tool_version_of(results_path: Path) -> str | None`: `provenance.framework.version`.
  - `missing_vectors(results_path: Path, requested: list[str]) -> list[str]`: requested names
    whose `provenance.test_data[*].present` is `False`.
  - `doctor_tail(path: Path, lines: int = 40) -> str`
  - `decide(exit_code: str, fail_on_findings: bool, baseline_set: bool, baseline_exit: str, incomplete: bool) -> tuple[int, str]`
  - `@dataclass SummaryContext`, with fields:
    - `result: str`, `exit_code: str`, `counts: dict[str, int]`, `incomplete: bool`;
    - `module: str`, `slot: str`, `marker: str`, `tool_version: str`;
    - `failing: list[str]`, `skip_rows: list[tuple[int, str, str]]`, `warnings: list[str]`;
    - `doctor_failed: bool`, `doctor_text: str`;
    - `baseline_path: str`, `baseline_exit: str`, `baseline_text: str`, `baseline_version: str | None`;
    - `vectors: str`, `missing_vectors: list[str]`.
  - `build_summary(ctx: SummaryContext) -> str`
  - `main(argv: list[str] | None = None) -> int`, with subcommands:
    - `summarize`: env `P11CA_REPORT_DIR`, `P11CA_EXIT_CODE`, `P11CA_MODULE`, `P11CA_SLOT`,
      `P11CA_MARKER`, `P11CA_TOOL_VERSION`, `P11CA_FETCH_DATA` (resolved space-separated
      sources), `P11CA_VECTORS`, `P11CA_BASELINE`, `P11CA_BASELINE_EXIT`,
      `P11CA_DOCTOR_OUTCOME`, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`. It writes the outputs
      (every COUNT_KEY, plus `result`, `incomplete`=`true|false`,
      `regressions`=`true|false|""`, `vectors`), the summary and the annotations, and returns 0.
    - `policy`: env `P11CA_EXIT_CODE`, `P11CA_FAIL_ON_FINDINGS`, `P11CA_BASELINE`,
      `P11CA_BASELINE_EXIT`, `P11CA_INCOMPLETE`, `P11CA_ARTIFACT_URL`. It appends the artifact
      link to the summary, prints the message (as `::error::` when failing), and returns the
      `decide()` code.
    - `baseline-check PATH`: returns 0 when the shape is OK. Otherwise it prints
      `::error::baseline <path> is not a pkcs11-check results.json` and returns 2.
  - `main()` calls `sys.stdout.reconfigure(encoding="utf-8", errors="replace")` first.

**`decide` rules, in order** (gating = `baseline_set or fail_on_findings`):
1. Empty `exit_code` gives `(1, "pkcs11-check did not run (a previous step failed)")`.
2. `"2"` or `"3"` gives `(int(code), …)`.
3. Any other code that isn't `"0"`/`"1"` gives `(2, …)`.
4. When `baseline_set` and `baseline_exit` is not in `{"0", "1"}`, the result is
   `(2, "baseline comparison invalid")`.
5. `incomplete` and gating gives `(1, "run incomplete: evidence lost")`.
6. When `baseline_set`:
   - `baseline_exit == "1"` and `fail_on_findings` gives
     `(1, "regressions vs baseline")`;
   - `baseline_exit == "1"` without `fail_on_findings` gives
     `(0, "regressions vs baseline (not gating)")`;
   - otherwise `(0, "no regressions vs baseline")`.
7. `"1"` and `fail_on_findings` gives `(1, "findings")`. `"1"` alone gives
   `(0, "findings (fail-on-findings is false)")`. `"0"` gives `(0, "clean")`.

- [ ] **Step 1: Write the failing policy tests** in `test_report_policy.py`, one parametrized
  case per row, asserting only the code:
  - `("",T,F,"",F) → 1`, `("2",T,F,"",F) → 2`, `("3",F,F,"",F) → 3`, `("7",T,F,"",F) → 2`
  - `("0",T,T,"2",F) → 2`, `("1",T,T,"0",T) → 1`, `("1",F,T,"0",T) → 1`,
    `("1",F,F,"",T) → 0`, `("1",T,F,"",T) → 1`
  - `("1",T,T,"1",F) → 1`, `("1",F,T,"1",F) → 0`, `("0",T,T,"0",F) → 0`, `("1",T,T,"0",F) → 0`
  - `("1",T,F,"",F) → 1`, `("1",F,F,"",F) → 0`, `("0",T,F,"",F) → 0`

  Also:
  - `test_baseline_shape_ok`: `{"summary": {}, "units": []}` gives True; `{"x": 1}`, `[]` and
    invalid JSON give False.
  - `test_resolve_results_path_dir`: a directory gives `dir/results.json`; a file is returned
    unchanged.
  - `test_tool_version_of_real_fixture`: `"0.3.2"`.
  - `test_missing_vectors`: provenance `test_data` with `cctv` `present: false` and
    `wycheproof` `present: true`, requested `["cctv", "wycheproof"]`, gives `["cctv"]`.

- [ ] **Step 2: Write the failing summary and CLI tests** in `test_report_summary.py`:
  - `test_summary_header_and_counts`: the summary contains `## pkcs11-check: findings (exit 1)`,
    the module basename, `| xpassed |` and `| error |` rows, and `pkcs11-check 0.3.2`.
  - `test_summary_escapes_pipe_in_reason`: a skip reason `a|b` renders as `a\|b`.
  - `test_summary_doctor_tail_only_on_failure`: `doctor_failed=True` gives a `<details>` block
    with the text; `False` gives no `<details>`.
  - `test_summary_baseline_version_warning`: a baseline version `0.3.1` vs current `0.3.2`
    mentions both versions.
  - `test_summary_incomplete_banner`: `incomplete=True` puts `incomplete` in the first 3 lines.
  - `test_summary_missing_vectors_warning`: names the missing source.
  - `test_main_summarize_writes_outputs`. With `write_run` and env set, `GITHUB_OUTPUT`
    contains:
    - `result=findings`, `failed=1`, `incomplete=false`;
    - `regressions=` (empty, no baseline);
    - `vectors=none`.
  - `test_main_summarize_regressions_true`: `P11CA_BASELINE` set and
    `P11CA_BASELINE_EXIT=1` give `regressions=true`.
  - `test_main_summarize_missing_results`: no files gives `result=error`, `total=0`, return 0.
  - `test_main_summarize_non_ascii_cp1252`: a failing nodeid `t::x[π]`; run `report.py` as a
    subprocess with `PYTHONIOENCODING=cp1252`. Exit 0, and the summary file contains `π`.
  - `test_main_policy_returns_decide_code`: exit `1`, fail-on-findings `true` returns 1, and
    stdout has `::error::`.
  - `test_main_baseline_check_bad_shape`: returns 2.

- [ ] **Step 3: Run them.** `pytest -q`. Expected: FAIL on the missing functions.

- [ ] **Step 4: Implement** the Task 2 functions and `main` in `scripts/report.py`. Summary
  layout follows the spec's Reporting section:
  - caps of 20 failing tests in the summary and 10 in the annotation;
  - annotation titles `pkcs11-check results` and `pkcs11-check failing tests`;
  - all files opened with `encoding="utf-8"`.

- [ ] **Step 5: Run them.** `pytest -q && ruff check scripts tests`. Expected: PASS.

- [ ] **Step 6: Commit.** `git commit -am "report.py: summary, failure policy (baseline + incomplete), CLI"` (add the new test files first).

### Task 3: `vectors.py`

**Files:**
- Create: `scripts/vectors.py`, `tests/test_vectors.py`

**Interfaces:**
- Produces:
  - `PRISTINE_DROP = ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "OPENSSL_CONF", "OPENSSL_MODULES", "PYTHONPATH", "PYTHONHOME")`
  - `parse_sources(value: str, known: list[str]) -> list[str]`: `all` means `known`. Otherwise
    split on commas and whitespace, deduplicate, keep order. An empty value gives `[]`. An
    unknown name raises `ValueError("unknown vector source: <name> (known: <a, b>)")`.
  - `manifest_path() -> Path`:
    `importlib.resources.files("pkcs11_check") / "testcases" / "data" / "sources.toml"`.
  - `load_manifest(path: Path) -> dict[str, dict[str, object]]`, using `tomllib`.
  - `cache_key(runner_os: str, sources: list[str], manifest_bytes: bytes) -> str`, in the
    Global Constraints format.
  - `default_data_dir(env: Mapping[str, str]) -> Path`
  - `stale_sources(data_dir: Path, sources: list[str], manifest: Mapping[str, Mapping[str, object]]) -> list[str]`:
    a source is current when `data_dir/<name>` is a directory and
    `versions.json[name]["commit"] == manifest[name]["commit"]`. Mark this function with the
    comment `# Bridge until pkcs11-check#132: replace with fetch-data --status --output json`.
  - `pristine_env(env: Mapping[str, str]) -> dict[str, str]`
  - `fetch_sources(tool: str, sources: list[str], data_dir: Path, attempts: int = 3, delays: tuple[float, ...] = (15, 45), run=subprocess.run, sleep=time.sleep) -> list[str]`:
    returns the sources still failing. Each call is
    `[tool, "fetch-data", name, "--data-dir", str(data_dir)]`, made with `env=pristine_env(os.environ)`.
  - `main(argv) -> int`, with subcommands:
    - `plan`: env `P11CA_FETCH_DATA`, `RUNNER_OS`, optional `PKCS11_CHECK_DATA_DIR`. Writes
      `sources`, `key`, `data-dir` and `vectors` (`present` | `missing`) to `GITHUB_OUTPUT`.
      An unknown source prints `::error::` and returns 2.
    - `fetch`: env `P11CA_BIN`, `P11CA_SOURCES`, `P11CA_DATA_DIR`. If nothing is stale, writes
      `vectors=restored`. Otherwise fetches; on success writes `vectors=fetched` and returns 0;
      on failure prints `::error::fetch-data failed for: …` and returns 1.

- [ ] **Step 1: Write the failing tests** in `tests/test_vectors.py`:
  - `test_parse_sources_all`, `test_parse_sources_list` (`"cctv, wycheproof cctv"` gives
    `["cctv", "wycheproof"]`), `test_parse_sources_empty`, and `test_parse_sources_unknown`
    (raises, and the message contains `nope`).
  - `test_cache_key`: `cache_key("Linux", ["wycheproof", "cctv"], b"x")` equals
    `"pkcs11-check-vectors-v1-linux-cctv-wycheproof-" + sha256(b"x").hexdigest()[:16]`.
  - `test_default_data_dir_env` and `test_default_data_dir_home`.
  - `test_stale_sources`, four cases:
    - matching commit and existing dir gives `[]`;
    - a missing dir gives `["cctv"]`;
    - a different commit gives `["cctv"]`;
    - a corrupt `versions.json` gives `["cctv"]`.
  - `test_pristine_env_drops`: drops all six PRISTINE_DROP keys and keeps `HTTPS_PROXY`.
  - `test_fetch_sources_retries_then_succeeds`: a fake `run` returning exit code 1 then 0 is
    called twice; `sleep` gets `15`; result `[]`.
  - `test_fetch_sources_gives_up`: always 1 means 3 calls and result `["cctv"]`.
  - `test_fetch_sources_command_shape`: `argv == [tool, "fetch-data", "cctv", "--data-dir", str(d)]`,
    and `OPENSSL_CONF` is absent from `env`.
  - `test_manifest_path_real` (skip if `pkcs11_check` isn't importable): the file exists, and
    `load_manifest` has a `wycheproof` key with a `commit`.
  - `test_main_plan_outputs`: in a temp data dir with `cctv` current (a fake `versions.json`
    matching the real manifest), `vectors=present`.

- [ ] **Step 2: Run them.** `pytest -q tests/test_vectors.py`. Expected: FAIL.
- [ ] **Step 3: Implement `scripts/vectors.py`.**
- [ ] **Step 4: Run them.** `pytest -q && ruff check scripts tests`. Expected: PASS.
- [ ] **Step 5: Commit.** `git add -A && git commit -m "vectors.py: sources, cache key, freshness bridge, fetch with retry"`

### Task 4: Shell helpers

**Files:**
- Create: `scripts/pristine.sh`, `scripts/prepare.sh`, `scripts/install.sh`, `scripts/run.sh`,
  `tests/test_shell.py`
- Modify: `.github/workflows/ci.yml`. The `validate` job runs
  `shellcheck scripts/*.sh .github/scripts/*.sh`.

**Interfaces:**
- **`pristine.sh CMD…`:** `exec env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u OPENSSL_CONF -u OPENSSL_MODULES -u PYTHONPATH -u PYTHONHOME "$@"`.
- **`prepare.sh`** (no args). Env:
  - inputs: `P11CA_FAIL_ON_FINDINGS`, `P11CA_UPLOAD`, `P11CA_BASELINE`, `P11CA_ARTIFACT_NAME`,
    `P11CA_UNIQUE` (see Task 5);
  - runner: `RUNNER_TEMP`, `GITHUB_JOB`, `RUNNER_OS`, `RUNNER_ARCH`, `GITHUB_WORKSPACE`,
    `GITHUB_OUTPUT`.

  Writes outputs `invocation`, `work-dir`, `report-dir`, `artifact-name` and `baseline`
  (absolute, or empty).
  - The auto name is `pkcs11-check-<job>-<os>-<arch>-<unique>`, lowercased, plus `-<n>` when
    `n > 1`.
  - A non-boolean input prints `::error::<input> must be true or false, got '<v>'` and exits 2.
  - A set-but-missing baseline prints `::error::baseline not found: <path>` and exits 2.
- **`install.sh PYTHON VERSION VENV_DIR`:**
  - Creates the venv and runs `pip install pkcs11-check` (or `==VERSION`), with
    `PIP_DISABLE_PIP_VERSION_CHECK=1` and no self-upgrade.
  - The executable is `VENV/Scripts/pkcs11-check.exe` when `RUNNER_OS=Windows`, else
    `VENV/bin/pkcs11-check`.
  - Writes outputs `bin`, `python` and `tool-version` (the version number only, e.g. `0.3.2`).
- **`run.sh doctor|test`.** Env: `P11CA_BIN`, `P11CA_MODULE`, `P11CA_SLOT`, `P11CA_PIN`,
  `P11CA_SO_PIN`, `P11CA_MARKER`, `P11CA_MATCH`, `P11CA_ARGS`, `P11CA_DATA_DIR`,
  `P11CA_REPORT_DIR`.
  - Exports `P11TEST_PIN`, `P11TEST_SO_PIN` and `PKCS11_CHECK_DATA_DIR` only when their
    `P11CA_` source is non-empty.
  - Splits `P11CA_ARGS` with `read -r -a`, so there is no globbing.
  - `doctor`: `--module M --slot S` plus `--interface X` when found in the args, in any of the
    forms `--interface X`, `--interface=X` or `-i X`. Output goes through `tee` to
    `doctor.txt`, and the doctor's exit code is preserved.
  - `test`: the spec's argument array. Writes the `exit-code` output and exits 0.
  - With `P11CA_DRY_RUN=1`, prints the argv one word per line and runs nothing.

- [ ] **Step 1: Write the failing tests** in `tests/test_shell.py`, running each script via
  `bash` as a subprocess. Skip on Windows hosts.
  - `test_run_sh_module_with_space`: the dry-run test argv has `--module` followed by exactly
    `/tmp/a b/m.so`.
  - `test_run_sh_args_no_glob`: `P11CA_ARGS="--match *"` keeps `*` literal, with a temp cwd
    containing files.
  - `test_run_sh_interface_forwarded`: each of the three spellings, with `P11CA_ARGS` such as
    `"--timeout 300 -i 2.40"`, gives a doctor argv ending in `--interface`, `2.40`.
  - `test_run_sh_pin_not_exported_when_empty`: with `P11CA_PIN=""` and an ambient
    `P11TEST_PIN=amb`, the dry run with `P11CA_DRY_RUN_ENV=1` prints `P11TEST_PIN=amb`.
  - `test_prepare_bool_validation`: `P11CA_FAIL_ON_FINDINGS=yes` exits 2.
  - `test_prepare_invocations_distinct`: two runs with the same `RUNNER_TEMP` give report dirs
    ending `/1/report` and `/2/report`; the second artifact name ends `-2`.
  - `test_prepare_baseline_relative`: `P11CA_BASELINE=b/r.json` with an existing
    `$GITHUB_WORKSPACE/b/r.json` gives an absolute output.
  - `test_pristine_unsets`: `pristine.sh env` with `OPENSSL_CONF=x` shows no `OPENSSL_CONF`.

- [ ] **Step 2: Run them.** `pytest -q tests/test_shell.py`. Expected: FAIL.
- [ ] **Step 3: Implement the four scripts.** Each starts with `set -euo pipefail`.
- [ ] **Step 4: Check them.** `pytest -q && shellcheck scripts/*.sh`. Expected: PASS, clean.
- [ ] **Step 5: Commit.** `git add -A && git commit -m "Shell helpers: prepare, install, run, pristine (env-only inputs)"`

### Task 5: Hygiene end-to-end tests (red), then the `action.yml` rewrite (green)

**Files:**
- Modify: `.github/workflows/ci.yml`, `action.yml`, `.github/workflows/provider-matrix.yml`
- Create: `.github/actions/context-probe/action.yml` (CI-only composite)

**Interfaces:**
- Consumes: Tasks 1–4 scripts (`report.py summarize|policy`, `vectors.py plan|fetch`,
  `prepare.sh`, `install.sh`, `run.sh`, `pristine.sh`).
- Produces: `action.yml` step ids `prepare`, `py`, `install`, `vplan`, `vrestore`, `vfetch`,
  `vsave`, `doctor`, `test`, `baseline`, `report`, `upload`, `policy`. Later tasks add steps
  to these. In this task the `v*` steps are only `vplan` and `vfetch`, with no cache yet. The
  `baseline` step is a stub that never runs.

- [ ] **Step 1: Add the red CI jobs** to `ci.yml`:
  - **`hostile-inputs`:**
    - Job env `HOSTILE_PIN: "p$$a\"b'c` + "`" + `d e"`.
    - Install SoftHSM2. Init the token with `--pin "$HOSTILE_PIN"`.
    - Copy `libsofthsm2.so` to `$RUNNER_TEMP/mod dir/`.
    - Call `uses: ./` with `module: ${{ runner.temp }}/mod dir/libsofthsm2.so` and
      `pin: ${{ env.HOSTILE_PIN }}`.
    - Assert `result == pass` and `total > 0`.
  - **`no-leaks`:**
    - Record `command -v python`, `python --version` and `command -v python3` to a file.
    - Call the action twice: ids `a`, then `b` with `pin: ""`. Use `fail-on-findings: false`
      on `b`.
    - Then assert:
      - `P11TEST_PIN` is unset;
      - the python records are identical;
      - the two report dirs differ, and so do the two artifact names;
      - `a.result == pass`;
      - `b.exit-code` is 0 or 1.
  - **`matrix-names`:**
    - Matrix `leg: [one, two]`, identical action inputs, default artifact name. Both legs must
      succeed.
    - Step 1 uses `./.github/actions/context-probe` with `continue-on-error: true`. It echoes
      `check_run_id=${{ job.check_run_id }}` into the job summary.

  Push the branch and open the PR (`gh pr create --base main --title "v1: small action, smart tool" --body-file <spec summary>`).
  Expected: those three jobs fail on the current action:
  - `hostile-inputs` at doctor login;
  - `no-leaks` at the `P11TEST_PIN` and python asserts;
  - `matrix-names` on the artifact name conflict.

  Record the run URL and the context-probe result.

- [ ] **Step 2: Decide the unique-name mechanism.**
  - If the probe printed a non-empty `check_run_id`, the prepare step gets
    `P11CA_UNIQUE: ${{ job.check_run_id }}`.
  - Otherwise `P11CA_UNIQUE` is unset, and `prepare.sh` uses the first 8 hex of
    `sha256(RUNNER_NAME + module + slot + marker + match + args)`, with the inputs passed as env.

  Note the choice in the spec's "Unique names" section.

- [ ] **Step 3: Rewrite `action.yml`** to the spec's step pipeline, with every value passed via
  `env:`.
  - `report.py` runs under `${{ steps.py.outputs.python-path }}` (passed as `P11CA_PY`;
    `python3` when that is empty).
  - `vectors.py` runs under the venv interpreter (the `python` output of `install`), through
    `pristine.sh`.
  - `report` and `policy` use `if: always()`. The policy step's env includes
    `P11CA_INCOMPLETE: ${{ steps.report.outputs.incomplete }}`.
  - `upload` uses `if: always() && inputs.upload-artifacts == 'true'`, with a `path:` that
    excludes `**/*.lock`.
  - Outputs are mapped exactly as the Global Constraints list.
  - `vectors` = `${{ steps.vfetch.outputs.vectors || steps.vplan.outputs.vectors || 'none' }}`.

- [ ] **Step 4: Update `provider-matrix.yml` asserts** to use outputs only, so `report-dir` now
  lives under `RUNNER_TEMP`. On the `softhsm2-windows` leg, also assert that `tool-version` is
  non-empty.

- [ ] **Step 5: Push and watch.**
  `gh pr checks --watch`. Expected: green on every CI job, including `fail-fast`,
  `fetch-robustness`, the three hygiene jobs and `unit`, and on all 6 provider-matrix legs.

- [ ] **Step 6: Commit** (pushed in Step 5). Message: `"action.yml: env-only inputs, scoped PIN, private venv, unique names, script-based reporting"`.

### Task 6: Vector cache

**Files:**
- Modify: `action.yml`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `vectors.py plan` outputs `sources`, `key`, `data-dir`, `vectors`;
  `vectors.py fetch` output `vectors`.
- Produces: the `vectors` action output (`none` | `present` | `restored` | `fetched`).

- [ ] **Step 1: Add the red CI jobs:**
  - **`vectors-warm`:**
    - Call the action with `fetch-data: cctv` and `marker: smoke`. Assert `vectors` is
      `fetched` or `restored`.
    - Assert `report-dir/results.json` provenance shows `cctv` `present: true`.
    - Call it again in the same job and assert `vectors == present`.
  - **`vectors-reuse`** (`needs: vectors-warm`): one call with `fetch-data: cctv`; assert
    `vectors == restored`.
  - **`fetch-robustness`:** additionally write a poisoned `$HOME/poison.cnf` that activates a
    provider from `/nonexistent/nope.so`, and export `OPENSSL_CONF` to it via `GITHUB_ENV`
    (fine in the test workflow).

  Push. Expected: `vectors-warm` and `vectors-reuse` fail, because the cache isn't wired yet
  and the second-call assert fails. `fetch-robustness` stays green, since `vectors.py fetch`
  already uses `pristine_env`. If it goes red instead, fix it in Step 2.

- [ ] **Step 2: Wire the cache in `action.yml`.**
  - `vrestore`: `actions/cache/restore` with `path: ${{ steps.vplan.outputs.data-dir }}` and
    `key: ${{ steps.vplan.outputs.key }}`, when `steps.vplan.outputs.vectors == 'missing'`.
  - `vfetch`: runs when `vplan.vectors == 'missing'`.
  - `vsave`: `actions/cache/save` with the same path and key, when
    `steps.vfetch.outputs.vectors == 'fetched'`, with `continue-on-error: true`.
  - Pass `P11CA_DATA_DIR: ${{ steps.vplan.outputs.data-dir }}` to the doctor and test steps.

- [ ] **Step 3: Push and watch.** Expected: all jobs green. `vectors-reuse` logs a cache hit.
- [ ] **Step 4: Commit.** Message: `"Vectors: automatic cache keyed by pinned versions; skip when present"`

### Task 7: Doctor visibility and summary end-to-end

**Files:**
- Modify: `action.yml` (the `report` step env gets
  `P11CA_DOCTOR_OUTCOME: ${{ steps.doctor.outcome }}`), `.github/workflows/ci.yml`

- [ ] **Step 1: Extend `fail-fast`.** It asserts the job summary contains the doctor output: a
  later step greps `$GITHUB_STEP_SUMMARY` for `not found: /does/not/exist.so`. Push. Expected:
  red if Task 5 didn't already pass `P11CA_DOCTOR_OUTCOME`; otherwise it is already green, so
  record that.
- [ ] **Step 2: Wire it if needed.** Push. Expected: green.
- [ ] **Step 3: Commit.** Message: `"Summary: doctor diagnosis on setup failure"`

### Task 8: Baseline gating

**Files:**
- Modify: `action.yml` (the `baseline` input and the `baseline` step), `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `report.py baseline-check`; `prepare.sh` output `baseline`; `decide()` from Task 2.
- Produces: the `regressions` output, and `<report>/baseline-compare.txt`.

- [ ] **Step 1: Add the red CI job `baseline`:**
  - Run 1 is a plain smoke run.
  - Then `cp <report-dir>/results.json base/same/results.json`.
  - Then build `base/extra.json`: the same file with one extra unit, appended in Python:
    `{"target": ".../testcases/test_zz_fake.py", "status": "passed", "returncode": 0}`.
  - Then write `base/bad.json` = `{"x": 1}`.
  - Calls:
    - `baseline: base/same` (directory form): `regressions == false`, outcome success;
    - `baseline: base/extra.json` with `continue-on-error`: outcome failure,
      `regressions == true`;
    - `baseline: base/bad.json` with `continue-on-error`: outcome failure;
    - `baseline: base/missing.json` with `continue-on-error`: outcome failure, `result == error`.

  Push. Expected: red, because the input doesn't exist yet.
- [ ] **Step 2: Implement the step.**
  - The `baseline` step runs when `steps.prepare.outputs.baseline != ''` and the test's
    `exit-code` is `0` or `1`.
  - It runs `report.py baseline-check`. If that passes, it runs
    `"$P11CA_BIN" compare-results "$P11CA_BASELINE" "$P11CA_REPORT_DIR/results.json"`, tees
    the output to `baseline-compare.txt`, and writes `baseline-exit`. A shape failure writes
    `baseline-exit=2`.
  - Pass `P11CA_BASELINE` and `P11CA_BASELINE_EXIT` to `report` and `policy`.
- [ ] **Step 3: Push and watch.** Expected: green.
- [ ] **Step 4: Commit.** Message: `"Baseline gating via compare-results (regressions only, shape guard)"`

### Task 9: `compare` sub-action

**Files:**
- Create: `compare/action.yml`
- Modify: `scripts/report.py` (add the `compare-summary` subcommand),
  `tests/test_report_summary.py`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `install.sh`; `report.py baseline-check`, `resolve_results_path`, `escape_annotation`.
- Produces:
  - `report.py compare-summary`, with env `P11CA_COMPARE_FILE`, `P11CA_COMPARE_EXIT`,
    `P11CA_FAIL_ON_REGRESSIONS`, `P11CA_BASELINE`, `P11CA_CURRENT`. It writes outputs
    `regressions` and `exit-code`, a summary section (header plus the first 60 lines in a
    fenced block) and one annotation. It returns 1 only when the compare exit is 1 and
    fail-on-regressions is true, or when the compare exit is 2.
  - Sub-action inputs: `baseline`, `current`, `fail-on-regressions` (`false`),
    `pkcs11-check-version` (`latest`). Outputs: `regressions`, `exit-code`.
  - Scripts are referenced as `${{ github.action_path }}/../scripts/...`.

- [ ] **Step 1: Write the failing unit tests:**
  - `test_compare_summary_report_only`: exit 1 with fail false returns 0 and
    `regressions=true`.
  - `test_compare_summary_gating`: exit 1 with fail true returns 1.
  - `test_compare_summary_invalid`: exit 2 returns 1.
  - `test_compare_summary_truncates_60_lines`.

  Run: `pytest -q`. Expected: FAIL.
- [ ] **Step 2: Implement `compare-summary`.** Run: `pytest -q`. Expected: PASS.
- [ ] **Step 3: Add the red CI job `compare`.** It reuses the run-plus-`extra.json` setup from
  `baseline`:
  - `uses: ./compare` with `baseline: base/extra.json` and `current: <report-dir>`: outcome
    success, `regressions == true`;
  - the same with `fail-on-regressions: true` and `continue-on-error`: outcome failure.

  Push. Expected: red, because there is no `compare/action.yml` yet.
- [ ] **Step 4: Create `compare/action.yml`** (setup-python with
  `update-environment: false`, install, baseline-check on both inputs, compare-results,
  compare-summary). Push. Expected: green.
- [ ] **Step 5: Commit.** Message: `"compare sub-action: report-only parity between two runs"`

### Task 10: Hardening

**Files:**
- Modify: `action.yml`, `compare/action.yml`, `.github/workflows/*.yml`
- Create: `.github/dependabot.yml`

- [ ] **Step 1: Pin actions to commit SHAs.** Every `uses:` of a third-party action in both
  action files and both workflows is pinned to a commit SHA with a `# vX.Y.Z` comment. Resolve
  each SHA with `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`.
- [ ] **Step 2: Add permissions and Dependabot.** Add `permissions: contents: read` at the top
  of both workflows. Add `.github/dependabot.yml`: ecosystem `github-actions`,
  `directories: ["/", "/compare", "/.github/actions/context-probe"]`, weekly.
- [ ] **Step 3: Add linters to `validate`.**
  - actionlint, a pinned release, over `.github/workflows/*.yml` and `examples/*.yml`.
  - zizmor, pinned, `zizmor --min-severity medium .`. Findings are fixed, or suppressed inline
    with a written reason.

  Run locally where possible (`pipx run zizmor==<pin> .`). Expected: no findings.
- [ ] **Step 4: Push and watch.** Expected: all green.
- [ ] **Step 5: Commit.** Message: `"Hardening: SHA-pinned actions, least-privilege permissions, dependabot, actionlint + zizmor"`

### Task 11: Examples, README, CHANGELOG

**Files:**
- Create: under `examples/`: `smoke.yml`, `build-your-own.yml`, `two-backends.yml`,
  `nightly-kats.yml`, `baseline-gate.yml`, `self-hosted-hsm.yml`, `pinless-nss.yml` and
  `multi-os.yml`; plus `CHANGELOG.md`.
- Delete: `examples/softhsm2-minimal.yml` (it becomes `smoke.yml`) and
  `examples/pqctoday-hsm.yml` (it becomes `two-backends.yml`).
- Modify: `README.md`, `.github/scripts/create-test-mirror.sh` (now uses `two-backends.yml`),
  `.github/workflows/ci.yml` (the `validate` YAML parse covers `compare/action.yml`).

- [ ] **Step 1: Write the examples.**
  - Each is a complete workflow, uses `mingulov/pkcs11-check-action@v1` (and `/compare@v1`),
    and opens with a 2–4 line comment saying the scenario.
  - `two-backends.yml` is derived from `/tmp/p11/mirror/.github/workflows/pkcs11-check.yml`, with
    its compare job replaced by the sub-action.
  - `nightly-kats.yml` has no cache step, because the action caches.
- [ ] **Step 2: Rewrite `README.md`.**
  - Sections in the spec's order. The quick start is at most 10 YAML lines.
  - The "Using the results" section has `jq` lines for `results.json` and the outputs.
  - Delete the false caching claim, the static-key cache example and the private-repository link.
  - Add an "Upstream pending" table (#128, #132, #133, #134).
- [ ] **Step 3: Write `CHANGELOG.md`.** `## v1.0.0 (unreleased)`, with the breaking changes from
  the spec's Docs section and the new features.
- [ ] **Step 4: Check.** `actionlint examples/*.yml` (and the validate job on push). Expected:
  clean.
- [ ] **Step 5: Commit.** Message: `"Docs: scenario examples, README rewrite, CHANGELOG"`

### Task 12: Dogfood on pqctoday mirror

**Files (in `/tmp/p11/mirror`, repo `mingulov/pqctoday-hsm-action-test`; re-clone if missing):**
- Modify: `.github/workflows/pkcs11-check.yml`, `.github/workflows/pkcs11-check-full.yml`

- [ ] **Step 1: Point the mirror at the branch.**
  - Both workflows use `mingulov/pkcs11-check-action@v1-small-action-smart-tool`.
  - Compare jobs use `…/compare@v1-small-action-smart-tool`, with download-artifact into
    `cpp/` and `rust/`.
  - Remove the manual `actions/cache` vector steps.
  - Evidence asserts read the `report-dir` output.
- [ ] **Step 2: Run the smoke workflow.** Push to the mirror's `main`, then
  `gh run watch` the smoke workflow. Expected:
  - the cpp, rust and compare jobs are green;
  - the job summaries show the counts table and the compare section.
- [ ] **Step 3: Run the full workflow.** `gh workflow run "pkcs11-check full (vectors, weekly)"`
  and watch it (about 35 minutes). Expected:
  - green;
  - `vectors` is `fetched` on the first job and `restored` or `fetched` on the other;
  - the parity summary is present.

### Task 13: Final review and merge

- [ ] **Step 1: Review the whole branch.** Use the superpowers:requesting-code-review skill on
  the full diff against `main`. Fix findings using superpowers:receiving-code-review
  discipline. Push, and wait for green.
- [ ] **Step 2: Verify.** Follow superpowers:verification-before-completion:
  - `pytest -q` passes;
  - every PR check is green;
  - the mirror runs from Task 12 are green.

  Quote the evidence.
- [ ] **Step 3: Merge.** `gh pr merge --merge`. Switch the mirror workflow refs to `@main`,
  then push and confirm one green smoke run.
- [ ] **Step 4: Update memory.** Record the new state in the project memory file: done,
  owner-gated (tags, release, Marketplace), and the upstream issues to adopt.
