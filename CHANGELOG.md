# Changelog

## Unreleased

## v1.0.0 (2026-12-06)

First stable release: a small action around a smart tool. The action wires pkcs11-check into a
job; testing logic stays in the tool. Comparisons over time, release evidence, and an early
warning for tool changes.

### Changed since the prototype

- **Report directory moved** from `./pkcs11-check-results` in the workspace to a per-call
  directory under `RUNNER_TEMP`. Use the `report-dir` output instead of a hardcoded path.
- **`artifact-name` defaults to an automatic unique name** (per job, matrix leg and call)
  instead of `pkcs11-check-results`. Set it explicitly when another job downloads the report by
  name.
- **The PIN is no longer visible to later steps.** `P11TEST_PIN` / `P11TEST_SO_PIN` are set for
  the doctor and test steps only, never through `GITHUB_ENV`. A second call with `pin: ""` no
  longer inherits the first call's PIN.
- **Your job's Python is untouched.** The action no longer puts its Python 3.13 on `PATH`;
  pkcs11-check runs from its own venv, so a later step can no longer call `pkcs11-check`
  directly (install it yourself, or use the `compare` sub-action and the report files).
- **Incomplete runs and baselines:** an incomplete run fails with
  `fail-on-findings: true` or `auto` (the default), and with a baseline only when the
  incompleteness is new against the baseline.
- **`fail-on-findings` (`auto`/`true`/`false`) and `upload-artifacts`, `cache`,
  `attest` (`true`/`false` in any letter case) reject undocumented values**; other
  values fail the step instead of silently meaning `false`.

### Added

- `baseline` input: gate on regressions against a previous `results.json` (or a directory
  holding one), with a shape check and a tool-version mismatch warning.
- `compare` sub-action (`mingulov/pkcs11-check-action/compare@v1`): parity report between two
  runs, e.g. two engines of one provider; report-only unless `fail-on-regressions: true`.
- `fetch-data` accepts several sources (`wycheproof cctv`) and caches them automatically, keyed
  on OS, sources and the tool's pinned vector versions; downloads retry with backoff.
- Outputs: `xpassed`, `error`, `incomplete`, `regressions`, `vectors`, `tool-version`,
  `artifact-name`, `artifact-url`.
- Job summary: failing tests from test records only (deduplicated), crashed and timed-out units,
  doctor output when setup fails, baseline excerpt, vectors line, incomplete-run banner.
- An `--interface` / `-i` value in `args` is also passed to `doctor`.
- `baseline` keywords: `branch` / `branch:<name>` compare with the same check's report from
  the target (or named) branch's latest trusted run; `release` / `release:<glob>` with the
  newest matching release (a report attached to the release first, then the tag's run). A
  missing reference, one that cannot be compared, or an identity shared by two reports in the
  reference run is a warning and does not gate. Needs `permissions: actions: read`.
- `identity` output: a stable identity per check (job, OS, architecture, inputs, the matrix
  leg's values, call). Default artifact names now start with it:
  `pkcs11-check-<identity>--<unique>`.
- `attach` sub-action (`mingulov/pkcs11-check-action/attach@v1`): store a report on a GitHub
  Release as `pkcs11-check-<identity>.zip`.
- Scenario examples: smoke, build your own, two backends, nightly KATs, baseline gate,
  self-hosted HSM, PIN-less NSS, multi-OS, compare over time, release evidence.

### Changed

- `fail-on-findings` gains `auto` (the new default): crashes, timeouts and lost evidence
  fail, while plain findings fail only as regressions against a baseline. `true` keeps
  failing on any finding.
- Report identity is frozen: the module path is hashed relative to the workspace or temp
  dir, explicit `artifact-name` values may only contain letters, digits, `.`, `_` and `-`,
  and a reference report from another check (same name, different leg or inputs) is never
  compared — findings then do not gate.
- A baseline made by a different pkcs11-check version is still compared and shown, but no
  longer gates.
- The install step fails clearly for pkcs11-check older than 0.3.5.
- `latest` is capped below the next tool major: it installs the newest pkcs11-check
  `>= 0.3.5, < 1.0`. An explicit `pkcs11-check-version` above the cap still opts in.
- Default artifact names changed shape (see `identity`); set `artifact-name` if another job
  downloads the report by a fixed name.

### Fixed

- Inputs are passed to the shell through environment variables only: a PIN or path containing
  `$`, quotes, backticks or spaces is used verbatim instead of being interpreted by bash.
- Install and vector downloads run without the caller's `LD_LIBRARY_PATH`,
  `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `PYTHONPATH` and `PYTHONHOME`.
- A run that exits 0 or 1 without a readable `results.json` (for example `args` redirecting the
  report) is `result=error` and fails, instead of passing with no evidence.
- A `compare-results` crash is reported as an invalid comparison, not as regressions.
- Vector caching now works (the README's earlier per-source cache claim was not true).
- Summary text is escaped for annotations and markdown tables; non-ASCII test ids no longer
  break reporting on Windows.

### Project

- Logic moved from inline YAML to unit-tested `scripts/`; actions pinned to commit SHAs,
  least-privilege workflow permissions, Dependabot, actionlint, zizmor, shellcheck and ruff in
  CI.
- Weekly canary against pkcs11-check `main`; CI cancels superseded pull-request runs, runs
  weekly, and shares one SoftHSM token setup.
