# Results

## Outputs and report files

| Output | Meaning |
|---|---|
| `result` | `pass` (exit 0), `findings` (exit 1), `error` (exit 2/3, the run never started, or it left no readable `results.json`) |
| `exit-code` | pkcs11-check's exit code: 0 clean, 1 findings, 2 usage/harness error, 3 module not loadable |
| `passed` `failed` `crashed` `timeout` `xfailed` `xpassed` `skipped` `error` `total` | Counts from `results.json` |
| `incomplete` | `true` when pkcs11-check marked the run incomplete (a unit timed out, hit the crash limit, or could not be verified) |
| `regressions` | `true`/`false` against `baseline`; empty without one, when no reference was found, or when the comparison was invalid |
| `vectors` | `none`, `present` (already current), `restored` (cache), `fetched` (downloaded), `missing` (download failed; the step fails) |
| `tool-version` | The pkcs11-check version that ran |
| `tool-reused` | `true` when the call reused the tool venv instead of installing it |
| `report-dir` | This call's report directory (under `RUNNER_TEMP`) |
| `artifact-name`, `artifact-url` | The uploaded report |
| `identity` | This check's stable identity: the same check in another run has the same one (see below) |
| `reference` | Why there is (or is not) a usable reference: see the values below; empty without a `branch`/`release` baseline |
| `junit-file` | Absolute path of `junit.xml` in the report directory, when the tool wrote it; empty otherwise |

`reference` values (empty when no keyword baseline is used):

| Value | Meaning |
|---|---|
| `compared` | A reference report was found and compared against |
| `none-first-run` | No usable reference yet: the first run, or no earlier match was usable (off-branch, expired) |
| `none-identity-changed` | Another check or config of this job, OS and arch ran before (a sibling matrix leg or call, or this check with different inputs); nothing with this identity |
| `none-no-permission` | The lookup got HTTP 401/403: grant `permissions: actions: read`. Also an `::error::` annotation; the step still passes |
| `none-rate-limited` | The lookup hit the GitHub API rate limit |
| `none-error` | The lookup failed (network or API error, unusable reference material, or the run failed before the lookup) |
| `unusable` | A reference was found but could not be compared (its download failed, or the comparison was invalid) |
| `mismatch` | A reference was found but belongs to a different check (same `artifact-name`, different matrix leg or inputs) |

The report directory holds `results.json` (summary, per-unit status, provenance),
`report.jsonl` (one record per test phase), `quality.json` (skip reasons, data-quality
warnings), `doctor.txt`, `verdict.json` (the policy verdict, for `rollup`),
`baseline-compare.txt` when a baseline is set, and `junit.xml` when the installed
pkcs11-check supports `--junit-file` (see below).

```yaml
- uses: mingulov/pkcs11-check-action@v1
  id: check
  with:
    module: ./build/libmyprovider.so
    fail-on-findings: false
- env:
    REPORT_DIR: ${{ steps.check.outputs.report-dir }}
  run: |
    jq '.summary' "$REPORT_DIR/results.json"
    jq -r '.units[] | select(.status != "passed") | "\(.status)\t\(.target)"' "$REPORT_DIR/results.json"
    jq -r 'select(."$report_type" == "TestReport" and .outcome == "failed") | .nodeid' \
      "$REPORT_DIR/report.jsonl" | sort -u
```

Outside planned shards, when the installed pkcs11-check supports `--junit-file`, the run also writes
`junit.xml` into the report directory — it uploads with the artifact — and exposes
its path as `junit-file` (empty when there is none, so gate any reporter
step on it):

```yaml
- uses: mingulov/pkcs11-check-action@v1
  id: check
  with:
    module: ./build/libmyprovider.so
- uses: dorny/test-reporter@v2
  if: steps.check.outputs.junit-file != ''
  with:
    name: pkcs11-check
    path: ${{ steps.check.outputs.junit-file }}
    reporter: java-junit
```

The reporter needs `permissions: checks: write`, and fails on pull requests from
forks, whose token cannot create checks. In `junit.xml`, crashed, timed-out,
crash-limited and error units render as `<error>`, while skipped and
expected-failure (`xfailed`) tests render as `<skipped>` — the JUnit counts won't
match the action's categories exactly. The action already passes `--output-file`,
`--state-file`, `--policy-file` and `--junit-file` itself; do not repeat them in
`args`.

The job summary shows the counts, failing tests, top skip reasons, the vectors line, the
baseline comparison and, when setup fails, the last lines of `doctor` output.

## When the step fails

| Situation | Step |
|---|---|
| Setup failed, or pkcs11-check exited 2 or 3 | fails |
| Exit 0 or 1 but no readable `results.json` (for example `args` redirected the report) | fails (`result=error`) |
| Invalid baseline (missing, not JSON, not a results file) | fails |
| Exit 0, no baseline | passes |
| Exit 1, no baseline | fails with `fail-on-findings: true`; passes with `auto` (default) or `false`: findings do not gate without a baseline |
| A unit crashed, timed out or hit the crash limit, no baseline, `auto` | fails |
| With baseline: regressions (new failures and crashes) | fails with `fail-on-findings: true` or `auto` (default); passes with `false` |
| With baseline, `fail-on-findings: auto` (default) | exactly like `true`: regressions and new lost evidence fail |
| With baseline: no regressions | passes |
| `baseline: branch` / `release` and no reference found | passes with a warning (nothing to compare: findings, crashes, timeouts and lost evidence do not gate) |
| `baseline: branch` / `release` found a reference that cannot be compared (its run failed early) | passes with a warning |
| Baseline made by a different pkcs11-check version | comparison shown with a warning, never gating |
| Incomplete run (a unit timed out, hit the crash limit, or could not be verified) | fails with `fail-on-findings: true` or `auto` (default), else passes with a warning. With a baseline, only incompleteness the baseline did not have counts, so a provider's known hang does not keep the gate red |

A test that passed before and is skipped now counts as a regression with pkcs11-check 0.5.0.

A newer pkcs11-check adds tests and changes counts, so pin `pkcs11-check-version` when gating
on a baseline: a baseline from a different version is reported but does not gate.

## Known failures

List reviewed failures in a file, so that a new one stands out:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    args: --expected-failures ci/known-failures.toml
```

One entry per failure, with every field that the failure has in `report.jsonl`:

```toml
version = 1

[[case]]
nodeid = 'testcases/ckr/test_ckr_object.py::TestCreateObjectErrors::test_rsa_public_key_import_missing_modulus'
note = "The object exists after the error. See issue 123."
reason = "self_contradiction"
kind = "lifecycle"
operation = "C_CreateObject"
actual_ckr = "CKR_TEMPLATE_INCOMPLETE"
```

The log and `results.json` then say which failures are expected and which are new or changed. The
verdict and the exit code stay the same, so use a `baseline` to gate. All fields are in the
[pkcs11-check documentation](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#review-known-findings-without-deselecting-tests).

## Leaving tests out

Tests that crash or hang a provider can be excluded so the rest of the suite still runs.
**`match` exclusion** is test-name based and survives install layouts:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    marker: "not security"
    match: "(test_encrypt or test_sign or test_digest) and not (test_digest_init_null_mechanism or test_sign_flag_callable)"
```

A **disabled-tests file** (`P11TEST_DISABLED_TESTS_FILE` in the `env` of the step, one node id per
line) leaves out exact tests. Copy the node ids from the job summary.
