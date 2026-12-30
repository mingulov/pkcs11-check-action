# Results

## Outputs and report files

| Output | Meaning |
|---|---|
| `result` | `pass` (exit 0), `findings` (exit 1), `error` (exit 2/3, the run never started, or it left no readable `results.json`) |
| `exit-code` | pkcs11-check's exit code: 0 clean, 1 findings, 2 usage/harness error, 3 module not loadable |
| `passed` `failed` `crashed` `timeout` `xfailed` `xpassed` `skipped` `error` `total` | Counts from `results.json` |
| `incomplete` | `true` when pkcs11-check marked the run incomplete (a unit timed out, hit the crash limit, or could not be verified) |
| `unknown-failures` | With `known-failures`: how many failed tests the file does not name; empty without one |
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
| `mismatch` | A reference was found but belongs to a different check (same `artifact-name`, different matrix leg or inputs), or the reference run had a PIN and this one has none |

The report directory holds `results.json` (summary, per-unit status, provenance),
`report.jsonl` (one record per test phase), `quality.json` (skip reasons, data-quality
warnings), `doctor.txt`, `verdict.json` (the policy verdict, for `rollup`),
`baseline-compare.txt` and `.json` when a baseline is set, `page.md` (the page of the job summary), `known-failures.toml` (a file to start
from, see below), `profile/` with `profile`, and `junit.xml` (see below).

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

Except in planned shards, the run also writes `junit.xml` into the report directory. Its path is
the output `junit-file`, which is empty when there is no file, so let a reporter step depend on it:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  id: check
  with:
    module: ./build/libmyprovider.so
- uses: dorny/test-reporter@v2
  if: ${{ !cancelled() && steps.check.outputs.junit-file != '' }}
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

The job summary starts with the verdict. Then comes a page that pkcs11-check makes itself
(`page.md` in the report), so a newer version brings a better page. It shows:

- the counts, and whether the run is complete
- what is worse, better, new or gone since the baseline, or since the report that `since` names
- the problems by cause, each with a command to run it again
- the module and its token: versions, flags and limits
- each mechanism with its sizes and results, post-quantum first
- what was not tested, and why

When setup fails, the summary shows the last lines of `doctor`.

Only the counts and the titles are open, and each part opens with a click. `summary: full` opens
all parts. `summary: false` shows nothing unless something is wrong. Use it for an older version that you
test only to compare with: its report is still uploaded.

## When the step fails

**To start, let it never fail.** Then everybody sees the results, and nobody is blocked:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    fail-on-findings: "false"   # no test result fails the job, also no crash
```

Only a wrong set-up still fails, for example a module that does not load. To accept that too, give the
step `continue-on-error: true`. Later, `baseline: branch` without `fail-on-findings` stops only what is new.

| Situation | Step |
|---|---|
| Setup failed, or pkcs11-check exited 2 or 3 | fails |
| Exit 0 or 1 but no readable `results.json` (for example the disk is full) | fails (`result=error`) |
| Invalid baseline (missing, not JSON, not a results file) | fails |
| Exit 0, no baseline | passes |
| Exit 1, no baseline | fails with `fail-on-findings: true`; passes with `auto` (default) or `false`: findings do not gate without a baseline |
| A unit crashed, timed out or hit the crash limit, no baseline, `auto` | fails |
| With baseline: regressions (new failures and crashes) | fails with `fail-on-findings: true` or `auto` (default); passes with `false` |
| With baseline, `fail-on-findings: auto` (default) | exactly like `true`: regressions and new lost evidence fail |
| With baseline: no regressions | passes |
| With `known-failures`: a failed test that neither the file nor the baseline has | fails with `true` or `auto` (default); passes with `false` |
| With `known-failures`: only failures that the file names | passes, also when they are new since the baseline |
| `baseline: branch` / `release` and no reference found | passes with a warning (nothing to compare: findings, crashes, timeouts and lost evidence do not gate) |
| `baseline: branch` / `release` found a reference that cannot be compared (its run failed early) | passes with a warning |
| Baseline made by a different pkcs11-check version | comparison shown with a warning, never gating |
| Incomplete run (a unit timed out, hit the crash limit, or could not be verified) | fails with `fail-on-findings: true` or `auto` (default), else passes with a warning. With a baseline, only incompleteness the baseline did not have counts, so a provider's known hang does not keep the gate red |

A run whose tests were all skipped passes, and the page says "nothing was tested". To require a
number of passed tests, check the output `passed` in a later step.

A test that passed before and is skipped, xfailed or gone now counts as a regression. A test can be
gone because the module no longer offers its mechanism.

A crash counts also when a test caught it in a process of its own: the report then has a failed test
and `child_crash` or `child_timeout` in the counts.

`SIGKILL` in the summary means that something else ended the process, often because the machine ran
out of memory. A few tests give the module a length of 4 GiB, and they run only with 24 GiB of free
memory. Do not start several runs at once on such a machine.

A newer pkcs11-check adds tests and changes counts, so pin `pkcs11-check-version` when gating
on a baseline: a baseline from a different version is reported but does not gate.

## Known failures

List the failures that you know in a file. Then only a new one fails the step:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    known-failures: ci/known-failures.toml
    marker: not (stress or fuzz or slow)   # the tests that the list is about
```

Your repository has the file, so the job needs `actions/checkout` before this step. To start, take
`known-failures.toml` from the report of a run with the same `marker`. It has an entry for each failed
test that is not in your file yet, and it is missing when there is none. Look at each one, say in `note` why it is accepted, and delete the rest:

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

- **Changed failures are new.** An entry matches only the same failure. If the module now returns
  another error code, the test is no longer known and the step fails, also if the baseline failed too.
- **Repaired tests are shown,** so that you can remove their entries. They fail the step only with
  `args: --fail-on-now-passing`.
- **Not everything can be listed:** no crash, no timeout, and no test that failed in several ways at
  once. The summary says how many. Use a `baseline` for them, or leave them out (below).
- **With a baseline** both count: a failure that the baseline has needs no entry, and a pull request
  can add an entry for a failure that it accepts. It still fails if anything else got worse, such as
  a crash or a test file that is gone.

All fields are in the
[pkcs11-check documentation](https://github.com/mingulov/pkcs11-check/blob/main/docs/commands.md#review-known-findings-without-deselecting-tests).

## Behavior profile

The tests say what is wrong. The profile says what the module does: which mechanisms work, with which
keys and sizes, and which are refused. It is useful to see what a change or a new version brings.

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    baseline: branch
    profile: full
```

The page shows the result for each mechanism, and what changed since the earlier report, if it has a
profile too. `full` measures every mechanism that it knows, which takes 1 to 3 minutes with a software module.
`quick` takes seconds, but it measures only a few common mechanisms. A profile never fails the step,
and it measures one token: with `worker-config` the one of the first worker. It does not work with shards.

It runs after the tests, on the same token. It logs in with the user PIN and creates temporary keys
(session objects). It writes nothing to the token and never uses the SO PIN.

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

A **file of disabled tests** leaves out exact tests:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  env:
    P11TEST_DISABLED_TESTS_FILE: ${{ github.workspace }}/ci/disabled-tests.txt
  with:
    module: ./build/libmymodule.so
```

```text
# ci/disabled-tests.txt: one test in each line, as the job summary names it
testcases/test_finalize_live_threads.py::TestUnloadAfterFinalize::test_unload_and_load_again
```

A name that fits no test gives a warning in the log. A disabled test does not run. To let a failing test
run and only accept its failure, use [known failures](#known-failures).
