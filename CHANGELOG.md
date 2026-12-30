# Changelog

## Unreleased

- **A short job summary:** only the counts and the titles are open, each part opens with a click.
  `summary: full` shows all as before, and `summary: false` hides the result of an older version that is only
  there to compare with.
- **`profile` works with `worker-config`:** it measures the token of the first worker.

## v1.3.0 (2026-12-30)

**Before you update:** this version needs pkcs11-check 0.5.1 or later. With `@v1` you get it
automatically. If your workflow pins `pkcs11-check-version: "0.5.0"`, the step stops with an error: set
the pin to `0.5.1`, or stay with `mingulov/pkcs11-check-action@v1.2.0`.

- **A page about your module:** pkcs11-check makes it, and the action shows it: the problems by cause,
  the token with its flags and limits, each mechanism with its results, and what changed.
- **`since`:** show the changes since the last release while `baseline` compares with the branch.
- **`baseline: release`** takes the highest version, also from tags without `v` such as `2.7.0`, and no
  longer the newest date. A branch such as `3.5.x` is compared with the last 3.5, not with 3.6.
- **Any tag form and number of tags:** `release:openssl-*`, `release:NSS_*_RTM`. The warning names the release that has
  no report.
- **`since-name`** names an older report that you give as a path. The new example `compare-with-version.yml`
  compares with one fixed version.
- **Faster start:** a pinned `uv` installs pkcs11-check. Jobs with their own settings for pip keep pip.

Some verdicts of pkcs11-check 0.5.1 changed, so look at your list of known failures. The files
`profile.txt` and `profile-differences.txt` are gone from the report: the page has their content.

## v1.2.0 (2026-12-29)

**Before you update:** this version needs pkcs11-check 0.5.0 or later. With `@v1` you get it
automatically. If your workflow pins an older `pkcs11-check-version`, the step stops with an error:

- set the pin to `0.5.0` and, if you compare with a file in your repository, make that file new, or
- stay on the old version with `mingulov/pkcs11-check-action@v1.1.0`.

- **Clear run page:** the verdict first, then what got worse and each failed test with its severity
  and the rule of the standard.
- **`known-failures`:** a file with reviewed failures. Only a new failure fails the step. Each report
  has a file to start from.
- **`profile`:** also show what the module does with each mechanism, and what changed.
- **Fewer wrong green runs:** a crash that a test caught in a process of its own, a passed test that is
  gone, and a damaged result now fail the step.
- **Pull requests from forks:** a run without a PIN is not compared with one that had it.
- **Workers and shards:** share a long run between several tokens or several jobs
  (`worker-config`, `workers`, `shard-*`). See [docs/parallel.md](docs/parallel.md).
- **Clear errors:** the annotation says why a step failed, for example "PIN incorrect for slot 0".
  Before, it could show the first line of the log.
- **Containers:** Alpine works with its own Python 3.12+, and Debian also without `python3-venv`.
- **Shorter README:** details moved to [docs](docs), and all numbers and examples are for 0.5.0.
- **IBM POWER example:** compare SoftHSM2 on x86-64 and on emulated ppc64le.

The first run with a new pkcs11-check version is not compared with the old one as a gate. The run
on your main branch makes the new reference.

In the CI of this repository: no macOS jobs because of long queues (macOS is still supported), and
provider jobs with packaged modules only.

## v1.1.0 (2026-12-06)

- Crashes that don't gate are loud now: with `fail-on-findings: false` or no
  usable baseline reference, each crashed file gets a `pkcs11-check crashed
  units` warning naming its signal, and the summary carries a banner. No
  exit-code changes.
- The summary gains a collapsed `Crashed/timed-out units` block with per-unit
  signals, crashed test IDs and stderr excerpts.
- The report gains `junit.xml` automatically when the installed pkcs11-check
  supports `--junit-file` (silently skipped on older tools), exposed as the
  new `junit-file` output for test-report integrations.
- The compare summary shows the full comparison text in a collapsed block
  instead of a 60-line excerpt, with the `RESULT` line kept visible above it.
- A `pkcs11-check-version` pin below the minimum supported tool version is
  now rejected at the start of the install step, before pip runs or an
  existing venv is reused (for example, one left by an earlier call in the
  same job).

## v1.0.0 (2026-12-06)

First stable release. A small action around a smart tool: it runs
[pkcs11-check](https://github.com/mingulov/pkcs11-check) against a PKCS#11 module
in GitHub Actions and reports the results.

- Runs on Linux, macOS and Windows (x64 and ARM64), in `container:` jobs, or on
  self-hosted runners. Needs only a module path; the tool installs into a
  private venv and your Python is untouched.
- Job summary with the verdict, counts, failing tests, and doctor output when
  setup fails. The machine-readable report uploads as an artifact.
- `baseline`: fail pull requests on regressions against a previous report, the
  target branch, or a release. A missing or incomparable reference warns
  instead of gating.
- `compare` sub-action: parity report between two runs, for example two engines
  of one provider.
- `attach` sub-action: store a report on a GitHub Release as evidence.
- `rollup` sub-action: one verdict table across matrix legs.
- Fetches and caches known-answer vectors (Wycheproof, CCTV, ACVP, x509-limbo)
  automatically.
- Default gate: crashes, timeouts and lost evidence fail; plain findings fail
  only as regressions against a baseline.
- Requires pkcs11-check >= 0.3.5. `latest` tracks the newest 0.x below 1.0; an
  explicit `pkcs11-check-version` may opt into anything newer.
- Thirteen scenario examples, from a smoke test to release evidence.
