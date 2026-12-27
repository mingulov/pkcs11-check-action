# Changelog

## Unreleased

- Remove macOS runners from repository CI to avoid queue delays. The action
  still supports macOS.

- Add a Docker/QEMU example comparing four SoftHSM2 operations on native
  x86-64 and emulated IBM POWER (ppc64le) with prebuilt packages.

- Support independent worker targets and one planned shard per invocation,
  including multiple workers within a shard. The CLI owns target preflight
  and shard receipts. Planned shards omit JUnit.
- Add an opt-in `preview` snapshot of pkcs11-check for pre-release testing.
  Keep the existing PyPI default and test worker runs against preview and main.
- Check artifact names after both matrix jobs finish. Use packaged
  SoftHSM2 and Kryoptic on pull requests and scheduled runs. Remove source
  builds of provider forks and OpenSSL from CI.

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
