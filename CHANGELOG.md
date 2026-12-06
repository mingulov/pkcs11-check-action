# Changelog

## Unreleased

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
