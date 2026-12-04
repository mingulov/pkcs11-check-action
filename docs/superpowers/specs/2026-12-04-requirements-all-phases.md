# pkcs11-check-action: requirements for every phase (2026-12-04)

Status: **draft for the owner's approval**. This is the binding spec for these plans:
- `docs/superpowers/plans/2026-12-04-phase0-release-readiness.md`
- `docs/superpowers/plans/2026-12-04-phase1-failures-explain-themselves.md`
- `docs/superpowers/plans/2026-12-04-phase2-runs-where-providers-live.md`
- `docs/superpowers/plans/2026-12-04-phase3-scale-and-supply-chain.md`
- `docs/superpowers/plans/2026-12-04-track-u-upstream-contract.md`
- `docs/superpowers/plans/2026-12-04-track-m-maintenance.md`

Why and in what order: `2026-12-04-roadmap-release-and-after.md`. The decisions D1-D7 are
taken as recommended there; change this file if the owner decides otherwise. Requirement IDs
(R0.1 and so on) are what plans and reviews cite. Every requirement has an acceptance test, a
check that is either automated or recorded in CI.

## Constraints for all phases

- **Shell values:** they reach shells only through env (`P11CA_*`). No `${{ }}` inside `run:`.
- **Third-party actions:** SHA-pinned, with Dependabot tracking them.
- **Code style:** Bash 3.2 compatible; stdlib-only Python in `scripts/`. The action itself
  needs no third-party Python packages.
- **Never fails the run:** a missing or unusable reference, a tool-version mismatch, or a
  lookup error. Each is reported with its reason.
- **Scope:** the action never provisions providers and never contains test logic.
- **Owner-only:** releases, tags, Marketplace, repository settings and merges.
- **Interface changes:** after v1.0.0, they follow the versioning policy (R0.9). Removing or
  renaming an input, an output, an artifact-name format or the identity format needs a major
  version.
- **Compatibility:** each phase ships as a minor release (v1.x.0) and keeps every earlier test
  green.

## Phase 0: release readiness, v1.0.0

| ID | Requirement | Acceptance |
|---|---|---|
| R0.1 | `fail-on-findings` accepts `auto` (default), `true` or `false`. `auto`: crashes, timeouts and lost evidence fail; failed tests fail only as regressions against a baseline | Policy unit tests cover each combination, and the README table matches |
| R0.2 | The identity hashes the module path relative to the workspace or `RUNNER_TEMP`, with separators normalized. System paths are kept as given | Unit tests for Linux and Windows paths. A golden test pins one identity value |
| R0.3 | An explicit `artifact-name` must match `[A-Za-z0-9._-]{1,200}`; anything else is a usage error | Unit test |
| R0.4 | A reference whose `identity.txt` config differs from the current run's is never compared. It counts as "no reference", with the reason given. A reference without the file is compared as before | Unit tests. A scheduled CI run on `main` must have compared |
| R0.5 | `attach` uploads to a draft release for the tag when one exists. On HTTP 422 its message says to attach while the release is a draft | Unit tests with a fake API |
| R0.6 | The release-evidence example: `contents: write` only in a job that never loads the module. Checkout without persisted credentials. Draft first. `--prerelease` for tags containing `-` | Workflow test and actionlint |
| R0.7 | The minimum tool version is 0.3.5, and `latest` installs `>=0.3.5,<0.4`. A CI job runs at the minimum version | Unit tests plus the green `tool-floor` job |
| R0.8 | No document or example gives wrong advice:<br>• no `hardware` marker;<br>• no `--p11-destructive`;<br>• no `\|\| '1234'` fallback;<br>• no "lost coverage" claim.<br>The Quick start is a complete PR job with its permissions. There is a Security section | Workflow and README tests |
| R0.9 | `SECURITY.md`, `CONTRIBUTING.md` and a versioning policy exist. The description is under 125 characters. There is one unreleased CHANGELOG section | Tests |
| R0.10 | Report files never contain the PIN | `no-leaks` CI with a canary PIN |
| R0.11 | Owner checklist done:<br>• rulesets;<br>• immutable releases;<br>• private vulnerability reporting;<br>• topics;<br>• v1.0.0 published with the `v1` tag;<br>• dogfood repo on `@v1` | Read-only `gh api` checks recorded |

## Phase 1: every red explains itself (v1.1.0)

| ID | Requirement | Acceptance |
|---|---|---|
| R1.1 | The job summary starts with one verdict line: the policy outcome (pass or fail) and its reason in words. The tool's exit code moves below it | Summary tests |
| R1.2 | When the run fails before the tests (install, vectors, doctor, test selection), both the annotation and the top of the summary name the failed phase. They also show the last 20 lines of that phase's output, and the `doctor` tail when doctor ran. A run that selected 0 tests says so and points at `match` or `marker` | Tests for each phase, with fake step outcomes |
| R1.3 | Failing tests are listed by test function, grouped (count per function, at most 20 groups), with crashed and timed-out units first | Unit tests over a report.jsonl fixture with skewed failures |
| R1.4 | New output `reference`, one of `compared`, `none-first-run`, `none-identity-changed`, `none-no-permission`, `none-rate-limited`, `none-error`, `unusable`, `mismatch`, or empty when no keyword baseline is used. `none-no-permission` gives an `::error::` annotation. The step still passes, because R-all says a lookup never fails the run | Unit tests over `resolve()` reasons. A README table |
| R1.5 | `none-identity-changed` is reported when the reference run has `pkcs11-check-<job>-<os>-<arch>-*` artifacts but none with this identity | Unit test with a fake API |
| R1.6 | A PIN-less run (empty `pin` and no job `P11TEST_PIN`) shows a one-line notice in the summary | Summary test |
| R1.7 | Two calls in one job get distinct summary headers: the call number, then `artifact-name` or the module basename | Summary test |
| R1.8 | New examples:<br>• `provider-upgrade.yml`: a consumer compares provider version A with version B in one job using `compare`;<br>• `pqc.yml`: ubuntu-26.04, `marker: pqc`.<br>A README profiles table lists the markers people need (smoke, pqc, v32, acvp, destructive), and there is a "coming from pkcs11test" note | actionlint and workflow tests. The marker names are checked against `pkcs11-check list-markers` output in CI |

## Phase 2: runs where providers live (v1.2.0)

| ID | Requirement | Acceptance |
|---|---|---|
| R2.1 | Python resolution order:<br>1. `actions/setup-python`, when the runner supports it;<br>2. a system `python3` that is 3.12 or newer;<br>3. uv-managed Python, installed under `RUNNER_TEMP`.<br>The input `python` overrides it with an interpreter path. The caller's Python is never changed | CI legs in `container:` jobs (`fedora:latest`, `debian:12`, `almalinux:9`) are green |
| R2.2 | A "Where it runs" table in the README, covering:<br>• hosted Linux, macOS and Windows;<br>• ARM64;<br>• containers;<br>• self-hosted runners.<br>GHES is listed as unsupported, with the reason | README test |
| R2.3 | The tool venv is reused by later calls in the same job, keyed by tool version and Python version. With `cache: true` (default), it is cached across jobs with actions/cache. The cache key includes the OS, architecture, Python version, tool version and the hash of the resolved requirements | Unit tests for the key. CI shows the second call skipping the install |
| R2.4 | Vector caches: one entry per source, keyed by OS, source and the manifest pin. Restored to a path that doesn't depend on the workspace. Concurrent writers to one shared data dir take a lock file, with a timeout and a clear message | Unit tests. The CI cache list shows one entry per source |
| R2.5 | HSM and self-hosted examples set `timeout-minutes` and `concurrency`. The README has a "Time limits" note, because a composite action can't time out a step | Workflow test |
| R2.6 | `container:` and self-hosted runners without a tool cache are tested in CI | Green CI jobs |

## Phase 3: scale and supply chain (v1.3.0)

| ID | Requirement | Acceptance |
|---|---|---|
| R3.1 | The reference lookup stays within a fixed number of API calls per leg: at most 6 when nothing is found, and at most 4 when something is. It uses `name=` for exact names and paginates prefix lookups up to 5 pages. It stops early when `X-RateLimit-Remaining` drops below 100, with reason `none-rate-limited` | A unit test with a 50-identity fake counts the calls |
| R3.2 | With a pinned tool version, the install uses a hash-locked requirements file (`--require-hashes --only-binary :all:`) published by the tool for that version (Track U, item 4). `pip freeze` goes into the report as `environment.txt` | Unit tests. CI on the floor version |
| R3.3 | Vectors are re-checked against the manifest's SHA-256 on every restore, not only after a download. A mismatch counts as a cache miss, and the vectors are fetched again | Unit tests |
| R3.4 | A branch reference is accepted only when the run's `head_branch` is a branch (its `head_sha` is reachable from the branch head through the compare API) and not a tag of the same name | Unit tests with a fake API |
| R3.5 | `attach` can produce a build-provenance attestation for the asset (`attest: true`). `baseline: release` checks it when `gh` is available and reports "unverified" otherwise | Unit tests. A manual check at the first release |
| R3.6 | Reference extraction keeps only `results.json`, `identity.txt` and `report.jsonl`. The size cap becomes 2 GiB unpacked, with streaming checks | Unit tests |
| R3.7 | New sub-action `rollup`: given a pattern of report artifacts from this run, it writes one summary table across legs (verdict, counts, reference status) and outputs the worst verdict | Unit tests. A CI matrix job uses it |

## Track U: contract with pkcs11-check (tool repo; the action follows)

| ID | Requirement | Acceptance |
|---|---|---|
| RU.1 | Tool 0.3.5 published (unblocks R0.7) | PyPI |
| RU.2 | `results.json` carries `schema_version`. Exit codes are documented (0, 1, 2, 3, 4, 5). The tool's stability promise covers the CLI flags and the results fields the action uses (the coupling list in the upstream review) | Tool docs. The action checks `schema_version` and warns on an unknown major |
| RU.3 | `compare-results --output json` (#139). The action uses it when available, with text parsing as the fallback | Action unit tests for both paths |
| RU.4 | A hash-locked requirements file published per tool release (unblocks R3.2) | Tool release assets |
| RU.5 | The tool's release gate runs this action against each release candidate | The tool's CI |
| RU.6 | Expected-failures file (#140), then JUnit output (#134). The action gains the `expected-failures` and `junit` inputs once they exist | Action plan written when the tool ships them |
| RU.7 | A tool-owned `ci` profile, and a gate-and-summary command (D7). The action switches to them in v2 | Decision recorded at v2 planning |

## Track M: maintenance (continuous)

| ID | Requirement | Acceptance |
|---|---|---|
| RM.1 | About 14 jobs per PR, with small jobs merged. Fork provider legs run only on the schedule | `gh api` job count on a PR run |
| RM.2 | One weekly schedule window for CI, the matrix and the canary | Workflow test |
| RM.3 | The shell unit tests also run under macOS `/bin/bash` 3.2 | A green CI job |
| RM.4 | Tests check that every `with:` key in `examples/` and the README exists in the action's inputs, and that the README's inputs table matches `action.yml` | Unit tests |
| RM.5 | The YAML-text tests are replaced by behavior or structure tests | Test review |
| RM.6 | When RU.6 lands, `decide()` becomes a rule table | Policy tests unchanged and green |
| RM.7 | Monthly minor-release train. Weekly toil under 30 minutes (Dependabot, canary triage) | Recorded in CONTRIBUTING |

## Not doing

PR-comment bots, badges, trend dashboards, sharding before upstream #133, other CI systems,
container images, s390x inside the action, and provider provisioning.
