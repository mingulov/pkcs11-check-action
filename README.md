# pkcs11-check-action

Run [pkcs11-check](https://github.com/mingulov/pkcs11-check), a broad, vendor-neutral PKCS#11
behavioral test client, against your PKCS#11 module in GitHub Actions. The action installs
pkcs11-check into a private environment, makes known-answer vectors available (cached),
diagnoses your setup with `doctor`, runs the suite, uploads the machine-readable report,
summarizes it on the run page, and exposes the counts as outputs.

It is deliberately thin: the tool does the testing, the action wires it into a job without
side effects on the rest of that job.

## Quick start

A complete pull-request job (SoftHSM2 stands in for your provider; swap the setup step for
your module and token):

```yaml
name: pkcs11-check
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  actions: read
jobs:
  check:
    runs-on: ubuntu-26.04
    steps:
      - name: Install SoftHSM2 and create a token
        run: |
          sudo apt-get update -qq && sudo apt-get install -y softhsm2
          mkdir -p "$RUNNER_TEMP/tokens"
          printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$RUNNER_TEMP/tokens" \
            > "$RUNNER_TEMP/softhsm2.conf"
          echo "SOFTHSM2_CONF=$RUNNER_TEMP/softhsm2.conf" >> "$GITHUB_ENV"
          SOFTHSM2_CONF="$RUNNER_TEMP/softhsm2.conf" softhsm2-util \
            --init-token --slot 0 --label ci --so-pin 87654321 --pin 1234

      - uses: mingulov/pkcs11-check-action@v1
        with:
          module: /usr/lib/softhsm/libsofthsm2.so   # your .so / .dylib / .dll
          pin: ${{ secrets.TOKEN_PIN }}             # an unset secret is a PIN-less run
          baseline: branch                          # fail only on regressions
          pkcs11-check-version: "0.3.5"             # pinned: comparisons gate on one version
```

Create a `TOKEN_PIN` repository secret holding `1234` (the setup step's user PIN) — without
it the run is PIN-less and login-dependent tests skip.

Why each line is there:

- `push: branches: [main]` uploads the target branch's report that `baseline: branch`
  compares against — pull-request runs alone never produce a reference, so without
  this nothing would ever gate.
- `permissions: contents: read` is enough because the job never writes to the repository.
- `permissions: actions: read` lets `baseline: branch` download the target branch's report.
- `baseline: branch` compares with the target branch, so the step fails only on regressions
  instead of on every finding.
- `pkcs11-check-version: "0.3.5"` pins the tool, because a baseline from another tool
  version is reported but never gates.
- `pin: ${{ secrets.TOKEN_PIN }}` carries no fallback: an unset secret (or a fork pull
  request, which gets no secrets) is a PIN-less run, not a wrong-PIN login.

The default `smoke` profile takes a few minutes. The step fails on crashes, timeouts and
lost evidence, and on regressions against the target branch; other findings are reported
but do not fail it (`fail-on-findings: auto`). See [examples/smoke.yml](examples/smoke.yml)
for a minimal variant without a baseline.

## Scenarios

| Scenario | Example |
|---|---|
| Smoke check on every push | [smoke.yml](examples/smoke.yml) |
| Check a preinstalled provider on a test runner | [build-your-own.yml](examples/build-your-own.yml) |
| Nightly known-answer tests (Wycheproof, CCTV, ACVP) | [nightly-kats.yml](examples/nightly-kats.yml) |
| Compare each PR with its target branch, the weekly run with the last release | [compare-over-time.yml](examples/compare-over-time.yml) |
| Store each release's report on its GitHub Release | [release-evidence.yml](examples/release-evidence.yml) |
| Gate PRs on regressions against a committed baseline file | [baseline-gate.yml](examples/baseline-gate.yml) |
| Hardware HSM on a self-hosted runner | [self-hosted-hsm.yml](examples/self-hosted-hsm.yml) |
| Network HSM (NetHSM in a service container) | [network-hsm.yml](examples/network-hsm.yml) |
| PIN-less provider (NSS softoken) | [pinless-nss.yml](examples/pinless-nss.yml) |
| Compare native x86-64 with IBM POWER under QEMU | [POWER demo](#softhsm2-on-ibm-power) |
| Linux, macOS and Windows | [multi-os.yml](examples/multi-os.yml) |
| Compare two installed provider versions on one test runner | [provider-upgrade.yml](examples/provider-upgrade.yml) |
| Post-quantum mechanisms (PKCS#11 3.2 PQC) | [pqc.yml](examples/pqc.yml) |

## Profiles

`marker` selects the profile. Counts are exact for pkcs11-check 0.3.5 (node ids
selected without a provider; mechanism-driven tests expand per mechanism at run
time). Durations are rough, unmeasured estimates for the tests alone — install,
vectors and doctor add minutes on top, and wall clock varies by provider and
runner.

| Profile | Runs | Typical duration |
|---|---|---|
| `smoke` | 133 interface, slot and mechanism basics | about 3 s |
| `pqc` | 213 post-quantum tests: ML-DSA, SLH-DSA and stateful signatures, ML-KEM encapsulation | a few minutes |
| `v32` | 27 PKCS#11 v3.2-specific tests (interface, KEM, key usage policy) | under a minute |
| `acvp` | 4 NIST ACVP known-answer tests (ECDH) | seconds |
| `destructive` | 82 token-state-modifying tests (PIN, re-initialization, sessions); needs `--destructive` in `args`, never on a shared token | a few minutes |

`marker: ""` runs the full collection (3,492 tests). Narrow any profile further
with `match`.

### Coming from pkcs11test

Where Google's pkcs11test selects tests with command-line flags, this action
selects them with `marker` (the profile, table above) and `match` (test names).
The default `marker: smoke` is the quick profile; `marker: ""` runs everything.
Known-answer suites additionally need their vectors via `fetch-data`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `module` | required | Path to the module under test. Relative paths are resolved from the workspace. |
| `pin` | `1234` | User PIN, set as `P11TEST_PIN` for the doctor and test steps only. `""` uses your job's own `P11TEST_PIN`, if any (none = PIN-less). |
| `so-pin` | `""` | SO PIN (`P11TEST_SO_PIN`), same scoping. |
| `slot` | `0` | 0-based index into token-present slots, not the provider's slot ID. |
| `worker-config` | `""` | TOML target list for independent tokens. Replaces slot and the separate doctor step. |
| `workers` | `""` | Maximum concurrent targets from worker-config. Empty uses the CLI default of one. |
| `shard-plan` | `""` | Restored plan bundle for one planned shard. Requires index, attempt, resource and runtime digest. |
| `shard-index` | `""` | Zero-based shard number in the plan. |
| `shard-attempt-id` | `""` | Unique ID of this execution of the shard. |
| `shard-resource-id` | `""` | Independent resource ID for this shard. |
| `runtime-equivalence-sha256` | `""` | Runtime evidence digest supplied to plan-shards. |
| `marker` | `smoke` | Marker expression selecting the profile, e.g. `not (wycheproof or acvp or cctv or stress or fuzz or slow)`. `""` runs everything. |
| `match` | `""` | Test-name expression (`-k`), e.g. `test_encrypt or test_sign`. |
| `fetch-data` | `""` | Vector sources, separated by spaces or commas (`wycheproof cctv`), or `all`. |
| `args` | `""` | Extra `pkcs11-check test` arguments, split on whitespace (no globbing, no quotes). `--interface X` / `-i X` is also passed to doctor. |
| `baseline` | `""` | What to compare with; findings then mean *new* findings. A path to a previous `results.json` (or a directory holding one), or `branch`, `branch:<name>`, `release`, `release:<glob>`: see [Comparing over time](#comparing-over-time-baseline-branch--release). |
| `fail-on-findings` | `auto` | `auto` (default): crashes, timeouts and lost evidence fail; findings fail only as regressions against a baseline. `true`: any finding fails. `false`: findings never fail. Setup and usage errors always fail. |
| `upload-artifacts` | `true` | `true` or `false`. |
| `artifact-name` | `""` | Empty: a name unique per job, matrix leg and invocation. |
| `pkcs11-check-version` | `latest` | A PyPI version such as `0.3.5` (the minimum supported), `preview` for the pinned snapshot below, or `latest` for the newest `0.x` below `1.0`. Pin it for reproducible runs and when gating on a baseline. |
| `python` | `""` | Path to a Python 3.12+ interpreter for the tool venv. Empty picks one automatically (see Where it runs). |
| `cache` | `true` | Cache the tool venv across jobs. `false` still reuses it between calls in the same job. |

What the action guarantees about your job:

- **Inputs are data.** Every value reaches the shell through environment variables, so quotes,
  `$`, backticks and spaces in a PIN or path are passed through unchanged.
- **No leftovers.** The PIN is visible to the doctor and test steps only; nothing is written to
  `GITHUB_ENV` or `GITHUB_PATH`; your `python` is untouched (the tool lives in its own venv).
- **Several calls per job work.** Each call gets its own report directory and artifact name.
- **Your provider environment reaches the tests.** Variables such as `SOFTHSM2_CONF` or an
  `LD_LIBRARY_PATH` pointing at a custom OpenSSL apply to doctor and test. Install and vector
  downloads ignore `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`,
  `PYTHONPATH` and `PYTHONHOME` so they cannot break HTTPS; proxy and CA-bundle variables are
  kept.

### Workers and planned shards

For the upcoming 0.5.0 CLI, `pkcs11-check-version: preview` installs
[upstream 4aeb6824](https://github.com/mingulov/pkcs11-check/commit/4aeb6824db15bd0cce41367cbb3ecfca929b02cf)
from GitHub. This snapshot reports 0.4.1. Pin the action revision as well
when reproducing a run. Once 0.5.0 is published, use `"0.5.0"` for a release pin.
Ordinary calls still use the latest compatible PyPI release.

Use one independent disposable token per worker. For example, prepare two
SoftHSM stores on the runner and point `workers.toml` at their configurations.

```toml
[[worker]]
id = "a"
slot = 0
env = { SOFTHSM2_CONF = "/lab/a.conf" }

[[worker]]
id = "b"
slot = 0
env = { SOFTHSM2_CONF = "/lab/b.conf" }
```

With a common PIN, the normal `pin` input applies. For different PINs use
`pin_env` in each entry and supply the named variables from secrets.
Keep the TOML outside the report. The CLI checks the targets itself, so
the action omits its default slot and skips the separate doctor invocation.

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: /usr/lib/softhsm/libsofthsm2.so
    pkcs11-check-version: preview
    worker-config: workers.toml
    workers: "2"
    args: --isolation file
```

To distribute the same selection across jobs, run `plan-shards` once.
Restore the plan and the exact prepared corpus in every job. The following
step assumes a smoke plan, file isolation, a zero-based matrix and an
independent pair of stores per job. Omit the two worker inputs for a
single token. Use the same CLI revision for planning, execution and merge.

```yaml
- uses: mingulov/pkcs11-check-action@v1
  env:
    PKCS11_CHECK_DATA_DIR: ${{ github.workspace }}/corpus
  with:
    module: /usr/lib/softhsm/libsofthsm2.so
    pkcs11-check-version: preview
    marker: smoke
    worker-config: workers.toml
    workers: "2"
    shard-plan: plan-bundle
    shard-index: ${{ matrix.shard }}
    shard-attempt-id: ci-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.shard }}
    shard-resource-id: store-pair-${{ matrix.shard }}
    runtime-equivalence-sha256: ${{ needs.plan.outputs.runtime_digest }}
    artifact-name: shard-attempt-${{ matrix.shard }}
```

Match the plan's selection (`marker: ""` for the whole suite), isolation
(default `file` for shards) and runtime evidence. Leave `fetch-data` empty.
The CLI owns the attempt directory and rejects JUnit in planned mode.
Download the attempt artifacts into separate directories even on failure,
then use `pkcs11-check merge-shards --plan plan-bundle attempts/* --output merged`.
Check its exit code and completeness. The action runs one attempt per call.
`rollup` summarizes verdicts and cannot validate shard receipts. See the
[upstream CI contract](https://github.com/mingulov/pkcs11-check/blob/main/docs/ci-sharding.md).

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
its path as `junit-file` (empty on older tools such as 0.3.5, so gate any reporter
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

## Comparing two runs (`compare`)

`mingulov/pkcs11-check-action/compare@v1` runs `pkcs11-check compare-results` on two reports,
for example two [installed versions of one provider](examples/provider-upgrade.yml). It is report-only by default.

| Input | Default | Meaning |
|---|---|---|
| `baseline` | required | The reference `results.json`, or a directory holding one |
| `current` | required | The `results.json` (or directory) compared against it |
| `fail-on-regressions` | `false` | `true` fails the step on regressions; an invalid comparison always fails |
| `pkcs11-check-version` | `latest` | As for the main action |

| Output | Meaning |
|---|---|
| `regressions` | `true`/`false`; empty when the comparison was invalid |
| `exit-code` | `compare-results` exit code: 0 none, 1 regressions, 2 invalid input |

## Comparing over time (`baseline: branch` / `release`)

Instead of a committed baseline file, `baseline` can name a reference that the action finds by
itself: the report of the **same check** from an earlier, trusted run.

| `baseline` | Reference |
|---|---|
| `branch` | Pull requests: the target branch. Other events: the default branch (on the default branch itself, its previous run) |
| `branch:<name>` | That branch |
| `release` | The newest published, non-draft, non-prerelease GitHub Release whose tag matches `v*` (never the tag being built); without releases, the highest matching tag |
| `release:<glob>` | The same with your tag pattern, e.g. `release:engines-*` |

- **Same check.** Every call has an `identity` output: job id, OS, architecture, a hash of the
  module (workspace and temp paths hashed relative to their roots, so another checkout of
  the same module matches), slot, marker, match, args, fetch-data, whether an SO PIN is set,
  the matrix leg's values and the call number. Default artifact names start with it
  (`pkcs11-check-<identity>--<run unique>`), so the reference is found by name. With an
  explicit `artifact-name`, that name is the identity: keep it unique per matrix leg — if the
  named reference turns out to be from another leg or other inputs, nothing is compared and a
  warning says so. Set `artifact-name` yourself when checks differ only in ways the action
  cannot see: a reusable workflow called several times, or calls that differ only in
  environment variables. If two reports in the reference run share an identity, nothing is
  compared and a warning says so.
- **Trusted runs only.** For `branch`, only `push`, `schedule` and `workflow_dispatch` runs of
  the same workflow file count, never pull requests or forks, and at most the last 3. For
  `release`, a report attached to the release (see [Release evidence](#release-evidence-attach))
  comes first, then the tag's own run.
- **Attested release evidence.** A reference downloaded from a release asset is checked with
  `gh attestation verify` when the `gh` CLI is available (it is on GitHub-hosted runners):
  the reference description says `attestation verified`, or `attestation unverified` when
  `gh` is missing, no attestation is recorded for the asset (gh's HTTP 404), or the token
  cannot read attestations (HTTP 401/403 on the attestations API). An asset
  whose bytes fail verification (bad signature, anything unrecognized) is unusable — no
  reference, never a failure. Without `attestations: read` (or on plans where attestations
  do not exist), private-repo verifications report `unverified` — the comparison proceeds,
  marked and warned — instead of failing the reference. Threat model: an unattested asset
  still compares, but loudly marked unverified — a downgrade an attacker could force by
  stripping the attestation, and the marker is the mitigation; a wrongly signed asset is
  rejected outright. Verification checks the attestation belongs to this repo (`--repo`
  accepts any workflow or ref in it); pinning the expected signer workflow
  (`--signer-workflow`) is possible future hardening. Run-artifact references are never
  verified. The check costs one more REST call on the same token — the attestations list
  call in the common case; trust-root fetches are off-quota — within the 8-call cap below,
  but not floor-gated (gh ignores the rate-limit floor). On non-github.com hosts (e.g.
  data-residency `*.ghe.com`), gh is pointed at them via `GH_HOST`, derived from
  `GITHUB_SERVER_URL`.
- **Bounded cost.** Every lookup costs at most 8 API calls, hard, on every path,
  found or not. The search itself — runs lists, artifact pages, the
  identity-changed re-scan and the jobs probe — stops once 6 calls are spent
  (pagination also stops after at most 5 artifact pages across the inspected
  runs); only a run already holding a match can add on-branch verification, one
  branch-head lookup per search plus one compare per matched run. Proof sketch:
  every search call needs unspent budget, so at most 5 calls precede the last
  search call, after which only that run's lookup + compare can still fire (+2
  max) — and a match without budget left for its page is never found, so never
  verified. Exact names filter server-side with `?name=` and read one
  page per run (matches are still re-checked client-side), but a 3-run release search
  already spends 3 list calls when it falls back to tags (2 with releases alone) before
  any artifact page, so a find deep on that path (3 lists + 3 first-pages) reaches 6;
  several matches at the budget report `none-error` rather than being paired. Quick
  branch finds stay cheap — an exact-name hit on the first run costs 4 with an
  explicit branch (runs-list, page, branch-head lookup, compare; 5 when the
  branch is implicit and resolved) — and the `compare` step's own call(s) once the
  reference is paired are extra. Resolving the
  default branch spends one call of the same budget when `baseline: branch` leaves the
  branch implicit outside a pull request, and so does every on-branch verification
  call — so deep shapes with early matches page less (a rejected match can displace
  a later run's pages). The identity-changed re-scan reuses the lookup's cached
  responses and costs nothing new, except on runs the lookup never paged into —
  and even there it stops once the
  6-call budget is spent; release-asset downloads are bulk transfers and are not
  counted. The lookup stops before its next call once the previous response's
  `X-RateLimit-Remaining` drops below 100, reporting `none-rate-limited`.
- **Permissions.** The job needs `permissions: actions: read` to list runs and download
  artifacts.
- **Missing is fine.** No reference (the first run, an artifact past its 90-day retention, a
  new matrix leg, a token without `actions: read`) is a warning: the comparison does not run and
  findings — including crashes, timeouts and lost evidence — do not gate. The job summary names the reference or says why there is none.
- **Same tool, or no gate.** If the reference was made by another pkcs11-check version, the
  comparison is shown but never gates (a newer tool adds tests and moves counts). Pin
  `pkcs11-check-version` to keep comparisons gating.

See [compare-over-time.yml](examples/compare-over-time.yml).

## Release evidence (`attach`)

`mingulov/pkcs11-check-action/attach@v1` stores a report on a GitHub Release as
`pkcs11-check-<identity>.zip`, replacing an asset of the same name. Release assets do not
expire, so `baseline: release` keeps finding them after run artifacts are gone. Published
releases are immutable: create the release as a draft, attach while it is a draft, then
publish it. The draft must exist and the job needs `permissions: contents: write`; when
several releases share the tag, the draft is used. See
[release-evidence.yml](examples/release-evidence.yml): its `check` job runs read-only while a
separate `evidence` job creates the draft, attaches and publishes. The job id and inputs
match the compare-over-time job, so their identities match.

| Input | Default | Meaning |
|---|---|---|
| `report-dir` | required | The main action's `report-dir` output |
| `identity` | required | The main action's `identity` output |
| `tag` | `""` | Release tag; empty means the tag being built |
| `attest` | `"false"` | Attest the zip's build provenance over the uploaded file; needs `id-token: write` and `attestations: write` |

Outputs: `asset-url`, `zip-path` (the stored zip, for the attest step).

With `attest: true`, the zip is attested after the attach over the same bytes it uploaded,
so `baseline: release` can verify it (see above). Composite actions cannot grant permissions:
the calling job must add `id-token: write` and `attestations: write` itself, as in
[release-evidence.yml](examples/release-evidence.yml).

Attestations on Free, Pro and Team plans work for public repositories only; private or
internal repositories need GitHub Enterprise Cloud — without it, `attest: true` fails the
job after the upload. Consumer jobs using `baseline: release` against private repositories
should grant `attestations: read` (harmless for public ones), as the consumer jobs do in
[release-evidence.yml](examples/release-evidence.yml) and
[compare-over-time.yml](examples/compare-over-time.yml).

## Rollup across matrix legs (`rollup`)

`mingulov/pkcs11-check-action/rollup@v1` downloads one run's report artifacts and
writes a single summary table across legs: each leg's verdict, its counts, and its
reference status. The step outputs the worst verdict (`worst`) and the per-leg
records as JSON (`legs`).

| Input | Default | Meaning |
|---|---|---|
| `pattern` | `"pkcs11-check-*"` | Artifact name pattern to roll up |
| `fail-on` | `"fail"` | Minimum worst verdict that fails the step: `fail`, `error` or `never` |

Levels follow the policy exit codes: `0` is `pass` (clean or not gating), `1` is
`fail` (findings, regressions, lost evidence, crashes/timeouts in `auto` without a
baseline), anything else is `error` (setup and usage errors, no evidence). `worst`
is the maximum by `pass` < `fail` < `error`, and the step fails when `worst`
reaches `fail-on`. A code-1 `did not run` left no `results.json`, so the rollup
lists it as `no report`, not `fail`.

```yaml
jobs:
  rollup:
    needs: [provider]
    if: ${{ !cancelled() }}
    runs-on: ubuntu-26.04
    steps:
      - uses: mingulov/pkcs11-check-action/rollup@v1
        with:
          pattern: matrix-*
```

The remote action needs no checkout. With a local checkout (`uses: ./rollup`) the
job also needs an `actions/checkout` step and `contents: read`, as in this repo's
own [provider-matrix.yml](.github/workflows/provider-matrix.yml).

A leg where the action ran but its own setup failed uploaded a partial artifact
without `results.json` and is listed as `no report`, ranking as `error`. A failure
before the action step (provider build, token setup) uploads nothing and stays
invisible to a pattern download — that is a limitation of the rollup, not a clean
bill of health, so fail the job when legs failed but the table is clean (see the
mismatch step in
[provider-matrix.yml](.github/workflows/provider-matrix.yml)). When nothing
matches the pattern, `worst` is `error` so a misconfigured pattern fails instead
of passing vacuous; use `fail-on: never` for a purely informational table.

## Failure policy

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

Tests that move from passed to skipped are not counted as regressions yet (tracked
upstream).

A newer pkcs11-check adds tests and changes counts, so pin `pkcs11-check-version` when gating
on a baseline: a baseline from a different version is reported but does not gate.

### Deselecting known crashers

Tests that crash or hang a provider can be excluded so the rest of the suite still runs.
**`match` exclusion** is test-name based and survives install layouts:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    marker: "not security"
    match: "(test_encrypt or test_sign or test_digest) and not (test_digest_init_null_mechanism or test_sign_flag_callable)"
```

A **disabled-tests file** (`P11TEST_DISABLED_TESTS_FILE`, one node id per line) matches exact
node ids, and an installed tool's node ids are absolute `site-packages` paths
([pkcs11-check#128](https://github.com/mingulov/pkcs11-check/issues/128)): copy them from a
real run's job summary or failing-tests annotation.

## Troubleshooting: provider, tool or action?

The action runs `pkcs11-check doctor` before the tests; when setup fails, the job summary
shows its last lines (also `doctor.txt` in the report).

| doctor says | Usually means |
|---|---|
| `module file  not found` | Wrong `module` path (relative paths start at the workspace), or the build step did not run |
| `module load / slots` + "Not a loadable PKCS#11 library" | Wrong architecture (`file <module>`), a missing dependency (`ldd <module>`), or not a PKCS#11 module |
| `module load / slots` + "C_Initialize failed" | Provider configuration: `SOFTHSM2_CONF`, NSS config dir, `KRYOPTIC_CONF`, a network HSM's client config, set in the job's `env` |
| "--slot is a 0-based INDEX" | `slot` counts token-present slots from 0; it is not the provider's slot ID |
| `token` "not recognized / not initialized" | Initialize the token in an earlier step |
| `PIN` "incorrect" or "locked" | `pin` does not match; an unset secret is `""` (see Quick start) |
| `module load / probe` crashed or timed out | The provider is unstable on load: a finding about the provider |

Where to report:

- **Your provider** when doctor fails as above, or tests fail because the provider is wrong.
- **[pkcs11-check](https://github.com/mingulov/pkcs11-check/issues)** when a test result is
  wrong for a correct provider, coverage is missing, or `compare-results` misjudges.
- **[This action](https://github.com/mingulov/pkcs11-check-action/issues)** for install,
  inputs, outputs, summaries, artifacts, references and comparisons. Include the doctor output
  and, if public, the report artifact.

## Remote and shared HSMs

The action tests a PKCS#11 module on the runner; the module may talk to a server.

- **A server that runs in a container** (NetHSM's test image, other KMS emulators): run it as a
  [service container](https://docs.github.com/actions/using-containerized-services), provision
  it in one step, point the provider's client configuration at it through `env`, then call the
  action. See [network-hsm.yml](examples/network-hsm.yml).
- **A real shared server** (a team HSM, a cloud KMS):
  - Reach it from a self-hosted runner if it is not on the internet.
  - Keep credentials in secrets and write them to a client config file at run time.
  - Serialize runs against one server with a workflow `concurrency` group.
  - Start with `marker: smoke` and review the test list first (see
    [Profiles](#profiles) for what each marker runs). Destructive tests (for example token
    re-initialization) need `--destructive` in `args`. Never add it for a shared token.
    Some tests log in with a wrong PIN on purpose: on a token with a low retry limit, use
    a dedicated test token.
  - Allow longer timeouts and prefer report-only comparisons (`fail-on-findings: false`).
  - Runs create token objects; whether they are always cleaned up on shared tokens is tracked
    upstream ([pkcs11-check#141](https://github.com/mingulov/pkcs11-check/issues/141)).

**Time limits:** a composite action cannot time out its own steps, so bound the run from the
workflow: set `timeout-minutes` on the job, pass a per-test timeout with `--timeout` in
`args` (seconds, 180 by default), and serialize runs against one server with a `concurrency`
group whose `cancel-in-progress` is `false`, so a running test is never cancelled; at most
one run waits, and a newer run replaces the waiting one. Both HSM examples show the three
together.

## Security

- **PINs are environment, masked only from secrets.** The action passes `pin` and `so-pin`
  to the doctor and test steps as environment variables; the runner masks them in logs only
  when they come from secrets. A PIN from `vars`, `env`, a matrix leg or a literal —
  including the `1234` default — is printed in the step's `with:` block.
- **In a public repository, reports are public.** The job summary, annotations and uploaded
  report artifacts are world-readable, findings included: a failing test names a real gap
  in your provider.
- **Real HSMs: environment-scoped secrets.** Keep HSM credentials in an environment's
  secrets, so only jobs targeting that environment can read them (see
  [self-hosted-hsm.yml](examples/self-hosted-hsm.yml)).
- **Never run the action from `pull_request_target`.** That trigger runs
  attacker-controlled pull-request code with secret access; use `pull_request`, where fork
  runs get no secrets and an unset PIN secret is a PIN-less run.

## Vectors and caching

`fetch-data` makes the requested sources available before the run. For each source the action
checks whether the data directory already holds exactly the version the installed tool pins:

1. **present**: already current (a persistent `PKCS11_CHECK_DATA_DIR` on a self-hosted runner,
   or a second call in the same job). Nothing is downloaded.
2. **restored**: one `actions/cache` entry per source, keyed on OS, source and the tool's pin for it.
3. **fetched**: downloaded (with retries), then saved to the cache for later runs.

A new pkcs11-check release that moves a pin changes that source's key, so stale vectors are never used.
No cache step is needed in your workflow. If a requested source is not visible to the run, the
summary says so.

A restored entry is verified against the tree record its fetch wrote next to it; an entry that
fails verification is refetched, loudly — a `::warning::` names the source. Cache entries are
immutable once saved, so a failing entry cannot be replaced automatically: it refetches every run
until the entry is deleted manually with the `gh cache delete <key>` command from the warning.
This fail-safe loop is deliberate — a bad entry never silently poisons a run.
A present source is verified before any fetch when the fetch runs (quiet refetch on
failure); it is not re-checked when the whole plan is `present`.

Threat model: verification stops accidental corruption, partial or mixed restores, pre-record
entries, and naive tampering. It does not stop a record-aware cache poisoner: whoever can save
under the key can recompute the record to match a tampered tree.

## Upstream pending

| pkcs11-check issue | What changes here when it lands |
|---|---|
| [#128](https://github.com/mingulov/pkcs11-check/issues/128) disabled-file node ids | Caveat above removed |
| [#132](https://github.com/mingulov/pkcs11-check/issues/132) fetch freshness, retry, JSON status | The action's own freshness check and retry go away |
| [#138](https://github.com/mingulov/pkcs11-check/issues/138) provider and platform identity in `results.json` | Identity and summaries name the provider and its version, not only the module path |
| [#139](https://github.com/mingulov/pkcs11-check/issues/139) `compare-results` JSON | Regressions decided from data, the new failures listed in the summary |
| [#140](https://github.com/mingulov/pkcs11-check/issues/140) expected-failures list | A reviewed known-gaps file as an alternative to a baseline |
| [#141](https://github.com/mingulov/pkcs11-check/issues/141) shared tokens: per-run labels, cleanup | Safer runs against shared and network HSMs |

## Where it runs

The action needs a Python 3.12+ interpreter for its private tool venv, and
picks one per runner. Your interpreter, `PATH` and environment are never
modified.

| Runner | How the interpreter is picked |
|---|---|
| GitHub-hosted Linux, macOS, Windows (x64 and ARM64) | `actions/setup-python` (Python 3.13) |
| `container:` jobs on glibc images (Debian, Fedora, AlmaLinux, Ubuntu, ...) | System `python3` when it is 3.12+, else uv installs 3.13 under `RUNNER_TEMP` (pinned release, SHA-256 verified) |
| Self-hosted runners | Same as containers: system 3.12+, else uv; or pass an explicit `python:` path |
| Alpine and other musl-libc images | Unsupported: the action fails with `unsupported: musl libc ...`; use a glibc-based image |
| GitHub Enterprise Server | Unsupported: validated on github.com runners only; GHES differences (tool cache, APIs) are untested |

Override with `python: /usr/bin/python3` (it must run and report 3.12+).
On a `container:` job without a new-enough system Python, either install
`python3` from the distro or let the uv fallback handle it.

## SoftHSM2 on IBM POWER

Run [SoftHSM2 on IBM POWER](.github/workflows/power.yml) from the Actions
tab or run the POWER half locally from the repository root with Docker
and QEMU binfmt support for `linux/ppc64le`. Choose a new output directory.

```bash
bash examples/power.sh ./power-report
```

The workflow runs this action on x86-64. In Docker, QEMU runs the
action's [doctor and test script](scripts/run.sh) with Debian's POWER
Python, SoftHSM2 and psutil. The remaining packages come from binary
wheels. Both runs use pkcs11-check 0.3.5 and independent disposable tokens.

| Operation | What the test checks |
|---|---|
| RSA-PSS and ECDSA P-256 | SoftHSM2 signs and Python cryptography verifies |
| AES-GCM | SoftHSM2 encrypts and cryptography decrypts and checks the tag |
| HMAC-SHA256 | Both implementations compute the same MAC |

All four tests must pass on both platforms before `compare` compares the
reports. Download `interop-x86-64` and `interop-ppc64le` for the results.
The POWER report includes `platform.txt` with the architecture and library
versions. This exercises the emulated Linux userspace. It does not measure
real POWER performance or hardware acceleration.

## Provider matrix (this repo's own CI)

[provider-matrix.yml](.github/workflows/provider-matrix.yml) runs on pull requests and pushes to `main`, weekly and on demand.
Every job uses an installed package or a prebuilt binary. The matrix requires
a complete report and at least one passing test per provider. Findings are
reported separately and can appear in a green job.

| Entry | What it proves |
|---|---|
| `softhsm2-apt` | Baseline on system SoftHSM2 |
| `kryoptic-rpm` | Fedora 45 Kryoptic RPM with a disposable SQLite token |
| `nss-arm64` | NSS softoken on `ubuntu-26.04-arm` (PIN-less, slot 1, crashers excluded with `match`) |
| `softhsm2-macos` | Homebrew SoftHSM2 on `macos-latest` |
| `softhsm2-windows` | Portable SoftHSM2 2.5.0 on `windows-latest` (pinned SHA-256, ctypes token init) |

A final `rollup` job combines the legs' `matrix-*` artifacts into one verdict table
(see [Rollup across matrix legs](#rollup-across-matrix-legs-rollup)).

[ci.yml](.github/workflows/ci.yml) adds lint (actionlint, zizmor, shellcheck, ruff), unit tests
for `scripts/`, and behavior tests: hostile PIN and paths, no leaks across two calls, unique
matrix artifact names, setup failure, vectors (fetch, present, restored, custom OpenSSL configuration),
baseline gating, the compare sub-action, reference lookup by identity, `baseline: branch`,
`attach` against a missing release, and a NetHSM network HSM in a service container.

## Versioning

Pin `mingulov/pkcs11-check-action@v1` (moving major tag) or an exact `v1.x.y`. The action tag
is the only version most users need: the tool defaults to `latest` from PyPI. See
[CHANGELOG.md](CHANGELOG.md).

The public interface is the inputs, the outputs, the artifact names and the
identity format. Removing or renaming any of them needs a major version;
deprecations warn for at least one minor release. `v1` moves to each `v1.x.y`.

- **Minimum pkcs11-check: 0.3.5.** An older version fails the install step with a clear error.
- **`latest` means the newest 0.x below 1.0, never 1.0.** It installs `pkcs11-check>=0.3.5,<1.0`:
  a new tool major can need an action change first, so it stays an explicit opt-in (pin
  `pkcs11-check-version: "1.0.0"`) instead of a surprise. An explicit pin above the cap is
  always allowed.
- **Early warning.** A weekly [canary](.github/workflows/tool-canary.yml) runs this action
  against pkcs11-check `main` and the pinned preview. Changes to the action and its scripts
  also trigger the canary on pull requests.
- **Private package index.** pip honours `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`,
  `PIP_FIND_LINKS` and the usual proxy and CA variables from your job's environment, so the
  tool can come from a mirror or a local wheel (`pkcs11-check-version` then names that build).

## Development

```sh
python -m pip install pytest ruff pyyaml pkcs11-check
pytest -q && ruff check scripts tests
shellcheck scripts/*.sh .github/scripts/*.sh
```

`action.yml` only wires steps together; logic lives in `scripts/` (stdlib Python and bash,
unit-tested in `tests/`). CI-only helpers live in `.github/scripts/`.

## License

MIT OR Apache-2.0, same as [pkcs11-check](https://github.com/mingulov/pkcs11-check).
See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
