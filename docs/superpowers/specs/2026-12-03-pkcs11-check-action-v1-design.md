# pkcs11-check-action v1: small action, smart tool

Date: 2026-12-03. Status: draft for approval.

## Intent and why

`pkcs11-check-action` runs [pkcs11-check](https://github.com/mingulov/pkcs11-check) against a
PKCS#11 module in GitHub Actions. It serves two jobs, for the owner's providers first
(pqctoday-hsm C++ and Rust engines, the SoftHSMv2 and kryoptic forks) and for outside vendors
who find it on the Marketplace:

1. **Per-PR gate:** "did this change break PKCS#11 behavior?" It must be fast, and must fail only
   on what got worse. Real providers have known findings (pqctoday Rust full run: 1,647 failed,
   7 crashed out of 106,608), so an absolute pass/fail gate cannot be used by them.
2. **Scheduled evidence:** full collection with the KAT vector corpora (`fetch-data`), engine
   parity (C++ vs Rust), and fork health. It must be fast enough, must not block, and must record
   everything.

Agreed direction (approach A): **small action, smart tool.** The action only wires things
together: install, vectors, doctor, test, summary, upload, pass/fail. Logic that belongs to the
tool (fetch freshness, shard planning and merge, JUnit) is requested upstream and adopted here
once it ships. The deep review of 2026-12-03 found correctness and safety bugs that block a
credible v1; fixing them is the first part of this work.

"Extractable" (owner's word) is read as: results are easy to take out of the run (stable
outputs, documented report files, artifact link) and the scenario workflows are copy-paste-ready
for other repos. *(Interpretation is my call; see "Calls I made".)*

## Scenarios the action must serve (each gets a copyable example)

| Scenario | Shape |
|---|---|
| Per-PR smoke on a system provider | 10-line workflow, defaults only |
| Build-your-own module | build, init token, call action |
| Two backends of one provider (pqctoday C++ + Rust) | two jobs + `compare` sub-action for parity |
| Nightly full run with KATs | `marker: ""`, `fetch-data: all`, vectors cached automatically |
| Baseline gate | `baseline: path/to/results.json`, fails only on regressions |
| Self-hosted real HSM | secrets for PINs, slot index, longer timeout |
| PIN-less provider (NSS softoken) | `pin: ""` |
| Multi-OS provider matrix | Linux x64/ARM, macOS, Windows legs |

## Goals

1. **Safe for any input value.** No input is ever parsed by the shell as code.
2. **No side effects on the caller's job.** No PIN, Python, or PATH changes visible to later
   steps.
3. **Repeatable inside one job and across matrix legs**: no report-dir or artifact-name
   collisions.
4. **Accurate reporting**: every summary count exposed, harness errors not shown as provider
   failures, doctor diagnosis visible when setup fails, text properly escaped.
5. **KAT vectors cached automatically**, keyed by the exact pinned vector versions; download
   skipped when the data is already current.
6. **Baseline gating**: `baseline` input, failing only on regressions vs a stored `results.json`.
7. **Two-backend parity**: a tiny `compare` sub-action.
8. **Tested**: parse/policy logic unit-tested; behavior covered by end-to-end CI jobs, each
   regression test written red-first; lint and security scans in CI.
9. **Release-ready**: correct README, CHANGELOG, examples linted in CI, `v1.0.0` + moving `v1`
   tag (pushing tags needs the owner's go-ahead).

## Non-goals

- **Sharding.** Waits for native support in the tool
  ([pkcs11-check#133](https://github.com/mingulov/pkcs11-check/issues/133)); then `shards` /
  `shard-index` inputs and a `merge` sub-action get added.
- **JUnit output.** Waits for [pkcs11-check#134](https://github.com/mingulov/pkcs11-check/issues/134).
- **Token provisioning.** Stays provider-specific in the caller's workflow (examples show how).
- **Runners where `actions/setup-python` cannot install Python** (exotic self-hosted). Possible
  later input; not in v1.
- **Cross-provider KAT verdict comparison** (`pkcs11-check differential`). Possible later
  addition to `compare`.

## Anti-goals (failure even if it "works")

- The input list grows beyond what the scenarios need. Current 12 inputs, v1 adds exactly one
  (`baseline`). Power options keep going through `args` and `P11TEST_*` env.
- The action re-implements tool logic that belongs upstream. The one interim exception (vector
  freshness check, below) is small, isolated in one function, and tagged for removal when
  [pkcs11-check#132](https://github.com/mingulov/pkcs11-check/issues/132) lands.
- A green check on a run that produced no evidence, or that silently lost evidence.

## Constraints

- Composite action (no Node/Docker build step). Runs on GitHub-hosted Linux x64/ARM, macOS,
  Windows (Git Bash for `shell: bash`), and self-hosted runners with internet.
- Tool facts (0.3.2, CLI unchanged on upstream main): exit codes 0/1/2/3 per the integration
  contract; `--interface` is CLI-only (no env); `compare-results` keys units
  testcases-root-relative, so install-path differences between runs are harmless;
  `results.json` carries `provenance.framework.version` and `provenance.test_data[].present`;
  vector pins live in the installed package's `pkcs11_check/testcases/data/sources.toml`;
  data dir resolves from `PKCS11_CHECK_DATA_DIR`, else `~/.local/share/pkcs11-check/data`.
- Tool declares Python 3.12/3.13; the action stays on 3.13.
- Measured overhead today: install ~10 s, `fetch-data all` ~60 s, upload ~4 s; a full run is
  ~29 min of test time.
- Owner preference: few, simple inputs; tool version defaults to `latest`.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | Small action, smart tool: wire only; tool gaps filed upstream (#132, #133, #134) | Some features wait on upstream releases; the action stays small and never disagrees with the tool |
| B | Rich action: implement freshness, shard checks, JUnit conversion in the action now | Ships sooner, but duplicates the tool, two places to maintain, against the simplicity preference and the owner's own sharding spec |
| C | Many sub-actions (setup / fetch / run / merge / compare) | Flexible, but much more surface for users to learn |

The owner picked A, with sharding deferred to #133 and the vector cache done now.

## Design

### Repo layout

```
action.yml               main action (thin)
compare/action.yml       sub-action: compare two results.json (parity, or baseline from an artifact)
scripts/                 shipped with the action, stdlib-only Python + one bash helper
  install.sh             create venv, pip install the tool, print paths/version
  vectors.py             vector plan: cache key, data dir, freshness check (bridge until #132)
  report.py              outputs, job summary, annotations, failure policy
tests/                   pytest unit tests for scripts/*.py, with small fixtures
.github/scripts/         CI/dev helpers only (init_softhsm_token.py, create-test-mirror.sh)
.github/workflows/       ci.yml (lint + unit + behavior), provider-matrix.yml
.github/dependabot.yml   github-actions ecosystem
examples/                copyable scenario workflows
CHANGELOG.md
```

### Main action inputs (13)

| Input | Default | Change |
|---|---|---|
| `module` | required | none |
| `pin` | `1234` | now scoped to doctor/test only; `""` still inherits the caller's env |
| `so-pin` | `""` | same scoping |
| `slot` | `0` | none |
| `marker` | `smoke` | none |
| `match` | `""` | none |
| `fetch-data` | `""` | now accepts one or more sources separated by spaces or commas (`wycheproof cctv`) |
| `args` | `""` | split into words without glob expansion; `--interface`/`-i` value also passed to doctor |
| `baseline` | `""` | **new**: path to a `results.json` (or a directory holding one) |
| `fail-on-findings` | `true` | must be `true`/`false`; anything else is an error |
| `upload-artifacts` | `true` | must be `true`/`false` |
| `artifact-name` | `""` | **default changed**: empty means an automatic unique name |
| `pkcs11-check-version` | `latest` | none |

### Outputs

Existing: `exit-code`, `result` (`pass`/`findings`/`error`, unchanged meaning), `report-dir`,
`passed`, `failed`, `crashed`, `timeout`, `xfailed`, `skipped`, `total`.
New: `xpassed`, `error`, `incomplete` (`true`/`false`), `regressions` (`true`/`false`, empty
without `baseline`), `vectors` (`none`/`present`/`restored`/`fetched`), `tool-version`,
`artifact-name`, `artifact-url`.

### Step pipeline

Every `run:` step receives inputs **only through `env:`** (`P11CA_*` names) and quotes them;
no `${{ inputs.* }}` or `${{ steps.* }}` text inside `run:` bodies.

1. **Prepare** (bash): validate booleans; compute the invocation number `n` (first free
   directory under `$RUNNER_TEMP/pkcs11-check-action/`, created atomically with `mkdir`); report
   dir `$RUNNER_TEMP/pkcs11-check-action/<n>/report`; resolve `baseline` to an absolute path and
   fail now if it is set but missing; compute the artifact name.
2. **Set up Python** (`actions/setup-python`, `python-version: 3.13`,
   `update-environment: false`): the caller's `python`/PATH stay untouched.
3. **Install** (`scripts/install.sh`): venv at `$RUNNER_TEMP/pkcs11-check-action/<n>/venv` from
   the setup-python interpreter; `pip install pkcs11-check[==version]` (no pip self-upgrade,
   version check disabled); outputs the tool executable path and `tool-version`. The tool is
   called by absolute path; nothing is added to `GITHUB_PATH` or `GITHUB_ENV`.
4. **Vectors** (only when `fetch-data` is set), see below: plan, restore cache, fetch with
   retry, save cache.
5. **Doctor**: same env as the test step; output tee'd to `<report>/doctor.txt`.
6. **Test**: builds the argument array (`--module`, `--slot`, `--output json`, `--output-file`,
   state/policy files inside the report dir, `--marker`, `--match`, then `args` words); records
   `exit-code`.
7. **Baseline compare** (only when `baseline` is set and `results.json` exists):
   shape guard first (see Failure policy), then `compare-results BASELINE CURRENT`, text saved
   to `<report>/baseline-compare.txt`, exit code recorded (0 no regression, 1 regression,
   2 missing file or invalid JSON).
8. **Report** (always; `scripts/report.py summarize` under the setup-python interpreter): sets
   outputs, writes the job summary, emits annotations.
9. **Upload** (always, if enabled): the report dir, excluding `*.lock` files.
10. **Policy** (always; `scripts/report.py policy`): appends the artifact link to the summary,
    then exits with the final verdict.

### Environment hygiene

- **PIN scoping.** Doctor and test steps export `P11TEST_PIN` / `P11TEST_SO_PIN` from
  `P11CA_PIN` / `P11CA_SO_PIN` only when non-empty; otherwise the caller's ambient value (if any)
  flows through. Nothing is written to `GITHUB_ENV`, so later steps never see the PIN, and a
  second invocation with `pin: ""` cannot inherit the first one's PIN.
- **Pristine network env** for install and fetch: clear `LD_LIBRARY_PATH`,
  `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `PYTHONPATH`, `PYTHONHOME`. Keep proxy
  and CA-bundle variables (`HTTPS_PROXY`, `SSL_CERT_FILE`, …), which corporate runners need.
  Doctor and test keep the caller's environment on purpose (the provider may need it).
- **`args` splitting:** `read -r -a` from the env var: whitespace words, no globbing, no
  quote processing (documented, as today).

### Unique names

- **Report dir:** per invocation under `$RUNNER_TEMP` (outside the workspace, no repo
  pollution, no collisions). Exposed as `report-dir`. *(Breaking for anyone who hardcoded
  `pkcs11-check-results/`; pre-v1, only our own mirror does.)*
- **Artifact name:** the input if set; otherwise
  `pkcs11-check-<job>-<os>-<arch>-<unique>` plus `-<n>` when `n > 1`. `<unique>` must differ
  between matrix legs of one job even with identical inputs. Mechanism: `job.check_run_id`
  (documented in the `job` context); if it proves unavailable in composite actions, fall back
  to `strategy.job-index`. A CI job with a 2-leg matrix and identical inputs proves the default
  never collides.
  *Probe result (CI run 47094882260):* `job.check_run_id` is available inside composite actions
  (it equals the job id), so it is the `<unique>` part. When it is empty (e.g. older GHES),
  `prepare.sh` falls back to the first 8 hex of `sha256(RUNNER_NAME, module, slot, marker,
  match, args)`. The artifact service now accepts one name from several jobs of a run, so the
  collision shows up as two same-named reports, not as an upload error; CI asserts distinct
  names through the run's artifact list.

### KAT vectors and caching

`scripts/vectors.py` (runs under the venv interpreter because it reads the installed tool's
manifest):

- **Sources:** parse `fetch-data` (`all` or a list); reject unknown names before any download.
- **Data dir:** ambient `PKCS11_CHECK_DATA_DIR` if set, else the tool's default
  `~/.local/share/pkcs11-check/data`. The action sets `PKCS11_CHECK_DATA_DIR` explicitly for
  the fetch, doctor and test steps so all three agree.
- **Cache key:** `pkcs11-check-vectors-v1-<os>-<sorted sources>-<sha256(sources.toml)[:16]>`.
  An exact key hit therefore means exactly the pinned versions.
- **Freshness (bridge until #132):** a source is current when `versions.json[name].commit`
  equals the pinned commit and its directory exists. When every requested source is current
  (self-hosted runners with a persistent dir, or a second invocation in a job): `vectors=present`,
  no restore, no download.
- **Flow:** plan → if not present: `actions/cache/restore` (exact key) → re-check → if still
  stale: `fetch-data <source>` per stale source, up to 3 attempts with backoff → on success
  `actions/cache/save` (`continue-on-error`, since concurrent matrix legs race to save the same
  key and only one wins). Output `vectors` reports what happened.
- **Visibility check:** the report step warns when a requested source shows
  `present: false` in `results.json` provenance (vectors requested but not seen by the run).
- When #132 ships: replace the freshness function and the manifest hash with
  `fetch-data --status --output json`, keeping the key format.

### Doctor

- Forward `--interface X` / `-i X` / `--interface=X` from `args` to doctor, since the tool reads
  the interface only from the CLI.
- Its output goes to `<report>/doctor.txt` and the console. When doctor fails, the summary
  shows its last 40 lines in a collapsed block, so "why did setup fail" is answered on the run
  page.

### Reporting (`scripts/report.py summarize`)

- **Counts** from `results.json` `summary`: all integer keys plus the `incomplete` flag. If the
  file is missing or unreadable: zeros and `result=error`.
- **Failing tests:**
  - From `report.jsonl`: `TestReport` records with `outcome: failed`, any phase, deduplicated
    by nodeid with order preserved. Collection and harness records are excluded, per the
    integration contract.
  - From `results.json` units: those with status `crashed`, `timeout` or `crash_limited`.
  - Capped at 20 in the summary and 10 in the annotation.
- **Job summary:**
  - Header: `pkcs11-check: <result> (exit N)`, with module basename, slot, marker and tool
    version.
  - The counts table.
  - Failing tests, top skip reasons and data-quality warnings from `quality.json` (as today).
  - Doctor tail on failure.
  - Baseline comparison excerpt, plus a warning if the baseline's tool version differs from
    the current one.
  - The vectors line.
- **Escaping:**
  - Annotations escape `%`, `\r`, `\n`.
  - Markdown table cells escape `|` and newlines.
  - Nodeids lose backticks.
- **Shape tolerance:** a surprise in `quality.json` or `report.jsonl` degrades to a missing
  section, never a failed step.

### Failure policy (`scripts/report.py policy`)

| Situation | Step result |
|---|---|
| Test did not run (earlier step failed) | fail |
| Exit 2 or 3 | fail |
| Exit 0 or 1 without a readable `results.json` (e.g. `args` redirected the report) | fail, `result=error` |
| Baseline compare exit 2 (invalid baseline) | fail |
| Exit 0, no baseline | pass |
| Exit 0 or 1 with baseline: regressions found | fail if `fail-on-findings: true`, else pass with warning |
| Exit 0 or 1 with baseline: no regressions | pass |
| Exit 1, no baseline | fail if `fail-on-findings: true`, else pass |

With `baseline` set, "findings" means "new findings vs the baseline". The README advises
pinning `pkcs11-check-version` when gating on a baseline, because a newer tool adds tests and
changes counts.

**Incomplete runs** (`summary.incomplete: true`, or units with `completion_verified: false`).
pkcs11-check sets `incomplete` for timed-out and crash-limited units (provider findings) as well
as for unverifiable ones (lost evidence), and `compare-results` does not look at completeness.
An incomplete run fails only with `fail-on-findings: true`; otherwise it passes with a warning
annotation and a banner at the top of the summary. With a baseline, only incompleteness the
baseline did not have counts: units are keyed testcases-relative, as `compare-results` keys
them, plus summary-level timeout/crash-limit markers. Without this, a provider whose known hang
is in the baseline could never pass a baseline gate (final-review ruling, 2026-12-03). Either
way, the `incomplete` output says so.

**Baseline shape guard:** before calling `compare-results`, check that the baseline JSON has a
`summary` object and a `units` list. The tool exits 2 only for a missing file or invalid JSON;
a valid-JSON file of the wrong shape crashes it with exit 1, which would read as
"regressions". A wrongly shaped baseline is treated as invalid (step fails as misconfiguration).

### `compare` sub-action

- **Inputs:** `baseline` and `current` (each a `results.json` or a directory holding one),
  `fail-on-regressions` (default `false`: parity is informational), `pkcs11-check-version`
  (default `latest`).
- **Behavior:** shares `scripts/install.sh`. Runs `compare-results`, writes a summary section
  (header plus the first ~60 lines of the comparison in a code block) and one annotation.
- **Outputs:** `regressions`, `exit-code`.

It replaces the ~40 hand-written lines in the pqctoday mirror's compare jobs.

### CI for this repo

All workflows get `permissions: contents: read`. Third-party actions are pinned to commit SHAs
with version comments, and Dependabot keeps them current.

- **lint:**
  - actionlint, which includes shellcheck for `run:` blocks, over `action.yml`,
    `compare/action.yml`, the workflows and the examples.
  - zizmor (Actions security lint).
  - ruff over the scripts.
- **unit:** pytest over `tests/`. Fixtures are small synthetic files plus trimmed real
  artifacts.
- **behavior** (Ubuntu, SoftHSM2, each regression test written so it fails before its fix):
  - *hostile PIN*: token PIN containing `$$`, `` ` ``, `"`, `'` and a space; doctor and smoke
    must pass.
  - *no leaks + two invocations*: call the action twice in one job (second with `pin: ""`).
    A later step asserts `P11TEST_PIN` is unset and `python` is unchanged; report dirs and
    artifact names are distinct.
  - *matrix names*: 2 legs, identical inputs, default artifact name; both uploads succeed.
  - *fail-fast*: a nonexistent module gives `result=error` and a failed step (exists today).
  - *baseline*: a baseline equal to the current run gives `regressions=false` and a pass. A
    baseline with an extra passing unit (lost coverage) gives `regressions=true` and a failed
    step.
  - *vectors*:
    - Job 1 fetches `cctv` (smallest source); `vectors` is `fetched` or `restored`.
    - Job 2 (`needs` job 1) gets `restored`.
    - A second invocation inside job 2 gets `present`.
  - *shadowed OpenSSL*: exists today; extended with a poisoned `OPENSSL_CONF`.
  - *compare*: two runs compared through the sub-action; outputs set.
- **provider-matrix.yml:**
  - The 6 legs stay. Their asserts move to the new outputs.
  - Optional scheduled-only KAT leg (`softhsm2-apt`, vectors on) if it fits about 20 minutes.

### Examples

`smoke.yml`, `build-your-own.yml` (generic), `two-backends.yml` (pqctoday C++ + Rust + compare,
from the mirror's working workflow), `nightly-kats.yml`, `baseline-gate.yml`,
`self-hosted-hsm.yml`, `pinless-nss.yml`, `multi-os.yml`. One file per scenario in the table
above. All actionlint-checked in CI. `examples/pqctoday-hsm.yml` is replaced by
`two-backends.yml` (and `create-test-mirror.sh` updated).

### Docs and release

- **README:** quick start (≤ 10 lines), scenarios (linking the examples), inputs, outputs and
  report files ("using the results", with `jq` one-liners), failure policy (including
  baseline), vectors and caching, upstream-pending features (#132–#134), versioning,
  development.
- **Corrections:** remove the false "skipped per-source when cached" claim and the static-key
  cache example, and drop the link to the private pkcs11-check-ws repo.
- **CHANGELOG.md:** `v1.0.0` lists the breaking changes (report-dir location, artifact-name
  default, PIN no longer visible to later steps, caller's Python untouched).
- **Release:** tag `v1.0.0` and move `v1` after CI is green and the owner says go.

### Dogfood

After the action lands on `main`, update `mingulov/pqctoday-hsm-action-test`:
- the smoke and full workflows use the `compare` sub-action and automatic vector caching (the
  hand-written cache and compare steps go away);
- evidence assertions read the `report-dir` output.

Then confirm one green smoke run and one full run.

## Upstream dependencies and adoption path

| Upstream issue | What the action does when it lands |
|---|---|
| #128 disabled-file nodeids | README caveat removed or updated |
| #132 fetch freshness/retry/JSON status | delete the freshness bridge and own retry; key from JSON status |
| #133 native sharding | add `shards`, `shard-index` inputs + `merge/` sub-action |
| #134 JUnit alongside JSON | upload JUnit XML; optional test-report integration |

## Review findings and where each lands

| # | Finding (deep review 2026-12-03) | Lands in |
|---|---|---|
| 1 | Inputs pasted into shell (PIN `pa$$word` → `pa16723word`, backticks execute, `"` breaks) | Step pipeline: env-only inputs; hostile-PIN test |
| 2 | PIN leaks to later steps via `GITHUB_ENV`; second call inherits | PIN scoping; no-leaks test |
| 3 | setup-python changes caller's Python/PATH | `update-environment: false` + venv |
| 4 | Fixed artifact name collides in matrices; fixed report dir collides on reuse | Unique names; matrix-names test |
| 5 | Vector cache ineffective; README claim false | KAT vectors and caching; README |
| 6 | Failing list includes harness records and duplicates; `error`/`xpassed`/`incomplete` not exposed; doctor reason invisible; no escaping | Reporting; Doctor |
| 7 | `fail-on-findings: yes` silently false | Boolean validation |
| 8 | Doctor ignores `--interface` | Doctor |
| 9 | Inline untested Python; no lint/security/permissions/pinning | Repo layout; CI |
| 10 | No `v1` tag though docs say `@v1`; README links a private repo | Docs and release |

## Left to the builder

- Exact action versions and SHAs; step names; summary wording and caps.
- Retry backoff timings; ruff rule set.
- Fixture selection and trimming.
- Whether the optional scheduled KAT matrix leg fits its time budget.
- How `report.py` locates its interpreter if setup-python fails (fall back to `python3`).

## How the work is delivered

- All work goes on a feature branch with a pull request to `main`. Regression tests are pushed
  red first, so the PR's CI shows each one failing before its fix.
- The dogfood mirror (`mingulov/pqctoday-hsm-action-test`, the owner's test copy) points at the
  branch while iterating, then at `main` after the merge.
- The PR is merged to `main` once CI and the dogfood runs are green.
- **Owner-gated:**
  - pushing the `v1.0.0` and `v1` tags;
  - a GitHub Release;
  - a Marketplace listing. That needs the owner to accept the Marketplace agreement in the web
    UI, and the action's `name:` must be unique on the Marketplace.

## Calls I made (please check)

1. Report dir moves from `./pkcs11-check-results` to `$RUNNER_TEMP` (use the `report-dir`
   output).
2. Default artifact name becomes automatic and unique.
3. `fetch-data` accepts several sources.
4. With `baseline` set, `fail-on-findings` gates on regressions only.
5. A `compare` sub-action (report-only by default) for two-backend parity, rather than more
   inputs on the main action.
6. A small interim vector-freshness check in the action until #132 ships.
7. "Extractable" = easy-to-extract results + copy-paste scenario workflows.
8. Python stays 3.13; caching has no on/off input (always on when `fetch-data` is set).
9. An incomplete run fails with `fail-on-findings: true`, otherwise it warns; with a baseline,
   only incompleteness the baseline did not have counts (revised at final review).
10. Delivery goes through a feature branch and PR, then a merge to `main`; tags, release and
    Marketplace wait for the owner.

The owner set an autonomous goal ("prepare a proper pkcs11-check-action", not pausing to ask),
so these calls were made without a review round. They are listed here for review after the
fact.
