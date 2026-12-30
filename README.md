# pkcs11-check-action

Test your PKCS#11 module in GitHub Actions with
[pkcs11-check](https://github.com/mingulov/pkcs11-check). The action installs the tool, checks your
setup, runs the tests and shows the result on the run page: what is wrong, how serious it is, and
which rule of the standard says so. A pull request fails only when it makes something worse.

## Quick start

SoftHSM2 stands in for your module here. Replace the first step and the module path:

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
          pin: "1234"                               # the throwaway token from above
          marker: not (stress or fuzz or slow)      # the default, smoke, checks only the basics
          baseline: branch                          # fail only on regressions
          profile: full                             # also show what each mechanism does
          pkcs11-check-version: "0.5.1"             # pinned: comparisons gate on one version
```

The run on `main` makes the report that pull requests are compared with (`baseline: branch`). For
SoftHSM2 these tests take about 13 minutes. `smoke` takes one, but it uses almost no mechanisms: it
shows that the module loads and answers. Without a baseline the step fails only on crashes, timeouts
and lost results. [All rules](docs/results.md#when-the-step-fails).

For a real HSM, use a test token and put the PIN into a secret: `pin: ${{ secrets.TOKEN_PIN }}`. See
[hardware and shared HSMs](docs/hsm.md). A pull request from a fork
gets no secrets, so its run has no PIN. It is then not compared.

## What you see

The job summary starts with the verdict. Then follows a page about your module: the problems by cause,
its token with flags and limits, each mechanism with its results, post-quantum first, and what changed
since the baseline or the last release. [What is on the page](docs/results.md).

[SoftHSM2 `main` compared with its last release](https://github.com/mingulov/pkcs11-check-action/actions/workflows/behavior-profile.yml)
is made every week.

## Examples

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
| Compare native x86-64 with IBM POWER under QEMU | [POWER demo](docs/ci.md#softhsm2-on-ibm-power) |
| Linux, macOS and Windows | [multi-os.yml](examples/multi-os.yml) |
| Show what changed since one fixed version, such as 1.0, that has no report yet | [compare-with-version.yml](examples/compare-with-version.yml) |
| Compare two installed provider versions on one test runner | [provider-upgrade.yml](examples/provider-upgrade.yml) |
| Post-quantum mechanisms (PKCS#11 3.2 PQC) | [pqc.yml](examples/pqc.yml) |

## Profiles

`marker` selects the tests. The counts are for pkcs11-check 0.5.1 without `fetch-data`. Tests that
depend on the mechanisms of the module, and those from the vectors, come on top.

| Profile | Tests |
|---|---|
| `smoke` | 135: interface, slots, mechanism basics and unloading |
| `pqc` | 766: ML-DSA, SLH-DSA, ML-KEM, stateful signatures, and the draft of PKCS#11 3.3 |
| `v32` | 108: new functions and rules of PKCS#11 v3.2 |
| `acvp` | 4 of ECDH. The NIST answers need `fetch-data: acvp` |
| `destructive` | 76: change PINs or erase the token. They need `--destructive` in `args` and a throwaway token |

`marker: ""` runs everything, 5,375 tests and those from the vectors of `fetch-data`. `match` narrows
any selection by test name. A profile selects tests for a job. It does not show that a module meets an
OASIS PKCS #11 profile.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `module` | required | Path to the module under test. Relative paths are resolved from the workspace. |
| `pin` | `1234` | User PIN, set as `P11TEST_PIN` for the doctor, test and profile steps only. `""` uses your job's own `P11TEST_PIN`, if any (none = PIN-less). |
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
| `baseline` | `""` | What to compare with; findings then mean *new* findings. A path to a previous `results.json` (or a directory holding one), or `branch`, `branch:<name>`, `release`, `release:<glob>`: see [comparing reports](docs/comparing.md). |
| `since` | `""` | What the page shows the changes since, with the values of `baseline`. It never fails the step. `baseline: branch` with `since: release` stops new failures, and shows what is different from the last release. Empty: the same as `baseline`. |
| `since-name` | `""` | What the page calls the older version when `since` or `baseline` is a path, such as `MyModule 1.0`. |
| `fail-on-findings` | `auto` | `auto` (default): crashes, timeouts and lost evidence fail; findings fail only as regressions against a baseline. `true`: any finding fails. `false`: findings never fail. Setup and usage errors always fail. |
| `known-failures` | `""` | Path to a TOML file with reviewed failures. A failed test that it does not name fails the step, one that it names does not: see [known failures](docs/results.md#known-failures). |
| `profile` | `false` | `full`: also measure what the module does with each mechanism, and show it with the changes since the baseline. `quick`: only a small sample of them. It never fails the step. See [behavior profile](docs/results.md#behavior-profile). |
| `summary` | `folded` | What the job summary shows. `folded`: the counts and the titles, each part opens with a click. `full`: all parts open. `false`: nothing unless something is wrong, for an older version that is only there to compare with. |
| `upload-artifacts` | `true` | `true` or `false`. |
| `artifact-name` | `""` | Empty: a name unique per job, matrix leg and invocation. |
| `pkcs11-check-version` | `latest` | A PyPI version such as `0.5.1`, or `latest` for the newest `0.x` below `1.0`. Pin it for reproducible runs and when gating on a baseline. |
| `python` | `""` | Path to a Python 3.12+ interpreter for the tool venv. Empty picks one automatically. |
| `cache` | `true` | Cache the tool venv across jobs when pip installs it. `uv`, the usual way, needs no cache. |

What the action guarantees about your job:

- **Inputs are data.** Every value reaches the shell through environment variables, so quotes,
  `$`, backticks and spaces in a PIN or path are passed through unchanged.
- **No leftovers.** The PIN is visible to the doctor, test and profile steps only; nothing is written to
  `GITHUB_ENV` or `GITHUB_PATH`; your `python` is untouched (the tool lives in its own venv).
- **Several calls per job work.** Each call gets its own report directory and artifact name.
- **Your provider environment reaches the tests.** Variables such as `SOFTHSM2_CONF` or an
  `LD_LIBRARY_PATH` pointing at a custom OpenSSL apply to doctor and test. Install and vector
  downloads ignore `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`,
  `PYTHONPATH` and `PYTHONHOME` so they cannot break HTTPS; proxy and CA-bundle variables are
  kept.

Several tokens or several jobs for one run: [workers and shards](docs/parallel.md).

## Outputs

The most useful outputs are `result` (`pass`, `findings` or `error`), `failed`, `xfailed`, `crashed`,
`regressions` and `report-dir`. The report is also uploaded as an artifact.
[All outputs and report files](docs/results.md).

## More

- [Compare reports](docs/comparing.md): with the target branch, with a release, two runs, or a whole matrix
- [Known failures and tests to leave out](docs/results.md#known-failures)
- [Behavior profile](docs/results.md#behavior-profile): what the module does with each mechanism
- [Hardware, network and shared HSMs](docs/hsm.md)
- [Test vectors and caching](docs/vectors.md)

## Security

- **PINs are environment, masked only from secrets.** The action passes `pin` and `so-pin`
  to the steps that use the module (doctor, test, profile) as environment variables; the runner
  masks them in logs only when they come from secrets. A PIN from `vars`, `env`, a matrix leg or a literal —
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

## Troubleshooting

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

## Where it runs

The action needs a Python 3.12+ interpreter for its private tool venv, and
picks one per runner. Your interpreter, `PATH` and environment are never
modified.

| Runner | How the interpreter is picked |
|---|---|
| GitHub-hosted Linux, macOS, Windows (x64 and ARM64) | `actions/setup-python` (Python 3.13) |
| `container:` jobs on glibc images (Debian, Fedora, AlmaLinux, Ubuntu, ...) | System `python3` when it is 3.12+ with venv, else uv installs 3.13 under `RUNNER_TEMP` (pinned release, SHA-256 verified) |
| Self-hosted runners | Same as containers: system 3.12+, else uv; or pass an explicit `python:` path |
| `container:` jobs on Alpine (x64) | System `python3` 3.12+. Run `apk add bash python3` in an earlier step |
| GitHub Enterprise Server | Unsupported: validated on github.com runners only; GHES differences (tool cache, APIs) are untested |

Override with `python: /usr/bin/python3`. It must be 3.12+ and have venv (Debian, Ubuntu:
`python3-venv`). The uv fallback needs `curl` or `wget`. The actions `compare`, `attach` and `rollup`
always use `actions/setup-python`: run them in a job on a GitHub-hosted runner.
On a `container:` job without a new-enough system Python, either install
`python3` from the distro or let the uv fallback handle it.

A pinned `uv` installs pkcs11-check, in about three seconds. `pip` does it on Alpine, when your job has
its own settings for pip, and when `uv` cannot be downloaded.

## Versions

Pin `mingulov/pkcs11-check-action@v1` (moving major tag) or an exact `v1.x.y`. The action tag
is the only version most users need: the tool defaults to `latest` from PyPI. See
[CHANGELOG.md](CHANGELOG.md).

The public interface is the inputs, the outputs, the artifact names and the
identity format. Removing or renaming any of them needs a major version;
deprecations warn for at least one minor release. `v1` moves to each `v1.x.y`.

- **Minimum pkcs11-check: 0.5.1.** An older version fails the install step with a clear error.
  For 0.5.0, use `mingulov/pkcs11-check-action@v1.2.0`, and `@v1.1.0` for 0.3.5.
- **`latest` means the newest 0.x below 1.0, never 1.0.** It installs `pkcs11-check>=0.5.1,<1.0`:
  a new tool major can need an action change first, so it stays an explicit opt-in (pin
  `pkcs11-check-version: "1.0.0"`) instead of a surprise. An explicit pin above the cap is
  always allowed.
- **Early warning.** A weekly [canary](.github/workflows/tool-canary.yml) runs this action
  against pkcs11-check `main`. Changes to the action and its scripts also trigger it on pull requests.
- **Private package index.** With `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS` or a
  `pip.conf`, pip installs the tool and follows them, so it can come from a mirror or a local wheel
  (`pkcs11-check-version` then names that build).

## Development

```sh
python -m pip install pytest ruff pyyaml pkcs11-check
pytest -q && ruff check scripts tests
shellcheck scripts/*.sh
```

`action.yml` only wires steps together; logic lives in `scripts/` (stdlib Python and bash,
unit-tested in `tests/`). CI-only helpers live in `.github/scripts/`.

The [CI of this repository](docs/ci.md) runs the action with several modules.

## Standards

The tests follow the [PKCS #11 Specification v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
of OASIS Open. Its [PKCS #11 Profiles v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
are something else than the profiles above. "OASIS" is a trademark of OASIS Open, and this project is
independent of it.

## License

MIT OR Apache-2.0, same as [pkcs11-check](https://github.com/mingulov/pkcs11-check).
See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
