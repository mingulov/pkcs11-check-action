# pkcs11-check-action

Run [pkcs11-check](https://github.com/mingulov/pkcs11-check) — a broad,
vendor-neutral PKCS#11 behavioral test client — against your PKCS#11 module in
GitHub Actions. The action installs a pinned pkcs11-check from PyPI, optionally
downloads the vector corpora, diagnoses your setup with `doctor`, runs the
suite, uploads the machine-readable report, and exposes the counts as outputs.

## Quick start

Your job must provide two things before calling this action: the built module
and an initialized token the module can see. Token setup is provider-specific,
so the action deliberately does not do it — see the examples below.

```yaml
jobs:
  pkcs11-check:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7

      # ... build your module, init a token ...

      - name: Run pkcs11-check (smoke)
        uses: mingulov/pkcs11-check-action@v1
        with:
          module: ./build/src/lib/libsofthsmv3.so
          pin: ${{ secrets.PKCS11_PIN }}
```

The default run profile is the `smoke` marker subset — fast and safe for
per-push CI. For nightly coverage, widen the profile (see below).

## Inputs

| Input | Default | Description |
|---|---|---|
| `module` | *(required)* | Path to the PKCS#11 module (`.so` / `.dylib` / `.dll`) |
| `pin` | `1234` | User PIN (exported as `P11TEST_PIN`, never passed as a CLI flag); `""` inherits the environment (unset = PIN-less, e.g. NSS softoken) |
| `so-pin` | `""` | SO PIN for `CKU_SO` tests (exported as `P11TEST_SO_PIN`) |
| `slot` | `0` | 0-based index into token-present slots (not the provider's slot ID) |
| `marker` | `smoke` | Pytest marker expression; empty runs the full collection |
| `match` | `""` | Test name pattern, passed quoted as one `-k` expression (e.g. `test_encrypt or test_sign`); empty disables |
| `fetch-data` | `""` | Vector corpora to download first (`all`, `wycheproof`, `cctv`, `acvp`, `x509-limbo`); empty skips |
| `fail-on-findings` | `true` | Fail the step when the run completes with failures/crashes/timeouts |
| `upload-artifacts` | `true` | Upload the report directory |
| `artifact-name` | `pkcs11-check-results` | Artifact name |
| `args` | `""` | Extra `pkcs11-check test` arguments, e.g. `--timeout 300 --match test_sign --skip-slow --destructive` (space-separated words; marker expressions stay in `marker`) |
| `pkcs11-check-version` | `latest` | Tool version from PyPI; pin one (e.g. `0.3.2`) when runs must be reproducible |

Anything else the tool accepts can go through `args` or via `P11TEST_*`
environment variables, which pkcs11-check reads natively (see its
[configuration docs](https://github.com/mingulov/pkcs11-check/blob/main/docs/configuration.md)).
`doctor` always runs first and fails fast on a broken setup.

## Outputs

| Output | Description |
|---|---|
| `exit-code` | Tool exit code: `0` clean, `1` findings, `2` usage/harness error, `3` module not loadable |
| `result` | `pass`, `findings`, or `error` (mapped from the exit code) |
| `report-dir` | Directory with `results.json`, `report.jsonl`, `quality.json` (+ `coverage.json` when collected) |
| `passed`, `failed`, `crashed`, `timeout`, `xfailed`, `skipped`, `total` | Counts from the `results.json` summary |

The action also appends a counts table to the job summary, plus the
top skip reasons (with categories) and any data-quality warnings from
`quality.json` — so a large `skipped` count always comes with its
explanation attached. Note on
interpretation: pkcs11-check records every behavioral difference as evidence,
not a verdict — large `xfailed`/`failed` counts are normal for a first run
against a new provider (one capability gap multiplies across thousands of
vectors). Read
[interpreting-results](https://github.com/mingulov/pkcs11-check/blob/main/docs/interpreting-results.md)
before tuning the gate.

## Failure policy

- Exit `1` (completed with findings) fails the step unless `fail-on-findings`
  is `false` — useful while baselining a new provider.
- Exit `2`/`3` (usage error, harness error, module not loadable, or a failed
  `doctor`) always fails: the run never produced evidence.
- The report artifact uploads in all cases (`if-no-files-found: warn`).

## Examples

### Minimal: system SoftHSM2 token

```yaml
- name: Install SoftHSM2
  run: |
    sudo apt-get update -qq
    sudo apt-get install -y softhsm2

- name: Init token
  run: |
    mkdir -p /tmp/tokens
    printf 'directories.tokendir = /tmp/tokens\nobjectstore.backend = file\n' > /tmp/softhsm2.conf
    SOFTHSM2_CONF=/tmp/softhsm2.conf softhsm2-util \
      --init-token --slot 0 --label ci --so-pin 87654321 --pin 1234
    echo "SOFTHSM2_CONF=/tmp/softhsm2.conf" >> "$GITHUB_ENV"

- uses: mingulov/pkcs11-check-action@v1
  with:
    module: /usr/lib/softhsm/libsofthsm2.so
```

Full file: [examples/softhsm2-minimal.yml](examples/softhsm2-minimal.yml).

### Testing your own module (build → token → check)

The pattern for any provider that builds a loadable module: build it, init a
token with its own tooling, point the action at it. A complete workflow for
[pqctoday-hsm](https://github.com/pqctoday-org/pqctoday-hsm) (SoftHSMv3 fork,
builds `libsofthsmv3.so`) is in
[examples/pqctoday-hsm.yml](examples/pqctoday-hsm.yml) — CMake build, token
init via the just-built `softhsm2-util`, then the action.

### Nightly full suite with vectors (~800 MB, cached)

```yaml
- name: Restore vector cache
  uses: actions/cache@v6
  with:
    path: ~/.local/share/pkcs11-check/data
    key: pkcs11-vectors-2026-01

- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    pin: ${{ secrets.PKCS11_PIN }}
    marker: ""              # full collection
    fetch-data: all         # skipped per-source when already cached
    artifact-name: pkcs11-check-full
```

### Self-hosted runner against a real HSM

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: /opt/vendor/libhsm.so
    slot: 1
    pin: ${{ secrets.HSM_USER_PIN }}
    so-pin: ${{ secrets.HSM_SO_PIN }}
    marker: "not (wycheproof or acvp or cctv or stress or fuzz or slow)"
    args: --timeout 300
```

Keep PINs in secrets; the action only ever passes them through environment
variables, and GitHub masks secret values in logs.

### Non-blocking findings (baseline a new provider)

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    fail-on-findings: false
```

### Deselecting known crashers

Tests that crash or hang a provider can be excluded up front so the
rest of the suite still runs. Two mechanisms, pick by need:

**1. `match` exclusion (recommended for CI gates).** Test-name based,
so it survives install layouts and most renames:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
    marker: "not security"
    match: "(test_encrypt or test_sign or test_digest) and not (test_digest_init_null_mechanism or test_sign_flag_callable)"
```

**2. Disabled-tests file (exact node-ids).** One pytest node-id per
line, pointed at via the environment:

```yaml
- uses: mingulov/pkcs11-check-action@v1
  with:
    module: ./build/libmymodule.so
  env:
    P11TEST_DISABLED_TESTS_FILE: /tmp/disabled.txt
```

Caveat: entries match by **exact node-id**, and the action runs an
installed tool whose node-ids are absolute `site-packages` paths —
the `src/pkcs11_check/…` forms from the tool's docs match source
checkouts only and silently deselect nothing here. Always copy exact
node-ids from a real run: this action prints failing tests in the job
summary and in the `pkcs11-check failing tests` annotation.

## Provider matrix (this repo's own CI)

[provider-matrix.yml](.github/workflows/provider-matrix.yml) dogfoods the
action on every push against:

| Entry | What it proves |
|---|---|
| `softhsm2-apt` | Action sanity baseline on system SoftHSM2 |
| `softhsm2-fork` | [mingulov/SoftHSMv2](https://github.com/mingulov/SoftHSMv2) builds from source and serves a token |
| `kryoptic-fork` | [mingulov/kryoptic](https://github.com/mingulov/kryoptic) builds (OpenSSL 3.0 feature set from its own CI) and serves a token |
| `nss-arm64` | System NSS softoken on `ubuntu-24.04-arm` (PIN-less, slot 1, known crashers excluded via `-k`) — mirrors upstream's `smoke-nss-arm64` trial gate |
| `softhsm2-macos` | Homebrew SoftHSM2 on `macos-latest` — replicates upstream's `meta-macos` functional smoke |
| `softhsm2-windows` | Disig portable SoftHSM2 2.5.0 on `windows-latest` (pinned SHA-256, ctypes token init) — replicates upstream's `smoke-windows` functional smoke |

Matrix jobs run with `fail-on-findings: false` and assert only that the run
completed with evidence (`results.json` + `total > 0`): green means the
action works and the fork is usable, while the behavioral evidence itself
stays in the uploaded artifact and job summary. The matrix also runs weekly
on a schedule plus on demand (`workflow_dispatch`) as a fork-health signal.
Next candidates: `opencryptoki` (soft token via `pkcsslotd`) and
`wolfPKCS11` (needs a wolfSSL build first) — see the setup recipes in
[docker/](https://github.com/mingulov/pkcs11-check-ws/tree/main/docker).

## Versioning

This action follows the `vX` major-tag convention: pin consumer workflows to
`mingulov/pkcs11-check-action@v1` (moving tag) or to an immutable `v1.2.3` tag.
The action tag is the only version most users need: the tool itself defaults
to `latest` from PyPI. Pin `pkcs11-check-version` (e.g. `0.3.2`) only when
runs must be reproducible.

## Roadmap

- JUnit output alongside JSON for Checks-UI test reporting.
- Baseline support: `compare-with` a checked-in `results.json` via
  `compare-results` for regression gating instead of absolute pass/fail.
- `pkcs11-check-ref` input to dogfood unreleased tool builds from git.

## License

MIT OR Apache-2.0 — same as
[pkcs11-check](https://github.com/mingulov/pkcs11-check).
See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
