# The CI of this repository

## Provider matrix

[provider-matrix.yml](../.github/workflows/provider-matrix.yml) runs on pull requests and pushes to `main`, weekly and on demand.
Every job uses an installed package or a prebuilt binary. The matrix requires
a complete report and at least one passing test per provider. Findings are
reported separately and can appear in a green job.

| Entry | What it proves |
|---|---|
| `softhsm2-apt` | Baseline on system SoftHSM2 |
| `kryoptic-rpm` | Fedora 45 Kryoptic RPM with a disposable SQLite token |
| `nss-arm64` | NSS softoken on `ubuntu-26.04-arm` (PIN-less, slot 1, crashers excluded with `match`) |
| `softhsm2-windows` | Portable SoftHSM2 2.5.0 on `windows-latest` (pinned SHA-256, ctypes token init) |

A final `rollup` job combines the legs' `matrix-*` artifacts into one verdict table
(see [Rollup across matrix legs](comparing.md#one-table-for-a-matrix-rollup)).

[ci.yml](../.github/workflows/ci.yml) adds lint (actionlint, zizmor, shellcheck, ruff), unit tests
for `scripts/`, and behavior tests: hostile PIN and paths, no leaks across two calls, unique
matrix artifact names, setup failure, vectors (fetch, present, restored, custom OpenSSL configuration),
baseline gating, the Quick start with a profile, known failures, the compare sub-action, reference lookup by identity, `baseline: branch`,
`attach` against a missing release, and a NetHSM network HSM in a service container.

## Behavior profile

[behavior-profile.yml](../.github/workflows/behavior-profile.yml) builds the last release and `main` of
SoftHSM2 and shows the page of `main` with the changes since the release. It runs weekly, on demand,
and for pull requests that change the profile or the page. When SoftHSM2 has a new release, change
`RELEASE`, `RELEASE_COMMIT` and the name of the job. `main` is not pinned, so the workflow writes no
cache, and no job here that restores a cache may have secrets or a right to write.

## SoftHSM2 on IBM POWER

Run [SoftHSM2 on IBM POWER](../.github/workflows/power.yml) from the Actions
tab or run the POWER half locally from the repository root with Docker
and QEMU binfmt support for `linux/ppc64le`. Choose a new output directory.

```bash
bash examples/power.sh ./power-report
```

The workflow runs this action on x86-64. In Docker, QEMU runs the
action's [doctor and test script](../scripts/run.sh) with Debian's POWER
Python and SoftHSM2. The other packages come from binary
wheels. Both runs use pkcs11-check 0.5.1 and independent disposable tokens.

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
