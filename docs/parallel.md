# Workers and shards

Two ways to share a long run. Workers use several tokens in one job. Shards spread one run over
several jobs.

## Several tokens in one job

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
    pkcs11-check-version: "0.5.1"
    worker-config: workers.toml
    workers: "2"
    args: --isolation file
```

With `profile`, the action measures the token of the first worker, which needs a `slot` and not a `uri`.

## Several jobs

To distribute the same selection across jobs, run `plan-shards` once.
Restore the plan and the exact prepared corpus in every job. The following
step assumes a smoke plan, file isolation, a zero-based matrix and an
independent pair of stores per job. Omit the two worker inputs for a
single token. Use the same pkcs11-check version for planning, execution and merge.
A plan needs all vectors, also for a smoke plan: run `pkcs11-check fetch-data all` first.

```yaml
- uses: mingulov/pkcs11-check-action@v1
  env:
    PKCS11_CHECK_DATA_DIR: ${{ github.workspace }}/corpus
  with:
    module: /usr/lib/softhsm/libsofthsm2.so
    pkcs11-check-version: "0.5.1"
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
