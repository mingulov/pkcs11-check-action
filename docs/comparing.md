# Comparing reports

## Over time (`baseline: branch` / `release`)

Instead of a committed baseline file, `baseline` can name a reference that the action finds by
itself: the report of the **same check** from an earlier, trusted run.

| `baseline` | Reference |
|---|---|
| `branch` | Pull requests: the target branch. Other events: the default branch (on the default branch itself, its previous run). See below for the branches of older versions |
| `branch:<name>` | That branch |
| `release` | The release or tag with the highest version, with or without `v`, such as `v1.2.3` or `2.7.0`. Never a draft, a prerelease or the tag being built. If it has no report, nothing is compared, and the warning names it |
| `release:<glob>` | The highest version among the tags of this form, e.g. `release:engines-*` |

**Older versions that you still maintain** are compared with their own past, also when 3.6.0 is out:

- On a branch with the version in its name (`3.5.x`, `v3.5`, `release/3.5`, `3.5-stable`), and in pull
  requests and merge queues for it, `release` is the highest version up to 3.5.
- After a push to such a branch, `branch` is its own previous run, not the default branch.
- For a new tag such as `3.5.4`, `release` is the highest version below it.
- For another branch name, write the versions yourself: `release:3.5.*`.

**Other tag names.** `release` alone knows only `1.2.3` and `v1.2.3`. For others give the form: `release:v*-stable`,
`release:openssl-*` or `release:NSS_*_RTM`. The rules for older versions then work too, for example on
the branch `openssl-3.5`.

**One fixed version.** `release:1.0.0` is always that version. Early versions such as `2.0.0-rc1` count only when
you name them.

The action compares **reports** and never builds the older version. If it has no report yet, make one:
[compare-with-version.yml](../examples/compare-with-version.yml) builds it once and keeps its report in
the cache.

The page can show the changes since something else than the baseline. This fails only for what a pull
request makes worse, and the page shows what is different from the last release:

```yaml
baseline: branch
since: release
```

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
- **Attested release evidence.** A reference from a release asset is checked with
  `gh attestation verify`. The summary says `attestation verified`, or `attestation unverified`
  when there is no attestation, no `gh`, or no right to read attestations. Then the comparison
  still runs, with a warning. An asset that fails the check is not used. The check proves that
  this repository made the file, not which workflow did. Reports from earlier runs are not checked.
- **Few API calls.** A lookup makes at most 8 GitHub API calls. It stops early when the rate limit
  of the token runs low, and then reports `none-rate-limited`.
- **Permissions.** The job needs `permissions: actions: read` to list runs and download
  artifacts.
- **Missing is fine.** No reference (the first run, an artifact past its 90-day retention, a
  new matrix leg, a token without `actions: read`) is a warning: the comparison does not run and
  findings — including crashes, timeouts and lost evidence — do not gate. The job summary names the reference or says why there is none.
- **Same tool, or no gate.** If the reference was made by another pkcs11-check version, the
  comparison is shown but never gates (a newer tool adds tests and moves counts). The output
  `regressions` can then be `true` although the step passes. Pin `pkcs11-check-version` to keep
  comparisons gating. After a change of the pin, the first run on the target branch makes the
  new reference.

See [compare-over-time.yml](../examples/compare-over-time.yml).

## Two runs (`compare`)

`mingulov/pkcs11-check-action/compare@v1` runs `pkcs11-check compare-results` on two reports,
for example two [installed versions of one provider](../examples/provider-upgrade.yml). It is report-only by default.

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

## Release evidence (`attach`)

`mingulov/pkcs11-check-action/attach@v1` stores a report on a GitHub Release as
`pkcs11-check-<identity>.zip`, replacing an asset of the same name. Release assets do not
expire, so `baseline: release` keeps finding them after run artifacts are gone. Published
releases are immutable: create the release as a draft, attach while it is a draft, then
publish it. The draft must exist and the job needs `permissions: contents: write`; when
several releases share the tag, the draft is used. See
[release-evidence.yml](../examples/release-evidence.yml): its `check` job runs read-only while a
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
[release-evidence.yml](../examples/release-evidence.yml).

Attestations on Free, Pro and Team plans work for public repositories only; private or
internal repositories need GitHub Enterprise Cloud — without it, `attest: true` fails the
job after the upload. Consumer jobs using `baseline: release` against private repositories
should grant `attestations: read` (harmless for public ones), as the consumer jobs do in
[release-evidence.yml](../examples/release-evidence.yml) and
[compare-over-time.yml](../examples/compare-over-time.yml).

## One table for a matrix (`rollup`)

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
own [provider-matrix.yml](../.github/workflows/provider-matrix.yml).

A leg where the action ran but its own setup failed uploaded a partial artifact
without `results.json` and is listed as `no report`, ranking as `error`. A failure
before the action step (provider build, token setup) uploads nothing and stays
invisible to a pattern download — that is a limitation of the rollup, not a clean
bill of health, so fail the job when legs failed but the table is clean (see the
mismatch step in
[provider-matrix.yml](../.github/workflows/provider-matrix.yml)). When nothing
matches the pattern, `worst` is `error` so a misconfigured pattern fails instead
of passing vacuous; use `fail-on: never` for a purely informational table.
