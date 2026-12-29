# Contributing

Bug reports and pull requests are welcome. For test results, coverage, or
`compare-results`, report to
[pkcs11-check](https://github.com/mingulov/pkcs11-check/issues) instead:
testing logic belongs to the tool, not to this action.

## Design rules

Every change to the shipped action (`action.yml`, `compare/`, `attach/`,
`scripts/`) follows these rules; the unit tests pin most of them:

- **Inputs reach the shell through env only.** No `${{ }}` text inside a `run:`
  body: values travel as `P11CA_*` environment variables, so a PIN or path
  with `$`, quotes, backticks or spaces arrives verbatim.
- **Bash 3.2.** The composite steps run under `/bin/bash` on macOS, so shell
  code must avoid Bash 4 features (associative arrays, `mapfile`, ...).
  To check locally on macOS, run `P11CA_TEST_BASH=/bin/bash pytest -q tests/test_shell.py`.
- **Stdlib-only Python.** `scripts/*.py` import only the standard library, so
  the action installs nothing extra into its venv.
- **SHA pins.** Every third-party action this repo runs is pinned to a full
  commit SHA (Dependabot moves them). Examples use readable `@v1` tags on
  purpose: they are copy-paste templates, covered by actionlint instead.
- **pristine.sh for network work.** Install and vector downloads run through
  `scripts/pristine.sh`, which drops the caller's loader, OpenSSL and Python
  overrides (`LD_LIBRARY_PATH`, `OPENSSL_CONF`, ...) so they cannot break
  HTTPS. Proxy and CA-bundle variables stay.
- **Red first.** Write the failing test before the fix, watch it fail, then
  make it pass. A change without a test is not done.

Keep the action thin: `action.yml` only wires steps together, logic lives in
`scripts/`, and CI-only helpers live in `.github/scripts/`.

## Running the tests

```sh
python -m pip install pytest ruff pyyaml pkcs11-check
pytest -q && ruff check scripts tests
shellcheck scripts/*.sh
```

`pytest -q` runs the unit tests for `scripts/` plus the static contracts of
`action.yml` and the workflows. CI adds actionlint (workflows and examples)
and zizmor (the shipped actions and `.github/`).

Behavior changes also need a `CHANGELOG.md` entry under the unreleased
section.

## Maintenance routine

RM.7: weekly toil under 30 minutes, monthly minor-release train.

### Weekly (Tuesday)

CI, the provider matrix and the tool canary share one weekly window (Tuesday
05:17 UTC). A failing scheduled run opens or comments on the tracking issue
"Scheduled run failing" with the run URL, so triage starts there:

- Read the "Scheduled run failing" issue; follow each run URL and fix or file
  the failure.
- Merge Dependabot PRs that are green. `.github/dependabot.yml` funnels each
  ecosystem into one combined PR with `groups`, so this is normally one merge.

### Monthly

Cut a minor release when `main` has user-visible changes since the last one:

1. Move the `CHANGELOG.md` entries out of the unreleased section under a
   `v1.x.y` heading.
2. Tag `v1.x.y` on `main` and create the GitHub Release as a **draft**.
3. Attach release evidence while it is a draft, then publish: published
   releases are immutable.
4. Move the floating `v1` tag to `v1.x.y`.

Releases, tags and Marketplace are owner-only. Removing or renaming an input,
an output, an artifact-name format or the identity format needs a major
version, not a minor; deprecations warn for at least one minor release first.

### On each pkcs11-check release

1. Dispatch CI (`workflow_dispatch` on `.github/workflows/ci.yml`) and
   confirm green: its jobs install the default `latest`, which resolves to
   the new release from PyPI. A red run means the release needs an action
   change before users hit it.
2. Put the new version and its test counts into the README (Quick start and Profiles). The
   tests then name every example that still pins the old version. `examples/power.sh` has its
   own line.
3. When CI is green, ship a minor release that adopts the new tool
   (raise `MIN_TOOL_VERSION` in `scripts/install.sh` when the floor moves).

The Tool canary is the advance signal, not the release gate: it builds
upstream `main` ahead of each release, so a green canary only means `main`
was healthy before the release shipped.
