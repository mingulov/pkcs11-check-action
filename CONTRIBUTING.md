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
  `shellcheck` covers the syntax; the macOS CI leg covers the rest.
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
shellcheck scripts/*.sh .github/scripts/*.sh
```

`pytest -q` runs the unit tests for `scripts/` plus the static contracts of
`action.yml` and the workflows. CI adds actionlint (workflows and examples)
and zizmor (the shipped actions and `.github/`).

Behavior changes also need a `CHANGELOG.md` entry under the unreleased
section.
