#!/usr/bin/env bash
# Validate inputs, claim a per-invocation work dir, resolve the baseline, name the artifact.
# Every input arrives through the environment (P11CA_*); nothing is pasted into this script.
# Bash 3.2 compatible (macOS /bin/bash).
set -euo pipefail

fail() {
  local msg=${1//%/%25}
  msg=${msg//$'\r'/%0D}
  printf '::error::%s\n' "${msg//$'\n'/%0A}"
  exit 2
}

check_bool() {
  case "$2" in
    true | false) ;;
    *) fail "$1 must be true or false, got '$2'" ;;
  esac
}

check_fail_on_findings() {
  case "$1" in
    true | false | auto) ;;
    *) fail "fail-on-findings must be true, false or auto, got '$1'" ;;
  esac
}

single_line() {
  case "$2" in
    *$'\n'* | *$'\r'*) fail "$1 must be a single line" ;;
  esac
}

check_fail_on_findings "${P11CA_FAIL_ON_FINDINGS-}"
check_bool upload-artifacts "${P11CA_UPLOAD-}"
single_line artifact-name "${P11CA_ARTIFACT_NAME-}"
single_line baseline "${P11CA_BASELINE-}"
single_line unique "${P11CA_UNIQUE-}"

# `baseline` is a path, or a keyword naming a reference to look up after the run
# (branch, branch:<name>, release, release:<glob>; scripts/reference.py).
baseline=""
baseline_spec=""
case "${P11CA_BASELINE-}" in
  branch | branch:* | release | release:*) baseline_spec=$P11CA_BASELINE ;;
esac
if [ -n "${P11CA_BASELINE-}" ] && [ -z "$baseline_spec" ]; then
  case "$P11CA_BASELINE" in
    /* | [A-Za-z]:[\\/]*) baseline=$P11CA_BASELINE ;;
    *) baseline="${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is not set}/$P11CA_BASELINE" ;;
  esac
  [ -e "$baseline" ] || fail "baseline not found: $baseline"
  if [ -d "$baseline" ] && [ ! -f "$baseline/results.json" ]; then
    fail "baseline directory has no results.json: $baseline"
  fi
fi

# Per-invocation directory under RUNNER_TEMP: the first free number, claimed atomically by
# mkdir, so several invocations in one job (two backends, two slots) never share a report.
root="${RUNNER_TEMP:?RUNNER_TEMP is not set}/pkcs11-check-action"
if [ "${RUNNER_OS-}" = Windows ]; then root=${root//\\//}; fi
mkdir -p "$root"
n=1
until mkdir "$root/$n" 2>/dev/null; do
  n=$((n + 1))
  [ "$n" -le 1000 ] || fail "cannot create a work directory under $root"
done
work_dir="$root/$n"
report_dir="$work_dir/report"
mkdir -p "$report_dir"

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi
}

# Identity: the same check in another run gets the same identity (that is how a reference
# report is found); different checks differ. Default artifact names carry it as a prefix.
if [ -n "${P11CA_ARTIFACT_NAME-}" ]; then
  identity=$P11CA_ARTIFACT_NAME
  artifact=$P11CA_ARTIFACT_NAME
else
  cfg=$(printf '%s\n' "${P11CA_MODULE-}" "${P11CA_SLOT-}" "${P11CA_MARKER-}" "${P11CA_MATCH-}" \
    "${P11CA_ARGS-}" "${P11CA_LEG-}" "$n" "${P11CA_FETCH_DATA-}" "${P11CA_SO_PIN_SET-}" |
    sha256_hex | cut -c1-8)
  identity="${GITHUB_JOB:-job}-${RUNNER_OS:-os}-${RUNNER_ARCH:-arch}-$cfg"
  identity=$(printf '%s' "$identity" | tr '[:upper:]' '[:lower:]')
  unique=${P11CA_UNIQUE-}
  if [ -z "$unique" ]; then
    # Fallback when no per-leg id is available: stable for one leg, different across legs.
    unique=$(printf '%s\n' "${RUNNER_NAME-}" "$identity" | sha256_hex | cut -c1-8)
  fi
  artifact="pkcs11-check-$identity--$unique"
fi

{
  echo "invocation=$n"
  echo "work-dir=$work_dir"
  echo "report-dir=$report_dir"
  echo "artifact-name=$artifact"
  echo "identity=$identity"
  echo "baseline=$baseline"
  echo "baseline-spec=$baseline_spec"
} >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
