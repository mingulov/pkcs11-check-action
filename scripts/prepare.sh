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
  # Case-insensitive like the == 'true' gates consuming these inputs.
  case "$2" in
    [Tt][Rr][Uu][Ee] | [Ff][Aa][Ll][Ss][Ee]) ;;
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
check_bool cache "${P11CA_CACHE-}"
single_line artifact-name "${P11CA_ARTIFACT_NAME-}"
single_line baseline "${P11CA_BASELINE-}"
single_line unique "${P11CA_UNIQUE-}"

# GitHub rewrites other characters in release-asset names, so explicit names are strict.
if [ -n "${P11CA_ARTIFACT_NAME-}" ]; then
  name=$P11CA_ARTIFACT_NAME
  rest=${name//[A-Za-z0-9._-]/}
  if [ -n "$rest" ] || [ "${#name}" -gt 200 ]; then
    fail "artifact-name may only contain letters, digits, '.', '_' and '-'"
  fi
fi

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
# The module is keyed relative to the checkout or temp dir (separators normalized first,
# so Windows spellings match); a system path is hashed as given.
module_key=${P11CA_MODULE-}
module_key=${module_key//\\//}
ws_key=${GITHUB_WORKSPACE-}
ws_key=${ws_key//\\//}
ws_key=${ws_key%/}
rt_key=${RUNNER_TEMP-}
rt_key=${rt_key//\\//}
rt_key=${rt_key%/}
keyed=""
if [ -n "$ws_key" ]; then
  case "$module_key" in
    "$ws_key"/*) module_key="ws:${module_key#"$ws_key"/}"; keyed=1 ;;
  esac
fi
if [ -z "$keyed" ] && [ -n "$rt_key" ]; then
  case "$module_key" in
    "$rt_key"/*) module_key="tmp:${module_key#"$rt_key"/}"; keyed=1 ;;
  esac
fi
if [ -z "$keyed" ]; then
  case "$module_key" in
    /* | [A-Za-z]:/*) ;;
    *) module_key="ws:$module_key" ;;
  esac
fi
cfg=$(printf '%s\n' "$module_key" "${P11CA_SLOT-}" "${P11CA_MARKER-}" "${P11CA_MATCH-}" \
  "${P11CA_ARGS-}" "${P11CA_LEG-}" "$n" "${P11CA_FETCH_DATA-}" "${P11CA_SO_PIN_SET-}" |
  sha256_hex | cut -c1-8)
if [ -n "${P11CA_ARTIFACT_NAME-}" ]; then
  identity=$P11CA_ARTIFACT_NAME
  artifact=$P11CA_ARTIFACT_NAME
else
  identity="${GITHUB_JOB:-job}-${RUNNER_OS:-os}-${RUNNER_ARCH:-arch}-$cfg"
  identity=$(printf '%s' "$identity" | tr '[:upper:]' '[:lower:]')
  unique=${P11CA_UNIQUE-}
  if [ -z "$unique" ]; then
    # Fallback when no per-leg id is available: stable for one leg, different across legs.
    unique=$(printf '%s\n' "${RUNNER_NAME-}" "$identity" | sha256_hex | cut -c1-8)
  fi
  artifact="pkcs11-check-$identity--$unique"
fi
printf 'identity=%s\nconfig=%s\n' "$identity" "$cfg" >"$report_dir/identity.txt"

# Whether the caller's job sets P11TEST_PIN. Presence only: ${var+x} expands to
# "x" or nothing, so the value itself is never read, logged or persisted.
if [ -n "${P11TEST_PIN+x}" ]; then job_pin_set=true; else job_pin_set=false; fi

{
  echo "invocation=$n"
  echo "job-pin-set=$job_pin_set"
  echo "work-dir=$work_dir"
  echo "report-dir=$report_dir"
  echo "artifact-name=$artifact"
  echo "identity=$identity"
  echo "baseline=$baseline"
  echo "baseline-spec=$baseline_spec"
} >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
