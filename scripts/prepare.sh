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

# Validate before any provider access. The CLI owns TOML and plan admission.
parallel=""
if [ -n "${P11CA_WORKER_CONFIG-}${P11CA_WORKERS-}" ]; then
  [ -n "${P11CA_WORKER_CONFIG-}" ] || fail "workers requires worker-config"
  single_line worker-config "$P11CA_WORKER_CONFIG"
  [ "${P11CA_SLOT:-0}" = 0 ] || fail "worker-config replaces slot"
  case "${P11CA_WORKERS-}" in
    0* | *[!0-9]*) fail "workers must be a positive integer" ;;
  esac
  parallel="workers:$P11CA_WORKER_CONFIG:${P11CA_WORKERS:-1}"
fi
if [ -n "${P11CA_SHARD_PLAN-}${P11CA_SHARD_INDEX-}${P11CA_SHARD_ATTEMPT_ID-}${P11CA_SHARD_RESOURCE_ID-}${P11CA_RUNTIME_EQUIVALENCE_SHA256-}" ]; then
  [ -n "${P11CA_SHARD_PLAN-}" ] && [ -n "${P11CA_SHARD_ATTEMPT_ID-}" ] &&
    [ -n "${P11CA_SHARD_RESOURCE_ID-}" ] || fail "shard-plan, shard-attempt-id and shard-resource-id are required together"
  single_line shard-plan "$P11CA_SHARD_PLAN"
  case "${P11CA_SHARD_INDEX-}" in
    "" | *[!0-9]*) fail "shard-index must be a non-negative integer" ;;
  esac
  [[ ${P11CA_RUNTIME_EQUIVALENCE_SHA256-} =~ ^[0-9a-f]{64}$ ]] ||
    fail "runtime-equivalence-sha256 must be 64 lowercase hex digits"
  [ -z "${P11CA_FETCH_DATA-}" ] || fail "restore the planned corpus instead of using fetch-data"
  parallel="$parallel:plan:$P11CA_SHARD_PLAN:$P11CA_SHARD_INDEX:$P11CA_RUNTIME_EQUIVALENCE_SHA256"
fi
# Raw worker flags would run doctor against the wrong token before test.
if [[ ${P11CA_ARGS-} =~ (^|[[:space:]])--(worker-config|workers|shard-plan|shard-index|shard-attempt-id|shard-resource-id|runtime-equivalence-sha256)(=|[[:space:]]|$) ]]; then
  fail "use the dedicated worker and shard inputs instead of args"
fi

# Doctor and profile would use another token or selection than the tests, and the page would show
# the wrong one. The value is not repeated: it can be a PIN.
if [[ ${P11CA_ARGS-} =~ (^|[[:space:]])--(module|slot|pin|so-pin|marker|match)(=|[[:space:]]|$) ]]; then
  fail "use the input '${BASH_REMATCH[2]}' instead of --${BASH_REMATCH[2]} in args"
elif [[ ${P11CA_ARGS-} =~ (^|[[:space:]])-m ]]; then
  fail "use the input 'module' instead of -m in args"
elif [[ ${P11CA_ARGS-} =~ (^|[[:space:]])--(output-file|state-file|policy-file|junit-file)(=|[[:space:]]|$) ]]; then
  fail "the action sets --${BASH_REMATCH[2]} itself: remove it from args"
elif [[ ${P11CA_ARGS-} =~ (^|[[:space:]])(-o|--output|--format)(=|[[:space:]]|$) ]]; then
  fail "the action sets --output itself: remove it from args"
fi

profile=${P11CA_PROFILE-}
case "$profile" in
  "" | false) profile="" ;;
  quick | full) [ -z "${P11CA_SHARD_PLAN-}" ] || fail "profile works with a whole run, not with one shard" ;;
  *) fail "profile must be false, quick or full, got '$profile'" ;;
esac

case "${P11CA_SUMMARY-}" in
  "" | folded | full | false) ;;
  *) fail "summary must be folded, full or false, got '$P11CA_SUMMARY'" ;;
esac

# A list of reviewed failures: a path in the workspace, or an absolute one.
known=${P11CA_KNOWN_FAILURES-}
if [ -n "$known" ]; then
  single_line known-failures "$known"
  [ -z "${P11CA_SHARD_PLAN-}" ] || fail "known-failures works with a whole run, not with one shard"
  if [[ ${P11CA_ARGS-} =~ (^|[[:space:]])--expected-failures(=|[[:space:]]|$) ]]; then
    fail "known-failures is --expected-failures: use only one of them"
  fi
  case "$known" in
    /* | [A-Za-z]:[\\/]*) ;;
    *) known="${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is not set}/$known" ;;
  esac
  [ -f "$known" ] || fail "known-failures: no such file: $known"
fi

check_fail_on_findings "${P11CA_FAIL_ON_FINDINGS-}"
check_bool upload-artifacts "${P11CA_UPLOAD-}"
check_bool cache "${P11CA_CACHE-}"
single_line artifact-name "${P11CA_ARTIFACT_NAME-}"
single_line baseline "${P11CA_BASELINE-}"
single_line since "${P11CA_SINCE-}"
single_line unique "${P11CA_UNIQUE-}"

# GitHub rewrites other characters in release-asset names, so explicit names are strict.
if [ -n "${P11CA_ARTIFACT_NAME-}" ]; then
  name=$P11CA_ARTIFACT_NAME
  rest=${name//[A-Za-z0-9._-]/}
  if [ -n "$rest" ] || [ "${#name}" -gt 200 ]; then
    fail "artifact-name may only contain letters, digits, '.', '_' and '-'"
  fi
fi

# `baseline` and `since` are each a path, or a keyword naming a reference to look up after the run
# (branch, branch:<name>, release, release:<glob>; scripts/reference.py).
# earlier_report INPUT VALUE: sets `path` or `spec`.
earlier_report() {
  path="" spec=""
  case "$2" in
    "") return 0 ;;
    branch | branch:* | release | release:*) spec=$2; return 0 ;;
    /* | [A-Za-z]:[\\/]*) path=$2 ;;
    *) path="${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is not set}/$2" ;;
  esac
  [ -e "$path" ] || fail "$1 not found: $path"
  if [ -d "$path" ] && [ ! -f "$path/results.json" ]; then
    fail "$1 directory has no results.json: $path"
  fi
}
earlier_report baseline "${P11CA_BASELINE-}"
baseline=$path baseline_spec=$spec
earlier_report since "${P11CA_SINCE-}"
since=$path since_spec=$spec
# The same reference is looked up once.
if [ "$since_spec" = "$baseline_spec" ]; then since_spec=""; fi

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
  "${P11CA_ARGS-}${parallel:+$'\n'$parallel}" "${P11CA_LEG-}" "$n" "${P11CA_FETCH_DATA-}" "${P11CA_SO_PIN_SET-}" |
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
# Planned shard admission requires an empty directory until the CLI starts.
identity_dir=$report_dir
if [ -n "${P11CA_SHARD_PLAN-}" ]; then identity_dir=$work_dir; fi

# Whether the caller's job has a PIN in P11TEST_PIN: only yes or no, the value itself is never
# logged or persisted. An empty one is no PIN, such as a secret in a pull request from a fork.
if [ -n "${P11TEST_PIN-}" ]; then job_pin_set=true; else job_pin_set=false; fi
# A pull request from a fork gets no secrets, and a run without a PIN skips most tests.
if [ "$job_pin_set" = true ] || [ "${P11CA_PIN_SET-}" = true ]; then pin=yes; else pin=no; fi
printf 'identity=%s\nconfig=%s\npin=%s\n' "$identity" "$cfg" "$pin" >"$identity_dir/identity.txt"

{
  echo "invocation=$n"
  echo "job-pin-set=$job_pin_set"
  echo "work-dir=$work_dir"
  echo "report-dir=$report_dir"
  echo "artifact-name=$artifact"
  echo "identity=$identity"
  echo "baseline=$baseline"
  echo "baseline-spec=$baseline_spec"
  echo "since=$since"
  echo "since-spec=$since_spec"
  echo "known-failures=$known"
  echo "profile=$profile"
} >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
