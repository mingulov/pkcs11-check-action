#!/usr/bin/env bash
# run.sh doctor|test: run pkcs11-check against the provider with env-only inputs.
#   doctor: output tee'd to REPORT_DIR/doctor.txt; the doctor's exit code is preserved.
#   test:   records the exit code as the exit-code output and exits 0 (policy decides later).
# When the tool's `test --help` names --junit-file, test also passes
# --junit-file REPORT_DIR/junit.xml and records that path as the junit-file
# output; otherwise the output is empty (one ::debug:: line, never a warning).
# When P11CA_LOG is set, the combined output is also tee'd there (the exit code still
# comes through PIPESTATUS), and a run that selected 0 tests appends a marker line
# containing "0 tests" so the report step can name the selection failure.
# PIN, SO-PIN and the data dir are exported only when set, so an empty input lets the
# caller's ambient value through and never leaks into later steps (no GITHUB_ENV).
# P11CA_DRY_RUN=1 prints the argv one word per line and runs nothing;
# P11CA_DRY_RUN_ENV=1 also prints the three scoped variables. Bash 3.2 compatible.
set -euo pipefail

mode=${1:-}
bin=${P11CA_BIN:?P11CA_BIN is not set}
report_dir=${P11CA_REPORT_DIR:?P11CA_REPORT_DIR is not set}

if [ -n "${P11CA_PIN-}" ]; then export P11TEST_PIN="$P11CA_PIN"; fi
if [ -n "${P11CA_SO_PIN-}" ]; then export P11TEST_SO_PIN="$P11CA_SO_PIN"; fi
if [ -n "${P11CA_DATA_DIR-}" ]; then export PKCS11_CHECK_DATA_DIR="$P11CA_DATA_DIR"; fi

# Whitespace-separated words (newlines included); no globbing, no quote processing.
extra=()
if [ -n "${P11CA_ARGS-}" ]; then
  read -r -d '' -a extra <<<"$P11CA_ARGS" || true
fi

common=(--module "${P11CA_MODULE:?P11CA_MODULE is not set}")
if [ -n "${P11CA_WORKER_CONFIG-}" ]; then
  common+=(--worker-config "$P11CA_WORKER_CONFIG" --workers "${P11CA_WORKERS:-1}")
else
  common+=(--slot "${P11CA_SLOT:-0}")
fi

# junit_supported: true when `<bin> test --help` names --junit-file.
# The answer is cached per tool (bin path plus 0/1) under RUNNER_TEMP, so a
# job probes once however many times it calls test; without RUNNER_TEMP the
# cache lives in the report dir. Detection reads the --help output only: it
# never compares versions and never re-runs a failed test. A failed probe
# (missing or broken tool) reads as unsupported, never as an error.
junit_supported() {
  cache="$report_dir/.junit-support"
  if [ -n "${RUNNER_TEMP-}" ]; then
    cache="$RUNNER_TEMP/pkcs11-check-action/.junit-support"
  fi
  if [ -f "$cache" ]; then
    cached_bin=""
    cached_support=""
    { read -r cached_bin; read -r cached_support; } <"$cache" 2>/dev/null || true
    if [ "$cached_bin" = "$bin" ] && [ -n "$cached_support" ]; then
      [ "$cached_support" = "1" ]
      return
    fi
  fi
  # Runners force color, so rich may style the flag mid-word (observed live:
  # \x1b[1;36m-\x1b[0m\x1b[1;36m-junit\x1b[0m\x1b[1;36m-file\x1b[0m). Ask for no
  # color AND strip ANSI CSI defensively, so the match never depends on styling.
  esc=$(printf '\033')
  help_text=$(NO_COLOR=1 "$bin" test --help 2>/dev/null || true)
  help_text=$(printf '%s' "$help_text" | sed "s/${esc}\[[0-9;]*[A-Za-z]//g")
  case "$help_text" in
    *--junit-file*) cached_support=1 ;;
    *) cached_support=0 ;;
  esac
  case "$cache" in
    */*) mkdir -p "${cache%/*}" 2>/dev/null || true ;;
  esac
  { printf '%s\n%s\n' "$bin" "$cached_support"; } >"$cache" 2>/dev/null || true
  [ "$cached_support" = "1" ]
}

case "$mode" in
  doctor)
    argv=(doctor "${common[@]}")
    # doctor must open the same interface version the tests will use.
    i=0
    while [ "$i" -lt "${#extra[@]}" ]; do
      word=${extra[$i]}
      case "$word" in
        --interface | -i)
          if [ $((i + 1)) -lt "${#extra[@]}" ]; then
            argv+=(--interface "${extra[$((i + 1))]}")
          fi
          ;;
        --interface=*) argv+=(--interface "${word#--interface=}") ;;
      esac
      i=$((i + 1))
    done
    ;;
  test)
    argv=(test "${common[@]}"
      --output json
      --output-file "$report_dir/results.json")
    if [ -n "${P11CA_SHARD_PLAN-}" ]; then
      # The CLI owns state and policy here and rejects JUnit in planned mode.
      # plan-shards defaults to file isolation, while test defaults to auto.
      if ! [[ ${P11CA_ARGS-} =~ (^|[[:space:]])--isolation(=|[[:space:]]|$) ]]; then
        argv+=(--isolation file)
      fi
      argv+=(--shard-plan "$P11CA_SHARD_PLAN" --shard-index "$P11CA_SHARD_INDEX"
        --shard-attempt-id "$P11CA_SHARD_ATTEMPT_ID"
        --shard-resource-id "$P11CA_SHARD_RESOURCE_ID"
        --runtime-equivalence-sha256 "$P11CA_RUNTIME_EQUIVALENCE_SHA256")
    else
      argv+=(--state-file "$report_dir/.pkcs11-check-isolation-state.json"
        --policy-file "$report_dir/.pkcs11-check-isolation-policy.json")
    fi
    # JUnit rides along when the tool offers it; dry runs print the argv
    # without executing anything, so they never probe.
    if [ -z "${P11CA_SHARD_PLAN-}" ] && [ "${P11CA_DRY_RUN-}" != 1 ]; then
      if junit_supported; then
        argv+=(--junit-file "$report_dir/junit.xml")
      else
        echo "::debug::pkcs11-check does not support --junit-file; skipping JUnit output"
      fi
    fi
    if [ -n "${P11CA_MARKER-}" ]; then argv+=(--marker "$P11CA_MARKER"); fi
    if [ -n "${P11CA_MATCH-}" ]; then argv+=(--match "$P11CA_MATCH"); fi
    argv+=(${extra[@]+"${extra[@]}"})
    ;;
  *)
    echo "usage: run.sh doctor|test" >&2
    exit 2
    ;;
esac

if [ "${P11CA_DRY_RUN-}" = 1 ]; then
  printf '%s\n' "$bin" "${argv[@]}"
  if [ "${P11CA_DRY_RUN_ENV-}" = 1 ]; then
    for name in P11TEST_PIN P11TEST_SO_PIN PKCS11_CHECK_DATA_DIR; do
      if [ -n "${!name+x}" ]; then
        printf '%s=%s\n' "$name" "${!name}"
      else
        printf '%s=<unset>\n' "$name"
      fi
    done
  fi
  exit 0
fi

ensure_log_dir() {
  case "${P11CA_LOG-}" in
    */*) mkdir -p "${P11CA_LOG%/*}" ;;
  esac
}

set +e
if [ "$mode" = doctor ]; then
  if [ -n "${P11CA_LOG-}" ]; then
    ensure_log_dir
    "$bin" "${argv[@]}" 2>&1 | tee "$report_dir/doctor.txt" "$P11CA_LOG"
  else
    "$bin" "${argv[@]}" 2>&1 | tee "$report_dir/doctor.txt"
  fi
  code=${PIPESTATUS[0]}
  set -e
  exit "$code"
fi
if [ -n "${P11CA_LOG-}" ]; then
  ensure_log_dir
  "$bin" "${argv[@]}" 2>&1 | tee "$P11CA_LOG"
  code=${PIPESTATUS[0]}
else
  "$bin" "${argv[@]}"
  code=$?
fi
set -e
note="0 tests selected: check marker and match"
if grep -q '"total"[[:space:]]*:[[:space:]]*0[[:space:],}]' \
    "$report_dir/results.json" 2>/dev/null; then
  echo "$note"
  if [ -n "${P11CA_LOG-}" ]; then
    echo "$note" >>"$P11CA_LOG"
  fi
elif [ ! -s "$report_dir/results.json" ] && [ -n "${P11CA_LOG-}" ] \
    && grep -F -q '(nothing to run)' "$P11CA_LOG" 2>/dev/null; then
  # The real tool fails fast (exit 2) on an empty selection before writing
  # results.json; its stdout carries the stable "(nothing to run)" signal.
  echo "$note"
  echo "$note" >>"$P11CA_LOG"
fi
echo "exit-code=$code" >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
if [ -f "$report_dir/junit.xml" ]; then
  echo "junit-file=$report_dir/junit.xml" >>"$GITHUB_OUTPUT"
else
  echo "junit-file=" >>"$GITHUB_OUTPUT"
fi
