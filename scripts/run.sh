#!/usr/bin/env bash
# run.sh doctor|test: run pkcs11-check against the provider with env-only inputs.
#   doctor: output tee'd to REPORT_DIR/doctor.txt; the doctor's exit code is preserved.
#   test:   records the exit code as the exit-code output and exits 0 (policy decides later).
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

common=(--module "${P11CA_MODULE:?P11CA_MODULE is not set}" --slot "${P11CA_SLOT:-0}")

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
      --output-file "$report_dir/results.json"
      --state-file "$report_dir/.pkcs11-check-isolation-state.json"
      --policy-file "$report_dir/.pkcs11-check-isolation-policy.json")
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
