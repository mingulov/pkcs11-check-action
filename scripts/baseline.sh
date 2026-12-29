#!/usr/bin/env bash
# baseline.sh: compare a current results.json against a baseline (regressions only).
# Env: P11CA_PY (interpreter for report.py), P11CA_BIN (pkcs11-check), P11CA_BASELINE and
# P11CA_CURRENT (each a results.json or a directory holding one), P11CA_OUT (comparison text).
# Main action defaults: P11CA_CURRENT=$P11CA_REPORT_DIR/results.json,
# P11CA_OUT=$P11CA_REPORT_DIR/baseline-compare.txt.
# Writes the exit-code output: 0 no regressions, 1 regressions, 2 invalid comparison.
# Always exits 0: the caller's policy decides. Bash 3.2 compatible.
set -euo pipefail

here=$(dirname "${BASH_SOURCE[0]}")
py=${P11CA_PY:?P11CA_PY is not set}
bin=${P11CA_BIN:?P11CA_BIN is not set}
baseline=${P11CA_BASELINE:?P11CA_BASELINE is not set}
current=${P11CA_CURRENT:-${P11CA_REPORT_DIR:?P11CA_REPORT_DIR or P11CA_CURRENT must be set}/results.json}
out=${P11CA_OUT:-${P11CA_REPORT_DIR:?P11CA_REPORT_DIR or P11CA_OUT must be set}/baseline-compare.txt}
if [ -d "$baseline" ]; then baseline="$baseline/results.json"; fi
if [ -d "$current" ]; then current="$current/results.json"; fi

set +e
# Shape guard first: a valid-JSON file of the wrong shape crashes compare-results with exit 1,
# which would read as "regressions".
{
  bash "$here/pristine.sh" "$py" "$here/report.py" baseline-check "$baseline" baseline &&
    bash "$here/pristine.sh" "$py" "$here/report.py" baseline-check "$current" current
} >"$out" 2>&1
code=$?
if [ "$code" -eq 0 ]; then
  bash "$here/pristine.sh" "$bin" compare-results "$baseline" "$current" 2>&1 | tee "$out"
  code=${PIPESTATUS[0]}
  # An uncaught exception exits 1 as well (typer prints a boxed traceback): only exit 1 with
  # the tool's verdict line is "regressions"; anything else is a broken comparison.
  if [ "$code" -eq 1 ] && ! grep -q 'RESULT: REGRESSIONS DETECTED' "$out"; then code=2; fi
  # The same comparison with the names of the changed tests, for the job summary.
  bash "$here/pristine.sh" "$bin" compare-results --output json "$baseline" "$current" \
    >"${out%.txt}.json" 2>/dev/null || true
else
  cat "$out"
  code=2
fi
set -e

case "$code" in
  0 | 1 | 2) ;;
  *) code=2 ;;
esac
{
  echo "exit-code=$code"
  echo "baseline=$P11CA_BASELINE"
} >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
