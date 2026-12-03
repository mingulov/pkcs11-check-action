#!/usr/bin/env bash
# baseline.sh: compare this run's results.json against the baseline (regressions only).
# Env: P11CA_PY (interpreter for report.py), P11CA_BIN (pkcs11-check), P11CA_BASELINE (a
# results.json or a directory holding one), P11CA_REPORT_DIR. Writes
# REPORT_DIR/baseline-compare.txt and the exit-code output: 0 no regressions, 1 regressions,
# 2 invalid comparison. Always exits 0: the policy step decides. Bash 3.2 compatible.
set -euo pipefail

here=$(dirname "${BASH_SOURCE[0]}")
py=${P11CA_PY:?P11CA_PY is not set}
bin=${P11CA_BIN:?P11CA_BIN is not set}
baseline=${P11CA_BASELINE:?P11CA_BASELINE is not set}
report_dir=${P11CA_REPORT_DIR:?P11CA_REPORT_DIR is not set}
out="$report_dir/baseline-compare.txt"
if [ -d "$baseline" ]; then baseline="$baseline/results.json"; fi

set +e
# Shape guard first: a valid-JSON file of the wrong shape crashes compare-results with exit 1,
# which would read as "regressions".
bash "$here/pristine.sh" "$py" "$here/report.py" baseline-check "$baseline" >"$out" 2>&1
code=$?
if [ "$code" -eq 0 ]; then
  bash "$here/pristine.sh" "$bin" compare-results "$baseline" "$report_dir/results.json" 2>&1 \
    | tee "$out"
  code=${PIPESTATUS[0]}
  # An uncaught exception exits 1 as well: that is a broken comparison, not a regression.
  if [ "$code" -eq 1 ] && grep -q '^Traceback (most recent call last)' "$out"; then code=2; fi
else
  cat "$out"
  code=2
fi
set -e

case "$code" in
  0 | 1 | 2) ;;
  *) code=2 ;;
esac
echo "exit-code=$code" >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
