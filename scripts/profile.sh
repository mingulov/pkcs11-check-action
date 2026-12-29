#!/usr/bin/env bash
# profile.sh: put the measured behavior into text files for the job summary, without the module.
# Env: P11CA_BIN (pkcs11-check), P11CA_REPORT_DIR (its folder `profile` holds the measurement),
# P11CA_LOG (the log of `run.sh profile`), P11CA_BASELINE (optional: an earlier report, as a
# results.json or its folder; compared when that report has a profile too).
# Writes REPORT_DIR/profile.txt (the result, and then the whole summary) and
# REPORT_DIR/profile-differences.txt. Always exits 0: a profile measures and never judges.
# Bash 3.2 compatible.
set -uo pipefail

here=$(dirname "${BASH_SOURCE[0]}")
bin=${P11CA_BIN:?P11CA_BIN is not set}
report_dir=${P11CA_REPORT_DIR:?P11CA_REPORT_DIR is not set}
log=${P11CA_LOG:?P11CA_LOG is not set}
new="$report_dir/profile/report.jsonl"
[ -f "$new" ] || exit 0

case "$bin" in
  *.exe) reporter="${bin%/*}/pkcs11-check-report.exe" ;;
  *) reporter="${bin%/*}/pkcs11-check-report" ;;
esac

{
  # What the run itself said at its end: how many operations were right, wrong or refused.
  sed -n '/^Pairs of a mechanism and an operation:/,/^Read all of it:/p' "$log" | sed '$d'
  echo
  bash "$here/pristine.sh" "$reporter" profile --summary --report "$new"
} >"$report_dir/profile.txt" 2>&1 || true

old=${P11CA_BASELINE-}
if [ -n "$old" ]; then
  [ -d "$old" ] || old=${old%/*}
  old="$old/profile/report.jsonl"
  if [ -f "$old" ]; then
    out="$report_dir/profile-differences.txt"
    if ! bash "$here/pristine.sh" "$reporter" profile --differences --report "before=$old" \
      --report "now=$new" >"$out" 2>&1; then
      echo "::warning title=pkcs11-check profile::the profile could not be compared with the baseline"
      cat "$out"
      rm -f "$out"
    fi
  fi
fi
