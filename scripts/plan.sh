#!/usr/bin/env bash
# plan.sh: choose what installs pkcs11-check, and plan its venv (toolcache.py plan).
# A pinned uv installs in about a second, so nothing is resolved or cached beforehand. pip does it
# when the job has its own settings for pip (a mirror, a local wheel), on Alpine, and whenever uv
# cannot be loaded. Env: P11CA_PY, P11CA_VERSION, RUNNER_TEMP. Output: uv (a path, or empty for
# pip) and the outputs of toolcache.py. Bash 3.2 compatible.
set -euo pipefail

here=${BASH_SOURCE[0]%/*}
py=${P11CA_PY:?P11CA_PY is not set}
# shellcheck source=scripts/uv.sh
. "$here/uv.sh"

uv=""
if [ -z "${RUNNER_TEMP-}" ]; then
  : # toolcache.py says so.
elif is_musl; then
  echo "install-plan: pip installs the tool (musl libc)"
elif ! why=$("$py" -I "$here/toolcache.py" pip-settings); then
  echo "install-plan: pip installs the tool ($why)"
elif uv_get 60; then
  uv=$UV_BIN
else
  echo "install-plan: pip installs the tool ($UV_WHY)"
fi
P11CA_UV=$uv "$py" "$here/toolcache.py" plan
echo "uv=$uv" >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
