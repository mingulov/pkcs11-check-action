#!/usr/bin/env bash
# From the repository root, with Docker and ppc64le binfmt support installed:
# bash examples/power.sh ./power-report
set -euo pipefail

version=0.3.5
match='test_interop.py and (test_rsa_pss_sign_p11_verify_crypto or test_ecdsa_sign_p11_verify_crypto or test_aes_gcm_encrypt_p11_decrypt_crypto or test_hmac_sha256_interop)'
if [ "${1-}" = --selection ]; then
  printf 'version=%s\nmatch=%s\n' "$version" "$match"
  exit 0
fi

out=${1:?supply a new output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
docker run --rm -i --platform linux/ppc64le \
  --mount "type=bind,src=$PWD/scripts,dst=/action,readonly" \
  --mount "type=bind,src=$out,dst=/report" \
  -e "VERSION=$version" -e "P11CA_MATCH=$match" \
  debian:trixie-slim bash -seuo pipefail <<'GUEST'
export DEBIAN_FRONTEND=noninteractive
test "$(dpkg --print-architecture)" = ppc64el
apt-get -o Acquire::Retries=3 update -qq
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
  ca-certificates softhsm2 python3-venv python3-psutil
# Debian supplies the native psutil extension. Never fall back to source builds.
python3 -m venv --system-site-packages /opt/check
/opt/check/bin/python -m pip install --only-binary=:all: --no-compile \
  --disable-pip-version-check "pkcs11-check==$VERSION"
/opt/check/bin/python -m pip check
/opt/check/bin/python - <<'PY' | tee /report/platform.txt
import platform, ssl, sysconfig
import cffi, cryptography, psutil
from cryptography.hazmat.backends.openssl.backend import backend
print(platform.machine(), sysconfig.get_platform(), platform.python_version())
assert sysconfig.get_platform() == "linux-ppc64le"
print(ssl.OPENSSL_VERSION)
print("cryptography", cryptography.__version__, backend.openssl_version_text())
print("cffi", cffi.__version__, "psutil", psutil.__version__)
PY
dpkg-query -W libsofthsm2 | tee -a /report/platform.txt
export SOFTHSM2_CONF=/tmp/softhsm2.conf
mkdir /tmp/tokens
printf 'directories.tokendir = /tmp/tokens\nobjectstore.backend = file\n' > "$SOFTHSM2_CONF"
softhsm2-util --init-token --slot 0 --label power --so-pin 87654321 --pin 1234
P11CA_MODULE=$(dpkg -L libsofthsm2 | grep '/libsofthsm2\.so$' | head -n 1)
test -f "$P11CA_MODULE"
export P11CA_MODULE P11CA_PIN=1234 P11CA_MARKER=interop
export P11CA_BIN=/opt/check/bin/pkcs11-check P11CA_REPORT_DIR=/report
export GITHUB_OUTPUT=/tmp/outputs RUNNER_TEMP=/tmp
bash /action/run.sh doctor
bash /action/run.sh test
# run.sh records the CLI status for the policy step in a composite action.
grep -qx 'exit-code=0' "$GITHUB_OUTPUT"
/opt/check/bin/python - <<'PY'
import json
from pathlib import Path
summary = json.loads(Path("/report/results.json").read_text())["summary"]
print(summary)
assert summary["passed"] == summary["total"] == 4 and not summary["incomplete"]
PY
GUEST
