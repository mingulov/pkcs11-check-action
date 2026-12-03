#!/usr/bin/env bash
# install.sh PYTHON VERSION VENV_DIR: a private venv with pkcs11-check. Nothing touches the
# caller's interpreter, PATH or GITHUB_ENV; the tool is later called by absolute path.
# Run it under pristine.sh (network work).
set -euo pipefail

python=${1:?usage: install.sh PYTHON VERSION VENV_DIR}
version=${2:?usage: install.sh PYTHON VERSION VENV_DIR}
venv=${3:?usage: install.sh PYTHON VERSION VENV_DIR}

case "$version" in
  latest) spec=pkcs11-check ;;
  *[!0-9A-Za-z.+!_-]*)
    echo "::error::pkcs11-check-version must be 'latest' or a version such as 0.3.2, got '$version'"
    exit 2
    ;;
  *) spec="pkcs11-check==$version" ;;
esac

export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1
"$python" -m venv "$venv"
if [ "${RUNNER_OS-}" = Windows ]; then
  venv_python="$venv/Scripts/python.exe"
  tool="$venv/Scripts/pkcs11-check.exe"
else
  venv_python="$venv/bin/python"
  tool="$venv/bin/pkcs11-check"
fi
"$venv_python" -m pip install --progress-bar off "$spec"
tool_version=$("$venv_python" -c \
  'from importlib.metadata import version; print(version("pkcs11-check"))')
"$tool" version

{
  echo "bin=$tool"
  echo "python=$venv_python"
  echo "tool-version=$tool_version"
} >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
