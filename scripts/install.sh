#!/usr/bin/env bash
# install.sh PYTHON VERSION VENV_DIR: a private venv with pkcs11-check. Nothing touches the
# caller's interpreter, PATH or GITHUB_ENV; the tool is later called by absolute path.
# Run it under pristine.sh (network work). When P11CA_LOG is set, the combined output
# is tee'd there and the exit status is preserved through PIPESTATUS.
set -euo pipefail

MIN_TOOL_VERSION=0.3.2

# version_lt A B: true when release A < release B, comparing leading numeric fields
# ("0.3.3+main.abc" -> 0 3 3; missing fields count as 0). Bash 3.2 compatible.
version_lt() {
  local a b i x y
  a=${1%%[!0-9.]*}
  b=${2%%[!0-9.]*}
  IFS=. read -r -a a <<<"$a"
  IFS=. read -r -a b <<<"$b"
  for i in 0 1 2 3; do
    x=${a[$i]:-0}
    y=${b[$i]:-0}
    if [ "$((10#$x))" -lt "$((10#$y))" ]; then return 0; fi
    if [ "$((10#$x))" -gt "$((10#$y))" ]; then return 1; fi
  done
  return 1
}

main() {
  # The tee dispatch below runs with set +e; restore it here so the first
  # failing command aborts with its own code instead of cascading.
  set -e
  python=${1:?usage: install.sh PYTHON VERSION VENV_DIR}
  version=${2-}
  venv=${3:?usage: install.sh PYTHON VERSION VENV_DIR}

  case "$version" in
    "" | latest) spec=pkcs11-check ;;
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
  if version_lt "$tool_version" "$MIN_TOOL_VERSION"; then
    echo "::error::pkcs11-check $tool_version is older than the minimum supported $MIN_TOOL_VERSION"
    exit 2
  fi
  "$tool" version

  {
    echo "bin=$tool"
    echo "python=$venv_python"
    echo "tool-version=$tool_version"
  } >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
}

if [ -n "${P11CA_LOG-}" ]; then
  case "$P11CA_LOG" in */*) mkdir -p "${P11CA_LOG%/*}" ;; esac
  set +e
  main "$@" 2>&1 | tee "$P11CA_LOG"
  code=${PIPESTATUS[0]}
  exit "$code"
fi
main "$@"
