#!/usr/bin/env bash
# install.sh PYTHON VERSION: a private venv with pkcs11-check under
# $RUNNER_TEMP/p11ca-venv/$P11CA_CACHE_KEY. A venv that is already there and
# live (its interpreter is executable, runs, and holds the expected
# pkcs11-check) is reused; anything else is wiped and rebuilt from scratch,
# so a poisoned cache fails closed. Nothing touches the caller's interpreter,
# PATH or GITHUB_ENV; the tool is later called by absolute path.
# Run it under pristine.sh (network work). When P11CA_LOG is set, the combined
# output is tee'd there and the exit status is preserved through PIPESTATUS.
set -euo pipefail

MIN_TOOL_VERSION=0.3.5
MAX_TOOL_VERSION_EXCL=1.0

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
  python=${1:?usage: install.sh PYTHON VERSION}
  version=${2-}

  case "$version" in
    preview)
      spec=$("$python" "${0%/*}/toolcache.py" preview)
      expected=${P11CA_EXPECTED_VERSION-}
      ;;
    "" | latest)
      # `latest` tracks the newest release from the floor below the next
      # major: a new tool major may need an action change first, so users opt
      # into it with an explicit pin instead of waking up to it. The
      # install-plan step dry-runs this same spec (toolcache.py mirrors these
      # bounds); the expectation is empty when pip was too old to resolve, and
      # then the gate below reuses any installed version at or above
      # MIN_TOOL_VERSION (a pin always carries its pin, so empty expected
      # happens only for latest-under-fallback).
      spec="pkcs11-check>=$MIN_TOOL_VERSION,<$MAX_TOOL_VERSION_EXCL"
      expected=${P11CA_EXPECTED_VERSION-}
      ;;
    *[!0-9A-Za-z.+!_-]*)
      echo "::error::pkcs11-check-version must be 'latest', 'preview' or a version such as 0.3.5, got '$version'"
      exit 2
      ;;
    *)
      spec="pkcs11-check==$version"
      expected=$version
      if version_lt "$version" "$MIN_TOOL_VERSION"; then
        echo "::error::pkcs11-check $version is older than the minimum supported $MIN_TOOL_VERSION"
        exit 2
      fi
      ;;
  esac

  key=${P11CA_CACHE_KEY-}
  case "$key" in
    "" | *[!0-9A-Za-z._-]* | .* | *..*)
      echo "::error::P11CA_CACHE_KEY is missing or unsafe: '$key'"
      exit 2
      ;;
  esac
  [ -n "${RUNNER_TEMP-}" ] || {
    echo "::error::RUNNER_TEMP is not set (needed for the tool venv)"
    exit 2
  }
  root="$RUNNER_TEMP/p11ca-venv"
  if [ "${RUNNER_OS-}" = Windows ]; then root=${root//\\//}; fi
  venv="$root/$key"
  if [ "${RUNNER_OS-}" = Windows ]; then
    venv_python="$venv/Scripts/python.exe"
    tool="$venv/Scripts/pkcs11-check.exe"
  else
    venv_python="$venv/bin/python"
    tool="$venv/bin/pkcs11-check"
  fi

  # Reuse: the gate (toolcache.py check) is executable bit + `python -V` +
  # version match — exact for a resolved expectation, and at or above
  # MIN_TOOL_VERSION either way; when expected is empty (latest-under-fallback
  # only: a pin always carries its pin), any installed version at or above
  # MIN_TOOL_VERSION — plus the tool entry point itself
  # (`$tool --version`), which fails when a relocated venv's absolute shebang
  # points at a dead prefix. Any failure rebuilds, and nothing from the old
  # venv is used: the fresh install below wipes it first.
  if "$python" "${0%/*}/toolcache.py" check "$venv" "$expected" "$MIN_TOOL_VERSION" \
      && "$tool" --version >/dev/null 2>&1; then
    tool_version=$("$venv_python" -c \
      'from importlib.metadata import version; print(version("pkcs11-check"))')
    echo "install: reused $tool_version"
    {
      echo "bin=$tool"
      echo "python=$venv_python"
      echo "tool-version=$tool_version"
      echo "cache-key=$key"
      echo "venv=$venv"
      echo "reused=true"
    } >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
    return 0
  fi

  case "$venv" in
    "$root"/*) ;;
    *)
      echo "::error::refusing to build a venv outside $root"
      exit 2
      ;;
  esac
  rm -rf "$venv"
  mkdir -p "$root"
  export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1
  "$python" -m venv "$venv"
  "$venv_python" -m pip install --progress-bar off "$spec"
  tool_version=$("$venv_python" -c \
    'from importlib.metadata import version; print(version("pkcs11-check"))')
  if version_lt "$tool_version" "$MIN_TOOL_VERSION"; then
    echo "::error::pkcs11-check $tool_version is older than the minimum supported $MIN_TOOL_VERSION"
    exit 2
  fi
  "$tool" version
  echo "install: installed $tool_version"

  {
    echo "bin=$tool"
    echo "python=$venv_python"
    echo "tool-version=$tool_version"
    echo "cache-key=$key"
    echo "venv=$venv"
    echo "reused=false"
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
