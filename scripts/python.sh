#!/usr/bin/env bash
# Pick the interpreter the tool venv is built with. Writes python=<path> and
# source=<input|setup-python|system|uv> to GITHUB_OUTPUT, or fails with
# ::error:: and exit 2. Bash 3.2 compatible (macOS /bin/bash).
#
# Order: the `python` input (P11CA_PYTHON) wins outright; then setup-python on
# runners that can run it (github-hosted, not in a container); then a system
# python3/python that is 3.12+ and can make a venv; then a pinned uv that installs 3.13 under
# RUNNER_TEMP. musl libc (Alpine) stops before the uv attempt: uv's standalone
# Python needs glibc, so trying would only bury the real cause under a download
# failure.
#
# For source=setup-python the python path is EMPTY on purpose: the install
# step's `steps.pick-python.outputs.python || steps.py.outputs.python-path`
# then falls through to setup-python's own path.
set -euo pipefail

UV_VERSION=0.13.13
UV_PYTHON=3.13
UV_BASE_URL=https://github.com/astral-sh/uv/releases/download

fail() {
  local msg=${1//%/%25}
  msg=${msg//$'\r'/%0D}
  printf '::error::%s\n' "${msg//$'\n'/%0A}"
  exit 2
}

# version_ok PATH: true when PATH runs and reports Python 3.12 or newer.
version_ok() {
  local out ver major minor rest
  out=$("$1" --version 2>&1) || return 1
  case "$out" in
    "Python "[0-9]*.[0-9]*) ver=${out#Python } ;;
    *) return 1 ;;
  esac
  major=${ver%%.*}
  rest=${ver#*.}
  minor=${rest%%.*}
  case "$major" in *[!0-9]* | "") return 1 ;; esac
  case "$minor" in *[!0-9]* | "") return 1 ;; esac
  if [ "$major" -gt 3 ]; then return 0; fi
  if [ "$major" -eq 3 ] && [ "$((10#$minor))" -ge 12 ]; then return 0; fi
  return 1
}

# venv_ok PATH: true when PATH can make an environment with pip. Debian and Ubuntu keep that part
# in a package of its own, so a new enough python3 may still lack it.
venv_ok() {
  # -I: no module of the current directory or of PYTHONPATH.
  "$1" -I -c 'import ensurepip, venv' >/dev/null 2>&1
}

# in_container: true inside a container job, where setup-python cannot run
# (it needs the host tool cache). Every probe is guarded: macOS has neither
# /.dockerenv nor /proc, and that reads as "not a container", not an error.
# P11CA_DOCKERENV/P11CA_CGROUP override the probed paths (tests).
in_container() {
  local dockerenv=${P11CA_DOCKERENV-/.dockerenv}
  local cgroup=${P11CA_CGROUP-/proc/1/cgroup}
  if [ -e "$dockerenv" ]; then return 0; fi
  if [ -f "$cgroup" ] 2>/dev/null; then
    if grep -qi -e docker -e containerd "$cgroup" 2>/dev/null; then return 0; fi
  fi
  return 1
}

# is_musl: true on musl libc (Alpine). musl's ldd prints its banner to
# stderr and exits nonzero, so the output is captured first and matched with
# case: the exit status can then never mask a match, with or without
# pipefail. A missing ldd means "not musl" only when the loader glob also
# finds nothing: ldd-less minimal images still ship /lib/ld-musl-*.so.1.
# P11CA_MUSL_GLOB overrides the probed pattern (tests).
is_musl() {
  local out pattern candidate
  if command -v ldd >/dev/null 2>&1; then
    out=$(ldd --version 2>&1 || true)
    case "$out" in
      *[Mm]usl*) return 0 ;;
    esac
  fi
  pattern=${P11CA_MUSL_GLOB-/lib/ld-musl-*.so.1}
  # The pattern must glob-expand here, so it stays unquoted on purpose.
  # shellcheck disable=SC2086
  for candidate in $pattern; do
    if [ -e "$candidate" ]; then return 0; fi
  done
  return 1
}

# uv_asset: print "<asset>|<sha256>" for this runner's uv release archive.
# SHAs are the release's own .sha256 sidecars, re-verified by download.
# Returns 1 on an unknown runner WITHOUT printing: the caller runs this
# inside $(...), where any ::error:: text would be captured into the
# variable instead of reaching the log, so the caller reports via || fail.
uv_asset() {
  case "${RUNNER_OS-}-${RUNNER_ARCH-}" in
    Linux-X64) echo "uv-x86_64-unknown-linux-gnu.tar.gz|f5721ccf97321af0b405ca7d615a830a332848e3dfb293bcd93e95c829ab37a9" ;;
    Linux-ARM64) echo "uv-aarch64-unknown-linux-gnu.tar.gz|0fde2c32458c8679c6abfd391a99a3c313527d777859ac2331aa9882bff0aa9e" ;;
    macOS-X64) echo "uv-x86_64-apple-darwin.tar.gz|3d03adbdd9f943190a6cc21042396d084f5389a2f2fdeea947616ed8f39d90f5" ;;
    macOS-ARM64) echo "uv-aarch64-apple-darwin.tar.gz|9e859ab62a9ad9a37ad8f33bb6982fd1529f1d6cd166355b77eb30fec703a5e5" ;;
    Windows-X64) echo "uv-x86_64-pc-windows-msvc.zip|b656d0fee47bfac6d2656743c74131b248aaadcfa7359fa0b0c05b07d8ed576a" ;;
    Windows-ARM64) echo "uv-aarch64-pc-windows-msvc.zip|c01879cbb34ff21add63abe9a3ff44ce164eebf630b559b9a0fc3776604a86b9" ;;
    *) return 1 ;;
  esac
}

# sha256_file: print the SHA-256 of a file. Returns 1 when no hash tool
# exists WITHOUT printing, for the same $(...)-capture reason as uv_asset;
# the caller reports via || fail.
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    return 1
  fi
}

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 300 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "need curl or wget to download uv"
  fi
}

out=${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}

# 1. The explicit input wins outright, but it must be a usable 3.12+.
if [ -n "${P11CA_PYTHON-}" ]; then
  [ -e "$P11CA_PYTHON" ] || fail "python input '$P11CA_PYTHON' does not exist"
  version_ok "$P11CA_PYTHON" \
    || fail "python input '$P11CA_PYTHON' must run and report Python 3.12 or newer"
  venv_ok "$P11CA_PYTHON" \
    || fail "python input '$P11CA_PYTHON' cannot make a venv: install its package (Debian, Ubuntu: python3-venv)"
  {
    echo "python=$P11CA_PYTHON"
    echo "source=input"
  } >>"$out"
  exit 0
fi

# 2. setup-python, when the runner can run it.
if [ "${RUNNER_ENVIRONMENT-}" = github-hosted ] && ! in_container; then
  {
    echo "python="
    echo "source=setup-python"
  } >>"$out"
  exit 0
fi

# 3. A system interpreter that is 3.12 or newer and has venv.
for name in python3 python; do
  if command -v "$name" >/dev/null 2>&1; then
    candidate=$(command -v "$name")
    if version_ok "$candidate" && venv_ok "$candidate"; then
      {
        echo "python=$candidate"
        echo "source=system"
      } >>"$out"
      exit 0
    fi
  fi
done

# 4. musl libc has no glibc for uv's standalone Python: refuse clearly
# instead of failing inside the download below.
if is_musl; then
  fail "Alpine needs its own Python 3.12+: run apk add python3 first"
fi

# 5. Last resort: a pinned uv installs 3.13 under RUNNER_TEMP. The archive's
# SHA-256 is verified before anything in it runs. P11CA_UV_URL/P11CA_UV_SHA
# override the source and digest (tests).
[ -n "${RUNNER_TEMP-}" ] || fail "RUNNER_TEMP is not set (needed for the uv fallback)"
uvdir=$RUNNER_TEMP/p11ca-uv
if [ "${RUNNER_OS-}" = Windows ]; then uvdir=${uvdir//\\//}; fi
mkdir -p "$uvdir" || fail "cannot create $uvdir"
entry=$(uv_asset) || fail "unsupported runner for the uv fallback: '${RUNNER_OS-?}/${RUNNER_ARCH-?}'"
asset=${entry%%|*}
want=${entry#*|}
if [ -n "${P11CA_UV_SHA-}" ]; then want=$P11CA_UV_SHA; fi
url=${P11CA_UV_URL-$UV_BASE_URL/$UV_VERSION/$asset}
archive=$uvdir/$asset
download "$url" "$archive" || fail "cannot download uv from $url"
got=$(sha256_file "$archive") || fail "need sha256sum or shasum to verify the uv download"
if [ "$got" != "$want" ]; then
  rm -f "$archive"
  fail "uv download SHA-256 mismatch for $asset (wanted $want, got $got)"
fi
exe=""
if [ "${RUNNER_OS-}" = Windows ]; then exe=.exe; fi
case "$archive" in
  *.zip)
    if command -v unzip >/dev/null 2>&1; then
      (cd "$uvdir" && unzip -q -o "$archive") || fail "cannot unpack $asset"
    else
      tar -xf "$archive" -C "$uvdir" || fail "cannot unpack $asset"
    fi
    ;;
  *)
    tar -xzf "$archive" -C "$uvdir" || fail "cannot unpack $asset"
    ;;
esac
# Release archives wrap the binaries in one top-level directory.
uvbin=""
for candidate in "$uvdir/uv$exe" "$uvdir/"*/uv"$exe"; do
  if [ -f "$candidate" ]; then uvbin=$candidate; break; fi
done
[ -n "$uvbin" ] || fail "uv binary missing from $asset"
chmod +x "$uvbin" || fail "cannot make $uvbin executable"
# Keep everything uv writes under RUNNER_TEMP: its defaults (the install dir
# under ~/.local/share, the cache under ~/.cache, a linked python in the bin
# dir) would persist across jobs on self-hosted runners. Managed-only, so
# `find` never returns an interpreter uv does not manage.
export UV_PYTHON_INSTALL_DIR=$uvdir/python UV_CACHE_DIR=$uvdir/cache UV_MANAGED_PYTHON=1
"$uvbin" python install --managed-python --no-bin "$UV_PYTHON" \
  || fail "uv failed to install Python $UV_PYTHON"
found=$("$uvbin" python find --managed-python "$UV_PYTHON") \
  || fail "uv installed Python $UV_PYTHON but 'uv python find' failed"
[ -n "$found" ] || fail "uv installed Python $UV_PYTHON but 'uv python find' printed nothing"
{
  echo "python=$found"
  echo "source=uv"
} >>"$out"
