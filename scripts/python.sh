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

UV_PYTHON=3.13
# shellcheck source=scripts/uv.sh
. "${BASH_SOURCE[0]%/*}/uv.sh"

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

# 5. Last resort: a pinned uv installs 3.13 under RUNNER_TEMP.
[ -n "${RUNNER_TEMP-}" ] || fail "RUNNER_TEMP is not set (needed for the uv fallback)"
uv_get 300 || fail "$UV_WHY"
uvdir=$UV_DIR uvbin=$UV_BIN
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
