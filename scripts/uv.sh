#!/usr/bin/env bash
# uv.sh: a pinned uv under $RUNNER_TEMP/p11ca-uv, for python.sh and plan.sh to source.
# `uv_get SECONDS` sets UV_BIN and UV_DIR, or returns 1 with the reason in UV_WHY.
# The SHA-256 of the archive is checked before anything in it runs.
# P11CA_UV_URL and P11CA_UV_SHA override the source and the digest (tests). Bash 3.2 compatible.

UV_VERSION=0.13.13
UV_BASE_URL=https://github.com/astral-sh/uv/releases/download
UV_BIN="" UV_DIR="" UV_WHY=""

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
      # A glibc system can have the musl package too, and then its loader as well.
      *GLIBC* | *GNU*) return 1 ;;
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
# Returns 1 on an unknown runner without printing.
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
# exists.
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    return 1
  fi
}

uv_download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 20 --max-time "$3" -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T "$3" -O "$2" "$1"
  else
    UV_WHY="need curl or wget to download uv"
    return 1
  fi
}

uv_get() {
  local entry asset want url archive got exe="" candidate
  UV_WHY=""
  UV_DIR=$RUNNER_TEMP/p11ca-uv
  if [ "${RUNNER_OS-}" = Windows ]; then UV_DIR=${UV_DIR//\\//} exe=.exe; fi
  # A second call in the same job.
  if [ -f "$UV_DIR/ready-$UV_VERSION" ]; then
    UV_BIN=$(cat "$UV_DIR/ready-$UV_VERSION")
    if [ -x "$UV_BIN" ]; then return 0; fi
  fi
  UV_BIN=""
  mkdir -p "$UV_DIR" || { UV_WHY="cannot create $UV_DIR"; return 1; }
  entry=$(uv_asset) || {
    UV_WHY="unsupported runner for the uv fallback: '${RUNNER_OS-?}/${RUNNER_ARCH-?}'"
    return 1
  }
  asset=${entry%%|*}
  want=${P11CA_UV_SHA:-${entry#*|}}
  url=${P11CA_UV_URL-$UV_BASE_URL/$UV_VERSION/$asset}
  archive=$UV_DIR/$asset
  uv_download "$url" "$archive" "$1" || {
    UV_WHY=${UV_WHY:-"cannot download uv from $url"}
    return 1
  }
  got=$(sha256_file "$archive") || {
    UV_WHY="need sha256sum or shasum to verify the uv download"
    return 1
  }
  if [ "$got" != "$want" ]; then
    rm -f "$archive"
    UV_WHY="uv download SHA-256 mismatch for $asset (wanted $want, got $got)"
    return 1
  fi
  UV_WHY="cannot unpack $asset"
  case "$archive" in
    *.zip)
      if command -v unzip >/dev/null 2>&1; then
        (cd "$UV_DIR" && unzip -q -o "$archive") || return 1
      else
        tar -xf "$archive" -C "$UV_DIR" || return 1
      fi
      ;;
    *) tar -xzf "$archive" -C "$UV_DIR" || return 1 ;;
  esac
  # Release archives wrap the binaries in one top-level directory.
  for candidate in "$UV_DIR/uv$exe" "$UV_DIR/"*/uv"$exe"; do
    if [ -f "$candidate" ]; then UV_BIN=$candidate; break; fi
  done
  [ -n "$UV_BIN" ] || { UV_WHY="uv binary missing from $asset"; return 1; }
  chmod +x "$UV_BIN" || { UV_WHY="cannot make $UV_BIN executable"; UV_BIN=""; return 1; }
  UV_WHY=""
  printf '%s' "$UV_BIN" >"$UV_DIR/ready-$UV_VERSION"
}
