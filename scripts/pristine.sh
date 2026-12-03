#!/usr/bin/env bash
# Run a command without the caller's loader/OpenSSL/Python overrides, for network work
# (install, fetch-data). A custom OpenSSL on LD_LIBRARY_PATH or an OPENSSL_CONF that loads a
# missing provider breaks HTTPS for the interpreter. Proxy and CA-bundle variables stay.
# Keep this list identical to PRISTINE_DROP in vectors.py (a unit test checks it).
set -euo pipefail
exec env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u OPENSSL_CONF -u OPENSSL_MODULES \
  -u PYTHONPATH -u PYTHONHOME "$@"
