"""Run a command with the token of the first [[worker]] of a worker list.

The profile measures one token. With worker-config, that is the first one.
Usage: first_worker.py CONFIG COMMAND...   (it adds --slot N)
pkcs11-check checked the list before, with the tests. No message repeats a value. Stdlib only.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path


def target(config: Path, env: Mapping[str, str]) -> tuple[int, dict[str, str]]:
    """The slot and the environment of the first worker."""
    first = tomllib.loads(config.read_text(encoding="utf-8"))["worker"][0]
    if "slot" not in first:
        raise ValueError("the first worker has no slot: the profile cannot use a uri")
    out = {**env, **first.get("env", {})}
    for key, name in (("pin_env", "P11TEST_PIN"), ("so_pin_env", "P11TEST_SO_PIN")):
        if key in first:
            out[name] = env[first[key]]
    return first["slot"], out


def main(argv: list[str]) -> int:
    try:
        slot, env = target(Path(argv[0]), os.environ)
    except ValueError as exc:
        # The text of a TOML error can have a part of the file.
        said = "not valid TOML" if isinstance(exc, tomllib.TOMLDecodeError) else exc
        print(f"worker-config: {said}", file=sys.stderr)
        return 2
    except (OSError, KeyError, IndexError, TypeError) as exc:
        print(f"worker-config: no usable first worker ({type(exc).__name__})", file=sys.stderr)
        return 2
    return subprocess.run([*argv[1:], "--slot", str(slot)], env=env, check=False).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
