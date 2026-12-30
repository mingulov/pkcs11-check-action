"""first_worker.py: the profile with a list of workers."""

from __future__ import annotations

import subprocess
import sys

import pytest

from conftest import SCRIPTS

SHOW = "import os,sys; print(sys.argv[1:], os.environ.get('CONF'), os.environ.get('P11TEST_PIN'))"


def run(tmp_path, text, **env):
    config = tmp_path / "w.toml"
    config.write_text(text, encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "first_worker.py"), str(config),
         sys.executable, "-c", SHOW, "profile"],
        env={"P11TEST_PIN": "common", **env}, capture_output=True, text=True,
    )


def test_the_first_worker_gives_slot_and_environment(tmp_path):
    text = """
[[worker]]
id = "a"
slot = 3
env = { CONF = "/a" }
[[worker]]
id = "b"
slot = 0
env = { CONF = "/b" }
"""
    assert run(tmp_path, text).stdout == "['profile', '--slot', '3'] /a common\n"
    own = text.replace("slot = 3", 'slot = 3\npin_env = "PIN_A"')
    assert run(tmp_path, own, PIN_A="own").stdout == "['profile', '--slot', '3'] /a own\n"


@pytest.mark.parametrize("text", [
    "", "worker = 1", "secret = [", '[[worker]]\nid = "a"\nuri = "pkcs11:token=secret"',
    '[[worker]]\nid = "a"\nslot = 0\npin_env = "secret"',
])
def test_an_unusable_first_worker_is_an_error_without_values(tmp_path, text):
    proc = run(tmp_path, text)
    assert proc.returncode == 2 and not proc.stdout
    assert proc.stderr.startswith("worker-config: ") and "secret" not in proc.stderr


def test_the_exit_code_of_the_command_comes_through(tmp_path):
    config = tmp_path / "w.toml"
    config.write_text('[[worker]]\nid = "a"\nslot = 0\n', encoding="utf-8")
    code = subprocess.run([sys.executable, str(SCRIPTS / "first_worker.py"), str(config),
                           sys.executable, "-c", "raise SystemExit(7)"]).returncode
    assert code == 7
