"""Storing a report on a GitHub Release (scripts/attach.py, attach sub-action)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import attach
from conftest import ROOT, shell_under_test

yaml = pytest.importorskip("yaml")

REPO = "o/r"
IDENT = "build-linux-x64-0123abcd"
NAME = f"pkcs11-check-{IDENT}.zip"


class FakeApi:
    """Answers release lookups, asset deletes and uploads; records every request."""

    def __init__(
        self,
        release: dict | None,
        *,
        listing: list[dict] | None = None,
        upload_status: int = 201,
    ):
        self.release = release
        if listing is None:
            listing = [release] if release is not None else []
        self.listing = listing
        self.upload_status = upload_status
        self.calls: list[tuple[str, str, dict[str, str], bytes]] = []

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None):
        self.calls.append((method, url, dict(headers), body or b""))
        path = urlsplit(url).path
        if method == "GET" and path == f"/repos/{REPO}/releases":
            return 200, {}, json.dumps(self.listing).encode()
        if method == "GET" and path == f"/repos/{REPO}/releases/tags/v1.0.0":
            if self.release is None:
                return 404, {}, b'{"message": "Not Found"}'
            return 200, {}, json.dumps(self.release).encode()
        if method == "DELETE" and path.startswith(f"/repos/{REPO}/releases/assets/"):
            return 204, {}, b""
        if method == "POST" and url.startswith("https://uploads.github.com/"):
            if self.upload_status != 201:
                return self.upload_status, {}, b"{}"
            name = parse_qs(urlsplit(url).query)["name"][0]
            doc = {
                "browser_download_url": f"https://github.com/{REPO}/releases/download/v1.0.0/{name}"
            }
            return 201, {}, json.dumps(doc).encode()
        return 404, {}, b"{}"


def release(
    assets=(),
    *,
    release_id: int = 42,
    tag: str = "v1.0.0",
    draft: bool = False,
    created_at: str = "2026-01-01T00:00:00Z",
) -> dict:
    return {
        "id": release_id,
        "tag_name": tag,
        "draft": draft,
        "created_at": created_at,
        "upload_url": f"https://uploads.github.com/repos/{REPO}/releases/{release_id}/assets{{?name,label}}",
        "assets": [{"id": i, "name": n} for i, n in assets],
    }


def report_dir(tmp_path: Path) -> Path:
    d = tmp_path / "report"
    (d / "sub").mkdir(parents=True)
    (d / "results.json").write_text('{"summary": {}, "units": []}', encoding="utf-8")
    (d / "sub" / "report.jsonl").write_text("", encoding="utf-8")
    (d / "state.lock").write_text("", encoding="utf-8")
    return d


def env_for(tmp_path: Path, **extra: str) -> dict[str, str]:
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    (tmp_path / "rt").mkdir(exist_ok=True)
    return {
        "P11CA_REPORT_DIR": str(report_dir(tmp_path)),
        "P11CA_IDENTITY": IDENT,
        "P11CA_TAG": "",
        "P11CA_TOKEN": "tok",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_REF_TYPE": "tag",
        "GITHUB_REF_NAME": "v1.0.0",
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(out),
        "RUNNER_TEMP": str(tmp_path / "rt"),
    } | extra


def test_asset_name():
    assert attach.asset_name(IDENT) == NAME


def test_zip_report_contents(tmp_path):
    out = tmp_path / "r.zip"
    attach.zip_report(report_dir(tmp_path), out)
    with zipfile.ZipFile(out) as zf:
        assert sorted(zf.namelist()) == ["results.json", "sub/report.jsonl"]


def test_attach_uploads_to_the_current_tag(tmp_path):
    env = env_for(tmp_path)
    fake = FakeApi(release())
    assert attach.main(env=env, request=fake) == 0
    post = [c for c in fake.calls if c[0] == "POST"]
    assert len(post) == 1
    _, url, headers, body = post[0]
    assert url == f"https://uploads.github.com/repos/{REPO}/releases/42/assets?name={NAME}"
    assert headers["Content-Type"] == "application/zip"
    assert headers["Authorization"] == "Bearer tok"
    assert body.startswith(b"PK")
    out = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    assert f"asset-url=https://github.com/{REPO}/releases/download/v1.0.0/{NAME}" in out


def test_attach_replaces_an_existing_asset(tmp_path):
    fake = FakeApi(release(assets=[(5, NAME), (6, "other.zip")]))
    assert attach.main(env=env_for(tmp_path), request=fake) == 0
    methods = [(m, urlsplit(u).path) for m, u, _, _ in fake.calls]
    assert ("DELETE", f"/repos/{REPO}/releases/assets/5") in methods
    assert ("DELETE", f"/repos/{REPO}/releases/assets/6") not in methods
    assert methods.index(("DELETE", f"/repos/{REPO}/releases/assets/5")) < [
        m for m, _ in methods
    ].index("POST")


def test_attach_explicit_tag_off_a_tag_ref(tmp_path):
    env = env_for(tmp_path, P11CA_TAG="v1.0.0", GITHUB_REF_TYPE="branch", GITHUB_REF_NAME="main")
    assert attach.main(env=env, request=FakeApi(release())) == 0


def test_attach_missing_release_fails(tmp_path, capsys):
    assert attach.main(env=env_for(tmp_path), request=FakeApi(None)) == 2
    assert "no GitHub Release for tag v1.0.0" in capsys.readouterr().out


def test_attach_prefers_a_draft_release(tmp_path):
    draft = release(release_id=7, draft=True, created_at="2026-02-01T00:00:00Z")
    published = release(release_id=8, draft=False, created_at="2026-03-01T00:00:00Z")
    fake = FakeApi(published, listing=[published, draft])
    assert attach.main(env=env_for(tmp_path), request=fake) == 0
    post = [c for c in fake.calls if c[0] == "POST"]
    assert len(post) == 1
    assert post[0][1] == f"https://uploads.github.com/repos/{REPO}/releases/7/assets?name={NAME}"


def test_attach_uses_listing_when_tag_endpoint_404s(tmp_path):
    fake = FakeApi(None, listing=[release(release_id=7, draft=True)])
    assert attach.main(env=env_for(tmp_path), request=fake) == 0
    post = [c for c in fake.calls if c[0] == "POST"]
    assert len(post) == 1
    assert post[0][1] == f"https://uploads.github.com/repos/{REPO}/releases/7/assets?name={NAME}"


def test_attach_immutable_422_message(tmp_path, capsys):
    fake = FakeApi(release(), upload_status=422)
    assert attach.main(env=env_for(tmp_path), request=fake) == 2
    assert "attach while the release is a draft" in capsys.readouterr().out


def test_attach_needs_a_tag(tmp_path, capsys):
    env = env_for(tmp_path, GITHUB_REF_TYPE="branch", GITHUB_REF_NAME="main")
    fake = FakeApi(release())
    assert attach.main(env=env, request=fake) == 2
    assert "::error title=pkcs11-check attach::attach needs a tag" in capsys.readouterr().out
    assert fake.calls == []


def test_attach_needs_results_json(tmp_path, capsys):
    env = env_for(tmp_path)
    (Path(env["P11CA_REPORT_DIR"]) / "results.json").unlink()
    assert attach.main(env=env, request=FakeApi(release())) == 2
    assert "results.json" in capsys.readouterr().out


def test_urllib_request_does_not_follow_redirects_with_the_token():
    import http.server
    import threading

    seen: list[str] = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.headers.get("Authorization", ""))
            self.send_response(200)
            self.end_headers()

        do_POST = do_GET  # noqa: N815

        def log_message(self, *args):
            pass

    target = http.server.HTTPServer(("127.0.0.1", 0), Target)

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/x")
            self.end_headers()

        def log_message(self, *args):
            pass

    redirect = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
    for server in (target, redirect):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status, _, _ = attach.urllib_request(
            "GET",
            f"http://127.0.0.1:{redirect.server_port}/release",
            {"Authorization": "Bearer secret"},
            None,
        )
    finally:
        target.shutdown()
        redirect.shutdown()
    assert status == 302
    assert seen == []


def test_attest_step_gated_by_input():
    # R3.5: `attest: true` attests the uploaded zip with actions/attest-build-provenance
    # (SHA-pinned, over the same bytes after the attach step); the default off leaves
    # the behavior byte-identical.
    doc = yaml.safe_load((ROOT / "attach" / "action.yml").read_text(encoding="utf-8"))
    assert doc["inputs"]["attest"]["default"] == "false"
    steps = doc["runs"]["steps"]
    ids = [s.get("id") for s in steps]
    assert ids.index("attest") > ids.index("attach")
    attest = next(s for s in steps if s.get("id") == "attest")
    assert attest["if"] == "inputs.attest == 'true'"
    uses = attest["uses"]
    assert re.fullmatch(r"actions/attest-build-provenance@[0-9a-f]{40}", uses), uses
    assert attest["with"]["subject-path"] == "${{ steps.attach.outputs.zip-path }}"


def test_attest_rejects_non_boolean():
    # Strict attest validation fails the action before any release mutation;
    # GitHub == 'true' gates are case-insensitive, so any case keeps working.
    doc = yaml.safe_load((ROOT / "attach" / "action.yml").read_text(encoding="utf-8"))
    steps = doc["runs"]["steps"]
    ids = [step.get("id") for step in steps]
    assert "validate" in ids
    assert ids.index("validate") < ids.index("attach")
    check = next(step for step in steps if step.get("id") == "validate")
    assert check["shell"] == "bash"
    assert check["env"]["P11CA_ATTEST"] == "${{ inputs.attest }}"
    assert "${{" not in check["run"]
    for value, accepted in [("yes", False), ("1", False), ("", False),
                            ("true", True), ("True", True), ("FALSE", True)]:
        proc = subprocess.run(
            [shell_under_test(), "-c", check["run"]],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                 "P11CA_ATTEST": value},
            capture_output=True, text=True, check=False,
        )
        if accepted:
            assert proc.returncode == 0, (value, proc.stdout, proc.stderr)
        else:
            assert proc.returncode == 2, (value, proc.returncode)
            assert f"::error::attest must be true or false, got '{value}'" in proc.stdout


def test_attach_writes_zip_path_of_the_uploaded_file(tmp_path):
    # R3.5: attach.py persists the zip under RUNNER_TEMP and outputs its path so the
    # attest step can reference it. The attested file IS the uploaded file: one file,
    # no copies — the uploaded bytes equal the file at zip-path.
    env = env_for(tmp_path)
    fake = FakeApi(release())
    assert attach.main(env=env, request=fake) == 0
    out = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in out.splitlines() if line)
    archive = Path(values["zip-path"])
    assert archive.is_file()
    assert Path(env["RUNNER_TEMP"]) in archive.parents
    assert archive.name == NAME
    post = [c for c in fake.calls if c[0] == "POST"]
    assert len(post) == 1
    assert post[0][3] == archive.read_bytes()


def test_concurrent_same_identity_attaches_stay_intact(tmp_path):
    # R3.5 fix: two concurrent attaches with the same identity on one
    # RUNNER_TEMP must not share a zip path — both zips intact and
    # byte-identical to a sequential run. (Pre-fix both threads wrote one
    # fixed path, tearing each other's bytes.)
    import os
    import threading

    rt = tmp_path / "rt"
    rt.mkdir()

    def make_report(name: str) -> Path:
        report = tmp_path / name
        (report / "sub").mkdir(parents=True)
        (report / "results.json").write_text('{"summary": {}, "units": []}', encoding="utf-8")
        # 8 MiB of incompressible bytes per report: zipping takes long enough
        # that the staggered second attach lands mid-write of the first.
        # Distinct bytes per report: identical streams would self-heal.
        (report / "sub" / "blob.bin").write_bytes(os.urandom(1 << 23))
        return report

    reports = {"a": make_report("report-a"), "b": make_report("report-b")}

    def env_for(slot: str, out_name: str) -> dict[str, str]:
        out = tmp_path / out_name
        out.write_text("", encoding="utf-8")
        return {
            "P11CA_REPORT_DIR": str(reports[slot]),
            "P11CA_IDENTITY": IDENT,
            "P11CA_TAG": "",
            "P11CA_TOKEN": "tok",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_REF_TYPE": "tag",
            "GITHUB_REF_NAME": "v1.0.0",
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_OUTPUT": str(out),
            "RUNNER_TEMP": str(rt),
        }

    # Sequential references: the bytes one undisturbed attach uploads per report.
    ref_bodies = {}
    for slot in ("a", "b"):
        ref_fake = FakeApi(release())
        assert attach.main(env=env_for(slot, f"ref-{slot}.txt"), request=ref_fake) == 0
        ref_posts = [c for c in ref_fake.calls if c[0] == "POST"]
        assert len(ref_posts) == 1
        ref_bodies[slot] = ref_posts[0][3]
    assert ref_bodies["a"] != ref_bodies["b"]

    import time

    results: dict[str, tuple[int, FakeApi]] = {}

    def run_one(slot: str) -> None:
        fake = FakeApi(release())
        results[slot] = (attach.main(env=env_for(slot, f"{slot}.txt"), request=fake), fake)

    # Staggered starts: the second attach begins while the first is mid-zip,
    # so a shared path tears (pre-fix); unique dirs never overlap (post-fix).
    thread_a = threading.Thread(target=run_one, args=("a",))
    thread_a.start()
    time.sleep(0.1)
    thread_b = threading.Thread(target=run_one, args=("b",))
    thread_b.start()
    thread_a.join(timeout=120)
    thread_b.join(timeout=120)
    assert not thread_a.is_alive() and not thread_b.is_alive()

    archives = []
    for slot in ("a", "b"):
        rc, fake = results[slot]
        assert rc == 0
        posts = [c for c in fake.calls if c[0] == "POST"]
        assert len(posts) == 1
        assert posts[0][3] == ref_bodies[slot]
        out = (tmp_path / f"{slot}.txt").read_text(encoding="utf-8")
        values = dict(line.split("=", 1) for line in out.splitlines() if line)
        archive = Path(values["zip-path"])
        assert archive.is_file()
        assert archive.read_bytes() == posts[0][3]
        with zipfile.ZipFile(archive) as zf:
            assert sorted(zf.namelist()) == ["results.json", "sub/blob.bin"]
        archives.append(archive)
    assert archives[0] != archives[1]


def test_the_state_of_the_run_is_not_attached(tmp_path):
    """The same files as in the uploaded artifact: no hidden ones and no state of the profile."""
    report = report_dir(tmp_path)
    (report / ".pkcs11-check-isolation-state.json").write_text("{}", encoding="utf-8")
    (report / ".records").mkdir()
    (report / ".records" / "1.json").write_text("{}", encoding="utf-8")
    counters = report / "profile" / "state.json.counters.1"
    counters.mkdir(parents=True)
    (counters / "a").write_text("1", encoding="utf-8")
    (report / "profile" / "state.json").write_text("{}", encoding="utf-8")
    (report / "profile" / "report.jsonl").write_text("{}", encoding="utf-8")
    out = tmp_path / "r.zip"
    attach.zip_report(report, out)
    with zipfile.ZipFile(out) as zf:
        assert sorted(zf.namelist()) == ["profile/report.jsonl", "results.json", "sub/report.jsonl"]
