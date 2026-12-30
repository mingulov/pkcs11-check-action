"""Finding the same check's report in an earlier trusted run (scripts/reference.py)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import reference
from reference import GitHubApi, Matcher, parse_spec, target_branch

REPO = "o/r"
IDENT = "build-linux-x64-0123abcd"
PREFIX = f"pkcs11-check-{IDENT}--"


class FakeFetch:
    """Serves canned GitHub API responses by URL path; records every request."""

    def __init__(self, routes: dict[str, tuple]):
        self.routes = {f"/repos/{REPO}/tags": (200, []), **routes}
        self.calls: list[tuple[str, dict[str, str], dict[str, list[str]]]] = []

    def __call__(self, url: str, headers: dict[str, str]):
        parts = urlsplit(url)
        self.calls.append((parts.path, headers, parse_qs(parts.query)))
        route = self.routes.get(parts.path, (404, {"message": "Not Found"}))
        status, body = route[0], route[1]
        resp_headers = route[2] if len(route) > 2 else {}
        return status, resp_headers, json.dumps(body).encode()


def run(run_id: int, event: str = "push", number: int = 1, head_repo: str = REPO) -> dict:
    return {
        "id": run_id,
        "event": event,
        "run_number": number,
        "created_at": "2026-12-01T10:00:00Z",
        "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
        "head_repository": {"full_name": head_repo},
    }


def artifacts(*names: str, expired: bool = False) -> dict:
    return {
        "artifacts": [
            {"name": n, "expired": expired, "created_at": f"2026-12-01T10:0{i}:00Z"}
            for i, n in enumerate(names)
        ]
    }


def api_for(routes: dict[str, tuple[int, object]]) -> tuple[GitHubApi, FakeFetch]:
    fake = FakeFetch(routes)
    return GitHubApi("https://api.github.com", "tok", fetch=fake), fake


RUNS = f"/repos/{REPO}/actions/workflows/ci.yml/runs"


def arts_path(run_id: int) -> str:
    return f"/repos/{REPO}/actions/runs/{run_id}/artifacts"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("branch", ("branch", "")),
        ("branch:release/2.x", ("branch", "release/2.x")),
        ("release", ("release", "")),
        ("release:engines-*", ("release", "engines-*")),
        ("release:", ("release", "")),
        ("base/results.json", ("path", "base/results.json")),
        ("branchy.json", ("path", "branchy.json")),
        ("C:\\x\\results.json", ("path", "C:\\x\\results.json")),
    ],
)
def test_parse_spec(value, expected):
    assert parse_spec(value) == expected


def test_target_branch():
    assert target_branch("pull_request", "main", "", "trunk") == "main"
    assert target_branch("pull_request_target", "dev", "", "trunk") == "dev"
    assert target_branch("push", "", "", "trunk") == "trunk"
    assert target_branch("pull_request", "main", "release/2.x", "trunk") == "release/2.x"


def test_matcher():
    assert Matcher(prefix=PREFIX).matches(PREFIX + "123")
    assert not Matcher(prefix=PREFIX).matches(f"pkcs11-check-{IDENT}0--1")
    assert Matcher(exact="My-Results").matches("My-Results")
    assert not Matcher(exact="My-Results").matches("My-Results-2")


def test_workflow_file_from_ref():
    assert reference.workflow_file("o/r/.github/workflows/ci.yml@refs/heads/x") == "ci.yml"
    assert reference.workflow_file("o/r/.github/workflows/a.yaml@refs/pull/1/merge") == "a.yaml"


def test_branch_reference_picks_newest_trusted_run():
    newest = run(6, event="schedule", number=6)
    newest["head_sha"] = "c0ffee000000000000000000000000000000000006"
    older = run(5, number=5)
    older["head_sha"] = "c0ffee000000000000000000000000000000000005"
    api, fake = api_for(
        {
            RUNS: (
                200,
                {
                    "workflow_runs": [
                        run(9, number=9),  # the current run
                        run(8, event="pull_request", number=8),
                        run(7, head_repo="fork/r", number=7),  # not this repository
                        newest,
                        older,
                    ]
                },
            ),
            arts_path(8): (200, artifacts(PREFIX + "8")),
            arts_path(7): (200, artifacts(PREFIX + "7")),
            arts_path(6): (200, artifacts(PREFIX + "6")),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, newest["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert ref is not None
    assert (ref.source, ref.run_id, ref.artifact_name) == ("artifact", 6, PREFIX + "6")
    assert "main" in ref.description and "#6" in ref.description
    query = fake.calls[0][2]
    assert query["branch"] == ["main"] and query["status"] == ["completed"]
    assert fake.calls[0][1]["Authorization"] == "Bearer tok"
    assert not any(path in (arts_path(8), arts_path(7), arts_path(9)) for path, _, _ in fake.calls)


def test_branch_reference_skips_expired_and_unmatched():
    candidate = run(1, number=1)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000001"
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(3, number=3), run(2, number=2), candidate]}),
            arts_path(3): (200, artifacts(PREFIX + "3", expired=True)),
            arts_path(2): (200, artifacts("pkcs11-check-other-linux-x64-ffffffff--2")),
            arts_path(1): (200, artifacts(PREFIX + "1a", PREFIX + "1b")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (1, PREFIX + "1b")


def test_branch_reference_none():
    api, _ = api_for({RUNS: (200, {"workflow_runs": [run(2)]}), arts_path(2): (200, artifacts())})
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )


def test_branch_reference_looks_at_three_runs_at_most():
    runs = [run(i, number=i) for i in range(10, 0, -1)]
    # Run 7 holds the match but sits beyond the 3-run window: never inspected.
    runs[3]["head_sha"] = "c0ffee000000000000000000000000000000000007"
    routes = {RUNS: (200, {"workflow_runs": runs})}
    routes |= {arts_path(i): (200, artifacts()) for i in range(10, 0, -1)}
    routes[arts_path(7)] = (200, artifacts(PREFIX + "7"))
    api, fake = api_for(routes)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 1)
        is None
    )
    assert sum(1 for path, _, _ in fake.calls if path.endswith("/artifacts")) == 3


def resolve_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    return {
        "P11CA_BASELINE_SPEC": "branch",
        "P11CA_IDENTITY": IDENT,
        "P11CA_ARTIFACT_EXACT": "",
        "P11CA_TOKEN": "tok",
        "P11CA_WORK_DIR": str(tmp_path / "work"),
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/ci.yml@refs/pull/4/merge",
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "GITHUB_REF_TYPE": "branch",
        "GITHUB_REF_NAME": "4/merge",
        "GITHUB_RUN_ID": "9",
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(out),
    } | extra


def outputs_of(env: dict[str, str]) -> dict[str, str]:
    text = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    return dict(line.split("=", 1) for line in text.splitlines() if line)


def test_resolve_writes_outputs_on_hit(tmp_path, capsys):
    env = resolve_env(tmp_path)
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "artifact"
    assert out["run-id"] == "5" and out["artifact-name"] == PREFIX + "5"
    assert out["path"] == str(tmp_path / "work" / "reference")
    assert "#5" in out["description"]
    assert "::warning" not in capsys.readouterr().out


def test_resolve_uses_exact_artifact_name(tmp_path):
    env = resolve_env(tmp_path, P11CA_ARTIFACT_EXACT="My-Results", P11CA_IDENTITY="My-Results")
    candidate = run(5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts("My-Results-old", "My-Results")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["artifact-name"] == "My-Results"


def test_resolve_push_uses_default_branch(tmp_path):
    env = resolve_env(tmp_path, GITHUB_EVENT_NAME="push", GITHUB_BASE_REF="")
    _, fake = api_for(
        {f"/repos/{REPO}": (200, {"default_branch": "trunk"}), RUNS: (200, {"workflow_runs": []})}
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    runs_query = next(q for path, _, q in fake.calls if path == RUNS)
    assert runs_query["branch"] == ["trunk"]


def test_resolve_not_found_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (200, {"workflow_runs": []})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    stdout = capsys.readouterr().out
    assert "::warning title=pkcs11-check reference::no reference report found" in stdout
    assert "main" in stdout


def test_resolve_403_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (403, {"message": "Resource not accessible by integration"})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    assert "token lacks actions: read" in capsys.readouterr().out


def test_resolve_network_error_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)

    def broken(url, headers):
        raise OSError("connection refused")

    assert reference.main(["resolve"], env=env, fetch=broken) == 0
    assert outputs_of(env)["found"] == "false"
    assert outputs_of(env)["status"] == "none-error"
    assert "no reference report found" in capsys.readouterr().out


def test_find_in_run(tmp_path):
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    env = {
        "P11CA_RUN_ID": "5",
        "P11CA_IDENTITY": IDENT,
        "P11CA_TOKEN": "tok",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(out),
    }
    _, fake = api_for({arts_path(5): (200, artifacts("x", PREFIX + "5"))})
    assert reference.main(["find-in-run"], env=env, fetch=fake) == 0
    assert outputs_of(env)["artifact-name"] == PREFIX + "5"


# --- baseline: release[:glob] ---------------------------------------------------------

ASSET = f"pkcs11-check-{IDENT}.zip"


def release(tag: str, published: str, *, draft=False, prerelease=False, assets=()) -> dict:
    return {
        "tag_name": tag,
        "published_at": published,
        "draft": draft,
        "prerelease": prerelease,
        "html_url": f"https://github.com/{REPO}/releases/tag/{tag}",
        "assets": [
            {"name": n, "url": f"https://api.github.com/repos/{REPO}/releases/assets/{i}"}
            for i, n in enumerate(assets, 1)
        ],
    }


def test_a_release_is_the_highest_version_not_the_newest_date():
    releases = [
        release("engines-8", "2026-11-30T00:00:00Z"),
        release("v0.9.4", "2026-11-29T00:00:00Z"),  # a later repair of an old version
        release("v0.33.0", "2026-11-20T00:00:00Z"),
        release("v0.34.0-rc1", "2026-11-25T00:00:00Z", prerelease=True),
        release("v0.35.0", "2026-11-28T00:00:00Z", draft=True),
        release("v0.32.0", "2026-10-01T00:00:00Z"),
    ]
    assert reference.pick_release(releases, [], "v*", "")["tag_name"] == "v0.33.0"
    assert reference.pick_release(releases, [], "", "v0.33.0")["tag_name"] == "v0.32.0"
    assert reference.pick_release(releases, [], "engines-*", "")["tag_name"] == "engines-8"
    assert reference.pick_release(releases, [], "x*", "") is None


def test_a_tag_without_a_release_counts_too():
    tags = ["v0.9.1", "v0.10.0", "v0.10.0-rc1", "engines-9", "v0.2.0"]
    assert reference.pick_release([], tags, "v*", "") == {"tag_name": "v0.10.0"}
    assert reference.pick_release([], tags, "v*", "v0.10.0") == {"tag_name": "v0.10.0-rc1"}
    older = [release("v0.9.1", "2026-11-20T00:00:00Z")]
    assert reference.pick_release(older, tags, "", "")["tag_name"] == "v0.10.0"
    assert reference.pick_release(older, ["v0.9.1"], "", "") is older[0]
    # The tag of a prerelease or of a draft is no release.
    early = [release("v0.10.0", "2026-11-20T00:00:00Z", prerelease=True)]
    assert reference.pick_release(early, tags, "", "")["tag_name"] == "v0.9.1"


@pytest.mark.parametrize(
    ("tags", "chosen"),
    [
        (["2.6.1", "2.7.0"], "2.7.0"),
        (["v2.6.1", "2.7.0", "V2.10"], "V2.10"),
        (["v1", "v1.2.0", "20251230", "v2.0-rc1", "NSS_3_135_RTM", "lib-9.0"], "v1.2.0"),
        (["v1", "main-build"], None),
    ],
)
def test_release_alone_means_a_tag_that_is_a_version(tags, chosen):
    found = reference.pick_release([], tags, "", "")
    assert (found or {}).get("tag_name") == chosen


LINES = ["3.4.9", "3.5.0", "3.5.3", "3.5.10", "3.6.0", "3.6.1"]


@pytest.mark.parametrize(
    ("branch", "chosen"),
    [
        ("3.5.x", "3.5.10"),
        ("3.5", "3.5.10"),
        ("v3.5-stable", "3.5.10"),
        ("release/3.5", "3.5.10"),
        ("release-3.6.x", "3.6.1"),
        ("maint_3_5", "3.5.10"),
        ("3.x", "3.6.1"),
        ("3.7.x", "3.6.1"),  # no release of its own yet
        ("3.3.x", None),  # each release is newer
        ("main", "3.6.1"),
        ("fix-3.5-crash", "3.6.1"),  # not the branch of a version
        ("release-notes", "3.6.1"),
        ("release/3", "3.6.1"),
    ],
)
def test_the_branch_of_a_version_is_compared_with_its_own_releases(branch, chosen):
    found = reference.pick_release([], LINES, "", "", branch)
    assert (found or {}).get("tag_name") == chosen


@pytest.mark.parametrize(
    ("tag", "pattern", "chosen"),
    [
        ("3.5.11", "", "3.5.10"),
        ("v3.5.11", "", "3.5.10"),
        ("3.6.0", "", "3.5.10"),
        ("3.6.2", "", "3.6.1"),
        ("3.5.11", "3.*", "3.5.10"),
        ("3.5.11", "3.6.*", "3.6.1"),  # another line, as the user says
        ("v3", "", "3.6.1"),  # a tag that moves
        ("nightly", "", "3.6.1"),
    ],
)
def test_a_new_tag_is_compared_with_the_release_below_it(tag, pattern, chosen):
    assert reference.pick_release([], LINES, pattern, tag)["tag_name"] == chosen


@pytest.mark.parametrize(
    ("name", "kind", "asked"),
    [("3.5.x", "branch", "3.5.x"), ("topic", "branch", "main"), ("3.5.4", "tag", "main")],
)
def test_a_push_to_the_branch_of_a_version_looks_at_its_own_runs(tmp_path, name, kind, asked):
    env = resolve_env(
        tmp_path, P11CA_BASELINE_SPEC="branch", GITHUB_EVENT_NAME="push", GITHUB_BASE_REF="",
        GITHUB_REF_TYPE=kind, GITHUB_REF_NAME=name,
    )
    urls = []

    def fetch(url, headers):
        urls.append(url)
        body = {"default_branch": "main"} if url.endswith(REPO) else {"workflow_runs": []}
        return 200, {}, json.dumps(body).encode()

    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    assert any(f"branch={asked}&" in url for url in urls), urls


def test_a_pattern_is_stronger_than_the_name_of_the_branch():
    assert reference.pick_release([], LINES, "3.6.*", "", "3.5.x")["tag_name"] == "3.6.1"


@pytest.mark.parametrize(
    ("values", "chosen"),
    [
        ({"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "3.5.x"}, "3.5.10"),
        (
            {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF_NAME": "7/merge",
             "GITHUB_BASE_REF": "3.5.x"},
            "3.5.10",
        ),
        ({"GITHUB_EVENT_NAME": "schedule", "GITHUB_REF_NAME": "main"}, "3.6.1"),
    ],
)
def test_resolve_takes_the_release_of_the_branch(tmp_path, capsys, values, chosen):
    env = resolve_env(
        tmp_path, P11CA_BASELINE_SPEC="release", GITHUB_REF_TYPE="branch", **values
    )
    asset = [ASSET]
    _, fake = api_for(
        {
            RELEASES: (200, [release(t, "2026-11-01T00:00:00Z", assets=asset) for t in LINES]),
            f"/repos/{REPO}/tags": (200, []),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert f"release {chosen}" in capsys.readouterr().out


def test_version_key_orders_naturally():
    tags = ["v0.10.0", "v0.9.1", "v1.0.0", "v0.9.10"]
    assert sorted(tags, key=reference.version_key) == ["v0.9.1", "v0.9.10", "v0.10.0", "v1.0.0"]


RELEASES = f"/repos/{REPO}/releases"


def test_release_reference_prefers_asset():
    api, _ = api_for(
        {
            RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z", assets=["x.zip", ASSET])]),
        }
    )
    ref = reference.find_release_reference(
        api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
    )
    assert ref is not None
    assert (ref.source, ref.tag, ref.artifact_name) == ("asset", "v1.1.0", ASSET)
    assert ref.asset_url.endswith("/releases/assets/2")
    assert "v1.1.0" in ref.description


def test_release_reference_tag_run_fallback():
    tag_runs = [run(7, event="push", number=7), run(6, event="pull_request", number=6)]
    for r in tag_runs:
        r["head_branch"] = "v1.1.0"
    api, fake = api_for(
        {
            RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z")]),
            RUNS: (200, {"workflow_runs": tag_runs}),
            arts_path(7): (200, artifacts(PREFIX + "7")),
            arts_path(6): (200, artifacts(PREFIX + "6")),
        }
    )
    ref = reference.find_release_reference(
        api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
    )
    assert ref is not None and (ref.source, ref.run_id, ref.tag) == ("artifact", 7, "v1.1.0")
    runs_query = next(q for path, _, q in fake.calls if path == RUNS)
    assert runs_query["branch"] == ["v1.1.0"]


def test_release_reference_none_without_releases_or_tags():
    api, _ = api_for({RELEASES: (200, []), f"/repos/{REPO}/tags": (200, [])})
    assert (
        reference.find_release_reference(
            api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
        )
        is None
    )


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


@pytest.mark.parametrize("bad", ["../evil.txt", "/abs.txt", "a/../../evil.txt", "C:/x.txt"])
def test_safe_extract_rejects_unsafe_entries(tmp_path, bad):
    archive = _zip(tmp_path / "a.zip", {"results.json": b"{}", bad: b"x"})
    dest = tmp_path / "out"
    with pytest.raises(ValueError):
        reference.safe_extract(archive, dest)
    assert not (tmp_path / "evil.txt").exists()


def test_safe_extract_writes_members(tmp_path):
    # Root-level keep matching (M1): nested keep-named entries stay packed.
    archive = _zip(tmp_path / "a.zip", {"results.json": b"{}", "sub/report.jsonl": b""})
    reference.safe_extract(archive, tmp_path / "out")
    assert (tmp_path / "out" / "results.json").read_bytes() == b"{}"
    assert not (tmp_path / "out" / "sub").exists()


def test_resolve_release_downloads_asset_without_forwarding_token(tmp_path, monkeypatch):
    import io
    import zipfile

    # No gh on PATH: this test pins the download, not the attestation check.
    empty = tmp_path / "emptybin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("results.json", '{"summary": {}, "units": []}')
    blob = buf.getvalue()
    seen: list[tuple[str, dict[str, str]]] = []
    releases = [release("v1.1.0", "2026-11-01T00:00:00Z", assets=[ASSET])]

    def fetch(url, headers):
        seen.append((url, dict(headers)))
        path = urlsplit(url).path
        if path == RELEASES:
            return 200, {}, json.dumps(releases).encode()
        if path.endswith("/releases/assets/1"):
            assert headers["Accept"] == "application/octet-stream"
            return 302, {"Location": "https://objects.example/blob?sig=1"}, b""
        if url.startswith("https://objects.example/"):
            assert "Authorization" not in headers
            return 200, {}, blob
        if path == f"/repos/{REPO}/tags":
            return 200, {}, b"[]"
        return 404, {}, b"{}"

    env = resolve_env(
        tmp_path,
        P11CA_BASELINE_SPEC="release",
        GITHUB_EVENT_NAME="schedule",
        GITHUB_REF_TYPE="branch",
        GITHUB_REF_NAME="main",
    )
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "asset"
    assert (tmp_path / "work" / "reference" / "results.json").exists()
    assert any(url.startswith("https://objects.example/") for url, _ in seen)


def test_resolve_release_excludes_the_tag_being_built(tmp_path, capsys):
    env = resolve_env(
        tmp_path,
        P11CA_BASELINE_SPEC="release",
        GITHUB_EVENT_NAME="push",
        GITHUB_REF_TYPE="tag",
        GITHUB_REF_NAME="v1.1.0",
    )
    _, fake = api_for(
        {
            RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z", assets=[ASSET])]),
            f"/repos/{REPO}/tags": (200, [{"name": "v1.1.0"}]),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    assert "no reference report found" in capsys.readouterr().out


@pytest.mark.parametrize(
    "routes",
    [
        {RUNS: (200, None)},  # a 200 with a null body
        {RUNS: (200, {"workflow_runs": [run(5)]}), arts_path(5): (200, {"artifacts": None})},
    ],
)
def test_resolve_unexpected_payload_warns_and_exits_0(tmp_path, capsys, routes):
    env = resolve_env(tmp_path)
    _, fake = api_for(routes)
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    assert "no reference report found" in capsys.readouterr().out


def test_resolve_unexpected_exception_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)

    def broken(url, headers):
        raise RuntimeError("IncompleteRead(0 bytes read)")

    assert reference.main(["resolve"], env=env, fetch=broken) == 0
    assert outputs_of(env)["found"] == "false"
    assert "IncompleteRead" in capsys.readouterr().out


def test_resolve_corrupt_release_asset_warns_and_exits_0(tmp_path, capsys, monkeypatch):
    import io
    import zipfile

    # No gh on PATH: this test pins the corrupt-extract path, not the attestation check.
    empty = tmp_path / "emptybin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("results.json", "x" * 4096)
    blob = bytearray(buf.getvalue())
    blob[60:90] = b"\xff" * 30  # corrupt the deflate stream, keep the directory readable
    releases = [release("v1.1.0", "2026-11-01T00:00:00Z", assets=[ASSET])]

    def fetch(url, headers):
        path = urlsplit(url).path
        if path == RELEASES:
            return 200, {}, json.dumps(releases).encode()
        if path.endswith("/releases/assets/1"):
            return 200, {}, bytes(blob)
        if path == f"/repos/{REPO}/tags":
            return 200, {}, b"[]"
        return 404, {}, b"{}"

    env = resolve_env(tmp_path, P11CA_BASELINE_SPEC="release")
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    assert outputs_of(env)["found"] == "false"
    assert outputs_of(env)["status"] == "none-error"
    assert "no reference report found" in capsys.readouterr().out


def jobs_path(run_id: int) -> str:
    return f"/repos/{REPO}/actions/runs/{run_id}/jobs"


def test_identity_collision_is_no_reference(tmp_path, capsys):
    # Two different checks with one identity (e.g. a reusable workflow called twice): never
    # pick one of them silently.
    env = resolve_env(tmp_path)
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "101", PREFIX + "102")),
            jobs_path(5): (200, {"jobs": [{"id": 101}, {"id": 102}]}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    assert outputs_of(env)["status"] == "none-error"
    out = capsys.readouterr().out
    assert "not unique" in out and "artifact-name" in out
    assert next(q for p, _, q in fake.calls if p == jobs_path(5))["filter"] == ["latest"]


def test_rerun_attempt_is_not_a_collision():
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "201", PREFIX + "101")),
            jobs_path(5): (200, {"jobs": [{"id": 201}, {"id": 300}]}),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert ref is not None and ref.artifact_name == PREFIX + "201"


# --- reference status: why there is no usable reference (R1.4, R1.5) ------------------


@pytest.mark.parametrize(
    "runs", [{"workflow_runs": [run(6, number=6)]}, {"workflow_runs": []}],
    ids=["trusted-run-without-artifacts", "no-trusted-runs"],
)
def test_status_first_run(tmp_path, runs):
    env = resolve_env(tmp_path)
    routes = {RUNS: (200, runs)}
    if runs["workflow_runs"]:
        routes[arts_path(6)] = (200, artifacts())
    _, fake = api_for(routes)
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-first-run"


def test_status_identity_changed(tmp_path):
    env = resolve_env(tmp_path)
    other_cfg = "pkcs11-check-build-linux-x64-ffffffff--6"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(6, number=6)]}),
            arts_path(6): (200, artifacts(other_cfg, "My-Explicit-Name")),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-identity-changed"


@pytest.mark.parametrize(
    ("sibling", "expected"),
    [(True, "none-identity-changed"), (False, "none-first-run")],
    ids=["sibling-leg-present", "sibling-leg-absent"],
)
def test_status_identity_changed_matrix_sibling(tmp_path, sibling, expected):
    # A sibling matrix leg (same job/OS/arch, another cfg8, e.g. a provider-version
    # matrix) in the reference run reads as identity-changed; without it, first-run.
    env = resolve_env(tmp_path)
    names = ["pkcs11-check-build-linux-x64-aaaaaaaa--6"] if sibling else []
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(6, number=6)]}),
            arts_path(6): (200, artifacts(*names)),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == expected


def test_status_no_permission_403(tmp_path):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (403, {"message": "Resource not accessible by integration"})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-no-permission"


@pytest.mark.parametrize("header", ["X-RateLimit-Remaining", "x-ratelimit-remaining"])
def test_status_rate_limited_403_with_remaining_0(tmp_path, header):
    env = resolve_env(tmp_path)
    _, fake = api_for(
        {RUNS: (403, {"message": "forbidden"}, {header: "0"})}
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-rate-limited"


def test_status_error_on_unexpected_exception(tmp_path):
    env = resolve_env(tmp_path)

    def broken(url, headers):
        raise RuntimeError("IncompleteRead(0 bytes read)")

    assert reference.main(["resolve"], env=env, fetch=broken) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-error"


def test_status_first_run_with_exact_artifact_name(tmp_path):
    # An explicit artifact-name has no <job>-<os>-<arch>-<cfg8> scheme, so a miss is
    # first-run, never identity-changed, and the lookup probes no further.
    env = resolve_env(tmp_path, P11CA_ARTIFACT_EXACT="My-Results", P11CA_IDENTITY="My-Results")
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(6, number=6)]}),
            arts_path(6): (200, artifacts("My-Results-old", PREFIX + "6")),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["status"] == "none-first-run"
    assert sum(1 for path, _, _ in fake.calls if path == arts_path(6)) == 1


def test_status_first_run_release(tmp_path):
    env = resolve_env(tmp_path, P11CA_BASELINE_SPEC="release")
    _, fake = api_for({RELEASES: (200, []), f"/repos/{REPO}/tags": (200, [])})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["status"] == "none-first-run"


def test_status_rate_limited_message_without_header(tmp_path):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (403, {"message": "API rate limit exceeded for installation"})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["status"] == "none-rate-limited"


def test_resolve_found_writes_empty_status_for_report_to_decide(tmp_path):
    env = resolve_env(tmp_path)
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["status"] == ""


def test_identity_changed_same_prefix_other_cfg8():
    api, _ = api_for(
        {arts_path(6): (200, artifacts("pkcs11-check-build-linux-x64-ffffffff--6"))}
    )
    assert reference.identity_changed(api, REPO, 6, IDENT) is True


def test_identity_changed_same_identity_is_not_changed():
    api, _ = api_for({arts_path(6): (200, artifacts(PREFIX + "6"))})
    assert reference.identity_changed(api, REPO, 6, IDENT) is False


def test_identity_changed_ignores_explicit_names():
    api, _ = api_for({arts_path(6): (200, artifacts("My-Results", "other-explicit"))})
    assert reference.identity_changed(api, REPO, 6, IDENT) is False


@pytest.mark.parametrize("identity", ["My-Results", "a-0123abcd", "no-dashes", ""])
def test_identity_changed_rejects_non_default_identities(identity):
    api, fake = api_for({})
    assert reference.identity_changed(api, REPO, 6, identity) is False
    assert fake.calls == []


def test_classify():
    err = reference.ApiError
    assert reference.classify(err(403, "Resource not accessible")) == "none-no-permission"
    assert reference.classify(err(401, "Bad credentials")) == "none-no-permission"
    assert reference.classify(err(403, "API rate limit exceeded")) == "none-rate-limited"
    limited = err(403, "forbidden", {"X-RateLimit-Remaining": "0"})
    assert reference.classify(limited) == "none-rate-limited"
    assert reference.classify(err(429, "Too Many Requests")) == "none-rate-limited"
    assert reference.classify(err(500, "boom")) == "none-error"
    assert reference.classify(OSError("connection refused")) == "none-error"
    assert reference.classify("token lacks actions: read (HTTP 403)") == "none-no-permission"
    assert reference.classify("GitHub API rate limit reached") == "none-rate-limited"


# --- bounded lookup: call budget, name filter, pagination, rate-limit floor (R3.1) ---


def test_call_budget_not_found_le_6():
    # Plan's fake: 50 identities per run, 10 runs, nothing matching.
    runs = [run(i, number=i) for i in range(10, 0, -1)]
    names = [f"pkcs11-check-other-leg-{i:02d}--{i}" for i in range(50)]
    routes = {RUNS: (200, {"workflow_runs": runs})}
    routes |= {arts_path(i): (200, artifacts(*names)) for i in range(10, 0, -1)}
    api, _ = api_for(routes)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
        is None
    )
    assert api.calls <= 6


def test_call_budget_found_le_4():
    # Exact matcher: 1 runs-list + 1 artifact page + the branch-head ref +
    # the on-branch compare = 4 (verification rides on top of the search calls).
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts("My-Results", "My-Results-old")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(
        api, REPO, "ci.yml", "main", Matcher(exact="My-Results"), 9
    )
    assert ref is not None and ref.artifact_name == "My-Results"
    assert api.calls == 4


def test_release_call_budget_miss_le_6():
    tag_runs = [run(i, number=i) for i in range(10, 0, -1)]
    for r in tag_runs:
        r["head_branch"] = "v1.1.0"
    routes = {
        RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z")]),
        RUNS: (200, {"workflow_runs": tag_runs}),
    }
    routes |= {arts_path(i): (200, artifacts()) for i in range(10, 0, -1)}
    api, _ = api_for(routes)
    assert (
        reference.find_release_reference(
            api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
        )
        is None
    )
    assert api.calls <= 6


def test_release_call_budget_found_le_3():
    api, _ = api_for(
        {RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z", assets=[ASSET])])}
    )
    ref = reference.find_release_reference(
        api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
    )
    assert ref is not None and ref.source == "asset"
    assert api.calls <= 3


def test_rate_limit_floor_stops():
    api, fake = api_for(
        {
            RUNS: (
                200,
                {"workflow_runs": [run(5, number=5)]},
                {"X-RateLimit-Remaining": "99"},
            ),
            arts_path(5): (200, artifacts(PREFIX + "5")),
        }
    )
    with pytest.raises(reference.RateLimited):
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert api.calls == 1
    assert len(fake.calls) == 1  # stopped before the next call; never retried


def test_rate_limit_floor_resolve_is_none_rate_limited(tmp_path):
    env = resolve_env(tmp_path)
    _, fake = api_for(
        {
            RUNS: (
                200,
                {"workflow_runs": [run(5, number=5)]},
                {"X-RateLimit-Remaining": "0"},
            ),
            arts_path(5): (200, artifacts(PREFIX + "5")),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-rate-limited"
    assert len(fake.calls) == 1


@pytest.mark.parametrize(
    "resp_headers",
    [{}, {"X-RateLimit-Remaining": "bogus"}, {"X-RateLimit-Remaining": "100"}],
    ids=["absent", "unparsable", "exactly-100"],
)
def test_rate_limit_floor_absent_or_unparsable_proceeds(resp_headers):
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    routes = {RUNS: (200, {"workflow_runs": [candidate]}, dict(resp_headers))}
    routes[arts_path(5)] = (200, artifacts(PREFIX + "5"))
    routes[ref_path("main")] = (200, {"object": {"sha": BRANCH_SHA}})
    routes[compare_path(BRANCH_SHA, candidate["head_sha"])] = (200, {"status": "behind"})
    api, _ = api_for(routes)
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert ref is not None and ref.run_id == 5
    assert api.calls == 4  # runs-list + artifact page + ref + compare


class PagedFetch:
    """Serves one run's artifacts as pages; every page but the last links next."""

    def __init__(self, pages: list[list[str]], compare_status: str = "behind"):
        self.pages = pages
        self.compare_status = compare_status
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str]):
        self.calls.append(url)
        parts = urlsplit(url)
        if parts.path == RUNS:
            candidate = run(5, number=5)
            candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
            return 200, {}, json.dumps({"workflow_runs": [candidate]}).encode()
        if parts.path == ref_path("main"):
            return 200, {}, json.dumps({"object": {"sha": BRANCH_SHA}}).encode()
        if "/compare/" in parts.path:
            return 200, {}, json.dumps({"status": self.compare_status}).encode()
        page = int(parse_qs(parts.query).get("page", ["1"])[0])
        body = artifacts(*self.pages[page - 1])
        link: dict[str, str] = {}
        if page < len(self.pages):
            nxt = f"https://api.github.com{arts_path(5)}?per_page=100&page={page + 1}"
            link = {"Link": f'<{nxt}>; rel="next"'}
        return 200, link, json.dumps(body).encode()


def test_prefix_pagination_follows_link_up_to_5():
    # A match on page 5 is found (1 runs-list + 5 pages + the branch-head ref
    # + the compare); a match on page 6 is never reached: the 5-page cap is
    # global to the lookup, then the lookup stops.
    pages = [[f"other-{p}-{i}" for i in range(3)] for p in range(1, 8)]
    pages[4] = [PREFIX + "5"]
    fetch = PagedFetch(pages)
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert ref is not None and ref.artifact_name == PREFIX + "5"
    assert api.calls == 8  # 6 search calls + the ref + the compare

    pages[4] = ["other-5-x"]
    pages[5] = [PREFIX + "5"]
    fetch = PagedFetch(pages)
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )
    assert api.calls == 6
    assert len(fetch.calls) == 6


def test_exact_uses_name_query():
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    api, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts("My-Results", "My-Results-old")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(
        api, REPO, "ci.yml", "main", Matcher(exact="My-Results"), 9
    )
    assert ref is not None and ref.artifact_name == "My-Results"
    query = next(q for p, _, q in fake.calls if p == arts_path(5))
    assert query.get("name") == ["My-Results"]


def test_resolve_miss_identity_scan_costs_no_new_calls(tmp_path):
    # The miss path re-lists the runs and scans for a changed identity; both reuse
    # the find phase's cached responses, so no new call reaches the wire.
    env = resolve_env(tmp_path)
    other = "pkcs11-check-build-linux-x64-ffffffff--6"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(6, number=6)]}),
            arts_path(6): (200, artifacts(other)),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["status"] == "none-identity-changed"
    assert len(fake.calls) == 2


class PagedLookupFetch:
    """Serves releases/tags/runs plus per-run paged artifacts; records fetch URLs."""

    def __init__(self, runs: list, pages_per_run: dict, releases: list, tags: list[str]):
        self.runs = runs
        self.pages_per_run = pages_per_run
        self.releases = releases
        self.tags = tags
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str]):
        self.calls.append(url)
        parts = urlsplit(url)
        if parts.path == RELEASES:
            return 200, {}, json.dumps(self.releases).encode()
        if parts.path == f"/repos/{REPO}/tags":
            return 200, {}, json.dumps([{"name": t} for t in self.tags]).encode()
        if parts.path == RUNS:
            return 200, {}, json.dumps({"workflow_runs": self.runs}).encode()
        run_id = int(parts.path.split("/runs/")[1].split("/")[0])
        page = int(parse_qs(parts.query).get("page", ["1"])[0])
        body = artifacts(*self.pages_per_run[run_id][page - 1])
        link: dict[str, str] = {}
        if page < len(self.pages_per_run[run_id]):
            nxt = f"https://api.github.com{parts.path}?per_page=100&page={page + 1}"
            link = {"Link": f'<{nxt}>; rel="next"'}
        return 200, link, json.dumps(body).encode()


def _tag_runs(*ids: int, tag: str = "v1.1.0") -> list:
    runs = [run(i, number=i) for i in ids]
    for r in runs:
        r["head_branch"] = tag
    return runs


def _miss_pages(ids, n_pages: int = 7) -> dict:
    return {
        i: [[f"other-{i}-{p}-{j}" for j in range(3)] for p in range(1, n_pages + 1)] for i in ids
    }


def test_release_miss_with_pagination_capped_at_6():
    # Probe B shape: 1 releases + 1 runs-list + pages of misses; pagination must
    # stop once 6 calls are spent instead of filling the 5-page cap (7 total).
    runs = _tag_runs(8, 7, 6)
    fetch = PagedLookupFetch(
        runs, _miss_pages((8, 7, 6)), [release("v1.1.0", "2026-11-01T00:00:00Z")], []
    )
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_release_reference(
            api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
        )
        is None
    )
    assert api.calls <= 6


def test_release_via_tags_miss_with_pagination_capped_at_6():
    # Probe C shape: empty releases fall back to the tags list, so 1 releases +
    # 1 tags + 1 runs-list + pages; still capped at 6 (8 without the guard).
    runs = _tag_runs(8, 7, 6)
    fetch = PagedLookupFetch(runs, _miss_pages((8, 7, 6)), [], ["v1.1.0"])
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_release_reference(
            api, REPO, "ci.yml", "v*", "", Matcher(prefix=PREFIX), ASSET
        )
        is None
    )
    assert api.calls <= 6


def test_artifact_page_cap_shared_across_runs():
    # 3 pages + 3 pages of misses: the 5-page cap is global to the lookup, so the
    # second run contributes only 2 pages (1 runs-list + 5 pages = 6 calls).
    runs = [run(8, number=8), run(7, number=7)]
    fetch = PagedLookupFetch(runs, _miss_pages((8, 7), 3), [], [])
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )
    assert api.calls == 6
    assert sum(1 for u in fetch.calls if arts_path(7) in u) == 2


# --- fix round 2: miss <= 6 HARD, amended found cap, mid-lookup 403 (R3.1) -------


def test_resolve_miss_rescan_stops_at_6(tmp_path):
    # Explicit branch, prefix matcher: run 1 has 5 empty pages, so the find phase
    # spends the whole budget (1 runs-list + 5 pages) and runs 2-3 get zero
    # pages. The identity re-scan must not spend new GETs past 6: the verdict
    # stays none-first-run (no identity evidence within budget).
    env = resolve_env(tmp_path)
    runs = [run(8, number=8), run(7, number=7), run(6, number=6)]
    pages = _miss_pages((8,), 5)
    pages[7] = [[]]
    pages[6] = [[]]
    fetch = PagedLookupFetch(runs, pages, [], [])
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    assert outputs_of(env)["status"] == "none-first-run"
    assert len(fetch.calls) == 6


class PagedCollisionFetch(PagedFetch):
    """PagedFetch plus a jobs listing where both digit-suffix hits are current."""

    def __call__(self, url: str, headers: dict[str, str]):
        parts = urlsplit(url)
        if parts.path == jobs_path(5):
            self.calls.append(url)
            return 200, {}, json.dumps({"jobs": [{"id": 101}, {"id": 102}]}).encode()
        return super().__call__(url, headers)


def test_jobs_probe_at_spent_budget_raises_collision_without_probing():
    # Runs list + 5 pages with digit-suffix multi-hits across pages: the budget
    # is spent, so the jobs probe is skipped and the lookup reports
    # ambiguous-not-paired (IdentityCollision, like a real collision) instead of
    # spending call 7 — never silently picks newest.
    pages = [[f"other-{p}-{i}" for i in range(3)] for p in range(1, 6)]
    pages[0] = [PREFIX + "101"]
    pages[4] = [PREFIX + "102"]
    fetch = PagedCollisionFetch(pages)
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    with pytest.raises(reference.IdentityCollision, match="budget"):
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert api.calls == 6
    assert not any(urlsplit(u).path == jobs_path(5) for u in fetch.calls)


def test_release_exact_found_third_tag_run_le_6():
    # Tags fallback + exact name found in the 3rd run: releases + tags +
    # runs-list + 3 first-pages = 6 search calls, found.
    tag_runs = _tag_runs(8, 7, 6)
    api, _ = api_for(
        {
            RELEASES: (200, []),
            f"/repos/{REPO}/tags": (200, [{"name": "v1.1.0"}]),
            RUNS: (200, {"workflow_runs": tag_runs}),
            arts_path(8): (200, artifacts("other-report")),
            arts_path(7): (200, artifacts("other-report")),
            arts_path(6): (200, artifacts("My-Results")),
        }
    )
    ref = reference.find_release_reference(
        api, REPO, "ci.yml", "v*", "", Matcher(exact="My-Results"), "My-Results"
    )
    assert ref is not None and (ref.run_id, ref.tag) == (6, "v1.1.0")
    assert api.calls == 6


def test_resolve_implicit_branch_exact_found_third_run_le_7(tmp_path):
    # Implicit branch outside a PR spends the repo call first: repo + runs-list
    # + 3 first-pages + the branch-head ref + the compare = 7, found in the
    # 3rd run.
    env = resolve_env(
        tmp_path,
        GITHUB_EVENT_NAME="push",
        GITHUB_BASE_REF="",
        P11CA_ARTIFACT_EXACT="My-Results",
        P11CA_IDENTITY="My-Results",
    )
    candidate = run(6, number=6)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000006"
    _, fake = api_for(
        {
            f"/repos/{REPO}": (200, {"default_branch": "trunk"}),
            RUNS: (200, {"workflow_runs": [run(8, number=8), run(7, number=7), candidate]}),
            arts_path(8): (200, artifacts("other-report")),
            arts_path(7): (200, artifacts("other-report")),
            arts_path(6): (200, artifacts("My-Results")),
            ref_path("trunk"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["run-id"] == "6"
    assert next(q for p, _, q in fake.calls if p == RUNS)["branch"] == ["trunk"]
    assert len(fake.calls) == 7


def test_release_no_asset_exact_found_third_run_le_6():
    # Release without the asset + exact name found in the 3rd tag run:
    # releases + tags + runs-list + 3 first-pages = 6, found.
    api, _ = api_for(
        {
            RELEASES: (200, [release("v1.1.0", "2026-11-01T00:00:00Z")]),
            RUNS: (200, {"workflow_runs": _tag_runs(8, 7, 6)}),
            arts_path(8): (200, artifacts("other-report")),
            arts_path(7): (200, artifacts("other-report")),
            arts_path(6): (200, artifacts("My-Results")),
        }
    )
    ref = reference.find_release_reference(
        api, REPO, "ci.yml", "v*", "", Matcher(exact="My-Results"), "My-Results"
    )
    assert ref is not None and (ref.run_id, ref.tag) == (6, "v1.1.0")
    assert api.calls == 6


def test_status_rate_limited_mid_lookup_403(tmp_path):
    # Review Focus 1: runs list is a 200 with quota to spare, the artifacts page
    # answers 403 with Remaining 0 mid-lookup: stop, none-rate-limited, never
    # retried (exactly 2 wire calls).
    env = resolve_env(tmp_path)
    _, fake = api_for(
        {
            RUNS: (
                200,
                {"workflow_runs": [run(5, number=5)]},
                {"X-RateLimit-Remaining": "150"},
            ),
            arts_path(5): (403, {"message": "forbidden"}, {"X-RateLimit-Remaining": "0"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-rate-limited"
    assert len(fake.calls) == 2


# --- fix round 3: memo-aware re-scan + budget-collision pin (R3.1) ----------------


def test_resolve_miss_rescan_reuses_memoized_pages_at_spent_budget(tmp_path):
    # Explicit branch, prefix matcher: the find phase spends the whole budget
    # (1 runs-list + 2+2+1 pages = 6 calls) on misses, and run 8's fetched
    # page 1 holds a sibling artifact (same job/OS/arch, another cfg8). The
    # identity re-scan must reuse that memoized page (0 new calls) and report
    # none-identity-changed instead of breaking before the free hit.
    env = resolve_env(tmp_path)
    runs = [run(8, number=8), run(7, number=7), run(6, number=6)]
    sibling = "pkcs11-check-build-linux-x64-ffffffff--8"
    pages = _miss_pages((8, 7), 2)
    pages[6] = _miss_pages((6,), 1)[6]
    pages[8][0][0] = sibling
    fetch = PagedLookupFetch(runs, pages, [], [])
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    assert outputs_of(env)["status"] == "none-identity-changed"
    assert len(fetch.calls) == 6


# --- branch references are branches: same-named tags ignored (R3.4) ------------------


def compare_path(branch: str, sha: str) -> str:
    return f"/repos/{REPO}/compare/{branch}...{sha}"


BRANCH_SHA = "b" * 40


def ref_path(branch_quoted: str) -> str:
    return f"/repos/{REPO}/git/ref/heads/{branch_quoted}"


@pytest.mark.parametrize("tag_status", ["ahead", "diverged"])
def test_tag_named_like_branch_ignored(capsys, tag_status):
    # Review Focus 2: a tag named "main" pollutes the branch lookup — the runs
    # API `branch` filter matches head_branch as a string. The tag's run is
    # newer and HAS the artifact, but its commit is not on the branch, so the
    # lookup skips it (compare says ahead/diverged; reason printed) and finds
    # the branch run's artifact behind it. The newest run holds no artifact:
    # no identity match means no compare fires for it (compare-after-match).
    newest = run(10, number=10)
    newest["head_sha"] = "c0ffee000000000000000000000000000000000010"
    tag_run = run(8, number=8)
    tag_run["head_sha"] = "c0ffee000000000000000000000000000000000008"
    branch_run = run(7, number=7)
    branch_run["head_sha"] = "c0ffee000000000000000000000000000000000007"
    api, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [newest, tag_run, branch_run]}),
            arts_path(10): (200, artifacts()),
            arts_path(8): (200, artifacts(PREFIX + "8")),
            arts_path(7): (200, artifacts(PREFIX + "7")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, tag_run["head_sha"]): (200, {"status": tag_status}),
            compare_path(BRANCH_SHA, branch_run["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(
        api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99
    )
    assert ref is not None and (ref.run_id, ref.artifact_name) == (7, PREFIX + "7")
    out = capsys.readouterr().out
    assert "run is not on branch main" in out.splitlines()
    assert "::warning" not in out
    compares = [p for p, _, _ in fake.calls if "/compare/" in p]
    assert len(compares) == 2  # tag-run rejected + branch-run accepted, miss unchecked
    assert api.calls == 7  # 1 runs-list + 3 pages + the ref + 2 compares


@pytest.mark.parametrize("status", ["identical", "behind"])
@pytest.mark.parametrize("branch", ["main", "release/2.x"])
def test_branch_commit_accepted(status, branch):
    # A candidate whose head_sha is on the branch (compare says identical or
    # behind) is accepted — and only because the compare said so: the lookup
    # must actually request the ref + compare URLs (slashed branch names
    # included — slashes stay literal in the ref path).
    sha = "deadbeef0000000000000000000000000000000001"
    candidate = run(5, number=5)
    candidate["head_sha"] = sha
    api, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path(branch): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, sha): (200, {"status": status}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", branch, Matcher(prefix=PREFIX), 9)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (5, PREFIX + "5")
    assert branch in ref.description
    assert any(p == compare_path(BRANCH_SHA, sha) for p, _, _ in fake.calls)
    assert any(p == ref_path(branch) for p, _, _ in fake.calls)


@pytest.mark.parametrize("sha", ["<missing>", ""], ids=["missing", "empty"])
def test_branch_reference_skips_run_without_head_sha(capsys, sha):
    # R3.4 accepts ONLY WHEN on-branch is proven: a matched run whose head_sha
    # is missing or empty cannot be compared, so it is skipped (fail closed)
    # with an honest distinct message — never accepted unchecked, and never
    # reported as off-branch (that verdict needs a compare).
    candidate = run(5, number=5)
    if sha != "<missing>":
        candidate["head_sha"] = sha
    api, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
        }
    )
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )
    out = capsys.readouterr().out
    assert "run 5 has no head_sha: cannot verify it is on branch main" in out.splitlines()
    assert "run is not on branch main" not in out
    assert not any("/compare/" in p for p, _, _ in fake.calls)


def test_resolve_budget_collision_is_none_error(tmp_path):
    # Spent-budget multi-hit shape through resolve(): runs list + 5 pages with
    # digit-suffix hits on the first and last page. The jobs probe is skipped
    # and the lookup reports none-error with the budget named in the
    # description — never silently paired.
    env = resolve_env(tmp_path)
    pages = [[f"other-{p}-{i}" for i in range(3)] for p in range(1, 6)]
    pages[0] = [PREFIX + "101"]
    pages[4] = [PREFIX + "102"]
    fetch = PagedCollisionFetch(pages)
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-error"
    assert "budget" in out["description"]
    assert len(fetch.calls) == 6


# --- fix round 2: branch-head ref resolution, quoting, 404-skip (R3.4) -------------


class TagsFirstFetch:
    """A fake whose compare endpoint resolves bare-name bases tags-first.

    Any basehead whose base is not a 40-hex SHA answers `identical` (the
    same-named tag wins, per the gitrevisions order the Critical finding warns
    GitHub may follow); SHA baseheads answer truthfully from the tag and branch
    SHAs. The branch head is served at the ref endpoint only.
    """

    def __init__(self, tag_sha: str, branch_sha: str):
        self.tag_sha = tag_sha
        self.branch_sha = branch_sha
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str]):
        self.calls.append(url)
        parts = urlsplit(url)
        tag_run = run(8, number=8)
        tag_run["head_sha"] = self.tag_sha
        branch_run = run(7, number=7)
        branch_run["head_sha"] = self.branch_sha
        if parts.path == RUNS:
            return 200, {}, json.dumps({"workflow_runs": [tag_run, branch_run]}).encode()
        if parts.path == arts_path(8):
            return 200, {}, json.dumps(artifacts(PREFIX + "8")).encode()
        if parts.path == arts_path(7):
            return 200, {}, json.dumps(artifacts(PREFIX + "7")).encode()
        if parts.path == ref_path("main"):
            return 200, {}, json.dumps({"object": {"sha": self.branch_sha}}).encode()
        if "/compare/" in parts.path:
            base, head = parts.path.rsplit("/compare/", 1)[1].split("...")
            if re.fullmatch(r"[0-9a-f]{40}", base) is None:
                status = "identical"  # bare name resolved to the tag: compares equal
            elif head == self.tag_sha:
                status = "ahead"  # the tag's commit is not on the branch
            else:
                status = "identical"  # branch head against itself
            return 200, {}, json.dumps({"status": status}).encode()
        return 404, {}, b"{}"


def test_tags_first_compare_base_still_finds_branch_run(capsys):
    # Critical, adversarial: if GitHub resolves a bare compare base tags-first,
    # compare/main...<tag-sha> answers `identical`, so bare-name code accepts
    # the tag's run (RF2 unfixed). Resolving the branch head through the
    # branch-only ref endpoint and comparing SHAs is immune: the tag run is
    # skipped and the branch run behind it is found.
    tag_sha = "c0ffee000000000000000000000000000000000008"
    fetch = TagsFirstFetch(tag_sha, BRANCH_SHA)
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (7, PREFIX + "7")
    assert "run is not on branch main" in capsys.readouterr().out.splitlines()
    assert sum(1 for u in fetch.calls if "/git/ref/heads/" in u) == 1


def test_rejected_deep_match_miss_costs_7():
    # The 7-shape: 1 runs-list + 4 artifact pages (match on page 4) + the
    # branch-head ref + 1 compare, refused -> miss at exactly 7.
    pages = [[f"other-{p}-{i}" for i in range(3)] for p in range(1, 4)]
    pages.append([PREFIX + "5"])
    fetch = PagedFetch(pages, compare_status="ahead")
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )
    assert api.calls == 7


def test_rejected_five_page_match_miss_costs_8():
    # The true-max miss: 1 runs-list + 5 artifact pages (match on page 5) +
    # the branch-head ref + 1 compare, refused -> miss at exactly 8. The ref
    # and compare fire after the last page, so nothing is displaced: 8 (not 7)
    # is the hard bound on every path (see the fix-2 report for the trace).
    pages = [[f"other-{p}-{i}" for i in range(3)] for p in range(1, 5)]
    pages.append([PREFIX + "5"])
    fetch = PagedFetch(pages, compare_status="ahead")
    api = GitHubApi("https://api.github.com", "tok", fetch=fetch)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )
    assert api.calls == 8


def test_three_rejected_matches_miss_costs_6():
    # Tier-2's literal 3-reject shape, superseded by the ref design: the lazy
    # ref call spends the shared budget, so run 6's page no longer fits (1
    # runs-list + page + ref + compare + page + compare = 6; run 6 gets zero
    # pages and no compare) -> miss at exactly 6, not 7.
    runs = []
    for i in (8, 7, 6):
        r = run(i, number=i)
        r["head_sha"] = f"c0ffee{'0' * 32}{i:02d}"
        runs.append(r)
    routes = {RUNS: (200, {"workflow_runs": runs})}
    for r in runs:
        routes[arts_path(r["id"])] = (200, artifacts(PREFIX + str(r["id"])))
        routes[compare_path(BRANCH_SHA, r["head_sha"])] = (200, {"status": "ahead"})
    routes[ref_path("main")] = (200, {"object": {"sha": BRANCH_SHA}})
    api, fake = api_for(routes)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
        is None
    )
    assert api.calls == 6
    assert sum(1 for p, _, _ in fake.calls if "/compare/" in p) == 2
    assert not any(p == arts_path(6) for p, _, _ in fake.calls)


def test_branch_head_ref_resolved_once_per_lookup():
    # The ref URL is identical for every match in a lookup, so two
    # verifications cost exactly 1 ref call: run 8's match is rejected, run
    # 7's accepted, run 6's match never reached (early return). A third
    # verification is budget-impossible — two compares + the ref already spend
    # 1 runs-list + 2 pages + 1 ref + 2 compares = 6 — so one ref is the max.
    runs = []
    for i in (8, 7, 6):
        r = run(i, number=i)
        r["head_sha"] = f"c0ffee{'0' * 32}{i:02d}"
        runs.append(r)
    routes = {RUNS: (200, {"workflow_runs": runs})}
    statuses = {8: "ahead", 7: "behind", 6: "behind"}
    for r in runs:
        routes[arts_path(r["id"])] = (200, artifacts(PREFIX + str(r["id"])))
        routes[compare_path(BRANCH_SHA, r["head_sha"])] = (200, {"status": statuses[r["id"]]})
    routes[ref_path("main")] = (200, {"object": {"sha": BRANCH_SHA}})
    api, fake = api_for(routes)
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (7, PREFIX + "7")
    assert sum(1 for p, _, _ in fake.calls if p == ref_path("main")) == 1
    assert sum(1 for p, _, _ in fake.calls if "/compare/" in p) == 2
    assert api.calls == 6


@pytest.mark.parametrize(
    ("branch", "encoded"),
    [
        ("feat#1", "feat%231"),
        ("a%2Fb", "a%252Fb"),
        ("grüße", "gr%C3%BC%C3%9Fe"),
        ("my branch", "my%20branch"),
    ],
)
def test_branch_head_ref_quotes_special_characters(branch, encoded):
    # The branch rides in the ref URL path: slashes stay literal (pinned by
    # the release/2.x cases) while `#`/`%`/non-ASCII/spaces are percent-encoded
    # — without quoting the `#` fragment is dropped and `%` decodes server-side
    # to a different branch (mis-pairing). Only the encoded route is served, so
    # any wrongly-encoded request 404s instead of pairing.
    sha = "d" * 40
    candidate = run(5, number=5)
    candidate["head_sha"] = sha
    api, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path(encoded): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, sha): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", branch, Matcher(prefix=PREFIX), 9)
    assert ref is not None and ref.run_id == 5
    requested = [p for p, _, _ in fake.calls if "/git/ref/heads/" in p]
    assert requested == [ref_path(encoded)]


def test_compare_404_skips_run(capsys):
    # A compare 404 (orphan tag history, unknown SHA) means "not provably on
    # the branch": the run is skipped with the off-branch reason — not
    # propagated as a lookup-wide none-error — so the branch run behind it is
    # still found.
    tag_run = run(8, number=8)
    tag_run["head_sha"] = "c0ffee000000000000000000000000000000000008"
    branch_run = run(7, number=7)
    branch_run["head_sha"] = "c0ffee000000000000000000000000000000000007"
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [tag_run, branch_run]}),
            arts_path(8): (200, artifacts(PREFIX + "8")),
            arts_path(7): (200, artifacts(PREFIX + "7")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, tag_run["head_sha"]): (
                404,
                {"message": "No common ancestor"},
            ),
            compare_path(BRANCH_SHA, branch_run["head_sha"]): (200, {"status": "behind"}),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (7, PREFIX + "7")
    assert "run is not on branch main" in capsys.readouterr().out.splitlines()


def test_compare_non_404_error_propagates():
    # Only the 404 skips: any other compare failure still aborts the lookup.
    candidate = run(5, number=5)
    candidate["head_sha"] = "d" * 40
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (500, {"message": "boom"}),
        }
    )
    with pytest.raises(reference.ApiError, match="HTTP 500"):
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)


# --- attested release evidence: verified on lookup when gh is available (R3.5) ---


def _result_zip_bytes() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("results.json", '{"summary": {}, "units": []}')
    return buf.getvalue()


def _release_asset_fetch(blob: bytes):
    """One release holding ASSET, then the asset bytes (direct, no redirect)."""
    releases = [release("v1.1.0", "2026-11-01T00:00:00Z", assets=[ASSET])]

    def fetch(url, headers):
        path = urlsplit(url).path
        if path == RELEASES:
            return 200, {}, json.dumps(releases).encode()
        if path.endswith("/releases/assets/1"):
            return 200, {}, blob
        if path == f"/repos/{REPO}/tags":
            return 200, {}, b"[]"
        return 404, {}, b"{}"

    return fetch


def _release_env(tmp_path: Path) -> dict[str, str]:
    return resolve_env(
        tmp_path,
        P11CA_BASELINE_SPEC="release",
        GITHUB_EVENT_NAME="schedule",
        GITHUB_REF_TYPE="branch",
        GITHUB_REF_NAME="main",
    )


def _write_fake_gh(bin_dir: Path, body: str) -> None:
    gh = bin_dir / "gh"
    gh.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    gh.chmod(0o755)


def test_reference_verified_when_gh_ok(tmp_path, monkeypatch):
    # R3.5: `gh attestation verify` exiting 0 marks the release-asset reference
    # verified. The CLI gets the downloaded zip, the repo, and the job token
    # (GH_TOKEN from P11CA_TOKEN).
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir,
        f'printf "%s\\n" "$@" > "{tmp_path}/args"\n'
        f'printf "%s" "$GH_TOKEN" > "{tmp_path}/token"\n'
        "exit 0\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "asset"
    assert "verified" in out["description"]
    assert "unverified" not in out["description"]
    argv = (tmp_path / "args").read_text(encoding="utf-8").splitlines()
    assert argv == [
        "attestation",
        "verify",
        str(tmp_path / "work" / "reference.zip"),
        "--repo",
        REPO,
    ]
    assert (tmp_path / "token").read_text(encoding="utf-8") == "tok"


def test_reference_unusable_when_verify_fails(tmp_path, monkeypatch, capsys):
    # R3.5: a nonzero `gh attestation verify` makes the asset unusable (no
    # reference, none-error, the broken-asset reason) — never a run failure.
    # R3.5 fix pin (M2): rejected bytes are never unpacked — the reference
    # directory stays absent.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(bin_dir, "exit 1\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-error"
    assert "unusable" in out["description"]
    assert "attestation verification failed" in out["description"]
    assert "no reference report found" in capsys.readouterr().out
    assert not (tmp_path / "work" / "reference").exists()


def test_reference_unverified_when_attestation_absent_404(tmp_path, monkeypatch, capsys):
    # R3.5 fix (I1): gh's "no attestation recorded" 404 is "nothing to
    # verify", not a failure — the reference is found, marked unverified, and
    # the stderr tail is still logged for transparency.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir,
        'echo "Error: HTTP 404: Not Found '
        '(https://api.github.com/repos/o/r/attestations/sha256:abc)" >&2\n'
        "exit 1\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "asset"
    assert "unverified" in out["description"]
    assert "HTTP 404" in capsys.readouterr().out


@pytest.mark.parametrize("code", ["401", "403"])
def test_reference_unverified_when_attestation_forbidden(tmp_path, monkeypatch, capsys, code):
    # Final-review fix (I1): token-side errors on the attestations endpoint
    # (missing attestations: read, ineligible plan) are "could not check",
    # not checked-bad — the reference is found + unverified, never unusable.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir,
        f'echo "Error: HTTP {code}: Forbidden '
        '(https://api.github.com/repos/o/r/attestations/sha256:abc)" >&2\n'
        "exit 1\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "asset"
    assert "unverified" in out["description"]
    assert f"HTTP {code}" in capsys.readouterr().out


def test_verify_attestation_sets_gh_host_for_data_residency(tmp_path, monkeypatch):
    # Final-review fix (M2): on a non-github.com host the gh child is pointed
    # at it via GH_HOST, derived from GITHUB_SERVER_URL.
    import subprocess

    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://contoso.ghe.com")
    monkeypatch.delenv("GH_HOST", raising=False)
    seen: dict = {}

    def _capture(*args, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(args[0], 0, b"", b"")

    monkeypatch.setattr(reference.subprocess, "run", _capture)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "tok") is True
    assert seen["env"]["GH_HOST"] == "contoso.ghe.com"


@pytest.mark.parametrize(
    "server_url",
    ["https://github.com", "https://GITHUB.COM", "", "not a url", "http://"],
    ids=["github.com", "github.com-upper", "empty", "unparsable", "no-host"],
)
def test_verify_attestation_leaves_gh_host_untouched(tmp_path, monkeypatch, server_url):
    # Final-review fix (M2): github.com, missing or unparsable server URLs
    # leave the child env's GH_HOST untouched (ambient behavior).
    import subprocess

    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")
    if server_url:
        monkeypatch.setenv("GITHUB_SERVER_URL", server_url)
    else:
        monkeypatch.delenv("GITHUB_SERVER_URL", raising=False)
    monkeypatch.delenv("GH_HOST", raising=False)
    seen: dict = {}

    def _capture(*args, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(args[0], 0, b"", b"")

    monkeypatch.setattr(reference.subprocess, "run", _capture)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "tok") is True
    assert "GH_HOST" not in seen["env"]


def test_reference_unusable_when_verify_fails_other_error(tmp_path, monkeypatch):
    # R3.5 fix (I1): the 404 split stays strict by default — any other
    # nonzero-stderr (e.g. a bad signature) still makes the asset unusable.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir, 'echo "Error: signature verification failed" >&2\nexit 1\n'
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-error"
    assert "unusable" in out["description"]


def test_verify_attestation_closes_stdin(tmp_path, monkeypatch):
    # R3.5 fix pin (M4): the gh child never inherits our stdin.
    import subprocess

    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")
    seen: dict = {}

    def _capture(*args, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(args[0], 0, b"", b"")

    monkeypatch.setattr(reference.subprocess, "run", _capture)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "tok") is True
    assert seen["stdin"] is subprocess.DEVNULL


def test_verify_attestation_empty_token_keeps_ambient_gh_token(tmp_path, monkeypatch):
    # R3.5 fix pin (Q6): an empty P11CA_TOKEN leaves an ambient GH_TOKEN
    # untouched (only a nonempty input overrides it).
    import subprocess

    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")
    monkeypatch.setenv("GH_TOKEN", "ambient-token")
    seen: dict = {}

    def _capture(*args, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(args[0], 0, b"", b"")

    monkeypatch.setattr(reference.subprocess, "run", _capture)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "") is True
    assert seen["env"]["GH_TOKEN"] == "ambient-token"


def test_unverified_without_gh(tmp_path, monkeypatch, capsys):
    # R3.5: no `gh` on PATH — the asset reference is found but marked unverified.
    # R3.5 fix round 3 (M-a): every unverified-found path warns loudly, not silently.
    empty = tmp_path / "emptybin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "asset"
    assert "unverified" in out["description"]
    assert "::warning title=pkcs11-check reference::" in capsys.readouterr().out


def test_artifact_reference_never_invokes_gh(tmp_path, monkeypatch):
    # R3.5: attestation verification applies to release-asset downloads only; an
    # artifact reference never runs `gh` (this fake would fail the lookup if called).
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(bin_dir, f'touch "{tmp_path}/called"\nexit 1\n')
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = resolve_env(tmp_path)
    candidate = run(5, number=5)
    candidate["head_sha"] = "c0ffee000000000000000000000000000000000005"
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [candidate]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
            ref_path("main"): (200, {"object": {"sha": BRANCH_SHA}}),
            compare_path(BRANCH_SHA, candidate["head_sha"]): (200, {"status": "behind"}),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "true"
    assert not (tmp_path / "called").exists()
    assert "verified" not in out["description"]
    assert "unverified" not in out["description"]


def test_verify_attestation_timeout_is_unverified(tmp_path, monkeypatch):
    # R3.5 fix pin: a `gh` timeout is "cannot verify" (None), never a failure.
    import subprocess

    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")

    def _timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="gh", timeout=120)

    monkeypatch.setattr(reference.subprocess, "run", _timeout)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "tok") is None


def test_verify_attestation_os_error_is_unverified(tmp_path, monkeypatch):
    # R3.5 fix pin: `gh` failing to start (OSError) is "cannot verify" (None).
    monkeypatch.setattr(reference.shutil, "which", lambda _name: "/usr/bin/gh")

    def _missing(*args, **kwargs):
        raise OSError("cannot run gh")

    monkeypatch.setattr(reference.subprocess, "run", _missing)
    assert reference.verify_attestation(tmp_path / "r.zip", REPO, "tok") is None


def test_verify_failure_logs_gh_stderr_tail(tmp_path, monkeypatch, capsys):
    # R3.5 fix: on verify-False, gh's stderr tail (last 10 lines) goes to the
    # action log (stdout), so operators can tell "no attestation" from "bad
    # signature. GITHUB_OUTPUT stays clean.
    markers = [f"marker-{i:02d}" for i in range(15)]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    body = "".join(f'echo "{marker}" >&2\n' for marker in markers) + "exit 1\n"
    _write_fake_gh(bin_dir, body)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    logged = capsys.readouterr().out
    for marker in markers[-10:]:
        assert marker in logged
    assert markers[0] not in logged
    for value in outputs_of(env).values():
        assert "marker-" not in value


def test_unverified_reference_warns_loudly(tmp_path, monkeypatch, capsys):
    # R3.5 fix round 3 (M-a): found + unverified must shout — a forged
    # unverified reference can hide crash failures, so the downgrade gets one
    # ::warning line, not just a silent parenthetical. Warnings never fail the
    # run: found stays true.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir,
        'echo "Error: HTTP 404: Not Found '
        '(https://api.github.com/repos/o/r/attestations/sha256:abc)" >&2\n'
        "exit 1\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true"
    assert "unverified" in out["description"]
    warnings = [
        line
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("::warning title=pkcs11-check reference::")
    ]
    assert len(warnings) == 1
    assert "unverified" in warnings[0]


def test_verified_reference_does_not_warn(tmp_path, monkeypatch, capsys):
    # R3.5 fix round 3 (M-a): the warning fires exactly on unverified-found —
    # a verified reference stays silent.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(bin_dir, "exit 0\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "true"
    assert "verified" in out["description"]
    assert "::warning" not in capsys.readouterr().out


def test_reference_unusable_when_verify_404_elsewhere(tmp_path, monkeypatch):
    # R3.5 fix round 3 (M-c): the 404 split stays strict by default — an HTTP
    # 404 from any OTHER URL (here the trust root) still makes the asset
    # unusable, never unverified-found.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_fake_gh(
        bin_dir,
        'echo "Error: HTTP 404: Not Found '
        '(https://tuf-repo-cdn.sigstore.dev/trusted_root.json)" >&2\n'
        "exit 1\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env = _release_env(tmp_path)
    fetch = _release_asset_fetch(_result_zip_bytes())
    assert reference.main(["resolve"], env=env, fetch=fetch) == 0
    out = outputs_of(env)
    assert out["found"] == "false"
    assert out["status"] == "none-error"
    assert "unusable" in out["description"]


def test_extract_keeps_only_needed(tmp_path):
    # R3.6: the comparison reads results.json + identity.txt (+ report.jsonl
    # for the failing list); everything else in the archive stays packed.
    archive = _zip(
        tmp_path / "a.zip",
        {
            "results.json": b"{}",
            "identity.txt": b"identity=x\n",
            "report.jsonl": b"{}\n",
            "doctor.txt": b"big",
            "test.log": b"big",
            "sub/notes.txt": b"big",
        },
    )
    reference.safe_extract(archive, tmp_path / "out")
    assert (tmp_path / "out" / "results.json").read_bytes() == b"{}"
    assert (tmp_path / "out" / "identity.txt").read_bytes() == b"identity=x\n"
    assert (tmp_path / "out" / "report.jsonl").read_bytes() == b"{}\n"
    assert not (tmp_path / "out" / "doctor.txt").exists()
    assert not (tmp_path / "out" / "test.log").exists()
    assert not (tmp_path / "out" / "sub").exists()


def test_extract_keeps_the_profile(tmp_path):
    archive = _zip(tmp_path / "a.zip", {
        "results.json": b"{}", "profile/report.jsonl": b"x\n", "profile/results.json": b"big",
        "a/profile/report.jsonl": b"big",
    })
    reference.safe_extract(archive, tmp_path / "out")
    kept = sorted(p.relative_to(tmp_path / "out").as_posix()
                  for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert kept == ["profile/report.jsonl", "results.json"]


def test_extract_ignores_nested_keep_files(tmp_path):
    # M1: the whole path must match, with both separators: other nested
    # files of these names stay packed (nothing reads them).
    archive = _zip(
        tmp_path / "a.zip",
        {
            "results.json": b"{}",
            "x/results.json": b'{"nested": true}',
            "sub\\report.jsonl": b"{}\n",
        },
    )
    reference.safe_extract(archive, tmp_path / "out")
    assert (tmp_path / "out" / "results.json").read_bytes() == b"{}"
    assert not (tmp_path / "out" / "x").exists()
    assert list((tmp_path / "out").rglob("report.jsonl")) == []


def test_extract_streaming_cap_enforced(tmp_path):
    # R3.6: kept entries past the cap are refused (2 GiB by default) while
    # skipped entries never count; the streaming copy itself counts actual
    # bytes rather than trusting header claims.
    archive = _zip(
        tmp_path / "a.zip",
        {"results.json": b"x" * 600, "identity.txt": b"y" * 300, "doctor.txt": b"z" * 900},
    )
    reference.safe_extract(archive, tmp_path / "out", cap=1024)
    assert (tmp_path / "out" / "results.json").exists()
    big = _zip(tmp_path / "b.zip", {"results.json": b"x" * 600, "identity.txt": b"y" * 600})
    with pytest.raises(ValueError, match="too large"):
        reference.safe_extract(big, tmp_path / "out2", cap=1024)
    assert not (tmp_path / "out2" / "results.json").exists()
    import io

    dst = io.BytesIO()
    with pytest.raises(ValueError, match="too large"):
        reference._stream_capped(io.BytesIO(b"x" * 100), dst, cap=64, written=0)
    assert dst.getvalue() == b""  # the over-cap chunk is never written
    dst = io.BytesIO()
    assert (
        reference._stream_capped(io.BytesIO(b"x" * 100), dst, cap=128, written=0) == 100
    )
    assert dst.getvalue() == b"x" * 100
    assert reference._stream_capped(io.BytesIO(b""), dst, cap=64, written=100) == 100
