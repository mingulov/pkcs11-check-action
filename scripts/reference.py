#!/usr/bin/env python3
"""Find the same check's report in an earlier, trusted run: `baseline: branch` / `release`.

Stdlib only. Talks to the GitHub REST API with the job token. Never fails the caller's job:
when no reference can be found (none exists, it expired, the token lacks `actions: read`,
the API is unreachable) it prints a warning annotation and reports `found=false`.

  reference.py resolve       env: P11CA_BASELINE_SPEC P11CA_IDENTITY P11CA_ARTIFACT_EXACT
                                  P11CA_TOKEN P11CA_WORK_DIR GITHUB_* (see resolve())
  reference.py find-in-run   env: P11CA_RUN_ID P11CA_IDENTITY P11CA_TOKEN GITHUB_* (CI tests)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

# Only these runs may serve as a reference: never pull requests (untrusted code wrote them).
TRUSTED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
# A tag's own runs: pushed by someone with write access, or a published release.
TAG_EVENTS = frozenset({"push", "release", "workflow_dispatch"})
MAX_RUNS = 10
MAX_UNPACKED = 1 << 30  # a report archive larger than 1 GiB unpacked is refused

Fetch = Callable[[str, dict[str, str]], tuple[int, Mapping[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None  # surface the redirect; callers decide whether to follow (without the token)


def urllib_fetch(url: str, headers: dict[str, str]) -> tuple[int, Mapping[str, str], bytes]:
    """GET without following redirects, so the token is never forwarded to another host."""
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read() or b""


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


class GitHubApi:
    def __init__(self, base_url: str, token: str, fetch: Fetch = urllib_fetch):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.fetch = fetch

    def headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "pkcs11-check-action",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def get_json(self, path: str, params: Mapping[str, str] | None = None) -> Any:
        url = self.base_url + path + ("?" + urlencode(params) if params else "")
        status, _, body = self.fetch(url, self.headers())
        try:
            doc = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            doc = None
        if status != 200:
            message = doc.get("message", "") if isinstance(doc, dict) else ""
            raise ApiError(status, message)
        return doc


@dataclass(frozen=True)
class Matcher:
    prefix: str = ""
    exact: str = ""

    def matches(self, name: str) -> bool:
        return (
            name == self.exact if self.exact else bool(self.prefix) and name.startswith(self.prefix)
        )


@dataclass(frozen=True)
class Reference:
    source: str  # "artifact" (download it from run_id) or "asset" (already unpacked)
    run_id: int | None
    artifact_name: str
    asset_url: str
    tag: str
    description: str


def parse_spec(value: str) -> tuple[str, str]:
    """Split a `baseline` value into (kind, argument); anything not a keyword is a path."""
    if value == "branch":
        return "branch", ""
    if value.startswith("branch:"):
        return "branch", value[len("branch:") :]
    if value == "release":
        return "release", "v*"
    if value.startswith("release:"):
        return "release", value[len("release:") :] or "v*"
    return "path", value


def target_branch(event_name: str, base_ref: str, explicit: str, default_branch: str) -> str:
    if explicit:
        return explicit
    if event_name.startswith("pull_request") and base_ref:
        return base_ref
    return default_branch


def workflow_file(workflow_ref: str) -> str:
    """`o/r/.github/workflows/ci.yml@refs/heads/x` -> `ci.yml`."""
    return workflow_ref.split("@", 1)[0].rsplit("/", 1)[-1]


class IdentityCollision(Exception):
    """Two different checks in one reference run share an identity: no safe pairing."""


def _latest_job_ids(api: GitHubApi, repo: str, run_id: int) -> set[str] | None:
    try:
        listing = api.get_json(
            f"/repos/{repo}/actions/runs/{run_id}/jobs", {"filter": "latest", "per_page": "100"}
        )
        return {str(job.get("id")) for job in listing.get("jobs", [])}
    except (ApiError, OSError, ValueError, AttributeError, TypeError):
        return None


def _newest_match(api: GitHubApi, repo: str, run_id: int, match: Matcher) -> str | None:
    listing = api.get_json(f"/repos/{repo}/actions/runs/{run_id}/artifacts", {"per_page": "100"})
    hits = [
        a
        for a in listing.get("artifacts", [])
        if not a.get("expired") and match.matches(str(a.get("name", "")))
    ]
    if len(hits) > 1 and match.prefix:
        # Default names end in the uploading job's check run id. Several matches are either
        # re-run attempts (only the latest attempt's job counts) or different checks sharing
        # one identity, which must never be paired silently.
        suffixes = [str(a["name"])[len(match.prefix) :] for a in hits]
        jobs = _latest_job_ids(api, repo, run_id) if all(x.isdigit() for x in suffixes) else None
        if jobs is not None:
            current = [a for a, x in zip(hits, suffixes, strict=True) if x in jobs]
            if len(current) > 1:
                raise IdentityCollision(
                    f"identity {match.prefix[len('pkcs11-check-') : -2]} is not unique in run "
                    f"{run_id} ({len(current)} reports): give each call a distinct artifact-name"
                )
            hits = current or hits
    if not hits:
        return None
    # A re-run attempt uploads a second artifact for the same check: take the newest.
    return str(max(hits, key=lambda a: str(a.get("created_at", "")))["name"])


def _describe(label: str, run: Mapping[str, Any]) -> str:
    when = str(run.get("created_at", ""))[:10]
    return (
        f"{label} run #{run.get('run_number')} ({when}, {run.get('event')}): {run.get('html_url')}"
    )


def find_branch_reference(
    api: GitHubApi,
    repo: str,
    workflow: str,
    branch: str,
    match: Matcher,
    current_run_id: int,
    max_runs: int = MAX_RUNS,
) -> Reference | None:
    listing = api.get_json(
        f"/repos/{repo}/actions/workflows/{workflow}/runs",
        {"branch": branch, "status": "completed", "per_page": "30"},
    )
    trusted = [
        r
        for r in listing.get("workflow_runs", [])
        if r.get("event") in TRUSTED_EVENTS
        and r.get("id") != current_run_id
        and (r.get("head_repository") or {}).get("full_name", repo) == repo
    ]
    for run in trusted[:max_runs]:
        name = _newest_match(api, repo, int(run["id"]), match)
        if name:
            return Reference("artifact", int(run["id"]), name, "", "", _describe(branch, run))
    return None


def asset_name(identity: str) -> str:
    """Name of a report stored on a GitHub Release (attach sub-action)."""
    return f"pkcs11-check-{identity}.zip"


def _natural(text: str) -> tuple[tuple[int, int, str], ...]:
    return tuple(
        (0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|\D+", text)
    )


def version_key(tag: str) -> tuple:
    """Sort key for version-like tags: v0.10.0 > v0.9.10 > v0.9.1; v1.0.0 > v1.0.0-rc1."""
    m = re.match(r"\D*(\d+(?:\.\d+)*)(.*)$", tag)
    if not m:
        return ((), 0, _natural(tag))
    numbers = tuple(int(x) for x in m.group(1).split("."))
    suffix = m.group(2)
    return (numbers, 0 if suffix else 1, _natural(suffix))


def pick_release(
    releases: list[dict], tags: list[str], pattern: str, current_tag: str
) -> dict | None:
    """Newest published, non-draft, non-prerelease release whose tag matches; else the
    highest matching tag. The tag being built is never its own reference."""
    candidates = [
        r
        for r in releases
        if not r.get("draft")
        and not r.get("prerelease")
        and fnmatchcase(str(r.get("tag_name", "")), pattern)
        and r.get("tag_name") != current_tag
    ]
    if candidates:
        return max(candidates, key=lambda r: str(r.get("published_at") or ""))
    names = [t for t in tags if fnmatchcase(t, pattern) and t != current_tag]
    if names:
        return {"tag_name": max(names, key=version_key)}
    return None


def find_release_reference(
    api: GitHubApi,
    repo: str,
    workflow: str,
    pattern: str,
    current_tag: str,
    match: Matcher,
    asset: str,
) -> Reference | None:
    releases = api.get_json(f"/repos/{repo}/releases", {"per_page": "100"}) or []
    chosen = pick_release(releases, [], pattern, current_tag)
    if chosen is None:
        listing = api.get_json(f"/repos/{repo}/tags", {"per_page": "100"}) or []
        chosen = pick_release([], [str(t.get("name", "")) for t in listing], pattern, current_tag)
    if chosen is None:
        return None
    tag = str(chosen["tag_name"])
    for item in chosen.get("assets", []):
        if item.get("name") == asset:
            when = str(chosen.get("published_at", ""))[:10]
            return Reference(
                "asset",
                None,
                asset,
                str(item.get("url", "")),
                tag,
                f"release {tag} ({when}): {chosen.get('html_url', '')}",
            )
    listing = api.get_json(
        f"/repos/{repo}/actions/workflows/{workflow}/runs",
        {"branch": tag, "status": "completed", "per_page": "30"},
    )
    runs = [
        r
        for r in listing.get("workflow_runs", [])
        if r.get("event") in TAG_EVENTS
        and r.get("head_branch") == tag
        and (r.get("head_repository") or {}).get("full_name", repo) == repo
    ]
    for run in runs[:MAX_RUNS]:
        name = _newest_match(api, repo, int(run["id"]), match)
        if name:
            return Reference("artifact", int(run["id"]), name, "", tag, _describe(tag, run))
    return None


def _header(headers: Mapping[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name.lower()), "")


def download_asset(api: GitHubApi, url: str, dest: Path) -> None:
    """Fetch a release asset. The API answers with a redirect to signed storage, which is
    followed without the token."""
    status, headers, body = api.fetch(url, api.headers() | {"Accept": "application/octet-stream"})
    for _ in range(3):
        if status not in (301, 302, 303, 307, 308):
            break
        location = _header(headers, "Location")
        status, headers, body = api.fetch(
            location, {"Accept": "application/octet-stream", "User-Agent": "pkcs11-check-action"}
        )
    if status != 200:
        raise ApiError(status, "release asset download failed")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)


def safe_extract(zip_path: Path, dest: Path) -> None:
    """Unpack a report archive; refuse absolute paths, `..`, links and oversized content
    before writing anything."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        total = 0
        for info in infos:
            name = info.filename
            parts = re.split(r"[\\/]", name)
            unsafe = (
                name.startswith(("/", "\\"))
                or re.match(r"^[A-Za-z]:", name)
                or ".." in parts
                or (info.external_attr >> 16) & 0o170000 == 0o120000
            )
            target = (root / name).resolve()
            if unsafe or (target != root and root not in target.parents):
                raise ValueError(f"unsafe entry in report archive: {name!r}")
            total += info.file_size
        if total > MAX_UNPACKED:
            raise ValueError("report archive too large")
        for info in infos:
            target = root / info.filename
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)


def _reason(exc: Exception) -> str:
    if isinstance(exc, ApiError):
        if exc.status == 403 and "rate limit" in exc.message.lower():
            return "GitHub API rate limit reached"
        if exc.status in (401, 403):
            return (
                f"token lacks actions: read (HTTP {exc.status}); grant `permissions: actions: read`"
            )
        return f"GitHub API error: HTTP {exc.status} {exc.message}".rstrip()
    return f"GitHub API unreachable: {exc}"


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _write_outputs(env: Mapping[str, str], values: Mapping[str, str]) -> None:
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value.replace(chr(10), ' ').replace(chr(13), ' ')}\n")


def _matcher(env: Mapping[str, str]) -> Matcher:
    exact = env.get("P11CA_ARTIFACT_EXACT", "")
    if exact:
        return Matcher(exact=exact)
    return Matcher(prefix=f"pkcs11-check-{env['P11CA_IDENTITY']}--")


def resolve(env: Mapping[str, str], fetch: Fetch) -> int:
    kind, argument = parse_spec(env.get("P11CA_BASELINE_SPEC", ""))
    repo = env["GITHUB_REPOSITORY"]
    api = GitHubApi(
        env.get("GITHUB_API_URL", "https://api.github.com"), env.get("P11CA_TOKEN", ""), fetch
    )
    path = os.path.join(env["P11CA_WORK_DIR"], "reference")
    where = ""
    reason = ""
    ref: Reference | None = None
    try:
        if kind == "branch":
            default = ""
            if not argument and not (
                env.get("GITHUB_EVENT_NAME", "").startswith("pull_request")
                and env.get("GITHUB_BASE_REF")
            ):
                default = str(api.get_json(f"/repos/{repo}").get("default_branch", ""))
            branch = target_branch(
                env.get("GITHUB_EVENT_NAME", ""), env.get("GITHUB_BASE_REF", ""), argument, default
            )
            where = f"branch {branch}"
            ref = find_branch_reference(
                api,
                repo,
                workflow_file(env.get("GITHUB_WORKFLOW_REF", "")),
                branch,
                _matcher(env),
                int(env.get("GITHUB_RUN_ID") or 0),
            )
            reason = f"none in the last {MAX_RUNS} trusted runs on {where}"
        elif kind == "release":
            current_tag = (
                env.get("GITHUB_REF_NAME", "") if env.get("GITHUB_REF_TYPE") == "tag" else ""
            )
            ref = find_release_reference(
                api,
                repo,
                workflow_file(env.get("GITHUB_WORKFLOW_REF", "")),
                argument,
                current_tag,
                _matcher(env),
                asset_name(env["P11CA_IDENTITY"]),
            )
            reason = f"no release or tag matching {argument!r} holds this check's report"
            if ref is not None and ref.source == "asset":
                archive = Path(env["P11CA_WORK_DIR"]) / "reference.zip"
                try:
                    download_asset(api, ref.asset_url, archive)
                    safe_extract(archive, Path(path))
                except Exception as exc:  # any broken asset: no reference, never a failure
                    reason = f"{ref.artifact_name} on release {ref.tag} unusable: {exc!r}"
                    ref = None
        else:
            print(f"::error::reference.py: unsupported baseline kind {kind!r}")
            return 2
    except IdentityCollision as exc:
        reason = str(exc)
    except (ApiError, OSError, ValueError, KeyError, TypeError) as exc:
        reason = _reason(exc)
    except Exception as exc:  # a lookup must never fail the caller's job
        reason = f"unexpected error during the lookup: {exc!r}"
    if ref is None:
        message = _escape(f"no reference report found ({reason})")
        print(f"::warning title=pkcs11-check reference::{message}")
        _write_outputs(
            env,
            {
                "found": "false",
                "source": "",
                "run-id": "",
                "artifact-name": "",
                "path": path,
                "description": f"no reference ({reason})",
            },
        )
        return 0
    print(f"Reference: {ref.artifact_name} from {ref.description}")
    _write_outputs(
        env,
        {
            "found": "true",
            "source": ref.source,
            "run-id": str(ref.run_id or ""),
            "artifact-name": ref.artifact_name,
            "path": path,
            "description": ref.description,
        },
    )
    return 0


def find_in_run(env: Mapping[str, str], fetch: Fetch) -> int:
    api = GitHubApi(
        env.get("GITHUB_API_URL", "https://api.github.com"), env.get("P11CA_TOKEN", ""), fetch
    )
    name = _newest_match(api, env["GITHUB_REPOSITORY"], int(env["P11CA_RUN_ID"]), _matcher(env))
    if not name:
        print("::error::no matching artifact in that run")
        return 1
    _write_outputs(env, {"artifact-name": name})
    return 0


def main(argv: list[str], env: Mapping[str, str] | None = None, fetch: Fetch = urllib_fetch) -> int:
    env = os.environ if env is None else env
    commands = {"resolve": resolve, "find-in-run": find_in_run}
    if len(argv) != 1 or argv[0] not in commands:
        print("usage: reference.py resolve|find-in-run", file=sys.stderr)
        return 2
    return commands[argv[0]](env, fetch)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
