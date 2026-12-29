#!/usr/bin/env python3
"""Store a pkcs11-check report on a GitHub Release (the `attach` sub-action).

The report directory is zipped as `pkcs11-check-<identity>.zip` and uploaded to the release of
a tag, replacing an asset of the same name. `baseline: release` finds it there later.
Stdlib only. Env: P11CA_REPORT_DIR P11CA_IDENTITY P11CA_TAG P11CA_TOKEN GITHUB_REPOSITORY
GITHUB_REF_TYPE GITHUB_REF_NAME GITHUB_API_URL GITHUB_OUTPUT RUNNER_TEMP.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Mapping
from pathlib import Path
from urllib.parse import quote

from reference import _NoRedirect, asset_name

Request = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Mapping[str, str], bytes]]

__all__ = ["asset_name", "main", "upload", "zip_report"]


def urllib_request(
    method: str, url: str, headers: dict[str, str], body: bytes | None
) -> tuple[int, Mapping[str, str], bytes]:
    """One request, redirects not followed: the token never travels to another host."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=120) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read() or b""


def zip_report(report_dir: Path, out: Path) -> None:
    """Zip the report directory, paths relative to it.

    Without locks, hidden files and the state of the profile, as the artifact in action.yml.
    """
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(report_dir.rglob("*")):
            name = path.relative_to(report_dir)
            internal = path.name.endswith(".lock") or any(p.startswith(".") for p in name.parts)
            state = name.parts[0] == "profile" and name.parts[1:2] and (
                name.parts[1].startswith("state.json")
            )
            if path.is_file() and not internal and not state:
                zf.write(path, name.as_posix())


class AttachError(Exception):
    pass


def _headers(token: str, **extra: str) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pkcs11-check-action",
        "Authorization": f"Bearer {token}",
    }
    return headers | extra


def _find_release(request: Request, base: str, token: str, repo: str, tag: str) -> dict:
    """The release of `tag`: a draft first, since published releases are immutable."""
    status, _, body = request(
        "GET", f"{base}/repos/{repo}/releases?per_page=100", _headers(token), None
    )
    if status == 200:
        found = json.loads(body.decode("utf-8"))
        if isinstance(found, list):
            matches = [r for r in found if r.get("tag_name") == tag]
            if matches:
                matches.sort(
                    key=lambda r: (bool(r.get("draft")), str(r.get("created_at", ""))),
                    reverse=True,
                )
                return matches[0]
    status, _, body = request(
        "GET", f"{base}/repos/{repo}/releases/tags/{quote(tag, safe='')}", _headers(token), None
    )
    if status == 404:
        raise AttachError(f"no GitHub Release for tag {tag}: create the release first")
    if status != 200:
        raise AttachError(f"reading the release of {tag} failed: HTTP {status}")
    return json.loads(body.decode("utf-8"))


def upload(request: Request, api_url: str, token: str, repo: str, tag: str, path: Path) -> str:
    """Upload `path` to the release of `tag`, replacing a same-name asset. Returns its URL."""
    base = api_url.rstrip("/")
    release = _find_release(request, base, token, repo, tag)
    for asset in release.get("assets", []):
        if asset.get("name") == path.name:
            status, _, _ = request(
                "DELETE",
                f"{base}/repos/{repo}/releases/assets/{asset['id']}",
                _headers(token),
                None,
            )
            if status not in (204, 404):
                raise AttachError(f"replacing {path.name} failed: HTTP {status}")
    upload_url = str(release["upload_url"]).split("{", 1)[0]
    status, _, body = request(
        "POST",
        f"{upload_url}?name={quote(path.name)}",
        _headers(token, **{"Content-Type": "application/zip"}),
        path.read_bytes(),
    )
    if status != 201:
        if status == 422:
            raise AttachError(
                f"the release for {tag} refuses new assets "
                "(published immutable releases cannot change): "
                "attach while the release is a draft, then publish it"
            )
        hint = " (the job needs `permissions: contents: write`)" if status in (403, 404) else ""
        raise AttachError(f"uploading {path.name} failed: HTTP {status}{hint}")
    return str(json.loads(body.decode("utf-8")).get("browser_download_url", ""))


def main(env: Mapping[str, str] | None = None, request: Request = urllib_request) -> int:
    env = os.environ if env is None else env
    tag = env.get("P11CA_TAG", "")
    if not tag and env.get("GITHUB_REF_TYPE") == "tag":
        tag = env.get("GITHUB_REF_NAME", "")
    report_dir = Path(env.get("P11CA_REPORT_DIR", ""))
    try:
        if not tag:
            raise AttachError("attach needs a tag: run it for a tag push or set the `tag` input")
        if not (report_dir / "results.json").is_file():
            raise AttachError(f"report-dir has no results.json: {report_dir}")
        identity = env.get("P11CA_IDENTITY", "")
        if not identity:
            raise AttachError("identity is empty: pass the main action's `identity` output")
        # The zip persists under RUNNER_TEMP (one file, no copies): the attest step
        # references this same path, so the attested bytes ARE the uploaded bytes.
        # A mkdtemp dir per attach: same-identity concurrent attaches must not
        # share one fixed path (torn writes).
        zip_dir = Path(tempfile.mkdtemp(dir=env.get("RUNNER_TEMP") or tempfile.gettempdir()))
        archive = zip_dir / asset_name(identity)
        zip_report(report_dir, archive)
        url = upload(
            request,
            env.get("GITHUB_API_URL", "https://api.github.com"),
            env.get("P11CA_TOKEN", ""),
            env["GITHUB_REPOSITORY"],
            tag,
            archive,
        )
    except (AttachError, OSError, ValueError, KeyError) as exc:
        print(f"::error title=pkcs11-check attach::{exc}")
        return 2
    print(f"Attached {asset_name(identity)} to release {tag}: {url}")
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
        fh.write(f"asset-url={url}\n")
        fh.write(f"zip-path={archive}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
