"""Which release of a project is "the last one", seen from a branch or from a new tag?

No library fits: `packaging` and the ones for semantic versions refuse tags such as `NSS_3_135_RTM`,
`v2.2.0-stable` or `openssl-3.5.4`, and none knows that the branch `3.5.x` comes before 3.6.
The tests compare the order with `packaging` for the versions that it does know.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase

_NUMBER = r"[0-9]{1,18}"
# A version before its release: `-rc1`, `.beta2`, `a3`, `-dev`.
_EARLY = re.compile(
    r"(?<![a-z])(?:(?:alpha|beta|rc|cr|pre|preview|dev|snapshot|nightly)(?![a-z])|[abc](?=[0-9]))",
    re.IGNORECASE,
)
# `v1.2.3`, `1.2.3` or `2.7`. Not `v1`, which often moves.
_PLAIN = re.compile(rf"[vV]?{_NUMBER}(?:\.{_NUMBER})+")
_DOTTED = re.compile(rf"{_NUMBER}(?:[._]{_NUMBER})+")
_WORD = (
    r"(?:releases?|rel|releng|maint|maintenance|stable|support|branch|hotfix|lts|dev|develop|version)"
)


def is_plain(tag: str) -> bool:
    """`1.2.3` or `v2.7`."""
    return _PLAIN.fullmatch(tag) is not None


def _natural(text: str) -> tuple[tuple[int, int, str], ...]:
    """`rc10` comes after `rc9`."""
    parts = re.findall(rf"{_NUMBER}|[^0-9]+", text)
    return tuple((0, int(one), "") if one[0] in "0123456789" else (1, 0, one) for one in parts)


def _split(tag: str) -> tuple[tuple[int, ...], str]:
    """The numbers of the version, and what follows. `1_2` is a version as well as `1.2`."""
    found = _DOTTED.search(tag) or re.search(_NUMBER, tag)
    if not found:
        return (), tag
    return tuple(int(one) for one in re.split(r"[._]", found[0])), tag[found.end() :]


def key(tag: str) -> tuple:
    """Sorts tags: v0.10.0 > v0.9.10, v1.0.0 > v1.0.0-rc1, and v1.0 is the same as v1.0.0."""
    numbers, rest = _split(tag)
    while numbers and numbers[-1] == 0:
        numbers = numbers[:-1]
    return numbers, 0 if _EARLY.search(rest) else 1, _natural(rest.lower())


def branch_version(branch: str, project: str = "") -> tuple[int, ...]:
    """(3, 5) for the branch `3.5.x`, `v3.5`, `release/3.5` or `3.5-stable`, and () for `main`.
    `project` is what stands before the version in the tags, such as `openssl-`. A number alone
    counts only with `.x`, because `release/3` can be anything."""
    found = re.fullmatch(
        rf"(?:{_WORD}[/_-]){{0,2}}(?:{re.escape(project)})?v?"
        rf"(?:({_NUMBER}(?:[._]{_NUMBER})+)(?:[._]x)?|({_NUMBER})[._]x)(?:[/_-]{_WORD})?",
        branch,
        re.IGNORECASE,
    )
    return tuple(int(one) for one in re.split(r"[._]", found[1] or found[2])) if found else ()


def _form(pattern: str) -> tuple[str, bool]:
    """What stands before the version in `openssl-*` or `openssl-3.5.*`, and whether the pattern
    says a version itself."""
    head = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
    project = re.sub(r"[vV]?[0-9._]*$", "", head)
    # `NSS_*`: the sign belongs to the name when no version follows it.
    if not re.search(r"[0-9]", head[len(project) :]):
        project = re.sub(r"[vV]$", "", head)
    rest = pattern[len(project) :]
    return project, rest == pattern == head or bool(re.search(r"[0-9]", rest))


def pick(
    releases: list[dict], tags: list[str], pattern: str, current_tag: str, branch: str = ""
) -> dict | None:
    """The release or tag with the highest version, because the newest one can be a repair of an
    old version. Without a pattern only tags that are a plain version count.

    An old line is compared with its own past: not the branch `3.5.x` with 3.6.0, and not the new
    tag 3.5.4. A pattern that says a version itself is stronger than the name of the branch.
    Drafts never count, and prereleases only when the pattern asks for them."""
    exact = bool(pattern) and not re.search(r"[*?\[]", pattern)
    early = exact or bool(_EARLY.search(pattern))
    project, says_version = _form(pattern) if pattern else ("", False)

    def matches(tag: str) -> bool:
        return bool(fnmatchcase(tag, pattern) if pattern else _PLAIN.fullmatch(tag))

    def own_key(tag: str) -> tuple:
        return key(tag.removeprefix(project))

    found: dict[str, dict] = {tag: {"tag_name": tag} for tag in tags}
    for release in releases:
        tag = str(release.get("tag_name", ""))
        if release.get("draft") or release.get("prerelease") and not early:
            found.pop(tag, None)
        else:
            found[tag] = release
    names = [tag for tag in found if matches(tag) and tag != current_tag]
    if not early:
        names = [tag for tag in names if own_key(tag)[1]]

    if current_tag:
        # `v3` moves when the tags have more numbers, and says nothing. `engines-9` is a version.
        counts = max((len(_split(tag.removeprefix(project))[0]) for tag in names), default=0)
        numbers = _split(current_tag.removeprefix(project))[0]
        same_form = matches(current_tag) if says_version else (
            current_tag.startswith(project)
            and (bool(project) or re.match(r"[vV]?[0-9]", current_tag) is not None)
        )
        if numbers and same_form and (len(numbers) > 1 or counts == 1):
            names = [tag for tag in names if own_key(tag) < own_key(current_tag)]
    elif not says_version and (line := branch_version(branch, project)):
        names = [tag for tag in names if own_key(tag)[0][: len(line)] <= line]
    # `v2` moves, and v2.0.0 is the release.
    return found[
        max(names, key=lambda tag: (own_key(tag), len(_split(tag)[0]), tag))
    ] if names else None
