"""Docs drift: examples and README stay valid against the shipped interface (RM.4).

Every ``uses:`` of this action in ``examples/*.yml`` and in README fenced code
blocks is checked against the inputs of the matching action (main, compare,
attach, rollup), and the README Inputs table is checked against ``action.yml``
names and defaults.
"""

from __future__ import annotations

import re
import string
from pathlib import Path

import pytest

from conftest import ROOT

yaml = pytest.importorskip("yaml")

MAIN = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
COMPARE = yaml.safe_load((ROOT / "compare" / "action.yml").read_text(encoding="utf-8"))
ATTACH = yaml.safe_load((ROOT / "attach" / "action.yml").read_text(encoding="utf-8"))

MAIN_INPUTS = set(MAIN["inputs"])
_INPUTS_BY_SUB = {
    "compare": set(COMPARE["inputs"]),
    "attach": set(ATTACH["inputs"]),
}

_LOCAL_USES_RE = re.compile(r"\./(?P<sub>compare|attach|rollup)?/?\Z")
_REMOTE_USES_RE = re.compile(r"mingulov/pkcs11-check-action(?P<sub>/compare|/attach|/rollup)?@.+\Z")
# Local alternative is single-segment on purpose: unknown ./foo must be captured
# (so _check_calls fails loud), while nested helpers (./.github/actions/...)
# and third-party steps (no ./ prefix) stay out of scope.
_USES_LINE_RE = re.compile(
    r"^\s*(?:-\s+)?uses\s*:\s*[\"']?"
    r"(?P<ref>\./[^/\s\"'#]*/?(?=[\s\"'#]|$)|mingulov/pkcs11-check-action[^\s\"']*)",
    re.MULTILINE,
)
_FENCE_RE = re.compile(r"^```(?P<lang>[^\n]*)\n(?P<body>.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)


_ROLLUP_INPUTS: set[str] | None = None


def _inputs_for_sub(sub: str | None) -> set[str]:
    """Inputs of the main action (falsy sub) or one sub-action.

    Rollup loads lazily so collecting this module never requires
    rollup/action.yml to exist.
    """
    if sub == "rollup":
        global _ROLLUP_INPUTS
        if _ROLLUP_INPUTS is None:
            doc = yaml.safe_load((ROOT / "rollup" / "action.yml").read_text(encoding="utf-8"))
            _ROLLUP_INPUTS = set(doc["inputs"])
        return _ROLLUP_INPUTS
    return _INPUTS_BY_SUB.get(sub or "", MAIN_INPUTS)


def _inputs_for_uses(uses: str) -> set[str] | None:
    """Inputs of the action a `uses:` value refers to; None when not ours."""
    if not isinstance(uses, str):
        return None
    uses = uses.strip()
    match = _LOCAL_USES_RE.match(uses)
    if match:
        return _inputs_for_sub(match.group("sub"))
    match = _REMOTE_USES_RE.match(uses)
    if match:
        return _inputs_for_sub((match.group("sub") or "").lstrip("/"))
    return None


def _calls_in_doc(doc: object) -> list[tuple[object, object]]:
    """(uses, with) of every step in a workflow doc or a step-list fragment."""
    if isinstance(doc, dict):
        steps = [
            step
            for job in (doc.get("jobs") or {}).values()
            if isinstance(job, dict)
            for step in (job.get("steps") or [])
        ]
    elif isinstance(doc, list):
        steps = doc
    else:
        return []
    return [
        (step.get("uses"), step.get("with") or {})
        for step in steps
        if isinstance(step, dict) and "uses" in step
    ]


def _check_calls(doc: object, source: str, where: str) -> int:
    """Check our calls in one parsed doc; return how many were found."""
    refs = _USES_LINE_RE.findall(source)
    for ref in refs:
        assert _inputs_for_uses(ref) is not None, (
            f"{where}: {ref} looks like this action but matches no known uses: form"
        )
    calls = [(u, w) for u, w in _calls_in_doc(doc) if _inputs_for_uses(u) is not None]
    assert len(calls) == len(refs), (
        f"{where}: walked {len(calls)} calls but the text names {len(refs)}"
    )
    for uses, with_ in calls:
        assert isinstance(with_, dict), f"{where}: {uses} has a non-mapping with:"
        unknown = sorted(set(with_) - _inputs_for_uses(uses))
        assert not unknown, f"{where}: {uses} has unknown with: keys {unknown}"
    return len(calls)


def test_examples_inputs_exist():
    total = 0
    for path in sorted((ROOT / "examples").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        total += _check_calls(yaml.safe_load(text), text, path.name)
    assert total > 0


def test_readme_blocks_inputs_exist():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    bodies = [
        match.group("body") for match in _FENCE_RE.finditer(readme)
        if match.group("lang").strip() in ("yaml", "yml")
    ]
    assert bodies, "no yaml blocks in README"
    total = 0
    for number, body in enumerate(bodies, 1):
        try:
            doc = yaml.safe_load(body)
        except yaml.YAMLError as exc:
            pytest.fail(f"README block {number} is not parseable YAML: {exc}")
        total += _check_calls(doc, body, f"README block {number}")
    assert total > 0


def _split_table_row(line: str) -> list[str]:
    """Split a Markdown table row on pipes, GitHub-style.

    Rows are split into cells before code spans are read: every unescaped
    `|` splits, even inside backticks, and `\\|` is content (the backslash
    is dropped) everywhere. A backslash escapes the next punctuation char,
    so `\\\\|` still ends the cell.
    """
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    cells, buf = [], []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char == "\\" and i + 1 < n and text[i + 1] in string.punctuation:
            buf.append(text[i + 1])
            i += 2
        elif char == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
        else:
            buf.append(char)
            i += 1
    cells.append("".join(buf).strip())
    return cells


def _is_separator(cells: list[str]) -> bool:
    return bool(cells) and all(
        re.fullmatch(r":?-{1,}:?", cell.strip()) for cell in cells
    )


def _readme_inputs_table(readme: str) -> tuple[list[str], list[list[str]]]:
    lines = readme.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "## Inputs")
    raw = []
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        if line.strip().startswith("|"):
            raw.append(line)
        elif raw:
            break
    assert len(raw) >= 3, "README Inputs table missing or truncated"
    header = _split_table_row(raw[0])
    assert _is_separator(_split_table_row(raw[1])), "Inputs table has no separator row"
    return header, [_split_table_row(line) for line in raw[2:]]


def _strip_code_span(cell: str) -> str:
    match = re.fullmatch(r"(`+)([^`]*)\1", cell.strip(), flags=re.DOTALL)
    return match.group(2) if match else cell.strip()


def _table_default(cell: str) -> str | None:
    if cell.strip() == "required":
        return None
    text = _strip_code_span(cell)
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    return text


def test_readme_inputs_table_matches_action():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    header, rows = _readme_inputs_table(readme)
    assert header == ["Input", "Default", "Meaning"]
    table = {}
    for cells in rows:
        assert len(cells) == 3, f"Inputs table row with {len(cells)} cells: {cells}"
        table[_strip_code_span(cells[0])] = _table_default(cells[1])
    assert len(rows) == len(MAIN["inputs"]), "Inputs table row count drifted"
    assert sorted(table) == sorted(MAIN["inputs"])
    for name, spec in MAIN["inputs"].items():
        expected = spec.get("default")
        assert table[name] == expected, (
            f"Inputs table default for {name}: {table[name]!r} != action.yml {expected!r}"
        )


def test_uses_line_matcher_scope():
    """Unknown single-segment locals are captured; foreign uses: are not."""
    known = ["./", "./compare", "./compare/", "./attach"]
    for ref in known:
        assert _USES_LINE_RE.findall(f"      - uses: {ref}\n") == [ref], ref
    # Unknown locals (e.g. a future ./rollup) must be captured so they fail loud.
    assert _USES_LINE_RE.findall("      - uses: ./bogus-action\n") == ["./bogus-action"]
    assert _USES_LINE_RE.findall("      - uses: ./rollup\n") == ["./rollup"]
    assert _inputs_for_uses("./bogus-action") is None
    # Third-party, docker, and nested-local helpers stay out of scope.
    foreign = [
        "actions/checkout@v7",
        "actions/download-artifact@v8",
        "docker://alpine:3.21",
        "./.github/actions/setup-openssl",
    ]
    for ref in foreign:
        assert _USES_LINE_RE.findall(f"      - uses: {ref}\n") == [], ref


def test_unknown_local_uses_fails_loud():
    doc = {"jobs": {"t": {"steps": [{"uses": "./bogus-action", "with": {"x": 1}}]}}}
    with pytest.raises(AssertionError, match="matches no known uses: form"):
        _check_calls(doc, "- uses: ./bogus-action\n", "synthetic")


def test_readme_where_it_runs_covers_runners():
    # R2.2: hosted Linux/macOS/Windows, ARM64, containers, self-hosted; GHES
    # unsupported with the reason.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("## Where it runs")
    section = readme[start:readme.index("## ", start + 1)]
    for needle in ("Linux", "macOS", "Windows", "ARM64", "container", "Self-hosted"):
        assert needle in section, needle
    assert "GitHub Enterprise Server" in section
    assert "untested" in section  # the reason GHES is unsupported
    alpine = next(line for line in section.splitlines() if "Alpine" in line)
    assert "Unsupported" not in alpine


def test_links_between_the_documents_work():
    files = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").glob("*.md"))]

    def anchors(path: Path) -> set[str]:
        titles = re.findall(r"^#+ (.+)$", path.read_text(encoding="utf-8"), re.MULTILINE)
        return {re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in titles}

    bad = []
    for path in files:
        for target in re.findall(r"\]\((?!https?:)([^)\s]+)\)", path.read_text(encoding="utf-8")):
            name, _, anchor = target.partition("#")
            linked = (path.parent / name).resolve() if name else path
            if not linked.exists() or (anchor and anchor not in anchors(linked)):
                bad.append(f"{path.name}: {target}")
    assert bad == []


def _emitted_vectors_values() -> set[str]:
    """Values the code can emit for the `vectors` output.

    vplan/vfetch write ``vectors: <value>`` in scripts/vectors.py (vfetch
    writes nothing when the download fails, so the output falls back to
    vplan's ``missing``); the action output falls back to ``none`` when
    neither step ran (the ``|| 'none'`` in the output value expression).
    """
    emitted = set()
    source = (ROOT / "scripts" / "vectors.py").read_text(encoding="utf-8")
    for line in source.splitlines():
        if '"vectors"' not in line or ":" not in line:
            continue
        for single, double in re.findall(r"'([a-z]+)'|\"([a-z]+)\"", line.split(":", 1)[1]):
            emitted.add(single or double)
    value_expr = MAIN["outputs"]["vectors"]["value"]
    emitted.update(re.findall(r"'([a-z]+)'", value_expr))
    assert {"none", "present", "restored", "fetched", "missing"} <= emitted, (
        f"vectors emission extraction is stale, found only {sorted(emitted)}"
    )
    return emitted


def test_vectors_output_description_names_every_emitted_value():
    description = MAIN["outputs"]["vectors"]["description"]
    missing = [
        value
        for value in sorted(_emitted_vectors_values())
        if not re.search(rf"\b{re.escape(value)}\b", description)
    ]
    assert not missing, f"vectors description omits emitted value(s) {missing}: {description!r}"


def test_profiles_counts_cite_the_pinned_version():
    """The counts of the Profiles section belong to the version that the Quick start pins.

    So a new pkcs11-check release cannot move the pin and leave old counts behind.
    """
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    cited = re.search(r"counts are for pkcs11-check (\d+\.\d+\.\d+)", readme)
    assert cited, "Profiles section cites no pkcs11-check version"
    pinned = re.search(r'pkcs11-check-version: "([^"]+)"', readme)
    assert pinned, "the Quick start pins no pkcs11-check version"
    assert cited.group(1) == pinned.group(1)


def test_table_parser_handles_escaped_pipes():
    assert _split_table_row("| `a` | x\\|y | z |") == ["`a`", "x|y", "z"]
    assert _split_table_row("| `a|b` | c |") == ["`a", "b`", "c"]
    assert _split_table_row("| ``a`b|c`` | d |") == ["``a`b", "c``", "d"]
    assert _split_table_row("| `a\\|b` | c |") == ["`a|b`", "c"]
    assert _split_table_row("| a\\\\|b | c |") == ["a\\", "b", "c"]
    assert _split_table_row("| `a|b | c |") == ["`a", "b", "c"]
    assert _split_table_row("`a` | b") == ["`a`", "b"]
