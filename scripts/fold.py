"""Fold the parts of a page, so that only the counts and the titles are open. Stdlib only."""

from __future__ import annotations

import html
import re

#: A first line up to this length goes beside the title.
_LEAD = 240
_MARK = re.compile(r"\\([^A-Za-z0-9\s])|\*\*(.+?)\*\*|`([^`]*)`")


def _html(text: str) -> str:
    """One line of Markdown for <summary>, where GitHub does not read Markdown."""
    out, at = "", 0
    for found in _MARK.finditer(text):
        out += html.escape(html.unescape(text[at : found.start()]), quote=False)
        sign, bold, code = found.groups()
        if sign is not None:
            out += html.escape(sign, quote=False)
        elif bold is not None:
            out += f"<b>{_html(bold)}</b>"
        else:
            out += f"<code>{html.escape(code, quote=False)}</code>"
        at = found.end()
    return out + html.escape(html.unescape(text[at:]), quote=False)


def _lead(body: list[str]) -> str:
    """The first paragraph when it is one short line of text, such as the counts of a part."""
    if not body or (len(body) > 1 and body[1].strip()):
        return ""
    line = body[0]
    block = line.startswith(("- ", "* ", "|", "<", ">", "#", "```", "    "))
    only_bold = re.fullmatch(r"\*\*[^*]+\*\*", line)  # The title of the list below it.
    return "" if block or only_bold or len(line) > _LEAD else line


def _part(title: str, body: list[str]) -> list[str]:
    while body and not body[0].strip():
        body = body[1:]
    while body and not body[-1].strip():
        body = body[:-1]
    lead = _lead(body)
    said = f"<b>{_html(title)}</b>" + (f" · {_html(lead)}" if lead else "")
    rest = body[1:] if lead else body
    if not any(line.strip() for line in rest):
        return [said, ""]
    return [f"<details><summary>{said}</summary>", "", *rest, "", "</details>", ""]


def fold(lines: list[str]) -> list[str]:
    """Each part that begins with `### ` as a closed block. What stands before stays open."""
    out: list[str] = []
    title, body = "", []
    fence, depth = "", 0
    for line in lines:
        mark = re.match(r"\s*(`{3,}|~{3,})", line)
        if mark and not fence:
            fence = mark[1]
        elif mark and mark[1].startswith(fence) and line.strip() == mark[1]:
            fence = ""
        elif not fence:
            if depth == 0 and line.startswith("### "):
                out += _part(title, body) if title else body
                title, body = line[4:].strip(), []
                continue
            depth += line.count("<details>") - line.count("</details>")
        body.append(line)
    return out + (_part(title, body) if title else body)
