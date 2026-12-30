"""fold.py: the page with closed parts."""

from __future__ import annotations

from fold import fold
from test_report_summary import _ctx

import report

PAGE = r"""## m.so

7 passed · 2 failed

### Since M 1.0

**1 worse** · 0 gone

**Worse**

- a

<details><summary>Better (1)</summary>

### not a part

</details>

### Problems: 2 causes for 2 tests

- one
- two

### Module and token

M \<x\> & `C_Sign` · version\_2

````text
### also not a part
````

### Nothing more

all fine
"""


def test_each_part_is_closed_with_its_counts_outside():
    assert fold(PAGE.splitlines()[2:]) == [
        "7 passed · 2 failed", "",
        "<details><summary><b>Since M 1.0</b> · <b>1 worse</b> · 0 gone</summary>", "",
        "", "**Worse**", "", "- a", "",
        "<details><summary>Better (1)</summary>", "", "### not a part", "", "</details>",
        "", "</details>", "",
        "<details><summary><b>Problems: 2 causes for 2 tests</b></summary>", "",
        "- one", "- two", "", "</details>", "",
        "<details><summary><b>Module and token</b> · M &lt;x&gt; &amp; <code>C_Sign</code>"
        " · version_2</summary>", "",
        "", "````text", "### also not a part", "````", "", "</details>", "",
        "<b>Nothing more</b> · all fine", "",
    ]


def test_a_title_a_list_or_a_long_line_stays_inside():
    for line in ("**Worse**", "- a", "| a |", "<details>", "x" * 241):
        assert fold(["### T", "", line])[0] == "<details><summary><b>T</b></summary>"
    assert fold(["### T", "", "two", "lines"])[0] == "<details><summary><b>T</b></summary>"


def test_a_page_without_parts_does_not_change():
    assert fold(["a", "", "b"]) == ["a", "", "b"]


def test_the_summary_can_be_folded_or_full():
    folded = report.build_summary(_ctx(page=PAGE, summary="folded"))
    full = report.build_summary(_ctx(page=PAGE, summary="full"))
    assert "<summary><b>Problems: 2 causes" in folded and "### Problems" not in folded
    assert "### Problems: 2 causes" in full


def test_a_hidden_summary_still_shows_what_is_wrong():
    fine = {"summary": "false", "verdict": (0, "clean"), "result": "findings"}
    assert not report.worth_showing(_ctx(**fine))
    assert report.worth_showing(_ctx(**fine | {"verdict": (1, "regressions")}))
    assert report.worth_showing(_ctx(**fine | {"result": "error"}))
    assert report.worth_showing(_ctx(**fine | {"summary": "folded"}))
