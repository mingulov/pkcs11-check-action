"""findings.py: what each failed test found, and the starter file for known-failures."""

from __future__ import annotations

import tomllib

import findings

import report
from conftest import make_test_report


def classified(nodeid: str, when: str = "call", **fields) -> dict:
    row = {
        "reason": "accepted_invalid", "outcome": "fail", "severity": "HIGH", "kind": "crypto",
        "summary": f"{nodeid}: accepted", "spec_ref": "PKCS#11 v3.2 section 5.1",
        "operation": None, "mechanism": "CKM_AES_CBC", "expected_ckr": ["CKR_DATA_INVALID"],
        "actual_ckr": "CKR_OK", "params": {"bits": "128"},
    } | fields
    record = make_test_report(nodeid, "failed", when)
    record["user_properties"] = [["pkcs11_classification", row]]
    return record


def test_reads_what_the_tool_found():
    (one,) = findings.read_findings([classified("a.py::t")])
    assert (one.nodeid, one.severity) == ("a.py::t", "HIGH")
    assert one.text == "a.py::t: accepted"
    assert one.standard == "PKCS#11 v3.2 section 5.1"


def test_failure_without_a_classification_has_the_message_of_its_exception():
    record = make_test_report("a.py::t", "failed")
    record["longrepr"] = {"reprcrash": {"message": "ValueError: bad\n  second line"}}
    (one,) = findings.read_findings([record])
    assert (one.text, one.severity, one.record) == ("ValueError: bad second line", "", None)


def test_the_worst_of_several_classifications_is_shown():
    record = classified("a.py::t", severity="LOW", summary="small")
    record["user_properties"][0][1] = [
        record["user_properties"][0][1],
        {"severity": "CRITICAL", "outcome": "fail", "summary": "large", "reason": "wrong_result"},
    ]
    (one,) = findings.read_findings([record])
    assert (one.severity, one.text) == ("CRITICAL", "large")
    # The tool never matches a test with two classifications.
    assert one.record is None


def test_odd_records_are_no_error():
    records = [
        {}, {"$report_type": "TestReport", "outcome": "failed"},
        make_test_report("a.py::t", "passed"),
        make_test_report("b.py::t", "failed") | {"user_properties": "x", "longrepr": 3},
        make_test_report("c.py::t", "failed") | {"user_properties": [["pkcs11_classification", 1]]},
    ]
    assert [one.nodeid for one in findings.read_findings(records)] == ["b.py::t", "c.py::t"]


def test_groups_have_the_worst_first_then_the_largest():
    found = findings.read_findings([
        classified("a.py::low", severity="LOW"),
        classified("a.py::one", severity="HIGH"),
        classified("a.py::two[1]", severity="HIGH"),
        classified("a.py::two[2]", severity="HIGH"),
        classified("a.py::worst", severity="CRITICAL"),
    ])
    groups = findings.group(found, report._function_of)
    assert [(g.function, len(g.nodeids)) for g in groups] == [
        ("a.py::worst", 1), ("a.py::two", 2), ("a.py::one", 1), ("a.py::low", 1),
    ]


def test_starter_file_names_the_failure_as_the_tool_compares_it():
    text, left = findings.known_failures_toml(
        findings.read_findings([classified('a.py::t["\\x"]')]), "not reviewed yet"
    )
    doc = tomllib.loads(text)
    assert left == []
    assert doc["version"] == 1
    assert doc["case"] == [{
        "nodeid": 'testcases/a.py::t["\\x"]', "note": "not reviewed yet",
        "reason": "accepted_invalid", "kind": "crypto", "mechanism": "CKM_AES_CBC",
        "actual_ckr": "CKR_OK", "expected_ckr": ["CKR_DATA_INVALID"], "params": {"bits": "128"},
    }]


def test_starter_file_leaves_out_what_the_tool_never_matches():
    found = findings.read_findings([
        classified("a.py::crash", reason="crash"),
        classified("a.py::setup", when="setup"),
        classified("a.py::odd", mechanism="tab\there"),
        make_test_report("a.py::plain", "failed"),
    ])
    text, left = findings.known_failures_toml(found, "n")
    assert left == ["a.py::crash", "a.py::setup", "a.py::odd", "a.py::plain"]
    assert "case" not in tomllib.loads(text)


def test_a_path_in_a_message_starts_at_the_test_folder():
    text = findings._one_line(
        "C_FindObjectsInit: CKR_GENERAL_ERROR\n"
        "../../_temp/venv/lib/python3.13/site-packages/pkcs11_check/testcases/test_a.py:10: in f"
    )
    assert text == "C_FindObjectsInit: CKR_GENERAL_ERROR testcases/test_a.py:10: in f"


def test_the_shortened_path_leaves_room_for_the_message():
    path = "/x" * 400 + "/site-packages/pkcs11_check/testcases/test_a.py"
    assert findings._one_line(path + " the end") == "testcases/test_a.py the end"
