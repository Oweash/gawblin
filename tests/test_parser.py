"""Private in-memory Gitleaks JSON parsing."""

import pytest
from test_scan_boundary import payload, row

from gawblin.parser import MAX_REPORT_BYTES, Finding, ReportError, parse_report


def test_parse_findings_in_memory(lab):
    secret = lab.fake_token("ghp_", 16)
    other = lab.fake_token("", 4)
    first, second = parse_report(payload(
        row(secret),
        row(other, File="other.txt", Commit="", StartLine=3, Fingerprint="second"),
    ))
    assert isinstance(first, Finding)
    if first.secret != secret or second.secret != other:
        pytest.fail("private parser lost a detected value", pytrace=False)
    lab.require_safe_evidence(repr(first), repr(second))
    assert first.secret_masked == "ghp_****"
    assert first.rule_id == "generic-api-key"
    assert first.file == "src/config.py"
    assert first.fingerprint == "reference"
    assert second.start_line == 3
    assert second.commit is None
    assert second.secret_masked == "****"


def test_parse_empty_report():
    assert parse_report(b"[]") == []


@pytest.mark.parametrize("data", [b'{}', b'[null]', b'[{"a":1,"a":2}]', b'[NaN]', b'["\\udcff"]'])
def test_parse_rejects_wrong_shape_and_invalid_json(data):
    with pytest.raises(ReportError, match="invalid Gitleaks report") as caught:
        parse_report(data)
    assert caught.value.__context__ is None


def test_parse_rejects_oversize_data():
    with pytest.raises(ReportError):
        parse_report(b" " * (MAX_REPORT_BYTES + 1))


@pytest.mark.parametrize("fields", [
    {"Commit": "invalid"},
    {"Secret": None},
    {"Secret": "\udcff"},
    {"File": "a" * 4097},
    {"StartLine": 2**31},
])
def test_parse_rejects_invalid_report_fields(fields):
    with pytest.raises(ReportError):
        parse_report(payload(row("sample", **fields)))
