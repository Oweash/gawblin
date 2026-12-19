"""Validate the in-memory Gitleaks report for private processing."""

import json
import re
from dataclasses import dataclass

from gawblin.redact import mask_secret

MAX_REPORT_BYTES = 16 * 1024 * 1024
_MAX_FINDINGS = 10_000
_MAX_METADATA = 4_096
_MAX_SECRET = 65_536
_MAX_LINE = 2**31 - 1
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.ASCII)


class ReportError(ValueError):
    def __init__(self) -> None:
        super().__init__("invalid Gitleaks report")


@dataclass(repr=False)
class Finding:
    """Private finding. The history API still consumes this representation."""

    rule_id: str
    file: str
    start_line: int
    commit: str | None
    fingerprint: str
    secret_masked: str
    provider: str | None
    in_history_only: bool
    secret: str | None = None
    start_column: int | None = None


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ReportError()
        fields[key] = value
    return fields


def _reject_constant(_value: str) -> None:
    raise ReportError()


def _read_json(payload: bytes) -> object:
    try:
        return json.loads(
            payload.decode("utf-8"), object_pairs_hook=_unique_fields,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        pass
    # JSON and codec exceptions can retain the original input.
    raise ReportError()


def _text(value: object, limit: int = _MAX_METADATA) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ReportError()
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ReportError()
    return value


def parse_report(payload: bytes) -> list[Finding]:
    """Accept only a bounded UTF-8 array of valid findings."""
    if not isinstance(payload, bytes) or len(payload) > MAX_REPORT_BYTES:
        raise ReportError()
    data = _read_json(payload)
    if not isinstance(data, list) or len(data) > _MAX_FINDINGS:
        raise ReportError()

    findings: list[Finding] = []
    for entry in data:
        if not isinstance(entry, dict):
            raise ReportError()
        secret = _text(entry.get("Secret"), _MAX_SECRET)
        rule_id = _text(entry.get("RuleID"))
        file = _text(entry.get("File"))
        fingerprint = _text(entry.get("Fingerprint", ""))
        commit = _text(entry.get("Commit", ""))
        line = entry.get("StartLine")
        column = entry.get("StartColumn")
        if type(line) is not int or not 1 <= line <= _MAX_LINE:
            raise ReportError()
        if column is not None and (type(column) is not int or not 0 <= column <= _MAX_LINE):
            raise ReportError()
        if commit and not _COMMIT.fullmatch(commit):
            raise ReportError()

        findings.append(Finding(
            rule_id=rule_id,
            file=file,
            start_line=line,
            commit=commit or None,
            fingerprint=fingerprint,
            secret_masked=mask_secret(secret),
            provider=None,
            in_history_only=False,
            secret=secret or None,
            start_column=column or None,
        ))
    return findings
