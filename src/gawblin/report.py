"""Report rendering for gawblin (Task 7, M3).

Produces Markdown and JSON reports from classified findings.
No full secret value ever appears in output (R1).
"""

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from gawblin.detection import Confidence, detect, provider_display_name
from gawblin.parser import Finding
from gawblin.provider_status import (
    KeyReference,
    ProviderConfig,
    ProviderStatus,
    StatusAdapter,
    lookup_status,
    resolve_key_reference,
)
from gawblin.providers import Provider, load_providers, verified_value
from gawblin.redact import MetadataFilter, mask_secret
from gawblin.review import Review, ReviewError, ReviewEvidence
from gawblin.triage import FindingContext, assess_priority, assess_severity

_DISCLAIMER = "rewriting history does not make an exposed key safe; rotate the key"
_UNKNOWN = "unknown"
_UNREMEDIATED = "unremediated"
_NOT_CHECKED = "not-checked"
_HISTORY_REWRITE_FIELD = "history_rewrite"
_HISTORY_REWRITE_LABEL = "History rewrite"
HistoryRewriteStatus = Literal["rewritten", "failed", "no-actionable-findings"]
PRIORITIES = ("high", "medium", "low")
REVIEW_GUIDE = {
    "false-positive": "A maintainer found a placeholder, fixture, or other match that is not a credential.",
    "confirmed-credential": "A maintainer confirmed this was a real credential.",
    "unreviewed": "No decision about whether this match is a credential.",
    "activity": "Activity reflects a dated provider record. Unknown means no such verdict was recorded.",
    "priority": "Review order based on evidence, path context, and supplied visibility. It does not verify a credential.",
    "provider": "A rule hint is an attribution from scanner metadata. A classifier match retains the stated confidence.",
}
_GUIDE_LABELS = ("False positive", "Confirmed credential", "Unreviewed", "Activity", "Priority", "Provider")


@dataclass(frozen=True)
class SafeFinding:
    rule_id: str | None
    file: str
    start_line: int | None
    commit: str | None
    fingerprint: str
    secret_masked: str
    provider: str | None
    in_history_only: bool
    confidence: Confidence | None
    status: str | None
    rotation_steps: tuple[str, ...] = ()
    console_url: str = ""
    last_verified: str = ""
    live_status: str | None = None
    finding_id: str | None = None
    start_column: int | None = None
    credential_status: str | None = None
    activity_status: str | None = None
    review_evidence: ReviewEvidence | None = None
    priority: str | None = None
    priority_reason: str | None = None
    path_context: str | None = None
    provider_name: str | None = None
    provider_basis: str | None = None
    credential_type: str | None = None
    provider_status: ProviderStatus | None = None


def _activity_order(finding: SafeFinding) -> int:
    if finding.credential_status == "false-positive":
        return 3
    if finding.provider_status is None:
        return 1
    return 0 if finding.provider_status.state == "active" and finding.provider_status.match_quality == "credential-linked" else 1


def select_view(
    findings: list[SafeFinding], *, reviewed_only: bool, priority: str,
) -> list[SafeFinding]:
    selected = [
        finding for finding in findings
        if (not reviewed_only or finding.review_evidence is not None)
        and (priority == "all" or finding.priority == priority)
    ]
    order = {value: index for index, value in enumerate(PRIORITIES)}
    return sorted(selected, key=lambda finding: (
        _activity_order(finding),
        order.get(finding.priority or "", len(order)),
    ))


def _finding_id(item: Finding) -> str | None:
    if not item.commit or not item.file:
        return None
    locator = (item.commit, item.file, item.start_line, item.start_column, item.rule_id)
    return hashlib.sha256(json.dumps(locator, separators=(",", ":")).encode("ascii")).hexdigest()


def prepare_findings(
    findings: list[Finding], providers: dict[str, Provider], *,
    reviews: Mapping[str, Review] | None = None, exposure: str = "unknown",
) -> list[SafeFinding]:
    """Classify before releasing only reportable, sanitized values."""
    sanitize = MetadataFilter(item.secret for item in findings if item.secret).text
    status = sanitize(_UNREMEDIATED) or None
    live_status = sanitize(_NOT_CHECKED) or None
    safe: list[SafeFinding] = []
    ids = [_finding_id(item) for item in findings]
    counts = Counter(ids)
    pending = dict(reviews or {})
    for item, identifier in zip(findings, ids):
        classification = detect(item)
        if classification.suppressed:
            continue
        info = providers.get(classification.provider) if classification.provider else None
        steps: tuple[str, ...] = ()
        console = verified = ""
        if info:
            steps = tuple(
                text for step in info.rotation_steps
                if verified_value(step) and (text := sanitize(step))
            )
            if verified_value(info.console_url):
                console = sanitize(info.console_url)
            if verified_value(info.last_verified):
                verified = sanitize(info.last_verified)
        secret_masked = sanitize(mask_secret(item.secret or "")) or sanitize("****")
        finding_id = sanitize(identifier) if counts[identifier] == 1 else ""
        review = pending.pop(finding_id, None)
        evidence = review.evidence if review else None
        credential = review.credential_status if review else "unreviewed"
        activity = review.activity_status if review else _UNKNOWN
        assessment = assess_priority(item.file, item.secret or "", classification.confidence, credential, activity, exposure)
        priority, priority_reason = assessment.priority, assessment.reason
        if classification.provider:
            name = provider_display_name(classification.provider) or classification.provider
            basis = classification.basis
        else:
            name, basis = "Unknown", _UNKNOWN
        if evidence and not all(sanitize(str(value)) for value in (
            credential, activity, evidence.source, evidence.observed_on,
            f"{evidence.source} ({evidence.observed_on})",
            *((evidence.reference,) if evidence.reference is not None else ()),
        )):
            raise ReviewError("maintainer review contains unsafe evidence")
        safe.append(SafeFinding(
            rule_id=sanitize(item.rule_id or _UNKNOWN) or None,
            file=sanitize(item.file),
            start_line=item.start_line if sanitize(str(item.start_line)) else None,
            commit=sanitize(item.commit) or None,
            fingerprint=sanitize(item.fingerprint),
            secret_masked=secret_masked,
            provider=sanitize(classification.provider or _UNKNOWN) or None,
            in_history_only=item.in_history_only,
            confidence=classification.confidence if sanitize(classification.confidence) else None,
            status=status,
            rotation_steps=steps,
            console_url=console,
            last_verified=verified,
            live_status=live_status,
            finding_id=finding_id or None,
            start_column=item.start_column if sanitize(str(item.start_column)) else None,
            credential_status=sanitize(credential) or None,
            activity_status=sanitize(activity) or None,
            review_evidence=evidence,
            priority=sanitize(priority) or None,
            priority_reason=sanitize(priority_reason) or None,
            path_context=sanitize(assessment.context) or None,
            provider_name=sanitize(name) or None,
            provider_basis=sanitize(basis) or None,
            credential_type=sanitize(classification.credential_type) or None,
        ))
    if pending:
        raise ReviewError("maintainer review ID is missing or ambiguous in this scan")
    return safe


def exit_code(findings: list[SafeFinding]) -> int:
    """Return 0 if no findings, 1 if any findings exist."""
    return 1 if findings else 0


def select_rewrite_finding(
    identifier: str, detected: list[Finding], findings: list[SafeFinding], *, dry_run: bool,
) -> Finding:
    """Authorize one reportable locator. The rewrite engine consumes only its value."""
    finding = next((item for item in findings if item.finding_id == identifier), None)
    if finding is None:
        raise ReviewError("selected finding is missing or ambiguous in this scan")
    if finding.credential_status == "false-positive":
        raise ReviewError("selected finding is marked false positive")
    if not dry_run and (finding.credential_status != "confirmed-credential" or not finding.review_evidence):
        raise ReviewError("selected rewrite requires a confirmed maintainer review")
    selected = next((item for item in detected if _finding_id(item) == identifier and item.secret), None)
    if selected is None:
        raise ReviewError("selected finding has no removable value")
    value = selected.secret
    if value is None:
        raise ReviewError("selected finding has no removable value")
    excluded = {item.finding_id for item in findings if item.credential_status == "false-positive"}
    if any(item.secret == value and _finding_id(item) in excluded for item in detected):
        raise ReviewError("another occurrence of the same value is marked false positive")
    if any(item.secret and item.secret != value and value in item.secret for item in detected):
        raise ReviewError("selected value overlaps another detected finding")
    return selected


def _code_span(value: str) -> str:
    # A delimiter longer than any run within the field contains Markdown
    # punctuation without changing the rendered text.
    longest = max((len(run) for run in re.findall(r"\x60+", value)), default=0)
    fence = chr(96) * (longest + 1)
    return f"{fence} {value} {fence}"


def safe_history_rewrite(
    status: HistoryRewriteStatus, detected: list[Finding],
) -> HistoryRewriteStatus | None:
    sanitize = MetadataFilter(item.secret for item in detected if item.secret).text
    json_field = json.dumps({_HISTORY_REWRITE_FIELD: status}, indent=2).splitlines()[1]
    if all(sanitize(text) for text in (
        status, _HISTORY_REWRITE_FIELD, json_field, f"**{_HISTORY_REWRITE_LABEL}:** {status}",
    )):
        return status
    return None


def render_markdown(
    findings: list[SafeFinding], *, history_rewrite: HistoryRewriteStatus | None = None,
    scan_total: int | None = None, exposure: str | None = None,
) -> str:
    """Render findings as a Markdown report.

    Each finding gets a section with provider, rule ID, file, line,
    commit (if any), masked value, rotation steps, console URL,
    last_verified, and confidence. A fixed disclaimer appears at the end.
    """
    lines: list[str] = []
    lines.append("# gawblin Secret Scan Report")
    lines.append("")
    lines.extend(["## Reading guide", ""])
    lines.extend(f"- **{label}:** {text}" for label, text in zip(_GUIDE_LABELS, REVIEW_GUIDE.values()))
    lines.append("")
    lines.extend(["## Overview", ""])
    lines.append(f"Total findings: {len(findings)}")
    if exposure is not None:
        lines.append(f"Repository exposure: {exposure}" + (" (not supplied)" if exposure == _UNKNOWN else " (declared)"))
    if scan_total is not None:
        lines.append(f"Total in unfiltered scan: {scan_total}")
    lines.append("")
    names = _provider_counts(findings)
    if names:
        lines.extend(["**By provider name**", ""])
        lines.extend(f"- {_code_span(name)}: {count}" for name, count in names.items())
        lines.append("")
    if history_rewrite:
        lines.extend([f"**{_HISTORY_REWRITE_LABEL}:** {history_rewrite}", ""])

    if not findings:
        lines.append("No findings match this view." if scan_total else "No leaked secrets found.")
        lines.append("")
        lines.append(_DISCLAIMER)
        return "\n".join(lines)

    for i, finding in enumerate(findings, 1):
        if finding.provider_name:
            provider_display = _code_span(finding.provider_name)
            lines.extend([f"## Finding {i}: {provider_display}", "", f"- **Provider:** {provider_display}"])
        else:
            lines.extend([f"## Finding {i}", ""])
        if finding.rule_id:
            lines.append(f"- **Rule ID:** {_code_span(finding.rule_id)}")
        if finding.provider and finding.provider != _UNKNOWN:
            lines.append(f"- **Provider ID:** {_code_span(finding.provider)}")
        if finding.provider_basis:
            lines.append(f"- **Provider basis:** {finding.provider_basis}")
        lines.extend(["", "### Location", ""])
        if finding.file:
            lines.append(f"- **File:** {_code_span(finding.file)}")
        if finding.start_line is not None:
            lines.append(f"- **Line:** {finding.start_line}")
        if finding.start_column is not None:
            lines.append(f"- **Column:** {finding.start_column}")
        if finding.commit:
            lines.append(f"- **Commit:** {_code_span(finding.commit)}")
        if finding.finding_id:
            lines.append(f"- **Finding ID:** {_code_span(finding.finding_id)}")
        if finding.secret_masked:
            lines.append(f"- **Secret (masked):** {_code_span(finding.secret_masked)}")
        lines.extend(["", "### Review and status", ""])
        if finding.status:
            lines.append(f"- **Status:** {finding.status}")
        if finding.live_status:
            lines.append(f"- **Live verification:** {finding.live_status}")
        if finding.credential_status:
            lines.append(f"- **Credential status:** {finding.credential_status}")
        if finding.activity_status:
            lines.append(f"- **Activity status:** {finding.activity_status}")
            if finding.activity_status == _UNKNOWN:
                lines.append("- **Activity evidence:** No dated provider record.")
        if evidence := finding.review_evidence:
            lines.append(f"- **Maintainer evidence:** {evidence.source} ({evidence.observed_on})")
            if evidence.reference is not None:
                lines.append(f"- **Evidence reference:** {evidence.reference}")
        if finding.confidence:
            lines.append(f"- **Confidence:** {finding.confidence}")
        if finding.priority:
            lines.append(f"- **Priority:** {finding.priority}")
        if finding.priority_reason:
            lines.append(f"- **Priority reason:** {finding.priority_reason}")
        if finding.path_context:
            lines.append(f"- **Path context:** {finding.path_context}")

        if finding.rotation_steps or finding.console_url or finding.last_verified:
            lines.extend(["", "### Remediation", ""])
        if finding.rotation_steps:
            lines.append("Rotation steps:")
            for j, step in enumerate(finding.rotation_steps, 1):
                lines.append(f"{j}. {_code_span(step)}")

        if finding.console_url:
            lines.append("")
            lines.append(f"Console: {_code_span(finding.console_url)}")

        if finding.last_verified:
            lines.append("")
            lines.append(f"Provider guidance last reviewed: {_code_span(finding.last_verified)}")

        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(_DISCLAIMER)
    return "\n".join(lines)


def _provider_counts(findings: list[SafeFinding]) -> dict[str, int]:
    return dict(sorted(Counter(finding.provider_name for finding in findings if finding.provider_name).items()))


def render_json(
    findings: list[SafeFinding], *, history_rewrite: HistoryRewriteStatus | None = None,
    scan_total: int | None = None, exposure: str | None = None,
) -> str:
    """Render findings as a JSON report.

    Includes per-finding fields plus a summary block with counts
    by provider and by status.
    """
    finding_list: list[dict[str, Any]] = []
    by_provider: dict[str, int] = {}
    by_status: dict[str, int] = {}

    for finding in findings:
        entry: dict[str, Any] = {
            "provider": finding.provider,
            "rule_id": finding.rule_id,
            "file": finding.file,
            "line": finding.start_line,
            "secret_masked": finding.secret_masked,
            "status": finding.status,
            "live_status": finding.live_status,
            "confidence": finding.confidence,
        }
        if finding.commit:
            entry["commit"] = finding.commit
        if finding.start_column is not None:
            entry["column"] = finding.start_column
        if finding.finding_id:
            entry["finding_id"] = finding.finding_id
        if finding.credential_status:
            entry["credential_status"] = finding.credential_status
        if finding.activity_status:
            entry["activity_status"] = finding.activity_status
            if finding.activity_status == _UNKNOWN:
                entry["activity_evidence_status"] = "no-dated-provider-record"
        if finding.review_evidence:
            entry["review_evidence"] = asdict(finding.review_evidence)
        if finding.priority:
            entry["priority"] = finding.priority
        if finding.priority_reason:
            entry["priority_reason"] = finding.priority_reason
        if finding.path_context:
            entry["path_context"] = finding.path_context
        if finding.provider_name:
            entry["provider_name"] = finding.provider_name
        if finding.provider_basis:
            entry["provider_basis"] = finding.provider_basis
        if finding.rotation_steps:
            entry["rotation_steps"] = finding.rotation_steps
        if finding.console_url:
            entry["console_url"] = finding.console_url
        if finding.last_verified:
            entry["last_verified"] = finding.last_verified

        finding_list.append(entry)
        if finding.provider:
            by_provider[finding.provider] = by_provider.get(finding.provider, 0) + 1
        if finding.status:
            by_status[finding.status] = by_status.get(finding.status, 0) + 1

    report: dict[str, Any] = {
        "review_guide": REVIEW_GUIDE,
        "findings": finding_list,
        "summary": {
            "total": len(findings),
            "by_provider": by_provider,
            "by_provider_name": _provider_counts(findings),
            "by_status": by_status,
        },
    }
    if scan_total is not None:
        report["summary"]["scan_total"] = scan_total
    if exposure is not None:
        report["repository_exposure"] = exposure
    if history_rewrite:
        report[_HISTORY_REWRITE_FIELD] = history_rewrite
    return json.dumps(report, indent=2)


@dataclass(frozen=True)
class ScanReport:
    findings: tuple[SafeFinding, ...]
    scan_total: int
    exposure: str
    history_rewrite: HistoryRewriteStatus | None = None


def prepare_scan_report(
    detected: list[Finding], config: ProviderConfig | None,
    adapters: Mapping[str, StatusAdapter], *, exposure: str = "unknown",
    priority: str = "all", providers: dict[str, Provider] | None = None,
) -> ScanReport:
    """Prepare one safe view from local detections and scoped key metadata."""
    if priority not in ("all", *PRIORITIES):
        raise ValueError("unsupported scan priority")
    if exposure not in {"unknown", "private", "public", "shared"}:
        raise ValueError("unsupported repository exposure")
    if providers is None:
        providers = load_providers(str(Path(__file__).parent / "providers"))
    safe = prepare_findings(detected, providers, exposure=exposure)
    reportable = ((item, detection) for item in detected if not (detection := detect(item)).suppressed)
    private_values = {item.secret for item in detected if item.secret}
    sanitize = MetadataFilter(private_values).text
    blocked_accounts = config.overlapping_identities(private_values) if isinstance(config, ProviderConfig) else set()
    prepared: list[SafeFinding] = []
    status_cache: dict[KeyReference, ProviderStatus] = {}
    for finding, (item, detection) in zip(safe, reportable, strict=True):
        candidate = resolve_key_reference(item, detection, config) if config and finding.finding_id else None
        if not finding.finding_id:
            verdict = ProviderStatus(reason="ambiguous-finding")
        elif candidate is None:
            verdict = lookup_status(None, config, adapters)
        elif (candidate.provider, candidate.scope) in blocked_accounts:
            verdict = ProviderStatus(reason="management-identity-overlaps-finding")
        elif candidate.match_quality == "credential-linked" and candidate.identifier in private_values:
            verdict = ProviderStatus(reason="inventory-identifier-overlaps-finding")
        else:
            if candidate not in status_cache:
                status_cache[candidate] = lookup_status(candidate, config, adapters)
            verdict = status_cache[candidate]
        values = (verdict.state, verdict.reason, verdict.observed_at, verdict.source, verdict.match_quality)
        if any(value is not None and not sanitize(value) for value in values):
            verdict = ProviderStatus(reason="unsafe-provider-metadata")
        context = FindingContext.from_finding(item.file, item.secret or "", exposure)
        severity = assess_severity(context, detection, verdict)
        # Drop all provider metadata if a fallback itself contains a detected value.
        if any(value and not sanitize(value) for value in (
            verdict.state, verdict.reason, verdict.match_quality,
        )):
            verdict = None
        attributed = candidate is not None and verdict is not None and verdict.state != "unknown"
        prepared.append(replace(
            finding, provider_status=verdict,
            provider_basis=sanitize("provider-record" if attributed else detection.basis) or None,
            provider=sanitize(candidate.provider) or None if attributed else finding.provider,
            provider_name=sanitize(provider_display_name(candidate.provider) or candidate.provider) or None
            if attributed else finding.provider_name,
            credential_type=sanitize(candidate.credential_type) or None if attributed else finding.credential_type,
            priority=sanitize(severity.priority) or None,
            priority_reason=sanitize(severity.reason) or None,
            path_context=sanitize(severity.context) or None,
        ))
    rank = {value: index for index, value in enumerate(PRIORITIES)}
    prepared.sort(key=lambda finding: (
        _activity_order(finding), rank.get(finding.priority or "", len(rank)),
        finding.confidence != "high", finding.file, finding.start_line or 0,
        finding.start_column or 0, finding.finding_id or "",
    ))
    selected = tuple(finding for finding in prepared if priority == "all" or finding.priority == priority)
    return ScanReport(selected, len(prepared), sanitize(exposure))


def _scan_entry(finding: SafeFinding) -> dict[str, Any]:
    verdict = finding.provider_status
    return {
        "finding_id": finding.finding_id,
        "location": {
            "file": finding.file, "line": finding.start_line, "column": finding.start_column,
            "commit": finding.commit, "history_only": finding.in_history_only,
        },
        "detection": {
            "rule_id": finding.rule_id, "credential_type": finding.credential_type,
            "confidence": finding.confidence,
        },
        "provider": {
            "id": finding.provider if finding.provider != _UNKNOWN else None,
            "name": finding.provider_name, "basis": finding.provider_basis,
        },
        "activity": {
            "state": verdict.state if verdict else None,
            "reason": verdict.reason if verdict else None,
            "observed_at": verdict.observed_at if verdict else None,
            "source": verdict.source if verdict else None,
            "match_quality": verdict.match_quality if verdict else None,
            "secret_value_checked": False,
        },
        "severity": {"level": finding.priority, "reason": finding.priority_reason, "context": finding.path_context},
        "remediation": {
            "status": finding.status, "steps": list(finding.rotation_steps),
            "console_url": finding.console_url or None, "guidance_reviewed_on": finding.last_verified or None,
        },
        "secret_masked": finding.secret_masked,
    }


def render_scan_json(report: ScanReport) -> str:
    """Render schema v2 with the same ordered findings used by Markdown."""
    findings = [_scan_entry(finding) for finding in report.findings]
    result: dict[str, Any] = {
        "schema_version": 2,
        "scope": {"repository_exposure": report.exposure},
        "summary": {
            "total": report.scan_total, "displayed": len(findings),
            "by_severity": dict(Counter(item["severity"]["level"] for item in findings)),
            "by_activity": dict(Counter(item["activity"]["state"] for item in findings)),
            "lookup_coverage": {
                "matched": sum(item["activity"]["match_quality"] in {"identifier-only", "credential-linked"} for item in findings),
                "credential_linked": sum(item["activity"]["match_quality"] == "credential-linked" for item in findings),
            },
        },
        "findings": findings,
    }
    if report.history_rewrite:
        result[_HISTORY_REWRITE_FIELD] = report.history_rewrite
    return json.dumps(result, indent=2)


def render_scan_markdown(report: ScanReport) -> str:
    """Render grouped masked findings from the shared schema v2 model."""
    lines = [
        "# Gawblin Secret Scan Report", "", "## Scope and summary", "",
        f"Repository exposure — {report.exposure}",
        f"Findings — {report.scan_total} total, {len(report.findings)} displayed", "",
        "A match can be a credential, a likely fixture, or an unresolved detection.",
        "Provider key status describes the matching account record at the stated time.",
        "Unknown means the provider record could not establish activity.",
        "The discovered secret value was not used for authentication.", "",
    ]
    if report.history_rewrite:
        lines.extend([f"History rewrite — {report.history_rewrite}", ""])
    if not report.findings:
        lines.extend(["No findings match this view." if report.scan_total else "No leaked secrets found.", ""])
    group = None
    for finding in report.findings:
        verdict = finding.provider_status
        state = verdict.state if verdict else "unknown"
        heading = (state, finding.priority)
        if heading != group:
            lines.extend([f"## {state.title()} key records · {(finding.priority or 'unknown').title()} severity", ""])
            group = heading
        lines.extend([f"### Finding {_code_span(finding.finding_id or 'unavailable')}", "", "### Location", ""])
        lines.append(f"- File — {_code_span(finding.file)}")
        lines.append(f"- Line — {finding.start_line}, column — {finding.start_column}")
        if finding.commit:
            lines.append(f"- Commit — {_code_span(finding.commit)}")
        lines.extend(["", "### Detection and provider", ""])
        for label, value in (
            ("Provider", finding.provider_name), ("Provider basis", finding.provider_basis),
            ("Credential type", finding.credential_type), ("Rule", finding.rule_id),
            ("Confidence", finding.confidence), ("Secret masked", finding.secret_masked),
            ("Severity", finding.priority), ("Severity reason", finding.priority_reason),
        ):
            if value:
                lines.append(f"- {label} — {_code_span(value)}")
        lines.extend(["", "### Activity", "", f"- Provider key status — {state}"])
        if verdict:
            for label, value in (
                ("Reason", verdict.reason), ("Match quality", verdict.match_quality),
                ("Source", verdict.source), ("Observed at UTC", verdict.observed_at),
            ):
                if value:
                    lines.append(f"- {label} — {_code_span(value)}")
        lines.extend(["", "### Remediation", ""])
        if finding.rotation_steps:
            lines.extend(f"{index}. {_code_span(step)}" for index, step in enumerate(finding.rotation_steps, 1))
        else:
            lines.append("Identify the credential owner and rotate a confirmed exposure using the provider's controls.")
        if finding.console_url:
            lines.append(f"Provider console — {_code_span(finding.console_url)}")
        lines.append("")
    lines.extend(["---", "", _DISCLAIMER])
    return "\n".join(lines)
