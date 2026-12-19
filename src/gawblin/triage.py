"""Derive a review priority from local context and recorded evidence."""

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gawblin.detection import Detection
    from gawblin.provider_status import ProviderStatus

EXPOSURES = ("unknown", "private", "shared", "public")
_TEST_DIRS = {"test", "tests", "fixtures", "evals", "testdata"}
_DOC_DIRS = {"docs", "examples"}
_DEPLOY_DIRS = {"deploy", "deployment", "deployments", "infra", "infrastructure", "prod", "production"}
_FIXTURE_MARKER = re.compile(r"(?:^|[_-])(?:testmessage|placeholder|example)(?:[_-]|[0-9]|$)", re.ASCII)


@dataclass(frozen=True)
class Assessment:
    priority: str
    reason: str
    context: str


@dataclass(frozen=True)
class FindingContext:
    file: str
    exposure: str = "unknown"
    likely_fixture: bool = False

    @classmethod
    def from_finding(cls, file: str, secret: str, exposure: str) -> "FindingContext":
        example_path = _path_context(file) in {"test", "documentation"}
        return cls(file, exposure, example_path and bool(_FIXTURE_MARKER.search(secret.casefold())))


def assess_severity(
    context: FindingContext, detection: "Detection", status: "ProviderStatus",
) -> Assessment:
    """Prioritize documented key evidence before path and confidence cues."""
    path = _path_context(context.file)
    shared = context.exposure in {"public", "shared"}
    linked = status.match_quality == "credential-linked"
    if linked and status.state == "active":
        return Assessment("high", "provider-record-active", path)
    if context.likely_fixture and path in {"test", "documentation"}:
        priority = "medium" if shared or detection.confidence == "high" else "low"
        return Assessment(priority, "likely-fixture", path)
    if linked and status.state == "inactive":
        elevated = shared or detection.confidence == "high" or path in {"ci", "deployment"}
        return Assessment("medium" if elevated else "low", "provider-record-inactive", path)
    if path in {"ci", "deployment"}:
        return Assessment("high", "deployment-context", path)
    if detection.confidence == "high":
        return Assessment("high", "high-confidence", path)
    if shared:
        return Assessment("medium", "shared-exposure", path)
    if path in {"test", "documentation"}:
        return Assessment("low", "low-confidence-test", path)
    return Assessment("medium", "needs-review", path)


def _path_context(file: str) -> str:
    parts = file.casefold().replace("\\", "/").split("/")
    folders = set(parts[:-1])
    basename = parts[-1]
    if parts[:2] == [".github", "workflows"] or basename in {
        ".gitlab-ci.yml", ".gitlab-ci.yaml", "jenkinsfile", "azure-pipelines.yml",
    }:
        return "ci"
    if folders & _TEST_DIRS or basename.startswith("test_"):
        return "test"
    if folders & _DOC_DIRS:
        return "documentation"
    if (
        folders & _DEPLOY_DIRS or basename.rsplit(".", 1)[0] in {"prod", "production"}
        or basename in {".env.prod", ".env.production"}
    ):
        return "deployment"
    return "application"


def assess_priority(
    file: str, secret: str, confidence: str, credential: str, activity: str, exposure: str,
) -> Assessment:
    context = _path_context(file)
    if credential == "false-positive":
        return Assessment("low", "reviewed-false-positive", context)
    if credential == "confirmed-credential" and activity == "active":
        return Assessment("high", "recorded-activity", context)
    if context in {"ci", "deployment"}:
        return Assessment("high", "deployment-context", context)
    if credential == "confirmed-credential" and exposure in {"public", "shared"}:
        return Assessment("high", "shared-confirmed-credential", context)
    if credential == "confirmed-credential" and activity == "inactive":
        return Assessment("medium", "recorded-inactive", context)
    if credential == "confirmed-credential":
        return Assessment("high", "confirmed-credential", context)
    example_context = context in {"test", "documentation"}
    if example_context and _FIXTURE_MARKER.search(secret.casefold()):
        priority = "medium" if confidence == "high" or exposure in {"public", "shared"} else "low"
        return Assessment(priority, "likely-fixture", context)
    if confidence == "high":
        return Assessment("high", "high-confidence", context)
    if exposure in {"public", "shared"}:
        return Assessment("medium", "public-exposure" if exposure == "public" else "shared-exposure", context)
    if example_context:
        return Assessment("low", "low-confidence-example-context", context)
    return Assessment("medium", "needs-review", context)
