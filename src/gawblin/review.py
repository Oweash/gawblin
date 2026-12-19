"""Load local, structured maintainer assertions without handling token values."""

import json
import re
from dataclasses import dataclass
from datetime import date

_FINDING_ID = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_BYTES = 2 * 1024 * 1024
_MAX_ENTRIES = 10_000


class ReviewError(ValueError):
    """Invalid or inapplicable maintainer review."""


@dataclass(frozen=True)
class ReviewEvidence:
    source: str
    observed_on: str
    reference: int | None = None


@dataclass(frozen=True)
class Review:
    credential_status: str
    activity_status: str
    evidence: ReviewEvidence


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError()
        fields[key] = value
    return fields


def _record(value: object) -> Review:
    if not isinstance(value, dict) or value.keys() != {"credential_status", "activity_status", "evidence"}:
        raise ValueError()
    credential, activity, evidence = (value[key] for key in ("credential_status", "activity_status", "evidence"))
    if credential not in ("confirmed-credential", "false-positive", "unreviewed"):
        raise ValueError()
    if activity not in ("active", "inactive", "unknown"):
        raise ValueError()
    if not isinstance(evidence, dict) or not {"source", "observed_on"} <= evidence.keys() <= {
        "source", "observed_on", "reference",
    }:
        raise ValueError()
    source, observed_on, reference = evidence["source"], evidence["observed_on"], evidence.get("reference")
    if source not in ("code-review", "provider-record"):
        raise ValueError()
    if (
        activity != "unknown" and (source != "provider-record" or credential != "confirmed-credential")
    ):
        raise ValueError()
    if not isinstance(observed_on, str) or date.fromisoformat(observed_on).isoformat() != observed_on:
        raise ValueError()
    if reference is not None and (type(reference) is not int or not 1 <= reference <= 999_999_999):
        raise ValueError()
    return Review(credential, activity, ReviewEvidence(source, observed_on, reference))


def load_reviews(path: str) -> dict[str, Review]:
    """Read a bounded UTF-8 JSON object keyed by a report finding ID."""
    try:
        with open(path, "rb") as stream:
            payload = stream.read(_MAX_BYTES + 1)
        if len(payload) <= _MAX_BYTES:
            data = json.loads(payload.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
            if isinstance(data, dict) and len(data) <= _MAX_ENTRIES and all(
                _FINDING_ID.fullmatch(key) for key in data
            ):
                return {key: _record(value) for key, value in data.items()}
    except (OSError, ValueError, RecursionError):
        pass
    raise ReviewError("invalid maintainer reviews file")
