"""Attribute scanner findings to credential types without an account lookup."""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Literal

from gawblin.parser import Finding

Confidence = Literal["low", "high"]
_EXAMPLE = re.compile(r"example|placeholder|(.)\1{8,}", re.IGNORECASE)
_AWS_ID = re.compile(r"AKIA[A-Z0-9]{16}", re.ASCII)
_GCP_ID = re.compile(r"[a-f0-9]{40}", re.ASCII)


@dataclass(frozen=True, repr=False)
class Detection:
    provider: str | None
    credential_type: str | None
    basis: Literal["pattern", "unknown"]
    confidence: Confidence
    identifier: str | None = None
    suppressed: bool = False


@lru_cache(maxsize=1)
def _registry() -> dict:
    return parse_registry(files("gawblin").joinpath("credential_types.json").read_text(encoding="utf-8"))


def parse_registry(payload: str) -> dict:
    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate credential registry field")
        return value

    registry = json.loads(payload, object_pairs_hook=unique)
    if not isinstance(registry, dict) or registry.get("version") != 1:
        raise ValueError("unsupported credential registry")
    providers = registry["providers"]
    for field in ("rules", "local_rules", "provider_overrides"):
        if any(target is not None and target not in providers for target in registry[field].values()):
            raise ValueError("unknown credential registry provider")
    if any(provider not in providers for _, provider, _ in registry["prefixes"]):
        raise ValueError("unknown credential registry provider")
    return registry


def provider_display_name(provider: str | None) -> str | None:
    return _registry()["providers"].get(provider)


def _service_account_key_id(value: str) -> str | None:
    if not value.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(value)
    except (ValueError, RecursionError):
        return None
    if isinstance(data, dict) and data.get("type") == "service_account":
        identifier = data.get("private_key_id")
        if isinstance(identifier, str) and _GCP_ID.fullmatch(identifier):
            return identifier
    return None


def detect(finding: Finding) -> Detection:
    secret = finding.secret or ""
    if secret.startswith("pk_"):
        return Detection(None, None, "unknown", "low", suppressed=True)
    registry = _registry()
    rule_provider = (
        registry["provider_overrides"].get(finding.rule_id)
        or registry["rules"].get(finding.rule_id)
        or registry["local_rules"].get(finding.rule_id)
    )
    matched = {
        (provider, kind) for prefix, provider, kind in registry["prefixes"] if secret.startswith(prefix)
    }
    if len(matched) > 1 or (matched and rule_provider and next(iter(matched))[0] != rule_provider):
        return Detection(None, None, "unknown", "low")
    if matched:
        provider, kind = next(iter(matched))
        if rule_provider == provider:
            kind = registry["types"].get(finding.rule_id, kind)
    elif rule_provider:
        provider = rule_provider
        kind = registry["types"].get(finding.rule_id, finding.rule_id)
    else:
        return Detection(None, None, "unknown", "low")
    identifier = None
    if kind == "aws-iam-access-key" and _AWS_ID.fullmatch(secret):
        identifier = secret
    if kind == "gcp-service-account-key":
        identifier = _service_account_key_id(secret)
    confidence: Confidence = "high" if matched and not _EXAMPLE.search(secret) else "low"
    return Detection(provider, kind, "pattern", confidence, identifier)
