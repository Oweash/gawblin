"""Provider definitions and YAML loading."""

import os
from dataclasses import dataclass
from typing import Any

import yaml


@dataclass
class Provider:
    """A single provider's remediation metadata."""

    name: str
    rule_ids: list[str]
    prefixes: list[str]
    console_url: str
    rotation_steps: list[str]  # exactly 4 steps
    live_check: dict[str, Any] | None  # None for AWS (no live check)
    last_verified: str
    source_urls: list[str]
    status: str = "confirmed"


def verified_value(value: str) -> bool:
    return bool(value.strip()) and "TODO-VERIFY" not in value.upper()


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def load_providers(providers_dir: str) -> dict[str, Provider]:
    """Load all provider YAML files from providers_dir.

    Only explicitly confirmed providers participate in classification.
    """
    providers: dict[str, Provider] = {}
    if not os.path.isdir(providers_dir):
        return providers

    for filename in sorted(os.listdir(providers_dir)):
        if not filename.endswith((".yaml", ".yml")):
            continue
        path = os.path.join(providers_dir, filename)
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        if not isinstance(data, dict) or data.get("status") != "confirmed":
            continue

        name = _text(data.get("name")) or os.path.splitext(filename)[0]
        live_check = data.get("live_check")
        providers[name] = Provider(
            name=name,
            rule_ids=_strings(data.get("rule_ids")),
            prefixes=_strings(data.get("prefixes")),
            console_url=_text(data.get("console_url")),
            rotation_steps=_strings(data.get("rotation_steps")),
            live_check=live_check if isinstance(live_check, dict) else None,
            last_verified=_text(data.get("last_verified")),
            source_urls=_strings(data.get("source_urls")),
            status=data["status"],
        )
    return providers
