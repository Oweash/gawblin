"""Scoped credential inventory references and normalized provider status."""

import hashlib
import hmac
import json
import os
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Protocol


@dataclass(frozen=True)
class KeyReference:
    provider: str
    credential_type: str
    scope: str
    identifier: str
    match_quality: str = "identifier-only"


@dataclass(frozen=True)
class ProviderConnection:
    provider: str
    scope: str
    identity: str
    options: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Binding:
    provider: str
    credential_type: str
    scope: str
    identifier: str
    fingerprint: str


@dataclass(frozen=True)
class ProviderConfig:
    connections: tuple[ProviderConnection, ...]
    bindings: tuple[Binding, ...] = ()
    fingerprint_key_env: str | None = None

    @cached_property
    def binding_index(self) -> dict[tuple[str, str, str], dict[str, list[Binding]]]:
        scopes = {(connection.provider, connection.scope) for connection in self.connections}
        index: dict[tuple[str, str, str], dict[str, list[Binding]]] = {}
        for binding in self.bindings:
            if (binding.provider, binding.scope) in scopes:
                group = (binding.provider, binding.credential_type, binding.scope)
                by_fingerprint = index.setdefault(group, defaultdict(list))
                by_fingerprint[binding.fingerprint].append(binding)
        return index

    def overlapping_identities(self, detected_values: set[str]) -> set[tuple[str, str]]:
        return {
            (connection.provider, connection.scope) for connection in self.connections
            if connection.identity.startswith("env:")
            and os.environ.get(connection.identity[4:]) in detected_values
        }


@dataclass(frozen=True)
class ProviderStatus:
    state: str = "unknown"
    reason: str = "not-configured"
    observed_at: str | None = None
    source: str | None = None
    match_quality: str = "none"


class StatusAdapter(Protocol):
    def lookup(self, candidate: KeyReference, connection: ProviderConnection) -> ProviderStatus: ...


def binding_fingerprint(value: str, binding: Binding, key: bytes) -> str:
    """Compute the provisioning binding locally using a separately held key."""
    return _fingerprint(value, (binding.provider, binding.credential_type, binding.scope), key)


def _fingerprint(value: str, scope: tuple[str, str, str], key: bytes) -> str:
    message = json.dumps(
        ["gawblin-binding-v1", *scope, value],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def resolve_key_reference(finding: Any, detection: Any, config: ProviderConfig) -> KeyReference | None:
    """Resolve exact identifiers or an operator-provisioned credential binding."""
    connections = [item for item in config.connections if item.provider == detection.provider]
    matched = []
    key_text = os.environ.get(config.fingerprint_key_env or "", "")
    try:
        key = bytes.fromhex(key_text) if len(key_text) == 64 else b""
    except ValueError:
        key = b""
    if key and finding.secret:
        for group, by_fingerprint in config.binding_index.items():
            if detection.provider is not None and group[0] != detection.provider:
                continue
            digest = _fingerprint(finding.secret, group, key)
            for binding in by_fingerprint.get(digest, ()):
                if binding.identifier == finding.secret:
                    continue
                matched.append(KeyReference(
                    binding.provider, binding.credential_type, binding.scope, binding.identifier, "credential-linked",
                ))
    if matched:
        return matched[0] if len(matched) == 1 else None
    if detection.provider and detection.credential_type and len(connections) == 1 and detection.identifier:
        return KeyReference(
            detection.provider, detection.credential_type, connections[0].scope, detection.identifier,
        )
    return None


def lookup_status(
    candidate: KeyReference | None, config: ProviderConfig | None, adapters: Mapping[str, StatusAdapter],
) -> ProviderStatus:
    if config is None:
        return ProviderStatus()
    if candidate is None:
        return ProviderStatus(reason="no-exact-match")
    connections = [
        connection for connection in config.connections
        if connection.provider == candidate.provider and connection.scope == candidate.scope
    ]
    if len(connections) != 1:
        return ProviderStatus(reason="scope-not-configured")
    adapter = adapters.get(candidate.provider)
    if adapter is None:
        return ProviderStatus(reason="unsupported-provider")
    try:
        result = adapter.lookup(candidate, connections[0])
        if not isinstance(result, ProviderStatus) or result.state not in {"active", "inactive", "unknown"}:
            return ProviderStatus(reason="invalid-provider-response")
        if result.state != "unknown" and (
            not result.observed_at or not result.source or result.match_quality != candidate.match_quality
        ):
            return ProviderStatus(reason="invalid-provider-response")
        return result
    except ImportError:
        return ProviderStatus(reason="missing-provider-sdk")
    except PermissionError:
        return ProviderStatus(reason="permission-denied")
    except TimeoutError:
        return ProviderStatus(reason="timeout")
    except Exception:  # noqa: BLE001 -- provider SDK exceptions must not expose credential-bearing diagnostics.
        return ProviderStatus(reason="lookup-failed")
