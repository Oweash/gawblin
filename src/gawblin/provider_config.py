"""Load explicit operator configuration outside the scanned checkout."""

import json
import re
from pathlib import Path
from typing import Any

from gawblin.provider_status import Binding, ProviderConfig, ProviderConnection

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@+ -]{0,511}")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_HEX = re.compile(r"[0-9a-f]{64}")
_FORBIDDEN = {"secret", "secret_key", "secret_access_key", "access_token", "token", "password", "private_key", "api_key"}


class ProviderConfigError(ValueError):
    pass


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ProviderConfigError("provider configuration contains duplicate fields")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ProviderConfigError("provider configuration contains an invalid reference")
    return value


def _connection(value: Any) -> ProviderConnection:
    if not isinstance(value, dict) or not {"provider", "scope", "identity"} <= value.keys() <= {
        "provider", "scope", "identity", "options",
    }:
        raise ProviderConfigError("provider configuration contains an invalid connection")
    options = value.get("options", {})
    if not isinstance(options, dict) or len(options) > 30:
        raise ProviderConfigError("provider configuration contains invalid options")
    for key, text in options.items():
        if (
            not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key)
            or key in _FORBIDDEN or not isinstance(text, str) or not text.isprintable() or len(text) > 2048
        ):
            raise ProviderConfigError("provider configuration contains unsafe options")
    return ProviderConnection(_text(value["provider"]), _text(value["scope"]), _text(value["identity"]), dict(options))


def _binding(value: Any) -> Binding:
    if not isinstance(value, dict) or value.keys() != {
        "provider", "credential_type", "scope", "identifier", "fingerprint",
    }:
        raise ProviderConfigError("provider configuration contains an invalid binding")
    if not isinstance(value["fingerprint"], str) or not _HEX.fullmatch(value["fingerprint"]):
        raise ProviderConfigError("provider configuration contains an invalid fingerprint")
    return Binding(
        _text(value["provider"]), _text(value["credential_type"]), _text(value["scope"]),
        _text(value["identifier"]), value["fingerprint"],
    )


def load_provider_config(path: Path, repo: Path) -> ProviderConfig:
    try:
        if path.resolve().is_relative_to(repo.resolve()):
            raise ProviderConfigError("provider configuration must be outside the scanned checkout")
        with path.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ProviderConfigError("provider configuration is too large")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if (
            not isinstance(value, dict) or not {"version", "connections"} <= value.keys() <= {
                "version", "connections", "bindings", "fingerprint_key_env",
            } or type(value["version"]) is not int or value["version"] != 1
            or not isinstance(value["connections"], list) or len(value["connections"]) > 100
            or not isinstance(value.get("bindings", []), list) or len(value.get("bindings", [])) > 10_000
        ):
            raise ProviderConfigError("provider configuration has an invalid schema")
        connections = tuple(_connection(item) for item in value["connections"])
        if len({(item.provider, item.scope) for item in connections}) != len(connections):
            raise ProviderConfigError("provider configuration contains duplicate scopes")
        env = value.get("fingerprint_key_env")
        if env is not None and (not isinstance(env, str) or not _ENV.fullmatch(env)):
            raise ProviderConfigError("provider configuration contains an invalid identity reference")
        bindings = tuple(_binding(item) for item in value.get("bindings", []))
        if len({(item.provider, item.scope, item.credential_type) for item in bindings}) > 256:
            raise ProviderConfigError("provider configuration has too many distinct binding scopes")
        return ProviderConfig(connections, bindings, env)
    except ProviderConfigError:
        raise
    except (OSError, ValueError, RuntimeError, RecursionError):
        raise ProviderConfigError("provider configuration could not be loaded") from None
