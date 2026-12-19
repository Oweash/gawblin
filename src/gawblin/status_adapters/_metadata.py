"""Bounded metadata transport for explicitly configured operator accounts."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from gawblin.provider_status import ProviderStatus


def observed():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else None
    except ValueError:
        return None


def expired(value):
    parsed = parse_time(value)
    return parsed is not None and parsed <= datetime.now(timezone.utc)


def exact(records, field, identifier):
    if not isinstance(records, list):
        return None
    matches = [record for record in records if isinstance(record, dict) and str(record.get(field)) == identifier]
    return matches[0] if len(matches) == 1 else None


def identity_token(connection):
    if not re.fullmatch(r"env:[A-Za-z_][A-Za-z0-9_]*", connection.identity):
        raise ValueError("management identity must reference an environment variable")
    token = os.environ.get(connection.identity[4:])
    if not token:
        raise PermissionError("management identity unavailable")
    return token


def configured_origin(connection):
    endpoint = connection.options.get("endpoint", "")
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
        raise ValueError("invalid configured metadata origin")
    return endpoint.rstrip("/")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def metadata_request(url, connection, *, method="GET", payload=None, headers=None):
    token = identity_token(connection)
    auth_headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    auth_headers.update(headers or {})
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    if data is not None:
        auth_headers["Content-Type"] = "application/json"
    request = Request(url, headers=auth_headers, data=data, method=method)
    # Operator configuration owns endpoints. Never inherit repository proxy settings.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            raw = response.read(1024 * 1024 + 1)
    except HTTPError as error:
        error.close()
        if error.code in (401, 403):
            raise PermissionError("management lookup denied") from None
        raise ValueError("management lookup unavailable") from None
    if len(raw) > 1024 * 1024:
        raise ValueError("metadata response too large")
    return json.loads(raw)


def rest_metadata(operation, parameters, connection):
    identifier = quote(parameters["identifier"], safe="")
    options = connection.options
    if operation == "cloudflare.token":
        account = quote(options["account_id"], safe="")
        return metadata_request(f"https://api.cloudflare.com/client/v4/accounts/{account}/tokens/{identifier}", connection)
    if operation == "gitlab.token":
        deploy_scope = "projects/" + quote(options["project_id"], safe="") if options.get("project_id") else (
            "groups/" + quote(options["group_id"], safe="") if options.get("group_id") else None
        )
        paths = {
            "gitlab-personal-access-token": "personal_access_tokens",
            "gitlab-project-access-token": "projects/" + quote(options.get("project_id", ""), safe="") + "/access_tokens",
            "gitlab-group-access-token": "groups/" + quote(options.get("group_id", ""), safe="") + "/access_tokens",
            "gitlab-deploy-token": deploy_scope + "/deploy_tokens" if deploy_scope else None,
        }
        path = paths.get(parameters["credential_type"])
        if path is None:
            raise ValueError("unsupported GitLab credential type")
        token = identity_token(connection)
        return metadata_request(
            f"{configured_origin(connection)}/api/v4/{path}/{identifier}", connection,
            headers={"PRIVATE-TOKEN": token},
        )
    if operation == "entra.application":
        app = quote(options["application_id"], safe="")
        return metadata_request(
            f"https://graph.microsoft.com/v1.0/applications/{app}?$select=id,passwordCredentials,keyCredentials",
            connection,
        )
    if operation == "databricks.token":
        return metadata_request(
            f"{configured_origin(connection)}/api/2.0/token-management/tokens/{identifier}", connection,
        )
    if operation == "vault.accessor":
        token = identity_token(connection)
        return metadata_request(
            f"{configured_origin(connection)}/v1/auth/token/lookup-accessor", connection,
            method="POST", payload={"accessor": parameters["identifier"]},
            headers={"X-Vault-Token": token, "X-Vault-Namespace": options.get("namespace", "")},
        )
    if operation == "terraform.token":
        return metadata_request(f"https://app.terraform.io/api/v2/authentication-tokens/{identifier}", connection)
    raise ValueError("unsupported metadata operation")


class InventoryAdapter:
    provider = ""
    operation = ""

    def __init__(self, transport=None):
        self.transport = transport or rest_metadata

    def normalize(self, payload, candidate):
        return "unknown", "insufficient-metadata"

    def lookup(self, candidate, connection):
        if (candidate.provider != self.provider or connection.provider != self.provider
                or candidate.scope != connection.scope):
            return ProviderStatus(reason="scope-mismatch")
        try:
            payload = self.transport(self.operation, {
                "identifier": candidate.identifier, "credential_type": candidate.credential_type,
            }, connection)
            state, reason = self.normalize(payload, candidate)
            return ProviderStatus(state, reason, observed(), self.provider, candidate.match_quality)
        except ImportError:
            reason = "missing-sdk"
        except PermissionError:
            reason = "permission-denied"
        except TimeoutError:
            reason = "timeout"
        except Exception:  # noqa: BLE001 - provider SDK failures must not expose response data.
            reason = "lookup-failed"
        return ProviderStatus(reason=reason, match_quality=candidate.match_quality)
