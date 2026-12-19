"""Snowflake PAT metadata through a read-only SHOW operation.

https://docs.snowflake.com/en/sql-reference/sql/show-user-programmatic-access-tokens
"""

from datetime import datetime

from ._metadata import InventoryAdapter, exact, identity_token, parse_time


def snowflake_metadata(operation, parameters, connection):
    import snowflake.connector

    user = connection.options["user"]
    statement = 'SHOW USER PROGRAMMATIC ACCESS TOKENS FOR USER "' + user.replace('"', '""') + '"'
    with snowflake.connector.connect(
        account=connection.options["account"], user=user, authenticator="oauth",
        token=identity_token(connection), login_timeout=10, network_timeout=10,
        session_parameters={"STATEMENT_TIMEOUT_IN_SECONDS": 10},
    ) as session, session.cursor() as cursor:
        cursor.execute(statement)
        columns = [column[0].lower() for column in cursor.description]
        rows = cursor.fetchmany(10_001)
        if len(rows) > 10_000:
            raise ValueError("metadata inventory too large")
        return {"tokens": [dict(zip(columns, row)) for row in rows]}


class SnowflakeAdapter(InventoryAdapter):
    provider = "snowflake"
    operation = "snowflake.pat-metadata"

    def __init__(self, transport=None):
        super().__init__(transport or snowflake_metadata)

    def normalize(self, payload, candidate):
        # A name alone can be reused. Require the provisioner's exact issuance binding.
        if candidate.match_quality != "credential-linked":
            return "unknown", "issuance-binding-required"
        name, separator, issuance = candidate.identifier.rpartition("@")
        expected_issuance = parse_time(issuance) if separator else None
        if expected_issuance is None:
            return "unknown", "issuance-binding-required"
        record = exact(payload.get("tokens"), "name", name)
        if record is None:
            return "unknown", "no-exact-record"
        created = record.get("created_on")
        actual_issuance = created if isinstance(created, datetime) and created.tzinfo else parse_time(created)
        if actual_issuance != expected_issuance:
            return "unknown", "issuance-mismatch"
        status = record.get("status")
        if status == "ACTIVE":
            return "active", "provider-record-active"
        if status in ("EXPIRED", "DISABLED"):
            return "inactive", "provider-record-inactive"
        return "unknown", "unsupported-provider-state"
