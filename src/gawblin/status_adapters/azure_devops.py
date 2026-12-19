"""Azure DevOps inventory remains gated pending metadata-only API validation."""

from gawblin.provider_status import ProviderStatus


class AzureDevopsAdapter:
    def __init__(self, transport=None):
        self.transport = transport

    def lookup(self, candidate, connection):
        return ProviderStatus(reason="metadata-only-api-unconfirmed")
