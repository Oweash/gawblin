"""Mask values and remove report metadata that contains detected values."""

from collections.abc import Iterable


def mask_secret(value: str) -> str:
    """Mask a secret value as its first four characters followed by "****".

    Values of four characters or fewer are masked entirely as "****".
    """
    if len(value) <= 4:
        return "****"
    return value[:4] + "****"


def mask_finding_output(text: str, secret: str) -> str:
    """Remove any occurrence of the full secret from text, replacing it
    with its masked form."""
    if not secret:
        return text
    return text.replace(secret, mask_secret(secret))


class MetadataFilter:
    """Test report fields against all detected values, including suppressed ones."""

    def __init__(self, secrets: Iterable[str]) -> None:
        # Group long values by their first eight characters. Short values need
        # their own lookup because they may be part of any longer prefix.
        self._short: dict[int, set[str]] = {}
        prefixes: dict[str, list[str]] = {}
        for secret in set(secrets):
            if not secret:
                continue
            if len(secret) < 8:
                self._short.setdefault(len(secret), set()).add(secret)
            else:
                prefixes.setdefault(secret[:8], []).append(secret)
        self._long = {prefix: tuple(values) for prefix, values in prefixes.items()}

    def text(self, value: str | None) -> str:
        if not value or not value.isprintable():
            return ""
        for length, secrets in self._short.items():
            if any(value[index:index + length] in secrets for index in range(len(value) - length + 1)):
                return ""
        for index in range(len(value) - 7):
            candidates = self._long.get(value[index:index + 8])
            if candidates and value.startswith(candidates, index):
                return ""
        return value
