"""Tests for the redaction utility (R1)."""

from gawblin.redact import mask_finding_output, mask_secret


def test_mask_secret_first_four_plus_stars():
    assert mask_secret("ghp_abcdefghijklmnopqrstuvwxyz123456") == "ghp_****"
    assert mask_secret("sk_live_51abc...") == "sk_l****"


def test_mask_secret_shorter_than_four_chars():
    assert mask_secret("ab") == "****"
    assert mask_secret("abc") == "****"


def test_mask_secret_exactly_four_chars():
    assert mask_secret("abcd") == "****"


def test_mask_finding_output_removes_full_secret():
    text = "The token ghp_abcdefghijklmnopqrstuvwxyz123456 was found in .env"
    result = mask_finding_output(text, "ghp_abcdefghijklmnopqrstuvwxyz123456")
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in result
    assert "ghp_****" in result


def test_mask_finding_output_secret_not_present():
    text = "No secrets here"
    result = mask_finding_output(text, "ghp_abcdefghijklmnopqrstuvwxyz123456")
    assert result == text
