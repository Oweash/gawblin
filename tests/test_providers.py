"""Tests for provider YAML loading (Task 5)."""

import os

import pytest

from gawblin.providers import Provider, load_providers


@pytest.fixture
def providers_dir(tmp_path):
    """Create a temp providers directory with sample YAMLs."""
    d = tmp_path / "providers"
    d.mkdir()
    return str(d)


def _write_yaml(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def test_load_providers_all_fields_present(providers_dir):
    """Each provider YAML loads with all required fields."""
    _write_yaml(
        os.path.join(providers_dir, "github.yaml"),
        """name: github
status: confirmed
rule_ids:
  - ghp-token
prefixes:
  - ghp_
  - github_pat_
console_url: https://github.com/settings/tokens
rotation_steps:
  - Revoke the leaked token
  - Generate a new token
  - Update all locations using the old token
  - Confirm the old token no longer works
live_check:
  url: https://api.github.com/user
  method: GET
  auth_header: "Authorization: token {secret}"
last_verified: "2026-12-10"
source_urls:
  - https://docs.github.com/en/enterprise-server@3.4/authentication/keeping-your-account-and-data-secure/creating-a-personal-access-token
""",
    )

    providers = load_providers(providers_dir)
    assert "github" in providers
    p = providers["github"]
    assert isinstance(p, Provider)
    assert p.name == "github"
    assert p.rule_ids == ["ghp-token"]
    assert p.prefixes == ["ghp_", "github_pat_"]
    assert p.console_url == "https://github.com/settings/tokens"
    assert len(p.rotation_steps) == 4
    assert p.live_check is not None
    assert p.last_verified == "2026-12-10"
    assert len(p.source_urls) >= 1


def test_load_providers_rotation_steps_exactly_four(providers_dir):
    """rotation_steps must have exactly 4 entries."""
    _write_yaml(
        os.path.join(providers_dir, "stripe.yaml"),
        """name: stripe
status: confirmed
rule_ids:
  - stripe-secret-key
prefixes:
  - sk_
  - rk_
console_url: https://dashboard.stripe.com/apikeys
rotation_steps:
  - Rotate the key in Stripe Dashboard
  - Update the new key in your code
  - Remove the old key from all locations
  - Verify the old key is deactivated
live_check:
  url: https://api.stripe.com/v1/balance
  method: GET
  auth_header: "Authorization: Bearer {secret}"
last_verified: "2026-12-10"
source_urls:
  - https://docs.stripe.com/keys
""",
    )

    providers = load_providers(providers_dir)
    p = providers["stripe"]
    assert len(p.rotation_steps) == 4


def test_load_providers_openai_draft_not_loaded(providers_dir):
    """openai_draft.yaml with status: draft is not loaded for detection."""
    _write_yaml(
        os.path.join(providers_dir, "openai_draft.yaml"),
        """name: openai
status: draft
rule_ids: []
prefixes: []
console_url: https://platform.openai.com/api-keys
rotation_steps:
  - TODO-VERIFY
  - TODO-VERIFY
  - TODO-VERIFY
  - TODO-VERIFY
live_check: null
last_verified: TODO-VERIFY
source_urls: []
""",
    )

    providers = load_providers(providers_dir)
    assert "openai" not in providers


@pytest.mark.parametrize("status", ["", "status: unknown\n"])
def test_unverified_provider_status_is_not_loaded(providers_dir, status):
    _write_yaml(os.path.join(providers_dir, "unknown.yaml"), "name: unknown\n" + status)
    assert load_providers(providers_dir) == {}


def test_load_providers_aws_live_check_null(providers_dir):
    """AWS provider has live_check: null (no AWS live check in v1)."""
    _write_yaml(
        os.path.join(providers_dir, "aws.yaml"),
        """name: aws
status: confirmed
rule_ids:
  - aws-access-key
prefixes:
  - AKIA
console_url: https://console.aws.amazon.com/iam/home#/security_credentials
rotation_steps:
  - Create a new IAM access key
  - Update the new key in your code
  - Deactivate the old key
  - Delete the old key
live_check: null
last_verified: "2026-12-10"
source_urls:
  - https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
""",
    )

    providers = load_providers(providers_dir)
    p = providers["aws"]
    assert p.live_check is None


def test_load_providers_guidance_placeholder_does_not_disable_detection(providers_dir):
    """Guidance placeholders do not change independently confirmed prefixes."""
    _write_yaml(
        os.path.join(providers_dir, "slack.yaml"),
        """name: slack
status: confirmed
rule_ids:
  - slack-token
prefixes:
  - xoxb-
  - xoxp-
console_url: https://api.slack.com/apps
rotation_steps:
  - TODO-VERIFY
  - TODO-VERIFY
  - TODO-VERIFY
  - TODO-VERIFY
live_check:
  url: TODO-VERIFY
  method: TODO-VERIFY
  auth_header: TODO-VERIFY
last_verified: TODO-VERIFY
source_urls:
  - TODO-VERIFY
""",
    )

    providers = load_providers(providers_dir)
    # Reporting filters out placeholder guidance independently.
    assert "slack" in providers
    p = providers["slack"]
    assert any(s == "TODO-VERIFY" for s in p.rotation_steps)


def test_confirmed_providers_have_actionable_remediation():
    """Confirmed providers in the actual providers/ dir should not have TODO-VERIFY
    in rotation_steps or console_url � users need actionable guidance, not placeholders."""
    providers_dir = os.path.join(
        os.path.dirname(__file__), "..", "src", "gawblin", "providers"
    )
    providers = load_providers(providers_dir)
    for name, p in providers.items():
        if p.status == "confirmed":
            assert p.console_url != "" and "TODO-VERIFY" not in p.console_url, (
                f"Provider {name} has placeholder console_url"
            )
            assert len(p.rotation_steps) > 0, f"Provider {name} has no rotation steps"
            assert not any("TODO-VERIFY" in s for s in p.rotation_steps), (
                f"Provider {name} has placeholder rotation steps"
            )
