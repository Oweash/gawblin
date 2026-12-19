import json

from gawblin.detection import detect
from gawblin.parser import parse_report


def finding(rule, value):
    payload = [{"RuleID": rule, "File": "demo.txt", "StartLine": 1, "Secret": value}]
    return parse_report(json.dumps(payload).encode())[0]


def test_registry_distinguishes_provider_pattern_from_generic():
    result = detect(finding("gitlab-pat", "synthetic_token"))
    assert (result.provider, result.credential_type, result.basis) == ("gitlab", "gitlab-personal-access-token", "pattern")
    generic = detect(finding("generic-api-key", "synthetic_token"))
    assert generic.provider is None and generic.basis == "unknown"


def test_detection_preserves_suppression_and_confidence():
    assert detect(finding("generic-api-key", "pk_test_fixture")).suppressed
    assert detect(finding("github-pat", "ghp_placeholder")).confidence == "low"
    assert detect(finding("github-pat", "ghp_SYNTHETIC_ALPHA_123456")).confidence == "high"


def test_detection_captures_only_exact_aws_i_am_identifier():
    result = detect(finding("aws-access-token", "AKIA0123456789ABCDEF"))
    assert (result.provider, result.credential_type) == ("aws", "aws-iam-access-key")
    assert result.identifier == "AKIA0123456789ABCDEF"
    assert detect(finding("aws-access-token", "AKIAexample")).identifier is None
