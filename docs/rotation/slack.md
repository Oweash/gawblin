# Slack Secret Rotation

Provider-specific rotation guidance for leaked Slack tokens.

## Detected Prefixes

| Prefix | Token type |
|--------|------------|
| `xoxb-` | Bot token |
| `xoxp-` | User token |
| `xapp-` | App-level token |
| `xoxe.xapp-` | Rotating app-level token |
| `xwfp-` | Workflow token |

## Verification

- **last_verified**: 2026-12-11
- **Source**: [Slack tokens](https://docs.slack.dev/authentication/tokens/)
- **Source**: [Slack auth.test method](https://docs.slack.dev/reference/methods/auth.test)

## Live Check

- **Endpoint**: `POST https://slack.com/api/auth.test`
- **Auth header**: `Authorization: Bearer <token>`
- **Read-only**: Yes — "Checks authentication & identity", no scopes required

## Rotation Steps

1. Rotate the leaked token in the Slack API dashboard
2. Update the new token in your code
3. Remove the old token from all locations
4. Verify the old token no longer works

**Note**: History rewrite does not revoke the token. Always revoke at Slack
first or after rewriting history.
