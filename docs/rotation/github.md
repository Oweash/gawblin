# GitHub Secret Rotation

Provider-specific rotation guidance for leaked GitHub personal access tokens.

## Detected Prefixes

| Prefix | Token type |
|--------|------------|
| `ghp_` | Personal access token (classic) |
| `github_pat_` | Fine-grained personal access token |

## Verification

- **last_verified**: 2026-12-11
- **Source**: [GitHub credential types reference](https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/github-credential-types)
- **Source**: [Authenticating to the REST API](https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api)

## Live Check

- **Endpoint**: `GET https://api.github.com/user`
- **Auth header**: `Authorization: Bearer <token>`
- **Read-only**: Yes

## Revocation

- **Classic PAT (`ghp_`)**: Delete via personal account settings. The API does
  not require authentication — anyone with the token value can submit it for
  revocation.
- **Fine-grained PAT (`github_pat_`)**: Delete via personal account settings.
  The API does not require authentication — anyone with the token value can
  submit it for revocation.

## Rotation Steps

1. Revoke the leaked token (GitHub personal account settings)
2. Generate a new token with only the required scopes
3. Update all locations using the old token
4. Confirm the old token no longer works

**Note**: History rewrite does not revoke the token. Always revoke at GitHub
first or after rewriting history.
