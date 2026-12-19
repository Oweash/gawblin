# Stripe Secret Rotation

Provider-specific rotation guidance for leaked Stripe API keys.

## Detected Prefixes

| Prefix | Key type | Visibility |
|--------|----------|------------|
| `sk_` | Secret key (full access) | Must be kept confidential |
| `rk_` | Restricted key (limited permissions) | Must be kept confidential |

**Never reported**: Publishable keys (`pk_`, `pk_test_`, `pk_live_`) are safe
to expose publicly — they cannot read or modify data (R7).

## Verification

- **last_verified**: 2026-12-11
- **Source**: [Stripe API keys](https://docs.stripe.com/keys)
- **Source**: [Stripe API — Retrieve balance](https://docs.stripe.com/api/balance/balance_retrieve)

## Live Check

- **Endpoint**: `GET https://api.stripe.com/v1/balance`
- **Auth**: Basic auth — secret key as username, empty password
  (`Authorization: Basic <base64(secret:)>`)
- **Read-only**: Yes — "Retrieves the current account balance"

## Rotation Steps

1. Rotate the key in the Stripe Dashboard (API keys page)
2. Update the new key in your server-side code
3. Remove the old key from all locations
4. Verify the old key is deactivated

**Note**: History rewrite does not rotate the key at Stripe. Always rotate at
the Stripe Dashboard first or after rewriting history.
