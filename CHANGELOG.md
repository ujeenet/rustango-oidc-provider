# Changelog

## 0.1.0 (unreleased)

- First version: authorization code flow with S256 PKCE, discovery, JWKS,
  `/token` and `/userinfo`, per tenant.
- Pluggable tenants, accounts, consent page, key sealer and store.
- `SqlStore` on any rustango backend; `MemoryStore` for tests.
- Per-tenant RS256 or ES256 keys, sealed at rest, rotated with the old key
  kept published until its tokens expire.
- Reusing a code revokes its token. Failed `/token` calls are throttled.
- Built on rustango `v0.97.0`.
