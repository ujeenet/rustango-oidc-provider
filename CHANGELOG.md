# Changelog

## 0.1.0 (unreleased)

- First version: authorization code flow with S256 PKCE, discovery, JWKS,
  `/token` and `/userinfo`, per tenant.
- Pluggable tenants, accounts, consent page, key sealer and store.
- `SqlStore` on any rustango backend; `MemoryStore` for tests.
- Per-tenant RS256 or ES256 keys, sealed at rest, rotated with the old key
  kept published until its tokens expire.
- Reusing a code revokes its token. Failed `/token` calls are throttled.
- Built on rustango 0.97.0, from crates.io.
- Documentation: a plain-language README, a step-by-step guide, a security
  page and a glossary of every term, under `docs/`.

### Security hardening

- The JSON consent answer needs `Content-Type: application/json` (other
  types get `415`), an explicit `decision` (`approve` or `deny`), and an
  `X-CSRF-Token` header matching rustango's CSRF cookie or a same-origin
  `Origin`. Before, any non-form body was read as JSON and approved.
- A user's claims can no longer replace the reserved claims (`iss aud exp
  iat nbf jti scope sub nonce azp auth_time at_hash`), in the id_token or
  in `/userinfo`. `Settings::scope_claims` ignores reserved names.
- `/token` authenticates the client before the throttle. Failed client
  logins count only against the caller's address; bad codes against the
  client (and the address, for public clients). Strangers can no longer
  block every client of a tenant.
- `RustangoTenants` never takes the issuer from the request's `Host`. It
  uses the new `RustangoTenants::issuer` hook, else a fixed
  `host_pattern`; with neither, a `500` and a logged error. Discovery
  answers carry `Cache-Control`.
- The `testing` module is behind the new `testing` feature.
- `flow::create_client` and `flow::update_client` check their data like
  `ClientCreate::parse` and `ClientUpdate::parse`.
- The grant is stored before the code is spent, so a replay at any moment
  revokes the token. A code used by two racing requests revokes both.
- `/userinfo` answers carry `Cache-Control: no-store`.
- Every `GET /authorize` answer, custom consent pages included, sends
  `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.
- `SqlStore::ddl` keeps only letters, digits and `_` of the prefix, as
  `SqlStore::with_prefix` does.
- `prompt` (other than `consent`) and `max_age` are refused with
  `invalid_request`.

### API changes

- `testing` needs the `testing` feature.
- `RustangoTenants::issuer(|org| ...)` sets each tenant's issuer. A tenant
  without it needs a fixed `host_pattern`.
- `flow::create_client(store, data, supported_scopes, actor)` and
  `flow::update_client(store, client_id, data, supported_scopes)` take the
  supported scopes (normally `&settings.scopes`).
- `ClientError::Invalid(Problem)` is new.
- `flow::redeem_code(store, settings, params, secret)` takes the settings.
  `Redeemed` has `token_id` and `expires_at`; the grant is already stored.
- New: `flow::authenticate`, `flow::check_grant_type`, `flow::redeem_for`,
  `flow::check_unsupported`,
  `ClientCreate::check`, `ClientUpdate::check`,
  `settings::RESERVED_CLAIMS`, `settings::is_reserved_claim`.
- A JSON consent page must send `"decision": "approve"` and either an
  `X-CSRF-Token` header (the `csrf_token` in `ConsentContext`) or come
  from the issuer's origin.

### Known limitations

- The access token is the id_token, so its audience is the client. A
  resource server other than `/userinfo` can't tell it was meant for it;
  there are no separate access tokens or refresh tokens yet.
- `prompt=none`, `prompt=login`, `max_age` and `auth_time` are not
  supported.
- The consent page's CSRF token is rustango's double-submit cookie, not
  bound to the signed-in session.
