# Changelog

## 0.1.2

- Built on rustango 0.99.0.

## 0.1.1 — 2026-12-22

- Built on rustango 0.98.0.

## 0.1.0 — 2026-12-19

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
  types get `415`), an explicit `decision` (`approve` or `deny`), and the
  issuer's `Origin`. A caller that sends no `Origin` needs an `X-CSRF-Token`
  header matching rustango's CSRF cookie. Before, any non-form body was read
  as JSON and approved.
- The form consent answer needs the issuer's `Origin` too (or
  `Sec-Fetch-Site: same-origin`), not only the CSRF token: a sibling
  subdomain can write the cookie the token is compared with.
- A user's claims can no longer replace the reserved claims (`iss aud exp
  iat nbf jti scope sub nonce azp auth_time at_hash`), in the id_token or
  in `/userinfo`. `Settings::scope_claims` ignores reserved names.
- `/token` authenticates the client before the throttle. Failed client
  logins count only against the caller's address; bad codes of a public
  client against the client and the address. Bad codes of a client that
  proved its secret are not counted: strangers can send them through its
  callback, and could block it.
- `RustangoTenants` never takes the issuer from the request's `Host`. It
  uses the new `RustangoTenants::issuer` hook, else a fixed
  `host_pattern`; with neither, a `500` and a logged error. Discovery
  answers carry `Cache-Control`.
- The `testing` module is behind the new `testing` feature.
- `flow::create_client` and `flow::update_client` check their data like
  `ClientCreate::parse` and `ClientUpdate::parse`.
- The grant is stored before the code is spent, so a replay at any moment
  revokes the token. A code used by two racing requests revokes both.
- With `SqlStore`, a replay revokes the token even under rustango's
  `atomic_requests`, which rolls back a request that answers `400`.
- The signing key is opened before the code is spent. A key that does not
  open (a changed `RUSTANGO_SECRET_KEY`, a renamed tenant) costs no code, and
  the log says what to do.
- `flow::update_client` writes only the fields that were sent, so it can't
  undo a secret rotation or a switch-off made at the same time.
- `TokenParams` no longer shows the code, the secret and the verifier in
  `Debug` output.
- `/userinfo` answers carry `Cache-Control: no-store`.
- Every `GET /authorize` answer, custom consent pages included, sends
  `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.
- `SqlStore::ddl` keeps only letters, digits and `_` of the prefix, as
  `SqlStore::with_prefix` does.
- `prompt` (other than `consent`), `max_age`, `claims` and `response_mode`
  (other than `query`) are refused with `invalid_request`, `request` with
  `request_not_supported` and `request_uri` with `request_uri_not_supported`.
  Discovery says they are not supported.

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
- `Store::update_client` takes the client id, the changes and the time, and
  writes only those changes. `Store::set_secret_hash` is new.
- `ErrorCode::RequestNotSupported` and `ErrorCode::RequestUriNotSupported`
  are new.
- New: `flow::authenticate`, `flow::check_grant_type`, `flow::check_code`
  (then `CheckedCode::spend`), `flow::check_unsupported`,
  `ClientCreate::check`, `ClientUpdate::check`,
  `settings::RESERVED_CLAIMS`, `settings::is_reserved_claim`.
- A JSON consent page must send `"decision": "approve"` and come from the
  issuer's origin. Without an `Origin` header it needs `X-CSRF-Token` (the
  `csrf_token` in `ConsentContext`).

### Known limitations

- The access token is the id_token, so its audience is the client. A
  resource server other than `/userinfo` can't tell it was meant for it;
  there are no separate access tokens or refresh tokens yet.
- `prompt=none`, `prompt=login`, `max_age` and `auth_time` are not
  supported.
- Tenants found by a path prefix do not work with `RustangoTenants`.
- The consent page's CSRF token is rustango's double-submit cookie, not
  bound to the signed-in session.
