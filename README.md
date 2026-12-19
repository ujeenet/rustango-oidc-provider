# rustango-oidc-provider

A multi-tenant OpenID Connect provider for [rustango](https://github.com/ujeenet/rustango)
apps. It lets other apps sign your users in with the authorization code
flow and PKCE.

What you get:

- Discovery (`/.well-known/openid-configuration`) and a JWKS (`/.well-known/jwks.json`).
- `GET /authorize` (the consent page) and `POST /authorize` (the user's answer).
- `POST /token`, giving an `id_token` (and the same token as `access_token`).
- `GET`/`POST /userinfo`, showing only the claims the granted scopes allow.
- Helpers for a client admin API: create, update, rotate a secret, delete.

Status: 0.1, not on crates.io. It depends on rustango from git (tag `v0.97.0`).

## Setup

```toml
[dependencies]
rustango-oidc-provider = { version = "0.1", features = ["postgres"] }
```

Pick the database feature your app uses: `postgres`, `mysql` or `sqlite`.

```rust,ignore
use std::sync::Arc;
use rustango_oidc_provider::{Accounts, BoxError, Provider, RustangoTenants, SqlStore, Tenant};

struct MyAccounts;

#[async_trait::async_trait]
impl Accounts for MyAccounts {
    // `signed_in` defaults to rustango's `AuthenticatedUser`.
    async fn user_claims(
        &self,
        tenant: &Tenant,
        subject: &str,
    ) -> Result<Option<serde_json::Map<String, serde_json::Value>>, BoxError> {
        // Look the user up; return `name`, `email`, ... or `None` if gone.
        todo!()
    }
}

let provider = Provider::builder(
    RustangoTenants::new(|pool| Arc::new(SqlStore::new(pool.clone()))),
    MyAccounts,
)
.build();

let app = axum::Router::new().merge(provider.routes().into_router());
```

`SqlStore::create_tables()` makes its four tables (prefix `oidc_provider_`)
in a tenant's database; or copy `SqlStore::ddl(prefix)` into a migration.

Put your auth middleware in front of the consent answer only, so the
consent page itself stays reachable:

```rust,ignore
let r = provider.routes();
let app = Routes::join(r.public, r.page, my_auth_layer(r.consent), &r.authorize_path);
```

### What you can plug in

| Trait | What it decides | Default |
|---|---|---|
| `TenantResolver` | The tenant of a request: its id, issuer and `Store` | `RustangoTenants` (rustango tenancy) |
| `Accounts` | Who is signed in; the user's claims; scope → claims | `signed_in` from `AuthenticatedUser`; claims by `Settings::scope_claims` |
| `ConsentPage` | The HTML that asks the user | `DefaultConsentPage` (a form with a CSRF token) |
| `KeySealer` | How private signing keys are kept at rest | `SecretKeySealer` (XChaCha20-Poly1305 under `RUSTANGO_SECRET_KEY`) |
| `Store` | Where clients, codes, grants and keys live | `SqlStore`, `MemoryStore` |

`Settings` holds the mount prefix, scopes, scope → claims map, code and
token lifetimes, key algorithm (RS256 or ES256) and key age.

`TokenThrottle` picks the throttle for failed `/token` calls: rustango's
shared login throttle (default), your own `LoginThrottle`, or none.

## Security rules

- PKCE with `S256` only. `plain` is refused. Public clients must use PKCE.
- Redirect URIs are matched exactly. They must be `https`, except
  `http` on `localhost`, `127.0.0.1` and `[::1]`. No fragments.
- An unknown client or redirect URI gets an error page, never a redirect.
- Client secrets are 32 random bytes, shown once, stored as SHA-256 and
  compared in constant time. A public client may not send one.
- Codes are random, stored as SHA-256, live 10 minutes (by default) and
  work once. Spending a code is atomic, so of two racing requests only
  one wins.
- Reusing a code revokes the token it already bought; `/userinfo` then
  refuses that token.
- `state` and `nonce` are passed through; `nonce` goes into the `id_token`.
- Failed `/token` calls (bad client or bad code) are throttled per
  address and per tenant, with `429` and `Retry-After`. Clients are never
  locked out, so nobody can lock out someone else's client.
- Token answers carry `Cache-Control: no-store`. The consent page sends
  `X-Frame-Options: DENY`.
- The default consent form checks rustango's double-submit CSRF token.

## Multi-tenant model

Each tenant is its own issuer, with its own clients, codes, grants and
signing keys, all in its own store.

- `RustangoTenants` resolves the tenant as rustango's `TenantScope` does
  and uses its registered host (and path prefix) for the issuer, so the
  issuer does not change with the host a request came in on.
- A code from tenant A is unknown to tenant B. A token from A fails at B:
  its key is not in B's JWKS and its issuer is not B's.
- Each tenant gets its first signing key when one is first needed.
  `Provider::rotate_keys` replaces it at once; keys are also replaced when
  older than `Settings::key_max_age`. A retired key stays in the JWKS
  until every token it signed has expired, then it is deleted.
- Sealed private keys name their tenant, so a key copied to another
  tenant's store does not open.

## Tests

```sh
cargo test --features sqlite
# Also on MySQL: a server URL whose user may create databases.
OIDC_TEST_MYSQL_URL=mysql://root:pw@127.0.0.1:3306 cargo test --features sqlite,mysql
```

The tests cover the protocol on `MemoryStore`, the same flow on
`SqlStore` (SQLite), and the tenancy rules.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
