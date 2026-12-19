# Setup guide

This walks you from zero to a working "Sign in with *Your App*". Words in
*italics* the first time are explained in the [glossary](glossary.md).

You need a rustango app (0.97 or later) that already has users and a login
page. Your users keep signing in on *that* page; this crate adds the parts
that let other apps send users there and get an answer back.

## 1. Add the dependency

```toml
[dependencies]
rustango-oidc-provider = { version = "0.1", features = ["mysql"] }
```

Use the same database feature as your rustango app: `postgres`, `mysql`
or `sqlite`.

## 2. Create the tables

The crate keeps four tables per tenant (names start with `oidc_provider_`):

| Table | Holds |
|---|---|
| `oidc_provider_clients` | the apps allowed to sign users in (*clients*) |
| `oidc_provider_codes` | short-lived one-time *codes*, stored as SHA-256 hashes |
| `oidc_provider_grants` | issued tokens, so a replayed code can revoke them |
| `oidc_provider_keys` | signing keys: public part, and the private part sealed |

Either let the crate create them at start-up:

```rust,ignore
store.create_tables().await?;
```

or put `SqlStore::ddl("oidc_provider_")` (the `CREATE TABLE` SQL, see
*DDL*) into your migrations. In a multi-tenant app, run it for every
tenant's database or schema.

## 3. Tell the crate who your users are

Implement `Accounts`. Only `user_claims` is required: given a user id
(the *subject*), return the *claims* an app may receive.

```rust,ignore
use rustango_oidc_provider::{Accounts, BoxError, Tenant};
use serde_json::{json, Map, Value};

struct MyAccounts;

#[async_trait::async_trait]
impl Accounts for MyAccounts {
    async fn user_claims(
        &self,
        tenant: &Tenant,
        subject: &str,
    ) -> Result<Option<Map<String, Value>>, BoxError> {
        // Look the user up in this tenant. Return None if the user is
        // gone or locked: their tokens then stop working at /userinfo.
        let Some(user) = find_user(tenant, subject).await? else { return Ok(None) };
        let mut c = Map::new();
        c.insert("name".into(), json!(user.full_name));
        c.insert("email".into(), json!(user.email));
        c.insert("email_verified".into(), json!(true));
        Ok(Some(c))
    }
}
```

Which claims an app actually gets depends on the *scopes* it asked for and
the user allowed (`profile`, `email`), following the standard table in
`Settings::scope_claims`. You never need to filter by scope yourself.

Two more methods have defaults you will usually keep or set:

- `signed_in`: who is signed in. Default: rustango's `AuthenticatedUser`.
- `login_url`: where to send someone who is **not** signed in, given the
  address to come back to. Default: none — the consent page is shown
  anyway, so it must sign the user in itself. Most apps return their login
  page here:

```rust,ignore
fn login_url(&self, _tenant: &Tenant, return_to: &str) -> Option<String> {
    Some(format!("/login?next={}", urlencoding::encode(return_to)))
}
```

## 4. Mount the routes

```rust,ignore
use std::sync::Arc;
use rustango_oidc_provider::{Provider, RustangoTenants, SqlStore};

let provider = Provider::builder(
    RustangoTenants::new(|pool| Arc::new(SqlStore::new(pool.clone())))
        // Each tenant's issuer (see "The issuer address" below).
        .issuer(|org| Some(format!("https://{}.example.com", org.slug))),
    MyAccounts,
)
.build();

let app = axum::Router::new()
    .merge(provider.routes().into_router())
    .merge(your_other_routes);
```

This mounts, under `/oidc`:

| Path | Who calls it | What it does |
|---|---|---|
| `/.well-known/openid-configuration` | client apps | *discovery*: lists everything below |
| `/.well-known/jwks.json` | client apps | public keys to check token signatures (*JWKS*) |
| `/authorize` (GET) | the user's browser | sign-in redirect and the *consent page* |
| `/authorize` (POST) | the consent page | the user's Allow / Deny |
| `/token` | client apps, server to server | trades a code for an *id_token* |
| `/userinfo` | client apps | the user's allowed claims |

If your auth middleware must not wrap the whole router, wrap only the
consent answer:

```rust,ignore
let r = provider.routes();
let app = Routes::join(r.public, r.page, my_auth_layer(r.consent), &r.authorize_path);
```

### The issuer address

The *issuer* is the address client apps are configured with, for example
`https://acme.example.com`. Every token carries it, and clients refuse a
token whose issuer they don't expect. So it must be fixed for each tenant,
and it must never come from the request: a request can send any `Host`
header it likes.

The crate finds each tenant's issuer in this order:

1. what your `RustangoTenants::issuer(|org| ...)` hook returns for the
   tenant: the whole origin, such as `https://acme.example.com`, with no
   trailing `/`;
2. else the tenant's fixed `host_pattern` (and path prefix) from rustango's
   tenancy, if it has no `*` in it;
3. else nothing: that tenant's provider answers `500` and logs
   "the tenant has no issuer".

Use the hook when tenants are found by a wildcard host (`*.example.com`),
a port or a path. The issuer must be the same origin the consent page is
served from, because the consent page's answer is checked against it.

The endpoints live under the issuer plus the prefix, for example
`https://acme.example.com/oidc/token`. Discovery is served both at
`https://acme.example.com/.well-known/openid-configuration` (where clients
look for it, because `root_discovery` is on) and under `/oidc`.

### Behind a proxy

`/token` limits failed calls per client address. Behind a load balancer or
reverse proxy, mount rustango's `RealIpLayer` with your trusted proxies,
so each caller is counted by its own address, not the proxy's
([rustango middleware](https://github.com/ujeenet/rustango/blob/v0.97.0/docs/middleware.md)).

### Signing key secret

Private signing keys are stored encrypted (*sealed*) with the app's
`RUSTANGO_SECRET_KEY`. Keep that secret stable: if it changes, existing
keys can't be opened and the crate makes new ones (already-issued tokens
then stop verifying).

### Your own consent page

The default consent page is a plain form. To match your app's look,
implement `ConsentPage` and pass it to `.consent_page(...)`. Your page must
answer with `POST` to the `action` it is given, in one of two ways:

- **a form** (`application/x-www-form-urlencoded`) with the fields it was
  given, `_csrf` set to `csrf_token`, and `decision=approve` or `deny`.
  The provider answers with a redirect;
- **JSON** (exactly `application/json`) with the same fields and
  `"decision": "approve"` or `"deny"`, plus either an `X-CSRF-Token:
  <csrf_token>` header or a request from the issuer's own origin (a
  same-origin `fetch` sends `Origin` itself). The provider answers with
  `{code, state, redirect_uri}` or `{error, state, redirect_uri}`, and the
  page sends the browser to `redirect_uri`.

Any other content type gets `415`; a missing CSRF proof gets `403`. The
provider makes every consent page unframeable, yours included.

## 5. Register a client app

Build a small admin screen, or a one-off command, on the `flow` helpers:

```rust,ignore
use rustango_oidc_provider::{flow, ClientCreate};

let input = ClientCreate::parse(
    &serde_json::json!({
        "client_id": "report-app",
        "name": "Report app",
        "redirect_uris": ["https://reports.acme.example.com/oauth/callback"],
        "allowed_scopes": ["openid", "profile", "email"],
        "is_public": false
    }),
    &provider.settings().scopes,
)?;
let scopes = &provider.settings().scopes;
let (client, secret) = flow::create_client(&store, input, scopes, Some(admin_user_id)).await?;
// `secret` is Some(...) for a confidential client: show it ONCE.
```

- `redirect_uris`: the exact addresses the app will return to. HTTPS
  only, except `localhost`/`127.0.0.1`/`[::1]` for development.
- `is_public: true` for mobile apps, single-page apps (*SPA*) and desktop apps:
  they get no secret and must use *PKCE*.

`flow` also has `list_clients`, `get_client`, `update_client`,
`rotate_secret` and `delete_client` (deleting also removes its open codes).

## 6. Connect the client app

In the other app — any OpenID Connect library or product — set:

| Its setting | Value |
|---|---|
| Issuer / discovery URL | your issuer, e.g. `https://acme.example.com` |
| Client ID | `report-app` |
| Client secret | the one shown at creation (confidential clients) |
| Redirect / callback URL | exactly one of the registered `redirect_uris` |
| Scopes | `openid profile email` (at least `openid`) |
| PKCE | on, method `S256` |
| Token signing algorithm | `RS256` (default) or `ES256`, as configured |

Most libraries need only the issuer URL: they read everything else from
discovery.

To check by hand: open
`https://acme.example.com/.well-known/openid-configuration` in a
browser — you should see JSON with your issuer and endpoint addresses.

## 7. Settings

`Provider::builder(...).settings(Settings { .. })`, defaults:

| Field | Default | Meaning |
|---|---|---|
| `prefix` | `/oidc` | where the routes are mounted |
| `root_discovery` | `true` | also serve discovery at the site root |
| `scopes` | `openid profile email` | scopes clients may ask for |
| `scope_claims` | the standard table | which claims each scope unlocks |
| `code_lifetime` | 10 minutes | how long a code is valid |
| `token_lifetime` | 10 minutes | how long an id_token is valid |
| `algorithm` | `RS256` | signing algorithm of new keys (`ES256` also) |
| `key_max_age` | 90 days | rotate keys older than this |
| `clock_skew` | 5 minutes | tolerance for clocks that disagree |

## 8. Tenancy

With rustango tenancy, `RustangoTenants` finds the tenant of each request
the same way rustango does, and uses that tenant's database for the four
tables. Each tenant:

- is its own issuer, with its own discovery document and keys;
- has its own registered client apps;
- never accepts another tenant's codes or tokens (its keys aren't in the
  other tenant's JWKS, and the issuer differs).

Without tenancy, write a small `TenantResolver` that returns one fixed
tenant and one `SqlStore`.

## 9. Testing your integration

The crate's `testing` feature adds `rustango_oidc_provider::testing`: two
tenants by `Host` (`a.test` and `b.test`) on in-memory stores, two
registered client apps each, and helpers that run every step of the flow.

```toml
[dev-dependencies]
rustango-oidc-provider = { version = "0.1", features = ["mysql", "testing"] }
```

```rust,ignore
use rustango_oidc_provider::testing;

#[tokio::test]
async fn sign_in_works() {
    let h = testing::harness().await;
    let code = h.code(&[]).await; // signs in, approves, returns the code
    assert!(!code.is_empty());
}
```

Turn it on in `[dev-dependencies]` only. Its helpers trust a test header
(`x-test-user`) to say who is signed in, which must never reach production.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| "redirect_uri mismatch" error page | the app's callback URL isn't *exactly* one of the registered ones (scheme, host, port, path, trailing slash) |
| `invalid_client` at `/token` | wrong client ID or secret, or a public client sent a secret |
| `invalid_grant` at `/token` | the code expired (10 min), was already used, or the PKCE verifier doesn't match |
| `429` at `/token` | too many failed calls from that address; wait for `Retry-After` |
| token signature fails in the app | the app cached an old JWKS; keys rotate every 90 days by default |
| `/userinfo` gives 401 | token expired, the user was removed, or the code was replayed (which revokes it) |
| `500` "not configured for this tenant" | the tenant has no issuer: set `RustangoTenants::issuer`, or give the tenant a fixed `host_pattern` |
| `415` from the consent answer | a custom page posted something other than a form or exactly `application/json` |
| `403` from the consent answer | JSON answer with no `X-CSRF-Token` and not from the issuer's origin (often: the issuer doesn't match the page's address) |
| `invalid_request` "not supported" | the app sent `prompt=none`, `prompt=login` or `max_age`; turn those off in the app |
| `ClientError::Invalid` when creating a client | a bad client ID, name, redirect URI or scope; the error says which |
