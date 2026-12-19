# Security

What the crate enforces, why, and what stays your job. Terms are explained
in the [glossary](glossary.md). The rules follow
[OAuth 2.0 Security Best Current Practice (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700)
and [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html).

## Enforced by the crate

**Only the authorization code flow, always with PKCE S256 for public apps.**
Implicit and hybrid flows put tokens in browser URLs and are not offered.
[PKCE](glossary.md#the-sign-in-flow) `plain` is refused; public clients
must send a challenge, and a verifier sent for a code issued without one is
refused (no downgrade).
Why: [RFC 9700 §2.1.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1).

**Exact redirect URIs.** Compared character for character, at sign-in and
again when the code is traded. HTTPS only, except on your own machine
(`localhost`, `127.0.0.1`, `[::1]`); no fragments. An unknown client or
address gets an error page, never a redirect — so the provider can't be
used to bounce users to an attacker's site.
Why: [RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1).

**Secrets and codes are never stored in clear.** Client secrets are 32
random bytes, shown once, kept as [SHA-256](glossary.md#tokens-and-keys)
hashes and compared in constant time. Codes are random (~190 bits), kept as
SHA-256, valid 10 minutes by default, and work once.

**Codes are bound** to the client, the redirect URI, the PKCE challenge,
the nonce, the user and the scopes. Two simultaneous uses of one code: only
one wins.

**A replayed code revokes what it bought.** If a code is used twice, the
token from the first use is revoked and `/userinfo` refuses it. `SqlStore`
saves this even when the request's own transaction is rolled back.
Why: [RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).

**Tokens.** id_tokens carry `iss`, `aud`, `sub`, `exp`, `iat`, `jti` and the
`nonce`; the signing algorithm is pinned (no `none`, no algorithm
switching). `/token` and `/userinfo` answers carry `Cache-Control: no-store`.

**Keys.** RS256 keys are 3072-bit RSA; ES256 uses P-256. Private keys are
sealed with XChaCha20-Poly1305 under `RUSTANGO_SECRET_KEY` and bound to
their tenant. Only public keys are published. Keys rotate every 90 days by
default; a retired key stays published until its last token expires.

**Consent page.** Protected against [CSRF](glossary.md#web-security-terms),
framing ([clickjacking](glossary.md#web-security-terms)) and HTML injection
(app names and scopes are escaped).

**Tenants are isolated.** Each tenant has its own clients, codes, grants
and keys. A code or token from one tenant is refused by every other.

**Failed `/token` calls are throttled**, answering `429` with
`Retry-After`, in a way strangers can't abuse. The client is checked
first. A failed client login counts only against the caller's address. Bad
codes from a public client count per client and address. Bad codes from a
client that proved its secret are not counted: a stranger can send junk
codes through that client's own callback address, and a limit would then
block the client for everyone. Codes are far too long to guess. So nobody
can lock out someone else's client by sending junk.

**The consent answer needs proof it came from the issuer's own site.** The
browser names the page's origin in the `Origin` header, and no page can
fake it. It must be the issuer's origin. Without an `Origin`, the browser
must say `Sec-Fetch-Site: same-origin`. Any other value of either header is
refused. A form must also carry rustango's double-submit CSRF token. That
token alone is not enough: another app on a sibling subdomain
(`evil.example.com`) can write the cookie it is compared with. A JSON
answer must be exactly `application/json`; a caller that sends neither
header needs an `X-CSRF-Token` header matching the cookie. Only a clear
`approve` gives a code. Anything else gets `415`, `403`, `400` or a
refusal, never a code.

**Reserved claims are always the provider's.** `iss`, `aud`, `exp`,
`iat`, `nbf`, `jti`, `scope`, `sub`, `nonce`, `azp`, `auth_time` and
`at_hash` are set by the provider. A user's claims can't replace them, in
the id_token or at `/userinfo`, and `Settings::scope_claims` can't hand
them out.

**The issuer never comes from the request.** It is your
`RustangoTenants::issuer` hook, else the tenant's fixed `host_pattern`.
A tenant with neither gets `500`, not an issuer built from a `Host`
header an attacker chose.

**Client data is checked everywhere.** `flow::create_client` and
`flow::update_client` run the same checks as the JSON parsers, so an
admin tool can't store a bad redirect URI by skipping the parser.

**Unsupported requests are refused, not ignored.** `prompt=none`,
`prompt=login` and `max_age` get `invalid_request`, so an app that asked
for a fresh login is never silently given an old one. `claims`, and
`response_mode` other than `query`, get `invalid_request` too. `request`
gets `request_not_supported` and `request_uri` gets
`request_uri_not_supported`. Discovery says the same. Parameters the
provider does not know are ignored, as the standard asks.

## Your job

- **Your login page.** Password rules, [MFA](glossary.md#other), account
  lockout and session lifetime are your app's; the crate sends users to it.
- **HTTPS** in front of the app.
- **A real-IP layer behind a proxy**, so throttling counts each caller, not
  your proxy.
- **Keep `RUSTANGO_SECRET_KEY` secret and stable.** If it must change, or a
  tenant is renamed, follow the steps in
  [the guide](guide.md#signing-key-secret).
- **Who may register client apps.** Put your admin screen for the `flow`
  helpers behind a permission.
- **Return `None` from `user_claims` for removed or locked users**, so their
  tokens stop working at `/userinfo` at once. An app that already signed the
  user in keeps its own session: the provider can't end it.

## Known limitations

- **The access token is the id_token**, so its audience is the client. It
  is meant for `/userinfo` only; a separate API can't tell the token was
  meant for it. There are no separate access tokens and no refresh tokens.
  Tokens are short-lived (10 minutes by default).
- **The consent CSRF token is not tied to the session.** It is rustango's
  double-submit cookie. Together with the origin check it proves the answer
  came from a page on the issuer's own origin, not which signed-in session
  loaded it. A script already running on
  your own origin could answer the consent page; keep untrusted content
  off that origin.
- **No logout endpoints**, and `prompt=none`, `prompt=login` and `max_age`
  are not supported (refused, see above). Tokens carry no `auth_time`.
- **Tenants found by a path prefix** (`example.com/acme`) do not work with
  `RustangoTenants`. Give each tenant its own host.

## Reporting a vulnerability

Please report security issues privately through
[GitHub security advisories](https://github.com/ujeenet/rustango-oidc-provider/security/advisories/new)
rather than public issues.
