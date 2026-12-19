# Glossary

Every term and abbreviation these docs use, in plain words, with the
standard or official page that defines it.

## Protocols and roles

**OIDC — OpenID Connect.** The standard behind buttons like "Sign in with
Google". An app sends a user to a sign-in server, the user signs in there,
and the app gets back a signed note saying who the user is. Built on top of
OAuth 2.0.
Spec: [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html).

**OAuth 2.0.** The older standard OIDC is built on. OAuth on its own is about
letting an app *act* on a user's behalf (access); OIDC adds *who the user is*
(identity).
Spec: [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749).

**OP — OpenID Provider** (also **IdP — Identity Provider**, or
**authorization server**). The server that holds the user accounts and does
the sign-in. **This crate turns your rustango app into one.**
Spec: [OIDC Core §1.2](https://openid.net/specs/openid-connect-core-1_0.html#Terminology).

**RP — Relying Party** (also **client**). An app that lets users "sign in
with" the provider and trusts (relies on) its answer: a dashboard, a mobile
app, a partner portal, a reporting tool.
Spec: [OIDC Core §1.2](https://openid.net/specs/openid-connect-core-1_0.html#Terminology).

**SSO — Single Sign-On.** One account, many apps: the user signs in once at
the provider and every connected app accepts it.
Overview: [Wikipedia: Single sign-on](https://en.wikipedia.org/wiki/Single_sign-on).

**Issuer.** The provider's own address, for example
`https://acme.example.com`. Every token carries it in its `iss` field,
and clients use it to find everything else (see *discovery*). In this crate
each tenant is its own issuer.
Spec: [OIDC Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).

**Tenant.** One customer of a multi-tenant (SaaS) app, with its own users and
data. Here each tenant is a separate provider with its own clients and keys.
rustango docs: [tenancy](https://github.com/ujeenet/rustango/blob/v0.97.0/docs/tenancy.md).

**SaaS — Software as a Service.** An app run by you and used by many
customers (tenants) over the web.

## The sign-in flow

**Authorization code flow.** The sign-in flow this crate supports, and the
one recommended for every kind of app. The user signs in at the provider,
the browser comes back to the app with a one-time *code*, and the app trades
the code for tokens over a direct server call.
Spec: [OIDC Core §3.1](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth),
[RFC 6749 §4.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1).

**Authorization code (code).** The short-lived, one-time ticket the browser
carries back to the app. Worthless by itself: the app must trade it at
`/token`. Here codes live 10 minutes by default and work once.

**PKCE — Proof Key for Code Exchange** (say "pixie"). Stops a stolen code
from being used. Before sign-in the app makes up a random secret (the
*code verifier*) and sends only its SHA-256 fingerprint (the *code
challenge*). To trade the code, the app must show the original secret, which
a thief who only saw the code does not have. **S256** means the fingerprint
is a SHA-256 hash; **plain** (fingerprint = secret) is weaker and refused
here.
Spec: [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636).

**Redirect URI.** The exact address in the client app the browser is sent
back to after sign-in. Registered in advance; anything else is refused, so a
code is never sent to an address an attacker chose.
Spec: [RFC 6749 §3.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2).

**URI / URL — Uniform Resource Identifier / Locator.** A web address.
Spec: [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986).

**Consent page.** The page where the signed-in user sees which app is asking
and what it wants (name, email…) and clicks *Allow* or *Deny*.

**Scope.** A named bundle of what an app asks for: `openid` (required: "who
is this"), `profile` (name, picture…), `email`.
Spec: [OIDC Core §5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims).

**Claim.** One fact about the user inside a token or the `/userinfo` answer,
such as `email` or `name`. `sub` (subject) is the user's stable id.
Spec: [OIDC Core §5.1](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims).

**state.** A random value the client sends and gets back unchanged, so it can
tell the answer belongs to the sign-in it started (protects the client
against CSRF).
Spec: [RFC 6749 §10.12](https://www.rfc-editor.org/rfc/rfc6749#section-10.12).

**nonce.** A random value the client sends and finds again inside the
id_token, so an old token can't be replayed into a new sign-in.
Spec: [OIDC Core §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).

**Public client / confidential client.** A *confidential* client runs on a
server and can keep a secret (a backend web app). A *public* client cannot
(a mobile app, a single-page app, a desktop app: anyone can unpack it). Public
clients get no secret and must use PKCE.
Spec: [RFC 6749 §2.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.1).

**SPA — Single-Page Application.** A web app that runs fully in the browser
(React, Vue…). A public client.

**Client ID / client secret.** The app's username and password at the
provider. The secret is shown once when created and stored here only as a
SHA-256 hash.
Spec: [RFC 6749 §2.3](https://www.rfc-editor.org/rfc/rfc6749#section-2.3).

## Tokens and keys

**JWT — JSON Web Token** (say "jot"). A compact, signed piece of JSON: three
base64url parts (header, claims, signature) joined by dots. Anyone can read
it; only the key holder can make a valid one.
Spec: [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519). Viewer: [jwt.io](https://jwt.io/introduction).

**id_token.** The JWT that says who signed in: issuer (`iss`), the app it is
for (`aud`, audience), the user (`sub`), when it was made and when it expires
(`iat`, `exp`), its id (`jti`), and the `nonce`.
Spec: [OIDC Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).

**Access token / bearer token.** A token an app shows to call an API
(`Authorization: Bearer <token>`): whoever *bears* it may use it. In this
crate the access token is the id_token, and its only use is `/userinfo`.
Spec: [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750).

**JWS — JSON Web Signature.** How the JWT is signed.
Spec: [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515).

**JWK / JWKS — JSON Web Key / Key Set.** A public key written as JSON; a JWKS
is the published list of them at `/.well-known/jwks.json`. Clients fetch it
to check token signatures. Only public keys are ever published.
Spec: [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517).

**kid — key id.** The label in a token's header that says which key in the
JWKS signed it, so keys can be rotated without breaking tokens.
Spec: [RFC 7515 §4.1.4](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.4).

**RS256 / ES256.** The two signing algorithms supported. RS256 = RSA
signature with SHA-256 (keys here are 3072-bit). ES256 = ECDSA on the P-256
curve with SHA-256 (smaller, faster keys).
Spec: [RFC 7518 §3](https://www.rfc-editor.org/rfc/rfc7518#section-3).

**RSA, ECDSA, P-256.** Public-key signature methods: RSA (Rivest–Shamir–
Adleman) and ECDSA (Elliptic Curve Digital Signature Algorithm) on the NIST
P-256 curve.
Spec: [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final).

**SHA-256 — Secure Hash Algorithm, 256-bit.** A one-way fingerprint
function: easy to compute, impossible to reverse. Used here for PKCE, and to
store client secrets and codes so a database leak doesn't reveal them.
Spec: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).

**Key rotation.** Replacing a signing key with a new one on a schedule (90
days by default). The old key stays in the JWKS until every token it signed
has expired, so nothing breaks.

**Sealing / XChaCha20-Poly1305.** Private signing keys are stored encrypted
("sealed") with XChaCha20-Poly1305, an authenticated cipher, under the app's
`RUSTANGO_SECRET_KEY`.
Spec: [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20-Poly1305),
[XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha).

**PEM — Privacy-Enhanced Mail format.** The `-----BEGIN PUBLIC KEY-----` text
form of a key.
Spec: [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468).

## Endpoints

**Endpoint.** One URL of the provider that does one job.

**Discovery** (`/.well-known/openid-configuration`). A JSON document listing
the provider's issuer and all its endpoints, so a client needs only the
issuer address to configure itself.
Spec: [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html),
[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414).

**`/.well-known/`.** The standard folder for such machine-readable documents.
Spec: [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615).

**`/authorize`.** Where the browser is sent to sign in and see the consent
page. **`/token`**: where the client trades a code for tokens.
**`/userinfo`**: where the client, with the access token, reads the user's
claims.
Spec: [OIDC Core §3.1.2](https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint),
[§3.1.3](https://openid.net/specs/openid-connect-core-1_0.html#TokenEndpoint),
[§5.3](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo).

## Web security terms

**CSRF — Cross-Site Request Forgery.** A trick where another site makes the
user's browser send a request (here: "Allow") without the user meaning to.
The consent form carries a token only your own page knows.
Guide: [OWASP: CSRF](https://owasp.org/www-community/attacks/csrf).

**CORS — Cross-Origin Resource Sharing.** Browser rules for when a page on
one site may call another site with JavaScript.
Guide: [MDN: CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS).

**CSP — Content Security Policy** and **X-Frame-Options.** Response headers;
here they stop other sites from showing the consent page inside a frame
(clickjacking).
Guide: [MDN: CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors).

**Clickjacking.** Hiding a real page (the consent page) under a fake one so
the user clicks *Allow* without knowing.
Guide: [OWASP: Clickjacking](https://owasp.org/www-community/attacks/Clickjacking).

**Throttling / rate limiting / 429.** Slowing down repeated failed calls.
`429 Too Many Requests` with `Retry-After` says when to try again.
Spec: [RFC 6585 §4](https://www.rfc-editor.org/rfc/rfc6585#section-4).

**HTTPS / TLS.** Encrypted HTTP. Redirect URIs must be HTTPS, except on your
own machine (`localhost`, `127.0.0.1`, `[::1]`) for development.

**Constant-time comparison.** Comparing secrets in a way that takes the same
time whether they match early or late, so timing can't leak the secret.

## Other

**MFA — Multi-Factor Authentication.** Signing in with a second proof (an
app code, a key). Not part of this crate: it belongs to your app's own
sign-in page, which this crate sends users to.

**SAML — Security Assertion Markup Language.** An older, XML-based SSO
standard used by many enterprises. Not supported here.
Spec: [OASIS SAML 2.0](https://docs.oasis-open.org/security/saml/v2.0/).

**DDL — Data Definition Language.** SQL that creates tables
(`CREATE TABLE …`). `SqlStore::ddl()` gives it to you for your migrations.

**API — Application Programming Interface.** Here: the Rust types and
functions the crate exports, or an HTTP interface.

**JSON — JavaScript Object Notation.** The text data format used by all
endpoints. Spec: [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259).

**HTML.** The page format of the consent page.

**rustango.** The Rust web framework this crate builds on.
Repo: [github.com/ujeenet/rustango](https://github.com/ujeenet/rustango),
API docs: [docs.rs/rustango](https://docs.rs/rustango).
