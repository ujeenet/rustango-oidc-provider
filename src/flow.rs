//! The rules: client administration, and the checks on every authorize
//! and token request. The HTTP handlers and any admin API go through
//! here, so each rule lives once.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use rand::distributions::Alphanumeric;
use rand::{Rng as _, RngCore as _};
use sha2::{Digest, Sha256};

use crate::error::{ClientError, ErrorCode, Failure, OidcError};
use crate::settings::Settings;
use crate::store::{Client, Code, Grant, NewCode, Store};
use crate::types::{
    AuthorizeParams, ClientCreate, ClientUpdate, TokenParams, GRANT_AUTHORIZATION_CODE, OPENID,
    RESPONSE_MODE_QUERY, RESPONSE_TYPE_CODE, S256,
};

/// Bytes in a client secret: long enough that guessing is hopeless.
const CLIENT_SECRET_BYTES: usize = 32;
/// Characters in an authorization code.
const CODE_LENGTH: usize = 32;

/// The same words for every failed client login, so a caller can't tell
/// an unknown client from a wrong secret.
pub const CLIENT_AUTH_FAILED: &str = "Client authentication failed";
/// One message for an unknown client and an unregistered redirect, so the
/// authorize page can't be used to probe either.
pub const UNKNOWN_CLIENT_OR_REDIRECT: &str =
    "Unknown client, or redirect URI not registered for it";
const INVALID_CODE: &str = "Invalid or expired code";

/// The SHA-256 of the text, as hex. Used for secrets and codes.
#[must_use]
pub fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Equal in constant time, for secrets.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A new secret and its hash. The secret is random and long, so a plain
/// SHA-256 is enough; a slow hash only matters for passwords people choose.
fn new_secret() -> (String, String) {
    let mut bytes = [0u8; CLIENT_SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let secret = URL_SAFE_NO_PAD.encode(bytes);
    let hash = sha256_hex(&secret);
    (secret, hash)
}

/// A token's `jti`.
fn new_token_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn new_code() -> String {
    rand::rngs::OsRng
        .sample_iter(&Alphanumeric)
        .take(CODE_LENGTH)
        .map(char::from)
        .collect()
}

/// Whether the secret fits the client's stored hash, in constant time.
fn secret_matches(client: &Client, secret: Option<&str>) -> bool {
    match (secret, &client.secret_hash) {
        (Some(s), Some(hash)) if !s.is_empty() => same(sha256_hex(s).as_bytes(), hash.as_bytes()),
        _ => false,
    }
}

// Admin side

/// Every registered client, sorted by id.
///
/// # Errors
/// The store's.
pub async fn list_clients(store: &dyn Store) -> Result<Vec<Client>, ClientError> {
    Ok(store.clients().await?)
}

/// The client with this id, switched on or not.
///
/// # Errors
/// [`ClientError::NotFound`].
pub async fn get_client(store: &dyn Store, client_id: &str) -> Result<Client, ClientError> {
    store
        .client(client_id)
        .await?
        .ok_or_else(|| ClientError::NotFound(client_id.to_owned()))
}

/// Register a client. Returns it, and its secret if it has one (shown once).
/// `data` gets the checks of [`ClientCreate::parse`] against `supported_scopes`
/// (normally [`Settings::scopes`]).
///
/// # Errors
/// [`ClientError::Invalid`], [`ClientError::Exists`].
pub async fn create_client(
    store: &dyn Store,
    data: ClientCreate,
    supported_scopes: &[String],
    actor: Option<String>,
) -> Result<(Client, Option<String>), ClientError> {
    let data = data.check(supported_scopes).map_err(ClientError::Invalid)?;
    let (secret, hash) = if data.is_public {
        (None, None)
    } else {
        let (s, h) = new_secret();
        (Some(s), Some(h))
    };
    let now = Utc::now();
    let client = Client {
        client_id: data.client_id,
        name: data.name,
        secret_hash: hash,
        is_public: data.is_public,
        redirect_uris: data.redirect_uris,
        allowed_scopes: data.allowed_scopes,
        active: true,
        created_at: now,
        updated_at: now,
        created_by: actor,
    };
    if !store.insert_client(&client).await? {
        return Err(ClientError::Exists(client.client_id));
    }
    Ok((client, secret))
}

/// Save the fields the admin sent; the ones left out stay as they are.
/// `data` gets the checks of [`ClientUpdate::parse`] against `supported_scopes`.
///
/// # Errors
/// [`ClientError::Invalid`], [`ClientError::NotFound`].
pub async fn update_client(
    store: &dyn Store,
    client_id: &str,
    data: ClientUpdate,
    supported_scopes: &[String],
) -> Result<Client, ClientError> {
    let data = data.check(supported_scopes).map_err(ClientError::Invalid)?;
    if !store.update_client(client_id, &data, Utc::now()).await? {
        return Err(ClientError::NotFound(client_id.to_owned()));
    }
    get_client(store, client_id).await
}

/// Give a confidential client a new secret. The old one stops working at once.
///
/// # Errors
/// [`ClientError::NotFound`], [`ClientError::PublicHasNoSecret`].
pub async fn rotate_secret(
    store: &dyn Store,
    client_id: &str,
) -> Result<(Client, String), ClientError> {
    if get_client(store, client_id).await?.is_public {
        return Err(ClientError::PublicHasNoSecret);
    }
    let (secret, hash) = new_secret();
    if !store.set_secret_hash(client_id, &hash, Utc::now()).await? {
        return Err(ClientError::NotFound(client_id.to_owned()));
    }
    Ok((get_client(store, client_id).await?, secret))
}

/// Remove a client and any codes it still holds.
///
/// # Errors
/// [`ClientError::NotFound`].
pub async fn delete_client(store: &dyn Store, client_id: &str) -> Result<(), ClientError> {
    if store.delete_client(client_id).await? {
        Ok(())
    } else {
        Err(ClientError::NotFound(client_id.to_owned()))
    }
}

// Protocol side

async fn find_active(store: &dyn Store, client_id: &str) -> Result<Option<Client>, Failure> {
    if client_id.is_empty() {
        return Ok(None);
    }
    Ok(store.client(client_id).await?.filter(|c| c.active))
}

/// The requested scopes, if they include openid and the client may have them all.
fn scopes_for(requested: &str, client: &Client) -> Result<Vec<String>, OidcError> {
    let scopes: Vec<String> = requested.split_whitespace().map(str::to_owned).collect();
    if !scopes.iter().any(|s| s == OPENID) {
        return Err(OidcError::new(
            ErrorCode::InvalidScope,
            "The openid scope is required",
        ));
    }
    let refused: Vec<&str> = scopes
        .iter()
        .filter(|s| !client.allowed_scopes.contains(s))
        .map(String::as_str)
        .collect();
    if !refused.is_empty() {
        return Err(OidcError::new(
            ErrorCode::InvalidScope,
            format!("Scope not allowed: {}", refused.join(" ")),
        ));
    }
    Ok(scopes)
}

/// The two checks that decide whether it is safe to redirect back at all.
///
/// # Errors
/// `invalid_client` or `invalid_request`, with one message for both.
pub async fn check_client_and_redirect(
    store: &dyn Store,
    params: &AuthorizeParams,
) -> Result<Client, Failure> {
    let Some(client) = find_active(store, &params.client_id).await? else {
        return Err(OidcError::new(ErrorCode::InvalidClient, UNKNOWN_CLIENT_OR_REDIRECT).into());
    };
    // Exact match only: a prefix or pattern would let a look-alike URL take the code.
    if !client.redirect_uris.contains(&params.redirect_uri) {
        return Err(OidcError::new(ErrorCode::InvalidRequest, UNKNOWN_CLIENT_OR_REDIRECT).into());
    }
    Ok(client)
}

/// Refuse what the provider does not do, instead of ignoring it: `prompt`
/// other than `consent`, `max_age`, `request`, `request_uri`,
/// `response_mode` other than `query`, and `claims`.
///
/// # Errors
/// `request_not_supported`, `request_uri_not_supported` or `invalid_request`.
pub fn check_unsupported(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), OidcError> {
    let text = |k: &str| fields.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let refuse = |code, why: &str| Err(OidcError::new(code, why));
    if !text("request").is_empty() {
        return refuse(ErrorCode::RequestNotSupported, "request is not supported");
    }
    if !text("request_uri").is_empty() {
        return refuse(
            ErrorCode::RequestUriNotSupported,
            "request_uri is not supported",
        );
    }
    let invalid = ErrorCode::InvalidRequest;
    if !matches!(text("response_mode"), "" | RESPONSE_MODE_QUERY) {
        return refuse(invalid, "Only response_mode=query is supported");
    }
    if !text("claims").is_empty() {
        return refuse(invalid, "claims is not supported; ask for scopes");
    }
    if text("prompt").split_whitespace().any(|p| p != "consent") {
        return refuse(invalid, "prompt is not supported, except prompt=consent");
    }
    if fields.contains_key("max_age") {
        return refuse(invalid, "max_age is not supported");
    }
    Ok(())
}

/// Everything /authorize must hold before it hands out a code.
///
/// # Errors
/// The OAuth refusal.
pub async fn check_authorize(
    store: &dyn Store,
    params: &AuthorizeParams,
) -> Result<Client, Failure> {
    let client = check_client_and_redirect(store, params).await?;
    if params.response_type != RESPONSE_TYPE_CODE {
        return Err(OidcError::new(
            ErrorCode::UnsupportedResponseType,
            "Only response_type=code is supported",
        )
        .into());
    }
    scopes_for(&params.scope, &client)?;
    if params.code_challenge.is_some() {
        if params.code_challenge_method.as_deref() != Some(S256) {
            return Err(OidcError::new(
                ErrorCode::InvalidRequest,
                "code_challenge_method must be S256",
            )
            .into());
        }
    } else if client.is_public {
        return Err(OidcError::new(
            ErrorCode::InvalidRequest,
            "A public client must send a PKCE challenge",
        )
        .into());
    }
    Ok(client)
}

/// A one-time code for `subject`, bound to everything the request said.
///
/// # Errors
/// The store's.
pub async fn issue_code(
    store: &dyn Store,
    settings: &Settings,
    client: &Client,
    params: &AuthorizeParams,
    subject: &str,
) -> Result<String, Failure> {
    let now = Utc::now();
    store.purge_codes(now).await?;
    let code = new_code();
    store
        .insert_code(&NewCode {
            code_hash: sha256_hex(&code),
            subject: subject.to_owned(),
            client_id: client.client_id.clone(),
            created_at: now,
            expires_at: now + chrono_of(settings.code_lifetime),
            redirect_uri: params.redirect_uri.clone(),
            scope: params.scope.clone(),
            nonce: params.nonce.clone(),
            code_challenge: params.code_challenge.clone(),
            code_challenge_method: params.code_challenge_method.clone(),
        })
        .await?;
    Ok(code)
}

pub(crate) fn chrono_of(d: std::time::Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// The active client, if its secret is right (or absent, for a public one).
///
/// # Errors
/// `invalid_client`, the same for an unknown client and a wrong secret.
pub async fn authenticate(
    store: &dyn Store,
    client_id: Option<&str>,
    secret: Option<&str>,
) -> Result<Client, Failure> {
    let refused = || Failure::from(OidcError::new(ErrorCode::InvalidClient, CLIENT_AUTH_FAILED));
    let Some(client) = find_active(store, client_id.unwrap_or_default()).await? else {
        return Err(refused());
    };
    // A public client has no secret, so one sent for it is a mistake.
    let ok = if client.is_public {
        secret.is_none_or(str::is_empty)
    } else {
        secret_matches(&client, secret)
    };
    if ok {
        Ok(client)
    } else {
        Err(refused())
    }
}

/// Whether the verifier hashes to the S256 challenge sent at /authorize.
#[must_use]
pub fn pkce_matches(challenge: &str, verifier: &str) -> bool {
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    same(expected.as_bytes(), challenge.as_bytes())
}

/// Refuse a missing or wrong verifier, or one sent for a code without PKCE.
fn check_pkce(code: &Code, verifier: Option<&str>) -> Result<(), OidcError> {
    match (&code.code_challenge, verifier) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(OidcError::new(
            ErrorCode::InvalidGrant,
            "This code has no PKCE challenge",
        )),
        (Some(c), Some(v)) if pkce_matches(c, v) => Ok(()),
        (Some(_), _) => Err(OidcError::new(
            ErrorCode::InvalidGrant,
            "PKCE verifier does not match",
        )),
    }
}

/// What a spent code was for: who signed in, to which client, and how.
#[derive(Debug, Clone)]
pub struct Redeemed {
    pub subject: String,
    pub client: Client,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_hash: String,
    /// The `jti` of the token to issue, already stored as a grant.
    pub token_id: String,
    /// When that token expires.
    pub expires_at: chrono::DateTime<Utc>,
}

/// Exchange a code once. Every check runs before the code is spent. A
/// code presented again revokes the token it was exchanged for. The
/// token's grant is stored before the code is spent, so a replay at any
/// moment after the spend finds it.
///
/// # Errors
/// The OAuth refusal, or the store's.
pub async fn redeem_code(
    store: &dyn Store,
    settings: &Settings,
    params: &TokenParams,
    client_secret: Option<&str>,
) -> Result<Redeemed, Failure> {
    check_grant_type(params)?;
    let client = authenticate(store, params.client_id.as_deref(), client_secret).await?;
    check_code(store, client, params)
        .await?
        .spend(store, settings)
        .await
}

/// Refuse any grant type but `authorization_code`.
///
/// # Errors
/// `unsupported_grant_type`.
pub fn check_grant_type(params: &TokenParams) -> Result<(), OidcError> {
    if params.grant_type == GRANT_AUTHORIZATION_CODE {
        Ok(())
    } else {
        Err(OidcError::new(
            ErrorCode::UnsupportedGrantType,
            "Only authorization_code is supported",
        ))
    }
}

fn invalid_code() -> Failure {
    OidcError::new(ErrorCode::InvalidGrant, INVALID_CODE).into()
}

/// A code that passed every check and is not spent yet. Do what may still
/// fail (open the signing key) before [`CheckedCode::spend`].
#[derive(Debug, Clone)]
pub struct CheckedCode {
    code: Code,
    client: Client,
    scopes: Vec<String>,
}

/// Every check on a code, for a client already authenticated with
/// [`authenticate`]. A code presented again revokes the token it bought.
///
/// # Errors
/// The OAuth refusal, or the store's.
pub async fn check_code(
    store: &dyn Store,
    client: Client,
    params: &TokenParams,
) -> Result<CheckedCode, Failure> {
    let code_hash = sha256_hex(&params.code);
    let now = Utc::now();
    let code = store.code(&code_hash, &client.client_id).await?;
    let Some(code) = code.filter(|c| c.used_at.is_none() && c.expires_at > now) else {
        // A code seen again may have leaked: the token it bought stops working.
        if store.revoke_grant(&code_hash, &client.client_id).await? {
            tracing::warn!(client_id = %client.client_id, "an authorization code was replayed; its token is revoked");
        }
        return Err(invalid_code());
    };
    // Not a secret, so a plain comparison is fine.
    if code.redirect_uri.as_deref() != Some(params.redirect_uri.as_str()) {
        return Err(OidcError::new(ErrorCode::InvalidGrant, "Redirect URI does not match").into());
    }
    // An admin may have changed the client since the code was issued.
    let scopes: Vec<String> = code
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let still_allowed = code
        .redirect_uri
        .as_ref()
        .is_some_and(|u| client.redirect_uris.contains(u))
        && scopes.iter().all(|s| client.allowed_scopes.contains(s));
    if !still_allowed {
        return Err(invalid_code());
    }
    check_pkce(&code, params.code_verifier.as_deref())?;
    Ok(CheckedCode {
        code,
        client,
        scopes,
    })
}

impl CheckedCode {
    /// Spend the code, and store the grant of the token to issue.
    ///
    /// # Errors
    /// `invalid_grant` when another request spent it first, or the store's.
    pub async fn spend(self, store: &dyn Store, settings: &Settings) -> Result<Redeemed, Failure> {
        let Self {
            code,
            client,
            scopes,
        } = self;
        let code_hash = code.code_hash;
        let now = Utc::now();
        // The grant goes in first: a replay that sees the code spent then
        // always finds a grant to revoke.
        store.purge_grants(now).await?;
        let grant = Grant {
            token_id: new_token_id(),
            code_hash: code_hash.clone(),
            client_id: client.client_id.clone(),
            subject: code.subject.clone(),
            expires_at: now + chrono_of(settings.token_lifetime),
            revoked: false,
        };
        if let Err(e) = store.insert_grant(&grant).await {
            // A store that keeps one grant per code: another request with
            // this code got there first. The code is used twice.
            if store.revoke_grant(&code_hash, &client.client_id).await? {
                tracing::warn!(client_id = %client.client_id, "an authorization code was used twice; its token is revoked");
                return Err(invalid_code());
            }
            return Err(e.into());
        }
        // Spend it in one statement, so two requests racing with the same code can't both win.
        if !store.spend_code(&code_hash, now).await? {
            // The code is used twice: nothing it bought may work.
            store.revoke_grant(&code_hash, &client.client_id).await?;
            tracing::warn!(client_id = %client.client_id, "an authorization code was used twice; its token is revoked");
            return Err(invalid_code());
        }
        Ok(Redeemed {
            subject: code.subject,
            client,
            scopes,
            nonce: code.nonce,
            code_hash,
            token_id: grant.token_id,
            expires_at: grant.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256() {
        // RFC 7636 appendix B.
        assert!(pkce_matches(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        ));
        assert!(!pkce_matches(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "x"
        ));
    }

    #[test]
    fn secrets_are_long_and_hashed() {
        let (s, h) = new_secret();
        assert!(s.len() >= 43);
        assert_eq!(h, sha256_hex(&s));
        assert_eq!(new_code().len(), CODE_LENGTH);
    }
}
