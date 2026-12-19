//! Where one tenant's clients, codes, grants and signing keys live.
//!
//! A [`Store`] is always one tenant's: the [`crate::TenantResolver`] hands
//! the provider the store of the tenant a request belongs to, so nothing
//! one tenant issued is ever looked up in another's.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::error::BoxError;
use crate::types::ClientUpdate;

/// An app allowed to sign users in. Only registered clients get codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub client_id: String,
    pub name: String,
    /// SHA-256 of the secret, as hex; the secret itself is shown once and never stored.
    pub secret_hash: Option<String>,
    /// A public client (browser or mobile app) has no secret and must use PKCE.
    pub is_public: bool,
    /// Matched exactly, character for character.
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Who registered it, as the app names users.
    pub created_by: Option<String>,
}

impl Client {
    /// The client as an admin API shows it: never the secret or its hash.
    #[must_use]
    pub fn view(&self) -> Value {
        json!({
            "client_id": self.client_id,
            "name": self.name,
            "is_public": self.is_public,
            "has_secret": self.secret_hash.is_some(),
            "redirect_uris": self.redirect_uris,
            "allowed_scopes": self.allowed_scopes,
            "active": self.active,
            "created_at": self.created_at.to_rfc3339(),
            "updated_at": self.updated_at.to_rfc3339(),
        })
    }
}

/// A code about to be stored. Only its hash is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCode {
    pub code_hash: String,
    pub subject: String,
    pub client_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// A stored code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub code_hash: String,
    pub subject: String,
    pub client_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// Set when the code is exchanged; a code works once.
    pub used_at: Option<DateTime<Utc>>,
}

/// A token handed out for a code, kept until it expires, so a replayed
/// code can revoke it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The token's `jti`.
    pub token_id: String,
    pub code_hash: String,
    pub client_id: String,
    pub subject: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

/// A signing key. The private part is sealed by a [`crate::KeySealer`].
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub kid: String,
    /// `RS256` or `ES256`.
    pub alg: String,
    /// SPKI public key, PEM.
    pub public_pem: String,
    /// The public key as a JWK, as the JWKS publishes it.
    pub public_jwk: Value,
    /// The PKCS#8 private key, sealed.
    pub sealed_private: String,
    pub created_at: DateTime<Utc>,
    /// Set when a newer key took over; kept in the JWKS until its tokens expire.
    pub retired_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("created_at", &self.created_at)
            .field("retired_at", &self.retired_at)
            .finish_non_exhaustive()
    }
}

/// One tenant's provider storage.
#[async_trait]
pub trait Store: Send + Sync {
    /// Every client, sorted by `client_id`.
    async fn clients(&self) -> Result<Vec<Client>, BoxError>;
    /// The client with this id, switched on or not.
    async fn client(&self, client_id: &str) -> Result<Option<Client>, BoxError>;
    /// Add a client; `false` when the id is taken.
    async fn insert_client(&self, client: &Client) -> Result<bool, BoxError>;
    /// Write the fields `changes` sets, and no others: another admin may be
    /// changing the rest. `false` when the client is gone.
    async fn update_client(
        &self,
        client_id: &str,
        changes: &ClientUpdate,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError>;
    /// Replace the secret's hash only; `false` when the client is gone.
    async fn set_secret_hash(
        &self,
        client_id: &str,
        hash: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError>;
    /// Remove a client and its codes; `false` when there was none.
    async fn delete_client(&self, client_id: &str) -> Result<bool, BoxError>;

    async fn insert_code(&self, code: &NewCode) -> Result<(), BoxError>;
    /// The code with this hash, issued to this client.
    async fn code(&self, code_hash: &str, client_id: &str) -> Result<Option<Code>, BoxError>;
    /// Mark the code used, only if it is not yet; `true` when this call did.
    async fn spend_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<bool, BoxError>;
    /// Drop codes that can never be used again: used or expired.
    async fn purge_codes(&self, now: DateTime<Utc>) -> Result<(), BoxError>;

    async fn insert_grant(&self, grant: &Grant) -> Result<(), BoxError>;
    /// Revoke the token this client got for this code; `true` when there was one.
    /// The request answers 400 next, so the write must survive a rollback of
    /// the request's transaction (see `rustango::sql::outside_atomic`).
    async fn revoke_grant(&self, code_hash: &str, client_id: &str) -> Result<bool, BoxError>;
    /// The grant behind a token, if it is still kept.
    async fn grant(&self, token_id: &str) -> Result<Option<Grant>, BoxError>;
    /// Drop grants whose tokens have expired.
    async fn purge_grants(&self, now: DateTime<Utc>) -> Result<(), BoxError>;

    /// Every signing key, newest first.
    async fn keys(&self) -> Result<Vec<SigningKey>, BoxError>;
    async fn insert_key(&self, key: &SigningKey) -> Result<(), BoxError>;
    /// Retire every live key except `kid`.
    async fn retire_keys_except(&self, kid: &str, at: DateTime<Utc>) -> Result<(), BoxError>;
    async fn delete_key(&self, kid: &str) -> Result<(), BoxError>;
}
