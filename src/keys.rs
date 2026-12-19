//! Signing keys: made per tenant, sealed at rest, rotated, published as a JWKS.
//!
//! Signing and checking go through `rustango::auth::jwt` (RS256 / ES256 on
//! ring). This module only makes keys and describes their public halves.

use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use rustango::auth::jwt::{PrivateKey, PublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::BoxError;
use crate::store::{SigningKey, Store};

/// The algorithm new keys are made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// RSA 3072, PKCS#1 v1.5 with SHA-256. The OpenID Connect default:
    /// every client library accepts it.
    Rs256,
    /// ECDSA on P-256. Small and fast; most client libraries accept it.
    Es256,
}

impl Algorithm {
    /// The JOSE name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
        }
    }
}

/// Keeps a private key unreadable at rest. The provider seals a key once,
/// when it makes it, and opens it to sign.
pub trait KeySealer: Send + Sync {
    /// Seal `private_pem` for `tenant`.
    ///
    /// # Errors
    /// The sealer's.
    fn seal(&self, tenant: &str, private_pem: &str) -> Result<String, BoxError>;
    /// Open what [`Self::seal`] made for the same `tenant`.
    ///
    /// # Errors
    /// A wrong key, a tampered value, or a value sealed for another tenant.
    fn open(&self, tenant: &str, sealed: &str) -> Result<String, BoxError>;
}

/// The default sealer: rustango's `EncryptedString` (XChaCha20-Poly1305 under
/// a key derived from `RUSTANGO_SECRET_KEY`). The tenant id is sealed with
/// the key, so a row copied to another tenant does not open there. A renamed
/// tenant needs [`crate::Provider::rotate_keys`] for the same reason.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecretKeySealer;

impl KeySealer for SecretKeySealer {
    fn seal(&self, tenant: &str, private_pem: &str) -> Result<String, BoxError> {
        use rustango::orm::casts::{CastValue as _, EncryptedString};
        let plain = format!("{tenant}\n{private_pem}");
        // `to_db` panics when no key is set; turn that into an error.
        std::panic::catch_unwind(|| EncryptedString::to_db(&plain))
            .map_err(|_| "cannot seal a signing key: RUSTANGO_SECRET_KEY is not set".into())
    }

    fn open(&self, tenant: &str, sealed: &str) -> Result<String, BoxError> {
        use rustango::orm::casts::{CastValue as _, EncryptedString};
        let plain = EncryptedString::from_db(sealed).map_err(|e| e.0)?;
        plain
            .strip_prefix(tenant)
            .and_then(|rest| rest.strip_prefix('\n'))
            .map(str::to_owned)
            .ok_or_else(|| "the signing key was sealed for another tenant".into())
    }
}

/// PEM-wrap DER bytes.
fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The key id: SHA-256 of the SPKI DER, base64url without padding.
#[must_use]
pub fn kid_of(spki_der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(spki_der))
}

/// A new key pair, before it is sealed: private PEM, public PEM, JWK.
pub struct NewKey {
    pub kid: String,
    pub alg: Algorithm,
    pub private_pem: String,
    pub public_pem: String,
    pub jwk: Value,
}

/// The SPKI header of an uncompressed P-256 point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Make a key pair. RSA takes a moment, so call it off the async threads.
///
/// # Errors
/// When the system random source or the encoder fails.
pub fn generate(alg: Algorithm) -> Result<NewKey, BoxError> {
    match alg {
        Algorithm::Rs256 => generate_rsa(),
        Algorithm::Es256 => generate_p256(),
    }
}

fn generate_rsa() -> Result<NewKey, BoxError> {
    use rsa::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    use rsa::traits::PublicKeyParts as _;
    use rsa::Generate as _;
    let key = rsa::PrivateKey::generate();
    let private_der = key.to_pkcs8_der()?;
    let public = key.to_public_key();
    let spki = public.to_public_key_der()?;
    let kid = kid_of(spki.as_bytes());
    let n = public.n().to_be_bytes_trimmed_vartime();
    let e = public.e().to_be_bytes_trimmed_vartime();
    Ok(NewKey {
        jwk: json!({
            "kty": "RSA",
            "use": "sig",
            "kid": kid,
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(&n),
            "e": URL_SAFE_NO_PAD.encode(&e),
        }),
        kid,
        alg: Algorithm::Rs256,
        private_pem: pem("PRIVATE KEY", private_der.as_bytes()),
        public_pem: pem("PUBLIC KEY", spki.as_bytes()),
    })
}

fn generate_p256() -> Result<NewKey, BoxError> {
    use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING as P256};
    let rng = ring::rand::SystemRandom::new();
    let doc =
        EcdsaKeyPair::generate_pkcs8(&P256, &rng).map_err(|_| "P-256 key generation failed")?;
    let pair = EcdsaKeyPair::from_pkcs8(&P256, doc.as_ref(), &rng)
        .map_err(|_| "P-256 key does not parse")?;
    let point = pair.public_key().as_ref();
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(point);
    let kid = kid_of(&spki);
    Ok(NewKey {
        jwk: json!({
            "kty": "EC",
            "use": "sig",
            "kid": kid,
            "alg": "ES256",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        }),
        kid,
        alg: Algorithm::Es256,
        private_pem: pem("PRIVATE KEY", doc.as_ref()),
        public_pem: pem("PUBLIC KEY", &spki),
    })
}

/// How keys are made, rotated and published for one tenant.
#[derive(Debug, Clone, Copy)]
pub struct KeyPolicy {
    pub algorithm: Algorithm,
    /// A key older than this is replaced when it is next needed. `None`: never.
    pub max_age: Option<Duration>,
    /// How long a retired key stays published: the token lifetime plus clock skew.
    pub publish_after_retired: Duration,
}

fn chrono_of(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// Whether a key still belongs in the JWKS at `now`.
fn published(key: &SigningKey, policy: &KeyPolicy, now: DateTime<Utc>) -> bool {
    key.retired_at
        .is_none_or(|at| at + chrono_of(policy.publish_after_retired) > now)
}

/// Make, seal and store a new key, and retire the others.
///
/// # Errors
/// The generator's, the sealer's or the store's.
pub async fn rotate(
    store: &dyn Store,
    sealer: &dyn KeySealer,
    tenant: &str,
    policy: &KeyPolicy,
) -> Result<SigningKey, BoxError> {
    let alg = policy.algorithm;
    let new = tokio::task::spawn_blocking(move || generate(alg)).await??;
    let now = Utc::now();
    let key = SigningKey {
        kid: new.kid.clone(),
        alg: new.alg.name().to_owned(),
        public_pem: new.public_pem,
        public_jwk: new.jwk,
        sealed_private: sealer.seal(tenant, &new.private_pem)?,
        created_at: now,
        retired_at: None,
    };
    store.insert_key(&key).await?;
    store.retire_keys_except(&key.kid, now).await?;
    for old in store.keys().await? {
        if !published(&old, policy, now) {
            store.delete_key(&old.kid).await?;
        }
    }
    Ok(key)
}

/// The key to sign with now: the newest live key of the policy's
/// algorithm, made (or replaced, when too old) as needed.
///
/// # Errors
/// As [`rotate`], or a key that does not open. It is never replaced then:
/// a replica with a wrong secret would keep rotating everyone's key.
pub async fn signing_key(
    store: &dyn Store,
    sealer: &dyn KeySealer,
    tenant: &str,
    policy: &KeyPolicy,
) -> Result<PrivateKey, BoxError> {
    let now = Utc::now();
    let fresh = |k: &SigningKey| {
        k.retired_at.is_none()
            && k.alg == policy.algorithm.name()
            && policy
                .max_age
                .is_none_or(|age| k.created_at + chrono_of(age) > now)
    };
    let current = store.keys().await?.into_iter().find(fresh);
    let key = match current {
        Some(k) => k,
        None => rotate(store, sealer, tenant, policy).await?,
    };
    let pem = sealer.open(tenant, &key.sealed_private).map_err(|e| {
        format!(
            "signing key {} of tenant {tenant} does not open: {e}. If RUSTANGO_SECRET_KEY changed, \
             set the old value as RUSTANGO_SECRET_KEY_PREVIOUS. If the old value is lost, or the \
             tenant was renamed, call Provider::rotate_keys for this tenant",
            key.kid
        )
    })?;
    Ok(PrivateKey::from_pem(&pem)?.kid(key.kid))
}

/// The published keys: live ones and retired ones whose tokens may still be in use.
///
/// # Errors
/// The store's.
pub async fn published_keys(
    store: &dyn Store,
    policy: &KeyPolicy,
) -> Result<Vec<SigningKey>, BoxError> {
    let now = Utc::now();
    Ok(store
        .keys()
        .await?
        .into_iter()
        .filter(|k| published(k, policy, now))
        .collect())
}

/// The JWKS document for these keys.
#[must_use]
pub fn jwks(keys: &[SigningKey]) -> Value {
    json!({"keys": keys.iter().map(|k| k.public_jwk.clone()).collect::<Vec<_>>()})
}

/// The published key a token names in its header, ready to check it.
///
/// # Errors
/// The store's.
pub async fn verifying_key(
    store: &dyn Store,
    policy: &KeyPolicy,
    token: &str,
) -> Result<Option<PublicKey>, BoxError> {
    let Some(kid) = header_kid(token) else {
        return Ok(None);
    };
    let keys = published_keys(store, policy).await?;
    Ok(keys
        .iter()
        .find(|k| k.kid == kid)
        .and_then(|k| PublicKey::from_pem(&k.public_pem).ok()))
}

/// The `kid` in a token's header, unverified.
fn header_kid(token: &str) -> Option<String> {
    let head = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(head).ok()?;
    let header: Value = serde_json::from_slice(&bytes).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_keys_sign_and_verify() {
        let k = generate(Algorithm::Es256).unwrap();
        let private = PrivateKey::from_pem(&k.private_pem).unwrap().kid(&k.kid);
        let public = PublicKey::from_pem(&k.public_pem).unwrap();
        let claims = rustango::auth::jwt::Claims::new("7").ttl(Duration::from_secs(60));
        let token = rustango::auth::jwt::encode_with_key(&claims, &private).unwrap();
        let back = rustango::auth::jwt::decode_with_key(
            &token,
            &public,
            &rustango::auth::jwt::Validation::new(),
        )
        .unwrap();
        assert_eq!(back.subject(), Some("7"));
        assert_eq!(header_kid(&token).as_deref(), Some(k.kid.as_str()));
        assert_eq!(k.jwk["kid"], k.kid);
        assert_eq!(k.jwk["crv"], "P-256");
    }

    #[test]
    fn rsa_keys_sign_and_verify() {
        let k = generate(Algorithm::Rs256).unwrap();
        let private = PrivateKey::from_pem(&k.private_pem).unwrap();
        let public = PublicKey::from_pem(&k.public_pem).unwrap();
        let claims = rustango::auth::jwt::Claims::new("7").ttl(Duration::from_secs(60));
        let token = rustango::auth::jwt::encode_with_key(&claims, &private).unwrap();
        assert!(rustango::auth::jwt::decode_with_key(
            &token,
            &public,
            &rustango::auth::jwt::Validation::new()
        )
        .is_ok());
        assert_eq!(k.jwk["alg"], "RS256");
        assert_eq!(k.jwk["e"], "AQAB");
    }

    #[test]
    fn sealed_keys_open_only_for_their_tenant() {
        std::env::set_var(
            "RUSTANGO_SECRET_KEY",
            "a-test-key-that-is-long-enough-0123456789",
        );
        let sealed = SecretKeySealer.seal("acme", "PEM").unwrap();
        assert!(!sealed.contains("PEM"));
        assert_eq!(SecretKeySealer.open("acme", &sealed).unwrap(), "PEM");
        assert!(SecretKeySealer.open("globex", &sealed).is_err());
    }
}
