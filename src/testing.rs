//! Helpers for testing an app built on the provider: two tenants by
//! `Host` (`a.test`, `b.test`) on [`MemoryStore`]s, users named by a test
//! header, and request helpers for each endpoint.
//!
//! Each tenant has `report-app` (confidential, scopes `openid email`) and
//! `browser-app` (public), both redirecting to [`REDIRECT`].
#![allow(missing_docs, clippy::missing_panics_doc)]

use std::collections::HashMap;
use std::sync::Arc;

use crate::{
    flow, Accounts, Algorithm, BoxError, ClientCreate, MemoryStore, Provider, ProviderBuilder,
    Settings, Store, Tenant, TenantResolver, TokenThrottle,
};
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

pub const REDIRECT: &str = "https://app.example.edu/callback";
pub const USER_HEADER: &str = "x-test-user";

pub fn verifier() -> String {
    format!("{}-verifier_for.tests~0123456789", "v".repeat(43))
}

pub fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Tenants by host: `a.test` and `b.test`, each with its own store.
pub struct Hosts(pub HashMap<String, Arc<dyn Store>>);

#[async_trait]
impl TenantResolver for Hosts {
    async fn resolve(&self, parts: &mut Parts) -> Result<Tenant, Response> {
        let host = parts
            .headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let Some(store) = self.0.get(&host) else {
            return Err((StatusCode::NOT_FOUND, "no tenant").into_response());
        };
        Ok(Tenant {
            id: host.trim_end_matches(".test").to_owned(),
            issuer: format!("https://{host}"),
            store: Arc::clone(store),
            extensions: axum::http::Extensions::new(),
        })
    }
}

/// Users 7 (`testuser`) and 8; the signed-in one is named by a header.
pub struct Users;

#[async_trait]
impl Accounts for Users {
    async fn signed_in(&self, parts: &Parts, _: &Tenant) -> Result<Option<String>, BoxError> {
        Ok(parts
            .headers
            .get(USER_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned))
    }

    async fn user_claims(
        &self,
        _: &Tenant,
        subject: &str,
    ) -> Result<Option<Map<String, Value>>, BoxError> {
        Ok(match subject {
            "7" => json!({"name": "testuser", "email": "testuser@example.com"})
                .as_object()
                .cloned(),
            "8" => json!({"name": "other", "email": "other@example.com"})
                .as_object()
                .cloned(),
            _ => None,
        })
    }
}

pub fn settings() -> Settings {
    Settings {
        prefix: "/auth/oidc".into(),
        // P-256 keys are quick to make; one test covers RS256.
        algorithm: Algorithm::Es256,
        ..Settings::default()
    }
}

pub struct Harness {
    pub app: Router,
    pub provider: Provider,
    pub a: MemoryStore,
    pub b: MemoryStore,
    pub secret: String,
}

pub async fn harness() -> Harness {
    harness_with(settings(), TokenThrottle::Off).await
}

pub async fn harness_with(settings: Settings, throttle: TokenThrottle) -> Harness {
    harness_custom(settings, throttle, |b| b).await
}

/// A harness whose provider `configure` may change (consent page, sealer, ...).
/// It sets a test `RUSTANGO_SECRET_KEY` for the default key sealer.
pub async fn harness_custom(
    settings: Settings,
    throttle: TokenThrottle,
    configure: impl FnOnce(ProviderBuilder) -> ProviderBuilder,
) -> Harness {
    std::env::set_var(
        "RUSTANGO_SECRET_KEY",
        "a-test-key-that-is-long-enough-0123456789",
    );
    let a = MemoryStore::new();
    let b = MemoryStore::new();
    let mut hosts: HashMap<String, Arc<dyn Store>> = HashMap::new();
    hosts.insert("a.test".into(), Arc::new(a.clone()));
    hosts.insert("b.test".into(), Arc::new(b.clone()));
    let provider = configure(
        Provider::builder(Hosts(hosts), Users)
            .settings(settings.clone())
            .token_throttle(throttle),
    )
    .build();
    let mut secret = String::new();
    for store in [&a, &b] {
        let (_, s) = flow::create_client(
            store,
            ClientCreate::parse(
                &json!({
                    "client_id": "report-app",
                    "name": "Report app",
                    "redirect_uris": [REDIRECT],
                    "allowed_scopes": ["openid", "email"],
                }),
                &settings.scopes,
            )
            .unwrap(),
            &settings.scopes,
            None,
        )
        .await
        .unwrap();
        if secret.is_empty() {
            secret = s.unwrap();
        }
        flow::create_client(
            store,
            ClientCreate::parse(
                &json!({
                    "client_id": "browser-app",
                    "name": "Browser app",
                    "redirect_uris": [REDIRECT],
                    "is_public": true,
                }),
                &settings.scopes,
            )
            .unwrap(),
            &settings.scopes,
            None,
        )
        .await
        .unwrap();
    }
    Harness {
        app: provider.routes().into_router(),
        provider,
        a,
        b,
        secret,
    }
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    pub fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or("").to_owned()
    }

    pub fn location(&self) -> Option<String> {
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned())
    }
}

pub fn form(fields: &[(&str, &str)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        s.append_pair(k, v);
    }
    s.finish()
}

impl Harness {
    pub async fn send(&self, req: Request<Body>) -> Answer {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        Answer {
            status,
            headers,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    pub async fn get(&self, host: &str, uri: &str, headers: &[(&str, &str)]) -> Answer {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, host);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    pub async fn post_json(
        &self,
        host: &str,
        uri: &str,
        user: Option<&str>,
        body: Value,
    ) -> Answer {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(u) = user {
            b = b.header(USER_HEADER, u);
        }
        self.send(b.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn post_form(
        &self,
        host: &str,
        uri: &str,
        body: String,
        headers: &[(&str, &str)],
    ) -> Answer {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::from(body)).unwrap()).await
    }

    /// The consent answer (approve) for user 7, with the defaults
    /// overridden; `None` drops a field.
    pub async fn authorize_on(&self, host: &str, overrides: &[(&str, Option<&str>)]) -> Answer {
        let mut body = json!({
            "client_id": "report-app",
            "redirect_uri": REDIRECT,
            "response_type": "code",
            "scope": "openid email",
            "state": "s1",
            "nonce": "n1",
            "decision": "approve",
        });
        for (k, v) in overrides {
            match v {
                Some(v) => body[*k] = json!(v),
                None => {
                    body.as_object_mut().unwrap().remove(*k);
                }
            }
        }
        self.post_consent(host, Some("7"), body, &[]).await
    }

    /// A JSON consent answer from the issuer's own page (its `Origin`).
    pub async fn post_consent(
        &self,
        host: &str,
        user: Option<&str>,
        body: Value,
        headers: &[(&str, &str)],
    ) -> Answer {
        let origin = format!("https://{host}");
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/auth/oidc/authorize")
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, origin);
        if let Some(u) = user {
            b = b.header(USER_HEADER, u);
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn authorize(&self, overrides: &[(&str, Option<&str>)]) -> Answer {
        self.authorize_on("a.test", overrides).await
    }

    pub async fn code(&self, overrides: &[(&str, Option<&str>)]) -> String {
        self.code_on("a.test", overrides).await
    }

    pub async fn code_on(&self, host: &str, overrides: &[(&str, Option<&str>)]) -> String {
        let a = self.authorize_on(host, overrides).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.text);
        a.json()["code"].as_str().unwrap().to_owned()
    }

    /// A token request; `secret: None` uses the client's real secret,
    /// `Some("")` sends none. `basic` moves the credentials to HTTP Basic.
    pub async fn token_on(
        &self,
        host: &str,
        code: &str,
        secret: Option<&str>,
        basic: bool,
        overrides: &[(&str, Option<&str>)],
    ) -> Answer {
        let real = self.secret.clone();
        let secret = secret.unwrap_or(&real);
        let mut fields: Vec<(String, String)> = vec![
            ("grant_type".into(), "authorization_code".into()),
            ("code".into(), code.into()),
            ("redirect_uri".into(), REDIRECT.into()),
            ("client_id".into(), "report-app".into()),
            ("client_secret".into(), secret.into()),
        ];
        for (k, v) in overrides {
            fields.retain(|(name, _)| name != k);
            if let Some(v) = v {
                fields.push(((*k).into(), (*v).into()));
            }
        }
        if secret.is_empty() {
            fields.retain(|(k, _)| k != "client_secret");
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        if basic {
            let id = fields
                .iter()
                .find(|(k, _)| k == "client_id")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let pass = fields
                .iter()
                .find(|(k, _)| k == "client_secret")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            fields.retain(|(k, _)| k != "client_id" && k != "client_secret");
            headers.push((
                "authorization".into(),
                format!("Basic {}", STANDARD.encode(format!("{id}:{pass}"))),
            ));
        }
        let pairs: Vec<(&str, &str)> = fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let hs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.post_form(host, "/auth/oidc/token", form(&pairs), &hs)
            .await
    }

    pub async fn token(
        &self,
        code: &str,
        secret: Option<&str>,
        basic: bool,
        overrides: &[(&str, Option<&str>)],
    ) -> Answer {
        self.token_on("a.test", code, secret, basic, overrides)
            .await
    }

    pub async fn userinfo_on(&self, host: &str, token: &str) -> Answer {
        let bearer = format!("Bearer {token}");
        self.get(host, "/auth/oidc/userinfo", &[("authorization", &bearer)])
            .await
    }

    pub async fn id_token(&self, scope: &str) -> String {
        let code = self.code(&[("scope", Some(scope))]).await;
        let t = self.token(&code, None, false, &[]).await;
        assert_eq!(t.status, StatusCode::OK, "{}", t.text);
        t.json()["id_token"].as_str().unwrap().to_owned()
    }
}

/// A token's header and claims, unverified.
pub fn decode_parts(token: &str) -> (Value, Value) {
    let mut it = token.split('.');
    let h = URL_SAFE_NO_PAD.decode(it.next().unwrap()).unwrap();
    let c = URL_SAFE_NO_PAD.decode(it.next().unwrap()).unwrap();
    (
        serde_json::from_slice(&h).unwrap(),
        serde_json::from_slice(&c).unwrap(),
    )
}

/// A store where another request spends each code just before this one
/// does: the second spend must fail.
pub struct Racing(pub crate::MemoryStore);

#[async_trait::async_trait]
impl crate::Store for Racing {
    async fn clients(&self) -> Result<Vec<crate::Client>, crate::BoxError> {
        self.0.clients().await
    }
    async fn client(&self, id: &str) -> Result<Option<crate::Client>, crate::BoxError> {
        self.0.client(id).await
    }
    async fn insert_client(&self, c: &crate::Client) -> Result<bool, crate::BoxError> {
        self.0.insert_client(c).await
    }
    async fn update_client(
        &self,
        id: &str,
        changes: &crate::ClientUpdate,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::BoxError> {
        self.0.update_client(id, changes, at).await
    }
    async fn set_secret_hash(
        &self,
        id: &str,
        hash: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::BoxError> {
        self.0.set_secret_hash(id, hash, at).await
    }
    async fn delete_client(&self, id: &str) -> Result<bool, crate::BoxError> {
        self.0.delete_client(id).await
    }
    async fn insert_code(&self, c: &crate::NewCode) -> Result<(), crate::BoxError> {
        self.0.insert_code(c).await
    }
    async fn code(&self, h: &str, id: &str) -> Result<Option<crate::Code>, crate::BoxError> {
        self.0.code(h, id).await
    }
    async fn spend_code(
        &self,
        h: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::BoxError> {
        assert!(self.0.spend_code(h, at).await?);
        self.0.spend_code(h, at).await
    }
    async fn purge_codes(&self, now: chrono::DateTime<chrono::Utc>) -> Result<(), crate::BoxError> {
        self.0.purge_codes(now).await
    }
    async fn insert_grant(&self, g: &crate::Grant) -> Result<(), crate::BoxError> {
        self.0.insert_grant(g).await
    }
    async fn revoke_grant(&self, h: &str, id: &str) -> Result<bool, crate::BoxError> {
        self.0.revoke_grant(h, id).await
    }
    async fn grant(&self, t: &str) -> Result<Option<crate::Grant>, crate::BoxError> {
        self.0.grant(t).await
    }
    async fn purge_grants(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::BoxError> {
        self.0.purge_grants(now).await
    }
    async fn keys(&self) -> Result<Vec<crate::SigningKey>, crate::BoxError> {
        self.0.keys().await
    }
    async fn insert_key(&self, k: &crate::SigningKey) -> Result<(), crate::BoxError> {
        self.0.insert_key(k).await
    }
    async fn retire_keys_except(
        &self,
        kid: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::BoxError> {
        self.0.retire_keys_except(kid, at).await
    }
    async fn delete_key(&self, kid: &str) -> Result<(), crate::BoxError> {
        self.0.delete_key(kid).await
    }
}
