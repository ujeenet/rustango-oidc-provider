//! The guide's set-up on rustango's own tenancy: the tenant from
//! `RustangoTenants`, the user from the session cookie.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{from_fn, Next};
use axum::response::Response;
use axum::Router;
use rustango::auth::{AuthenticatedUser, User, UserId};
use rustango::core::tenant::{BackendKind, Org, StorageMode, TenantSlug};
use rustango::sql::{sqlx, Auto, Pool, SqlitePool};
use rustango::tenancy::extractors::{SessionUser, TenantContext};
use rustango::tenancy::session::SessionSecret;
use rustango::tenancy::tenant_console::{
    encode, PasswordFingerprint, TenantSessionPayload, COOKIE_NAME,
};
use rustango::tenancy::{ChainResolver, OrgResolver, TenancyError, TenantPools};
use rustango_oidc_provider::{
    flow, Accounts, Algorithm, BoxError, ClientCreate, Provider, Routes, RustangoTenants, Settings,
    SqlStore, Tenant,
};
use serde_json::{json, Map, Value};
use tower::ServiceExt as _;

const REDIRECT: &str = "https://app.example.edu/callback";

#[derive(Clone)]
struct OneOrg(Org);

#[async_trait::async_trait]
impl OrgResolver for OneOrg {
    async fn resolve(
        &self,
        _: &axum::http::request::Parts,
        _: &Pool,
    ) -> Result<Option<Org>, TenancyError> {
        Ok(Some(self.0.clone()))
    }
}

struct MyAccounts;

#[async_trait::async_trait]
impl Accounts for MyAccounts {
    fn login_url(&self, _: &Tenant, _: &str) -> Option<String> {
        Some("/login".into())
    }
    async fn user_claims(
        &self,
        _: &Tenant,
        _: &str,
    ) -> Result<Option<Map<String, Value>>, BoxError> {
        Ok(Some(Map::new()))
    }
}

/// As in docs/guide.md, step 4.
async fn read_session(SessionUser(user): SessionUser, mut req: Request, next: Next) -> Response {
    if let Some(Ok(user)) = user.as_ref().map(AuthenticatedUser::of) {
        req.extensions_mut().insert(user);
    }
    next.run(req).await
}

async fn send(app: &Router, req: Request) -> (StatusCode, HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let body = to_bytes(body, 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    (parts.status, parts.headers, text)
}

#[tokio::test]
async fn the_session_user_sees_the_page_and_can_allow() {
    let url = "sqlite:file:oidc_session?mode=memory&cache=shared";
    let db = Pool::connect(url).await.unwrap();
    rustango::testkit::create_tables_for::<User>(&db)
        .await
        .unwrap();
    let mut user = rustango::testkit::user();
    user.password_hash = rustango::auth::passwords::hash("a-password").unwrap();
    user.insert(&db).await.unwrap();
    let store = SqlStore::new(db.clone());
    store.create_tables().await.unwrap();
    let settings = Settings {
        algorithm: Algorithm::Es256,
        ..Settings::default()
    };
    let client = ClientCreate {
        client_id: "report-app".into(),
        name: "Report app".into(),
        redirect_uris: vec![REDIRECT.into()],
        allowed_scopes: vec!["openid".into()],
        is_public: false,
    };
    flow::create_client(&store, client, &settings.scopes, None)
        .await
        .unwrap();

    let provider = Provider::builder(
        RustangoTenants::new(|pool| Arc::new(SqlStore::new(pool.clone())))
            .issuer(|org| Some(format!("https://{}.example.com", org.slug))),
        MyAccounts,
    )
    .settings(settings)
    .build();
    let r = provider.routes();
    let app = Routes::join(
        r.public,
        r.page.layer(from_fn(read_session)),
        r.consent.layer(from_fn(read_session)),
        &r.authorize_path,
    );

    // What `rustango::server::Builder` puts around the app's routes.
    let secret = SessionSecret::from_bytes(b"test_tenant_session_secret_32by!".to_vec());
    let org = rustango::testkit::org_with(|o| {
        o.id = Auto::Set(1);
        o.slug = "acme".into();
        o.storage_mode = StorageMode::Database;
        o.backend_kind = BackendKind::Sqlite;
        o.database_url = Some(url.into());
    });
    let registry = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let ctx = Arc::new(TenantContext::new(
        Arc::new(TenantPools::<sqlx::Sqlite>::new(registry)),
        ChainResolver::new().push(OneOrg(org)),
        secret.clone(),
        SessionSecret::from_bytes(b"test_oper_session_secret____32b!".to_vec()),
    ));
    let app = app.layer(from_fn(move |mut req: Request, next: Next| {
        req.extensions_mut().insert(Arc::clone(&ctx));
        next.run(req)
    }));

    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", "report-app")
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("scope", "openid")
        .finish();
    let page = |cookie: &str| {
        Request::get(format!("/oidc/authorize?{query}"))
            .header(header::HOST, "acme.example.com")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (status, headers, _) = send(&app, page("")).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers[header::LOCATION], "/login");

    let session = TenantSessionPayload::new(
        UserId::new(user.id.get().copied().unwrap()),
        &TenantSlug::new(1, "acme"),
        3600,
        PasswordFingerprint::of(&secret, &user.password_hash),
    );
    let session = format!("{COOKIE_NAME}={}", encode(&secret, &session));
    // Signed in: the page, not the login again.
    let (status, _, text) = send(&app, page(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("value=\"approve\""), "{text}");

    let answer = json!({"client_id": "report-app", "redirect_uri": REDIRECT,
        "scope": "openid", "decision": "approve"});
    let allow = |cookie: &str| {
        Request::post("/oidc/authorize")
            .header(header::HOST, "acme.example.com")
            .header(header::ORIGIN, "https://acme.example.com")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, cookie)
            .body(Body::from(answer.to_string()))
            .unwrap()
    };
    let (status, _, text) = send(&app, allow(&session)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"code\""), "{text}");
    let (status, _, _) = send(&app, allow("")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
