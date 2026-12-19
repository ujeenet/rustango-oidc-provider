//! The SQL store: the whole flow, and each tenant in its own database.
//! Runs on SQLite, on MySQL when `OIDC_TEST_MYSQL_URL` is set, and on
//! PostgreSQL when `OIDC_TEST_PG_URL` is set (server URLs whose user may
//! create databases).

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use rustango::sql::Pool;
use rustango_oidc_provider::{flow, ClientCreate, ClientUpdate, Provider, SqlStore, Store};
use serde_json::json;

/// Every check, on two empty tenant databases.
async fn check_all(a: Pool, b: Pool) {
    let (a, b) = (SqlStore::new(a), SqlStore::new(b));
    for store in [&a, &b] {
        store.create_tables().await.unwrap();
        // A second run changes nothing.
        store.create_tables().await.unwrap();
    }
    run_flow(a.clone(), b.clone()).await;
    an_update_writes_only_what_changed(&a).await;
    a_replay_revokes_under_atomic_requests(a, b).await;
}

#[tokio::test]
async fn the_flow_runs_on_sqlite_tenants() {
    let dir = std::env::temp_dir().join(format!("oidc-provider-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let open = async |name: &str| {
        let url = format!("sqlite:{}", dir.join(name).display());
        Pool::connect(&url).await.unwrap()
    };
    let run = tokio::spawn(check_all(open("a.db").await, open("b.db").await)).await;
    std::fs::remove_dir_all(&dir).unwrap();
    run.unwrap();
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn the_flow_runs_on_mysql_tenants() {
    on_server("OIDC_TEST_MYSQL_URL", "").await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn the_flow_runs_on_postgres_tenants() {
    // The stores' pools are still open when the database is dropped.
    on_server("OIDC_TEST_PG_URL", " WITH (FORCE)").await;
}

/// The checks on the server `url_var` names, one database per tenant,
/// dropped again even when a check fails. Skipped when it is not set.
#[cfg(any(feature = "mysql", feature = "postgres"))]
async fn on_server(url_var: &str, drop_options: &str) {
    let Ok(url) = std::env::var(url_var) else {
        eprintln!("{url_var} not set: skipped");
        return;
    };
    let url = url.trim_end_matches('/').to_owned();
    let admin = Pool::connect(&url).await.unwrap();
    let tag = rand::random::<u32>();
    let names = [format!("oidc_test_a_{tag}"), format!("oidc_test_b_{tag}")];
    let ddl = async |sql: String| {
        rustango::sql::raw_execute_pool(&sql, vec![], &admin)
            .await
            .unwrap();
    };
    for db in &names {
        ddl(format!("CREATE DATABASE {db}")).await;
    }
    let [a, b] = names.clone().map(|db| format!("{url}/{db}"));
    let run = tokio::spawn(async move {
        let a = Pool::connect(&a).await.unwrap();
        check_all(a, Pool::connect(&b).await.unwrap()).await;
    })
    .await;
    for db in &names {
        ddl(format!("DROP DATABASE {db}{drop_options}")).await;
    }
    run.unwrap();
}

/// A client `report-app`; returns its secret.
async fn add_client(store: &SqlStore) -> String {
    let scopes = settings().scopes;
    let data = ClientCreate::parse(
        &json!({"client_id": "report-app", "name": "Report app",
                "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "email"]}),
        &scopes,
    )
    .unwrap();
    let (_, secret) = flow::create_client(store, data, &scopes, Some("7".into()))
        .await
        .unwrap();
    secret.unwrap()
}

fn harness_on(a: &SqlStore, b: &SqlStore, secret: String) -> Harness {
    let mut hosts: HashMap<String, Arc<dyn Store>> = HashMap::new();
    hosts.insert("a.test".into(), Arc::new(a.clone()));
    hosts.insert("b.test".into(), Arc::new(b.clone()));
    let provider = Provider::builder(Hosts(hosts), Users)
        .settings(settings())
        .build();
    Harness {
        app: provider.routes().into_router(),
        provider,
        a: rustango_oidc_provider::MemoryStore::new(),
        b: rustango_oidc_provider::MemoryStore::new(),
        secret,
    }
}

async fn an_update_writes_only_what_changed(store: &SqlStore) {
    add_client(store).await;
    let scopes = settings().scopes;
    let before = store.client("report-app").await.unwrap().unwrap();
    let change = async |data: ClientUpdate| {
        flow::update_client(store, "report-app", data, &scopes)
            .await
            .unwrap()
    };
    let off = change(ClientUpdate {
        active: Some(false),
        ..ClientUpdate::default()
    })
    .await;
    assert_eq!(
        (off.active, &off.name, &off.secret_hash),
        (false, &before.name, &before.secret_hash)
    );
    let (rotated, _) = flow::rotate_secret(store, "report-app").await.unwrap();
    assert!(!rotated.active);
    assert_ne!(rotated.secret_hash, before.secret_hash);
    let all = change(ClientUpdate {
        name: Some("Renamed".into()),
        redirect_uris: Some(vec!["https://app.example.edu/new".into()]),
        allowed_scopes: Some(vec!["openid".into()]),
        active: None,
    })
    .await;
    assert_eq!(all.name, "Renamed");
    assert_eq!(all.redirect_uris, ["https://app.example.edu/new"]);
    assert_eq!(all.allowed_scopes, ["openid"]);
    assert!(!all.active);
    assert_eq!(all.secret_hash, rotated.secret_hash);
    flow::delete_client(store, "report-app").await.unwrap();
    for gone in [
        store
            .update_client("report-app", &ClientUpdate::default(), chrono::Utc::now())
            .await,
        store
            .set_secret_hash("report-app", "x", chrono::Utc::now())
            .await,
    ] {
        assert!(!gone.unwrap());
    }
}

/// A replay answers 400, so `atomic_requests` rolls the request back. The
/// revocation must stay.
async fn a_replay_revokes_under_atomic_requests(a: SqlStore, b: SqlStore) {
    let secret = add_client(&a).await;
    let mut h = harness_on(&a, &b, secret);
    h.app = h
        .app
        .layer(rustango::middleware::atomic_request::AtomicRequestLayer::new(a.pool().clone()));
    let code = h.code(&[]).await;
    let first = h.token(&code, None, false, &[]).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    let token = first.json()["id_token"].as_str().unwrap().to_owned();
    assert_eq!(h.userinfo_on("a.test", &token).await.status, StatusCode::OK);
    let replay = h.token(&code, None, false, &[]).await;
    assert_eq!(
        (replay.status, replay.error().as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant")
    );
    let r = h.userinfo_on("a.test", &token).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text.contains("revoked"), "{}", r.text);
}

async fn run_flow(a: SqlStore, b: SqlStore) {
    std::env::set_var(
        "RUSTANGO_SECRET_KEY",
        "a-test-key-that-is-long-enough-0123456789",
    );
    let scopes = settings().scopes;
    let secret = add_client(&a).await;
    add_client(&b).await;
    let listed = a.clients().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].redirect_uris, vec![REDIRECT.to_owned()]);
    assert_eq!(listed[0].created_by.as_deref(), Some("7"));
    assert!(!flow::create_client(
        &a,
        ClientCreate::parse(
            &json!({"client_id": "report-app", "name": "Again", "redirect_uris": [REDIRECT]}),
            &scopes
        )
        .unwrap(),
        &scopes,
        None
    )
    .await
    .is_ok());

    let h = harness_on(&a, &b, secret);

    let code = h.code(&[]).await;
    let t = h.token(&code, None, false, &[]).await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text);
    let token = t.json()["id_token"].as_str().unwrap().to_owned();
    let info = h.userinfo_on("a.test", &token).await;
    assert_eq!(
        info.json(),
        json!({"sub": "7", "email": "testuser@example.com"})
    );
    // Tenant b knows neither the token nor the code.
    assert_eq!(
        h.userinfo_on("b.test", &token).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A replay is refused and revokes the token.
    assert_eq!(
        h.token(&code, None, false, &[]).await.error(),
        "invalid_grant"
    );
    assert_eq!(
        h.userinfo_on("a.test", &token).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Spent codes are purged when the next one is issued.
    h.code(&[]).await;
    let left: Vec<(String,)> = rustango::sql::raw_query_pool(
        "SELECT code_hash FROM oidc_provider_codes",
        vec![],
        &pool_of(&a),
    )
    .await
    .unwrap();
    assert_eq!(left.len(), 1);

    flow::delete_client(&a, "report-app").await.unwrap();
    assert!(a.client("report-app").await.unwrap().is_none());
    let left: Vec<(String,)> = rustango::sql::raw_query_pool(
        "SELECT code_hash FROM oidc_provider_codes",
        vec![],
        &pool_of(&a),
    )
    .await
    .unwrap();
    assert!(left.is_empty());
}

fn pool_of(s: &SqlStore) -> Pool {
    s.pool().clone()
}
