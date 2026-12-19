//! The SQL store: the whole flow, and each tenant in its own database.
//! Runs on SQLite, and on MySQL when `OIDC_TEST_MYSQL_URL` is set
//! (a server URL whose user may create databases).

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use rustango::sql::Pool;
use rustango_oidc_provider::{flow, ClientCreate, Provider, SqlStore, Store};
use serde_json::json;

async fn database(name: &str) -> SqlStore {
    let path = std::env::temp_dir().join(format!(
        "oidc-provider-{name}-{}-{}.db",
        std::process::id(),
        rand::random::<u32>()
    ));
    let pool = Pool::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    let store = SqlStore::new(pool);
    store.create_tables().await.unwrap();
    // A second run changes nothing.
    store.create_tables().await.unwrap();
    store
}

#[tokio::test]
async fn the_flow_runs_on_sql_tenants() {
    run_flow(database("a").await, database("b").await).await;
}

/// The same flow on MySQL, one database per tenant. Skipped without
/// `OIDC_TEST_MYSQL_URL`.
#[cfg(feature = "mysql")]
#[tokio::test]
async fn the_flow_runs_on_mysql_tenants() {
    let Ok(url) = std::env::var("OIDC_TEST_MYSQL_URL") else {
        eprintln!("OIDC_TEST_MYSQL_URL not set: skipped");
        return;
    };
    let url = url.trim_end_matches('/').to_owned();
    let admin = Pool::connect(&url).await.unwrap();
    let tag = rand::random::<u32>();
    let mut stores = Vec::new();
    for t in ["a", "b"] {
        let db = format!("oidc_test_{t}_{tag}");
        rustango::sql::raw_execute_pool(&format!("CREATE DATABASE {db}"), vec![], &admin)
            .await
            .unwrap();
        let store = SqlStore::new(Pool::connect(&format!("{url}/{db}")).await.unwrap());
        store.create_tables().await.unwrap();
        store.create_tables().await.unwrap();
        stores.push((db, store));
    }
    let b = stores.pop().unwrap();
    let a = stores.pop().unwrap();
    run_flow(a.1, b.1).await;
    for db in [a.0, b.0] {
        rustango::sql::raw_execute_pool(&format!("DROP DATABASE {db}"), vec![], &admin)
            .await
            .unwrap();
    }
}

async fn run_flow(a: SqlStore, b: SqlStore) {
    std::env::set_var(
        "RUSTANGO_SECRET_KEY",
        "a-test-key-that-is-long-enough-0123456789",
    );
    let scopes = settings().scopes;
    let mut secret = String::new();
    for s in [&a, &b] {
        let (_, sec) = flow::create_client(
            s,
            ClientCreate::parse(
                &json!({"client_id": "report-app", "name": "Report app",
                        "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "email"]}),
                &scopes,
            )
            .unwrap(),
            &scopes,
            Some("7".into()),
        )
        .await
        .unwrap();
        if secret.is_empty() {
            secret = sec.unwrap();
        }
    }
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

    let mut hosts: HashMap<String, Arc<dyn Store>> = HashMap::new();
    hosts.insert("a.test".into(), Arc::new(a.clone()));
    hosts.insert("b.test".into(), Arc::new(b.clone()));
    let provider = Provider::builder(Hosts(hosts), Users)
        .settings(settings())
        .build();
    let h = Harness {
        app: provider.routes().into_router(),
        provider,
        a: rustango_oidc_provider::MemoryStore::new(),
        b: rustango_oidc_provider::MemoryStore::new(),
        secret,
    };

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
