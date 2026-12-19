//! What happens when `RUSTANGO_SECRET_KEY` changes. A binary of its own:
//! the key is process-wide.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use rustango_oidc_provider::{keys, Store as _, Tenant};

const NEW_KEY: &str = "another-test-key-that-is-long-enough-987654321";
const PREVIOUS: &str = "RUSTANGO_SECRET_KEY_PREVIOUS";

#[tokio::test]
async fn a_key_that_does_not_open_costs_no_code_and_says_what_to_do() {
    let h = harness().await;
    let old_key = std::env::var("RUSTANGO_SECRET_KEY").unwrap();
    let old_token = h.id_token("openid").await;
    let code = h.code(&[]).await;

    std::env::set_var("RUSTANGO_SECRET_KEY", NEW_KEY);
    let r = h.token(&code, None, false, &[]).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text);
    assert!(h.a.codes().iter().all(|c| c.used_at.is_none()));
    // Nothing is rotated behind the operator's back.
    assert_eq!(h.a.keys().await.unwrap().len(), 1);
    let policy = h.provider.settings().key_policy();
    let Err(logged) = keys::signing_key(&h.a, h.provider.sealer(), "a", &policy).await else {
        panic!("the key must not open");
    };
    let logged = logged.to_string();
    assert!(
        logged.contains(PREVIOUS) && logged.contains("rotate_keys"),
        "{logged}"
    );

    // The old secret as the previous one: the same code now works.
    std::env::set_var(PREVIOUS, &old_key);
    let r = h.token(&code, None, false, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Rotating seals a new key under the new secret, so the previous one can go.
    let tenant = Tenant {
        id: "a".into(),
        issuer: "https://a.test".into(),
        store: Arc::new(h.a.clone()),
        extensions: axum::http::Extensions::new(),
    };
    std::env::remove_var(PREVIOUS);
    h.provider.rotate_keys(&tenant).await.unwrap();
    let token = h.id_token("openid").await;
    for t in [&token, &old_token] {
        assert_eq!(h.userinfo_on("a.test", t).await.status, StatusCode::OK);
    }

    // A renamed tenant's key does not open; rotating under the new name fixes it.
    let renamed = Tenant {
        id: "renamed".into(),
        ..tenant
    };
    let signs = async || {
        keys::signing_key(&h.a, h.provider.sealer(), "renamed", &policy)
            .await
            .is_ok()
    };
    assert!(!signs().await);
    h.provider.rotate_keys(&renamed).await.unwrap();
    assert!(signs().await);
}
