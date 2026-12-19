//! Each tenant is its own issuer: nothing one tenant issued works at another.

mod common;

use axum::http::StatusCode;
use common::*;
use rustango_oidc_provider::Store as _;

#[tokio::test]
async fn a_code_from_one_tenant_is_refused_by_another() {
    let h = harness().await;
    // Both tenants have a client "report-app"; tenant b's secret differs.
    let code = h.code_on("a.test", &[]).await;
    let r = h.token_on("b.test", &code, None, false, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    // Even with b's own secret, a's code is unknown there.
    let (_, b_secret) = rustango_oidc_provider::flow::rotate_secret(&h.b, "report-app")
        .await
        .unwrap();
    let r = h
        .token_on("b.test", &code, Some(&b_secret), false, &[])
        .await;
    assert_eq!(r.error(), "invalid_grant");
    // And the code still works where it was issued.
    assert_eq!(
        h.token_on("a.test", &code, None, false, &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_token_from_one_tenant_is_refused_by_another() {
    let h = harness().await;
    let token = h.id_token("openid email").await;
    assert_eq!(h.userinfo_on("a.test", &token).await.status, StatusCode::OK);
    let r = h.userinfo_on("b.test", &token).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("invalid_token"));
}

#[tokio::test]
async fn each_tenant_has_its_own_issuer_and_keys() {
    let h = harness().await;
    let da = h
        .get("a.test", "/auth/oidc/.well-known/openid-configuration", &[])
        .await
        .json();
    let db = h
        .get("b.test", "/auth/oidc/.well-known/openid-configuration", &[])
        .await
        .json();
    assert_eq!(
        (da["issuer"].as_str(), db["issuer"].as_str()),
        (Some("https://a.test"), Some("https://b.test"))
    );
    let ka = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    let kb = h
        .get("b.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    assert_ne!(ka["keys"][0]["kid"], kb["keys"][0]["kid"]);
    // A key sealed for one tenant does not open for the other.
    let sealed = h.a.keys().await.unwrap().remove(0).sealed_private;
    assert!(h.provider.sealer().open("b", &sealed).is_err());
    assert!(h.provider.sealer().open("a", &sealed).is_ok());
}

#[tokio::test]
async fn an_unknown_host_is_no_tenant() {
    let h = harness().await;
    let r = h
        .get("c.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
