//! The provider end to end on one tenant: only registered clients, exact
//! redirects, PKCE, one-time codes, scoped claims.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use rustango::auth::jwt::{decode_with_key, PublicKey, Validation};
use rustango_oidc_provider::{flow, BoxError, ClientCreate, ClientUpdate, Store as _};
use serde_json::{json, Value};

/// Fields to change in a request; `None` drops one.
type Overrides<'a> = &'a [(&'a str, Option<&'a str>)];

// Discovery and keys

#[tokio::test]
async fn discovery_lists_only_what_is_supported() {
    let h = harness().await;
    let r = h
        .get("a.test", "/auth/oidc/.well-known/openid-configuration", &[])
        .await;
    assert_eq!(r.headers["cache-control"], "public, max-age=300");
    let d = r.json();
    assert_eq!(d["issuer"], "https://a.test");
    assert_eq!(d["response_types_supported"], json!(["code"]));
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    assert!(d["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("none")));
    assert_eq!(d["token_endpoint"], "https://a.test/auth/oidc/token");
    // Also where clients look for it by the issuer alone.
    let root = h
        .get("a.test", "/.well-known/openid-configuration", &[])
        .await
        .json();
    assert_eq!(root, d);
}

#[tokio::test]
async fn jwks_publishes_the_tenant_key() {
    let h = harness().await;
    let j = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    assert_eq!(j["keys"].as_array().unwrap().len(), 1);
    assert_eq!(j["keys"][0]["kty"], "EC");
    // The private key is sealed in the store, never plain.
    let key = h.a.keys().await.unwrap().remove(0);
    assert!(!key.sealed_private.contains("PRIVATE KEY"));
}

// Authorize

#[tokio::test]
async fn consent_page_for_a_registered_client() {
    let h = harness().await;
    let q = form(&[
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("scope", "openid"),
    ]);
    let r = h
        .get(
            "a.test",
            &format!("/auth/oidc/authorize?{q}"),
            &[(USER_HEADER, "7")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("Report app"));
    assert!(r.text.contains("name=\"_csrf\""));
    assert_eq!(r.headers["cache-control"], "no-store");
}

/// A consent page that sets none of the safety headers itself.
struct BarePage;

impl rustango_oidc_provider::ConsentPage for BarePage {
    fn render(&self, _: &rustango_oidc_provider::ConsentContext<'_>) -> axum::response::Response {
        axum::response::IntoResponse::into_response("<p>bare</p>")
    }
}

#[tokio::test]
async fn no_authorize_page_can_be_framed() {
    let q = form(&[
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
    ]);
    let default = harness().await;
    let custom = harness_custom(
        settings(),
        rustango_oidc_provider::TokenThrottle::Off,
        |b| b.consent_page(BarePage),
    )
    .await;
    for h in [&default, &custom] {
        let r = h
            .get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.headers["x-frame-options"], "DENY");
        assert_eq!(
            r.headers["content-security-policy"],
            "frame-ancestors 'none'"
        );
    }
}

#[tokio::test]
async fn prompt_and_max_age_are_refused() {
    let h = harness().await;
    for extra in [
        ("prompt", "none"),
        ("prompt", "login"),
        ("prompt", "consent login"),
        ("max_age", "0"),
    ] {
        let q = form(&[
            ("client_id", "report-app"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            extra,
        ]);
        let r = h
            .get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
            .await;
        assert_eq!(r.status, StatusCode::FOUND, "{extra:?}");
        let loc = r.location().unwrap();
        assert!(loc.contains("error=invalid_request"), "{loc}");
    }
    let q = form(&[
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("prompt", "consent"),
    ]);
    let r = h
        .get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn what_the_provider_does_not_do_is_refused_with_its_own_code() {
    let h = harness().await;
    let open = async |extra: (&str, &str)| {
        let q = form(&[
            ("client_id", "report-app"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("state", "s5"),
            extra,
        ]);
        h.get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
            .await
    };
    for (extra, code) in [
        (
            ("request", "eyJhbGciOiJub25lIn0.e30."),
            "request_not_supported",
        ),
        (
            ("request_uri", "https://app.example.edu/r.jwt"),
            "request_uri_not_supported",
        ),
        (("response_mode", "form_post"), "invalid_request"),
        (("response_mode", "fragment"), "invalid_request"),
        (
            ("claims", r#"{"id_token":{"email":null}}"#),
            "invalid_request",
        ),
    ] {
        let r = open(extra).await;
        assert_eq!(r.status, StatusCode::FOUND, "{extra:?}");
        let loc = r.location().unwrap();
        assert!(loc.contains(&format!("error={code}&")), "{loc}");
        assert!(loc.contains("state=s5"), "{loc}");
    }
    assert_eq!(
        open(("response_mode", "query")).await.status,
        StatusCode::OK
    );
    let d = h
        .get("a.test", "/auth/oidc/.well-known/openid-configuration", &[])
        .await
        .json();
    for flag in [
        "request_parameter_supported",
        "request_uri_parameter_supported",
        "claims_parameter_supported",
    ] {
        assert_eq!(d[flag], json!(false), "{flag}");
    }
    assert_eq!(d["response_modes_supported"], json!(["query"]));
}

#[tokio::test]
async fn unknown_client_or_redirect_gets_no_page_and_no_redirect() {
    let h = harness().await;
    for (id, uri) in [
        ("nobody", REDIRECT.to_owned()),
        ("report-app", format!("{REDIRECT}/evil")),
        ("report-app", "https://app.example.edu/".to_owned()),
    ] {
        let q = form(&[("client_id", id), ("redirect_uri", &uri)]);
        let r = h
            .get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{id} {uri}");
        assert!(r.location().is_none());
    }
}

#[tokio::test]
async fn other_problems_go_back_to_the_registered_redirect() {
    let h = harness().await;
    let q = form(&[
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid profile"),
        ("state", "s9"),
    ]);
    let r = h
        .get("a.test", &format!("/auth/oidc/authorize?{q}"), &[])
        .await;
    assert_eq!(r.status, StatusCode::FOUND);
    let loc = url::Url::parse(&r.location().unwrap()).unwrap();
    let q: Vec<(String, String)> = loc.query_pairs().into_owned().collect();
    assert!(q.contains(&("error".into(), "invalid_scope".into())));
    assert!(q.contains(&("state".into(), "s9".into())));
}

#[tokio::test]
async fn issues_a_code_back_to_the_redirect() {
    let h = harness().await;
    let a = h.authorize(&[]).await.json();
    let target = url::Url::parse(a["redirect_uri"].as_str().unwrap()).unwrap();
    assert_eq!(
        format!(
            "{}://{}{}",
            target.scheme(),
            target.host_str().unwrap(),
            target.path()
        ),
        REDIRECT
    );
    assert!(target.query_pairs().any(|(k, v)| k == "state" && v == "s1"));
    // Only a hash is kept, so the table can't be used to replay codes.
    let stored = h.a.codes();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].code_hash, a["code"].as_str().unwrap());
}

#[tokio::test]
async fn refusals() {
    let h = harness().await;
    let ch = challenge_for(&verifier());
    let cases: [(Overrides, &str); 7] = [
        (&[("client_id", Some("nobody"))], "invalid_client"),
        (
            &[("redirect_uri", Some("https://app.example.edu/callbackx"))],
            "invalid_request",
        ),
        (&[("scope", Some("email"))], "invalid_scope"),
        (&[("scope", Some("openid profile"))], "invalid_scope"),
        (
            &[("response_type", Some("token"))],
            "unsupported_response_type",
        ),
        (
            &[
                ("client_id", Some("browser-app")),
                ("scope", Some("openid")),
            ],
            "invalid_request",
        ),
        (
            &[
                ("code_challenge", Some(ch.as_str())),
                ("code_challenge_method", Some("plain")),
            ],
            "invalid_request",
        ),
    ];
    for (overrides, error) in cases {
        let r = h.authorize(overrides).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{overrides:?}");
        assert_eq!(r.error(), error, "{overrides:?}");
    }
    assert!(h.a.codes().is_empty());
}

#[tokio::test]
async fn a_repeated_parameter_is_refused() {
    let h = harness().await;
    let uri = format!(
        "/auth/oidc/authorize?client_id=report-app&redirect_uri={REDIRECT}&redirect_uri=javascript:alert(1)&scope=openid"
    );
    let r = h.get("a.test", &uri, &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_none());
    assert!(r.text.contains("redirect_uri"));
}

#[tokio::test]
async fn needs_sign_in() {
    let h = harness().await;
    let r = h
        .post_json(
            "a.test",
            "/auth/oidc/authorize",
            None,
            json!({"client_id": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn inactive_client_is_unknown() {
    let h = harness().await;
    let off = ClientUpdate {
        active: Some(false),
        ..ClientUpdate::default()
    };
    flow::update_client(&h.a, "report-app", off, &settings().scopes)
        .await
        .unwrap();
    assert_eq!(h.authorize(&[]).await.error(), "invalid_client");
}

#[tokio::test]
async fn the_form_answer_needs_the_csrf_token_and_can_refuse() {
    let h = harness().await;
    let base = [
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "s2"),
    ];
    let mut no_token = base.to_vec();
    no_token.push(("decision", "approve"));
    let r = h
        .post_form(
            "a.test",
            "/auth/oidc/authorize",
            form(&no_token),
            &[(USER_HEADER, "7")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let token = "t0k3n-abcdefghijklmnopqrstuvwxyz012345678";
    let cookie = format!("rustango_csrf={token}");
    let mut deny = base.to_vec();
    deny.extend([("decision", "deny"), ("_csrf", token)]);
    let r = h
        .post_form(
            "a.test",
            "/auth/oidc/authorize",
            form(&deny),
            &[
                (USER_HEADER, "7"),
                ("cookie", &cookie),
                ("origin", "https://a.test"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FOUND);
    let loc = r.location().unwrap();
    assert!(
        loc.contains("error=access_denied") && loc.contains("state=s2"),
        "{loc}"
    );

    let mut approve = base.to_vec();
    approve.extend([("decision", "approve"), ("_csrf", token)]);
    let r = h
        .post_form(
            "a.test",
            "/auth/oidc/authorize",
            form(&approve),
            &[
                (USER_HEADER, "7"),
                ("cookie", &cookie),
                ("origin", "https://a.test"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().unwrap().contains("code="));
}

/// A sibling subdomain can write the CSRF cookie and post the matching
/// token. It can't change where the browser says the form came from.
#[tokio::test]
async fn the_form_answer_must_come_from_the_issuers_origin() {
    let h = harness().await;
    let body = form(&[
        ("client_id", "report-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("decision", "approve"),
        ("_csrf", "t0k3n"),
    ]);
    let post = async |extra: &[(&str, &str)]| {
        let mut headers = vec![(USER_HEADER, "7"), ("cookie", "rustango_csrf=t0k3n")];
        headers.extend(extra);
        h.post_form("a.test", "/auth/oidc/authorize", body.clone(), &headers)
            .await
            .status
    };
    let refused: [&[(&str, &str)]; 8] = [
        &[],
        &[("origin", "https://evil.a.test")],
        &[
            ("origin", "https://evil.a.test"),
            ("sec-fetch-site", "same-site"),
        ],
        &[("origin", "http://a.test")],
        &[("origin", "https://a.test:8443")],
        &[("origin", "null"), ("sec-fetch-site", "same-origin")],
        &[("sec-fetch-site", "same-site")],
        &[("sec-fetch-site", "none")],
    ];
    for headers in refused {
        assert_eq!(post(headers).await, StatusCode::FORBIDDEN, "{headers:?}");
    }
    assert!(h.a.codes().is_empty());
    let accepted: [&[(&str, &str)]; 3] = [
        &[("origin", "https://a.test")],
        &[
            ("origin", "https://a.test"),
            ("sec-fetch-site", "same-origin"),
        ],
        &[("sec-fetch-site", "same-origin")],
    ];
    for headers in accepted {
        assert_eq!(post(headers).await, StatusCode::SEE_OTHER, "{headers:?}");
    }
}

/// A JSON consent answer with these headers, for user 7.
async fn consent_json(h: &Harness, body: Value, headers: &[(&str, &str)]) -> Answer {
    let mut b = axum::http::Request::post("/auth/oidc/authorize")
        .header("host", "a.test")
        .header(USER_HEADER, "7");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    h.send(b.body(axum::body::Body::from(body.to_string())).unwrap())
        .await
}

fn approve() -> Value {
    json!({"client_id": "report-app", "redirect_uri": REDIRECT, "scope": "openid",
           "state": "s3", "decision": "approve"})
}

#[tokio::test]
async fn the_json_answer_needs_application_json() {
    let h = harness().await;
    for ct in ["text/plain", "application/vnd.evil+json", ""] {
        let r = consent_json(
            &h,
            approve(),
            &[("content-type", ct), ("origin", "https://a.test")],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct}");
    }
    assert!(h.a.codes().is_empty());
}

#[tokio::test]
async fn the_json_answer_needs_a_csrf_proof() {
    let h = harness().await;
    let json = ("content-type", "application/json");
    let refused: [&[(&str, &str)]; 4] = [
        &[json],
        &[json, ("origin", "https://evil.example")],
        &[json, ("origin", "null")],
        &[
            json,
            ("origin", "https://a.test"),
            ("sec-fetch-site", "cross-site"),
        ],
    ];
    for headers in refused {
        let r = consent_json(&h, approve(), headers).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{headers:?}");
    }
    // The right token does not excuse a foreign page.
    for foreign in [
        ("origin", "https://evil.a.test"),
        ("origin", "null"),
        ("sec-fetch-site", "same-site"),
    ] {
        let headers = [
            json,
            ("x-csrf-token", "t0k3n"),
            ("cookie", "rustango_csrf=t0k3n"),
            foreign,
        ];
        let r = consent_json(&h, approve(), &headers).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{foreign:?}");
    }
    let wrong = [
        json,
        ("x-csrf-token", "other"),
        ("cookie", "rustango_csrf=t0k3n"),
    ];
    assert_eq!(
        consent_json(&h, approve(), &wrong).await.status,
        StatusCode::FORBIDDEN
    );
    assert!(h.a.codes().is_empty());
    let token = [
        json,
        ("x-csrf-token", "t0k3n"),
        ("cookie", "rustango_csrf=t0k3n"),
    ];
    let r = consent_json(&h, approve(), &token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.json()["code"].is_string());
    let same_origin = [
        json,
        ("origin", "https://a.test"),
        ("sec-fetch-site", "same-origin"),
    ];
    assert_eq!(
        consent_json(&h, approve(), &same_origin).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_json_answer_needs_a_decision() {
    let h = harness().await;
    let headers = [
        ("content-type", "application/json"),
        ("origin", "https://a.test"),
    ];
    for decision in [None, Some(json!("yes")), Some(json!(true))] {
        let mut body = approve();
        match decision {
            Some(d) => body["decision"] = d,
            None => {
                body.as_object_mut().unwrap().remove("decision");
            }
        }
        let r = consent_json(&h, body, &headers).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
        assert_eq!(r.error(), "invalid_request");
    }
    let mut deny = approve();
    deny["decision"] = json!("deny");
    let r = consent_json(&h, deny, &headers).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.error(), "access_denied");
    let target = r.json()["redirect_uri"].as_str().unwrap().to_owned();
    assert!(target.contains("error=access_denied") && target.contains("state=s3"));
    assert!(h.a.codes().is_empty());
}

// Client administration

#[tokio::test]
async fn create_and_update_check_what_code_builds() {
    let h = harness().await;
    let scopes = settings().scopes;
    let good = ClientCreate {
        client_id: "raw-app".into(),
        name: "Raw".into(),
        redirect_uris: vec![REDIRECT.into()],
        allowed_scopes: vec!["openid".into()],
        is_public: false,
    };
    let bad: [(&str, ClientCreate); 5] = [
        (
            "redirect_uris.0",
            ClientCreate {
                redirect_uris: vec!["http://evil.example/cb".into()],
                ..good.clone()
            },
        ),
        (
            "redirect_uris.0",
            ClientCreate {
                redirect_uris: vec!["javascript:alert(1)//".into()],
                ..good.clone()
            },
        ),
        (
            "allowed_scopes.1",
            ClientCreate {
                allowed_scopes: vec!["openid".into(), "admin".into()],
                ..good.clone()
            },
        ),
        (
            "client_id",
            ClientCreate {
                client_id: "Raw App".into(),
                ..good.clone()
            },
        ),
        (
            "name",
            ClientCreate {
                name: " ".into(),
                ..good.clone()
            },
        ),
    ];
    for (field, data) in bad {
        match flow::create_client(&h.a, data, &scopes, None).await {
            Err(rustango_oidc_provider::ClientError::Invalid(p)) => {
                assert_eq!(p.loc.join("."), field)
            }
            other => panic!("{field}: {other:?}"),
        }
    }
    assert!(h.a.client("raw-app").await.unwrap().is_none());
    flow::create_client(&h.a, good, &scopes, None)
        .await
        .unwrap();
    let bad_update = ClientUpdate {
        redirect_uris: Some(vec!["http://evil.example/cb".into()]),
        ..ClientUpdate::default()
    };
    assert!(matches!(
        flow::update_client(&h.a, "raw-app", bad_update, &scopes).await,
        Err(rustango_oidc_provider::ClientError::Invalid(_))
    ));
    let bad_scope = ClientUpdate {
        allowed_scopes: Some(vec!["openid".into(), "admin".into()]),
        ..ClientUpdate::default()
    };
    assert!(flow::update_client(&h.a, "raw-app", bad_scope, &scopes)
        .await
        .is_err());
    let c = h.a.client("raw-app").await.unwrap().unwrap();
    assert_eq!(c.redirect_uris, [REDIRECT]);
    assert_eq!(c.allowed_scopes, ["openid"]);
}

// Token

#[tokio::test]
async fn confidential_client_gets_an_id_token() {
    let h = harness().await;
    let r = h.token(&h.code(&[]).await, None, false, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["cache-control"], "no-store");
    let token = r.json()["id_token"].as_str().unwrap().to_owned();
    let (header, _) = decode_parts(&token);
    let jwks = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    // The kid matches the published key, so clients can find it.
    assert_eq!(header["kid"], jwks["keys"][0]["kid"]);
    let key = h.a.keys().await.unwrap().remove(0);
    let claims = decode_with_key(
        &token,
        &PublicKey::from_pem(&key.public_pem).unwrap(),
        &Validation::new()
            .issuer("https://a.test")
            .audience("report-app"),
    )
    .unwrap();
    assert_eq!(claims.subject(), Some("7"));
    assert_eq!(claims.get::<String>("nonce").as_deref(), Some("n1"));
    // Granted openid and email: the email, but not the name.
    assert_eq!(
        claims.get::<String>("email").as_deref(),
        Some("testuser@example.com")
    );
    assert!(claims.get::<String>("name").is_none());
}

/// Accounts whose claims try to replace the provider's own.
struct Overreaching;

#[async_trait::async_trait]
impl rustango_oidc_provider::Accounts for Overreaching {
    async fn signed_in(
        &self,
        parts: &axum::http::request::Parts,
        t: &rustango_oidc_provider::Tenant,
    ) -> Result<Option<String>, rustango_oidc_provider::BoxError> {
        rustango_oidc_provider::Accounts::signed_in(&Users, parts, t).await
    }
    async fn user_claims(
        &self,
        _: &rustango_oidc_provider::Tenant,
        _: &str,
    ) -> Result<Option<serde_json::Map<String, Value>>, rustango_oidc_provider::BoxError> {
        Ok(None)
    }
    async fn claims(
        &self,
        _: &rustango_oidc_provider::Tenant,
        _: &rustango_oidc_provider::Settings,
        _: &str,
        _: &[String],
    ) -> Result<Option<serde_json::Map<String, Value>>, rustango_oidc_provider::BoxError> {
        Ok(
            json!({"sub": "someone-else", "exp": 4_000_000_000_u64, "aud": "other-app",
                  "iss": "https://evil.example", "jti": "fixed", "nonce": "x",
                  "scope": "openid email profile", "name": "kept"})
            .as_object()
            .cloned(),
        )
    }
}

#[tokio::test]
async fn user_claims_never_replace_reserved_claims() {
    let h = harness().await;
    let mut hosts: std::collections::HashMap<String, Arc<dyn rustango_oidc_provider::Store>> =
        std::collections::HashMap::new();
    hosts.insert("a.test".into(), Arc::new(h.a.clone()));
    let provider = rustango_oidc_provider::Provider::builder(Hosts(hosts), Overreaching)
        .settings(settings())
        .token_throttle(rustango_oidc_provider::TokenThrottle::Off)
        .build();
    let evil = Harness {
        app: provider.routes().into_router(),
        provider,
        a: h.a.clone(),
        b: h.b.clone(),
        secret: h.secret.clone(),
    };
    let t = evil.token(&evil.code(&[]).await, None, false, &[]).await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text);
    let token = t.json()["id_token"].as_str().unwrap().to_owned();
    let (_, claims) = decode_parts(&token);
    assert_eq!(claims["iss"], "https://a.test");
    assert_eq!(claims["aud"], "report-app");
    assert_eq!(claims["sub"], "7");
    assert_eq!(claims["nonce"], "n1");
    assert_eq!(claims["scope"], "openid email");
    assert_ne!(claims["jti"], "fixed");
    assert!(claims["exp"].as_i64().unwrap() < 4_000_000_000);
    assert_eq!(claims["name"], "kept");
    let info = evil.userinfo_on("a.test", &token).await.json();
    assert_eq!(info, json!({"sub": "7", "name": "kept"}));
}

#[test]
fn scope_claims_never_unlock_reserved_claims() {
    let mut s = settings();
    s.scope_claims = vec![(
        "email".into(),
        vec!["email".into(), "aud".into(), "sub".into(), "exp".into()],
    )];
    assert_eq!(s.claims_for(&["email".into()]), ["email"]);
}

#[tokio::test]
async fn rs256_keys_work_too() {
    let mut s = settings();
    s.algorithm = rustango_oidc_provider::Algorithm::Rs256;
    let h = harness_with(s, rustango_oidc_provider::TokenThrottle::Off).await;
    let r = h.token(&h.code(&[]).await, None, false, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (header, _) = decode_parts(r.json()["id_token"].as_str().unwrap());
    assert_eq!(header["alg"], "RS256");
    let jwks = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    assert_eq!(jwks["keys"][0]["kty"], "RSA");
}

#[tokio::test]
async fn openid_only_gets_no_email_or_name() {
    let h = harness().await;
    let r = h
        .token(
            &h.code(&[("scope", Some("openid"))]).await,
            None,
            false,
            &[],
        )
        .await;
    let (_, claims) = decode_parts(r.json()["id_token"].as_str().unwrap());
    assert!(claims.get("email").is_none() && claims.get("name").is_none());
    assert_eq!(r.json()["scope"], "openid");
}

#[tokio::test]
async fn client_can_authenticate_with_basic() {
    let h = harness().await;
    assert_eq!(
        h.token(&h.code(&[]).await, None, true, &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn public_client_with_pkce() {
    let h = harness().await;
    let v = verifier();
    let ch = challenge_for(&v);
    let code = h
        .code(&[
            ("client_id", Some("browser-app")),
            ("scope", Some("openid")),
            ("code_challenge", Some(&ch)),
            ("code_challenge_method", Some("S256")),
        ])
        .await;
    let r = h
        .token(
            &code,
            Some(""),
            false,
            &[
                ("client_id", Some("browser-app")),
                ("code_verifier", Some(&v)),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn failed_client_logins_all_read_the_same() {
    let h = harness().await;
    let unknown = h
        .token(
            &h.code(&[]).await,
            None,
            false,
            &[("client_id", Some("nobody"))],
        )
        .await;
    let wrong = h.token(&h.code(&[]).await, Some("wrong"), false, &[]).await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.json(), wrong.json());
    assert_eq!(wrong.error(), "invalid_client");
    let basic = h.token(&h.code(&[]).await, Some("wrong"), true, &[]).await;
    assert_eq!(basic.headers["www-authenticate"], "Basic realm=\"oidc\"");
}

#[tokio::test]
async fn two_client_ids_with_basic_ask_for_basic() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let basic = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("report-app:{}", h.secret)
        )
    );
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT),
        ("client_id", "other-app"),
    ]);
    let r = h
        .post_form(
            "a.test",
            "/auth/oidc/token",
            body,
            &[("authorization", &basic)],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers["www-authenticate"], "Basic realm=\"oidc\"");
}

#[tokio::test]
async fn bad_codes_and_redirects_are_invalid_grant() {
    let h = harness().await;
    let r = h
        .token(
            &h.code(&[]).await,
            None,
            false,
            &[(
                "redirect_uri",
                Some("https://app.example.edu/callback/caf\u{e9}"),
            )],
        )
        .await;
    assert_eq!(
        (r.status, r.error().as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant")
    );
    let r = h
        .token(
            &h.code(&[]).await,
            None,
            false,
            &[(
                "redirect_uri",
                Some("https://app.example.edu/callback/other"),
            )],
        )
        .await;
    assert_eq!(r.error(), "invalid_grant");
    let code = h.code(&[]).await;
    h.a.edit_codes(|codes| {
        for c in codes {
            c.expires_at = chrono::DateTime::from_timestamp(946_684_800, 0).unwrap();
        }
    });
    assert_eq!(
        h.token(&code, None, false, &[]).await.error(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn code_lives_ten_minutes() {
    let h = harness().await;
    h.code(&[]).await;
    let c = h.a.codes().remove(0);
    assert_eq!((c.expires_at - c.created_at).num_seconds(), 600);
}

#[tokio::test]
async fn token_answer_carries_a_bearer_token() {
    let h = harness().await;
    let b = h.token(&h.code(&[]).await, None, false, &[]).await.json();
    assert_eq!(b["access_token"], b["id_token"]);
    assert_eq!(b["token_type"], "Bearer");
    assert_eq!(b["expires_in"], 600);
}

#[tokio::test]
async fn a_switched_off_client_cannot_redeem_its_codes() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let off = ClientUpdate {
        active: Some(false),
        ..ClientUpdate::default()
    };
    flow::update_client(&h.a, "report-app", off, &settings().scopes)
        .await
        .unwrap();
    let r = h.token(&code, None, false, &[]).await;
    assert_eq!(
        (r.status, r.error().as_str()),
        (StatusCode::UNAUTHORIZED, "invalid_client")
    );
}

/// A store where another request spends every code just before ours does.
#[tokio::test]
async fn only_one_of_two_racing_requests_wins() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let racing = Racing(h.a.clone());
    let params = rustango_oidc_provider::TokenParams::from_fields(
        json!({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": "report-app"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    match flow::redeem_code(&racing, &settings(), &params, Some(&h.secret)).await {
        Err(rustango_oidc_provider::Failure::Refused(e)) => {
            assert_eq!(e.code.as_str(), "invalid_grant")
        }
        other => panic!("{other:?}"),
    }
}

/// What another request does in the middle of ours.
enum Meanwhile {
    /// Replays the code right after it is spent.
    Replay(rustango_oidc_provider::TokenParams, String),
    /// Rotates the client's secret and switches it off, right after it is read.
    RotateAndSwitchOff(std::sync::atomic::AtomicBool),
}

/// A store where something else happens right after one call.
struct Interrupted {
    inner: rustango_oidc_provider::MemoryStore,
    then: Meanwhile,
}

#[async_trait::async_trait]
impl rustango_oidc_provider::Store for Interrupted {
    async fn clients(&self) -> Result<Vec<rustango_oidc_provider::Client>, BoxError> {
        self.inner.clients().await
    }
    async fn client(&self, id: &str) -> Result<Option<rustango_oidc_provider::Client>, BoxError> {
        let read = self.inner.client(id).await?;
        if let Meanwhile::RotateAndSwitchOff(done) = &self.then {
            if !done.swap(true, std::sync::atomic::Ordering::SeqCst) {
                flow::rotate_secret(&self.inner, id).await.unwrap();
                let off = ClientUpdate {
                    active: Some(false),
                    ..ClientUpdate::default()
                };
                flow::update_client(&self.inner, id, off, &settings().scopes)
                    .await
                    .unwrap();
            }
        }
        Ok(read)
    }
    async fn insert_client(&self, c: &rustango_oidc_provider::Client) -> Result<bool, BoxError> {
        self.inner.insert_client(c).await
    }
    async fn update_client(
        &self,
        id: &str,
        changes: &ClientUpdate,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, BoxError> {
        self.inner.update_client(id, changes, at).await
    }
    async fn set_secret_hash(
        &self,
        id: &str,
        hash: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, BoxError> {
        self.inner.set_secret_hash(id, hash, at).await
    }
    async fn delete_client(&self, id: &str) -> Result<bool, BoxError> {
        self.inner.delete_client(id).await
    }
    async fn insert_code(&self, c: &rustango_oidc_provider::NewCode) -> Result<(), BoxError> {
        self.inner.insert_code(c).await
    }
    async fn code(
        &self,
        h: &str,
        id: &str,
    ) -> Result<Option<rustango_oidc_provider::Code>, BoxError> {
        self.inner.code(h, id).await
    }
    async fn spend_code(
        &self,
        h: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, BoxError> {
        let spent = self.inner.spend_code(h, at).await?;
        if let Meanwhile::Replay(params, secret) = &self.then {
            let replay = flow::redeem_code(&self.inner, &settings(), params, Some(secret)).await;
            assert!(replay.is_err());
        }
        Ok(spent)
    }
    async fn purge_codes(&self, now: chrono::DateTime<chrono::Utc>) -> Result<(), BoxError> {
        self.inner.purge_codes(now).await
    }
    async fn insert_grant(&self, g: &rustango_oidc_provider::Grant) -> Result<(), BoxError> {
        self.inner.insert_grant(g).await
    }
    async fn revoke_grant(&self, h: &str, id: &str) -> Result<bool, BoxError> {
        self.inner.revoke_grant(h, id).await
    }
    async fn grant(&self, t: &str) -> Result<Option<rustango_oidc_provider::Grant>, BoxError> {
        self.inner.grant(t).await
    }
    async fn purge_grants(&self, now: chrono::DateTime<chrono::Utc>) -> Result<(), BoxError> {
        self.inner.purge_grants(now).await
    }
    async fn keys(&self) -> Result<Vec<rustango_oidc_provider::SigningKey>, BoxError> {
        self.inner.keys().await
    }
    async fn insert_key(&self, k: &rustango_oidc_provider::SigningKey) -> Result<(), BoxError> {
        self.inner.insert_key(k).await
    }
    async fn retire_keys_except(
        &self,
        kid: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), BoxError> {
        self.inner.retire_keys_except(kid, at).await
    }
    async fn delete_key(&self, kid: &str) -> Result<(), BoxError> {
        self.inner.delete_key(kid).await
    }
}

#[tokio::test]
async fn a_replay_during_the_exchange_still_revokes_the_token() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let params = rustango_oidc_provider::TokenParams::from_fields(
        json!({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": "report-app"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    let store = Interrupted {
        inner: h.a.clone(),
        then: Meanwhile::Replay(params.clone(), h.secret.clone()),
    };
    let redeemed = flow::redeem_code(&store, &settings(), &params, Some(&h.secret))
        .await
        .unwrap();
    let grant = h.a.grant(&redeemed.token_id).await.unwrap().unwrap();
    assert!(grant.revoked);
}

#[tokio::test]
async fn an_update_keeps_what_another_admin_changed_meanwhile() {
    let h = harness().await;
    let before = h.a.client("report-app").await.unwrap().unwrap();
    let store = Interrupted {
        inner: h.a.clone(),
        then: Meanwhile::RotateAndSwitchOff(false.into()),
    };
    let rename = ClientUpdate {
        name: Some("Renamed".into()),
        ..ClientUpdate::default()
    };
    flow::update_client(&store, "report-app", rename, &settings().scopes)
        .await
        .unwrap();
    let after = h.a.client("report-app").await.unwrap().unwrap();
    assert_eq!(after.name, "Renamed");
    assert!(!after.active, "switched off, and stays off");
    assert_ne!(
        after.secret_hash, before.secret_hash,
        "the old secret is back"
    );
}

#[tokio::test]
async fn a_replayed_code_is_refused_and_revokes_its_token() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let first = h.token(&code, None, false, &[]).await;
    assert_eq!(first.status, StatusCode::OK);
    let token = first.json()["id_token"].as_str().unwrap().to_owned();
    assert_eq!(h.userinfo_on("a.test", &token).await.status, StatusCode::OK);
    assert_eq!(
        h.token(&code, None, false, &[]).await.error(),
        "invalid_grant"
    );
    let r = h.userinfo_on("a.test", &token).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text.contains("revoked"));
}

#[tokio::test]
async fn failed_attempt_does_not_spend_the_code() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let r = h
        .token(
            &code,
            None,
            false,
            &[("redirect_uri", Some("https://app.example.edu/callbackx"))],
        )
        .await;
    assert_eq!(r.error(), "invalid_grant");
    assert_eq!(
        h.token(&code, None, false, &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn bad_pkce() {
    let h = harness().await;
    let v = verifier();
    let ch = challenge_for(&v);
    let code = h
        .code(&[
            ("code_challenge", Some(&ch)),
            ("code_challenge_method", Some("S256")),
        ])
        .await;
    assert_eq!(
        h.token(&code, None, false, &[]).await.error(),
        "invalid_grant"
    );
    let w = "w".repeat(43);
    assert_eq!(
        h.token(&code, None, false, &[("code_verifier", Some(&w))])
            .await
            .error(),
        "invalid_grant"
    );
    // A verifier for a code that had no challenge is refused too.
    let plain = h.code(&[]).await;
    assert_eq!(
        h.token(&plain, None, false, &[("code_verifier", Some(&v))])
            .await
            .error(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn code_from_another_client() {
    let h = harness().await;
    let (_, other_secret) = flow::create_client(
        &h.a,
        ClientCreate::parse(
            &json!({"client_id": "other-app", "name": "Other", "redirect_uris": [REDIRECT]}),
            &settings().scopes,
        )
        .unwrap(),
        &settings().scopes,
        None,
    )
    .await
    .unwrap();
    let other_secret = other_secret.unwrap();
    let r = h
        .token(
            &h.code(&[]).await,
            Some(&other_secret),
            false,
            &[("client_id", Some("other-app"))],
        )
        .await;
    assert_eq!(r.error(), "invalid_grant");
}

#[tokio::test]
async fn public_client_sending_a_secret() {
    let h = harness().await;
    let v = verifier();
    let ch = challenge_for(&v);
    let code = h
        .code(&[
            ("client_id", Some("browser-app")),
            ("scope", Some("openid")),
            ("code_challenge", Some(&ch)),
            ("code_challenge_method", Some("S256")),
        ])
        .await;
    let r = h
        .token(
            &code,
            Some("anything"),
            false,
            &[
                ("client_id", Some("browser-app")),
                ("code_verifier", Some(&v)),
            ],
        )
        .await;
    assert_eq!(
        (r.status, r.error().as_str()),
        (StatusCode::UNAUTHORIZED, "invalid_client")
    );
}

#[tokio::test]
async fn a_code_stops_working_when_its_redirect_is_removed() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let change = ClientUpdate {
        redirect_uris: Some(vec!["https://app.example.edu/new".into()]),
        ..ClientUpdate::default()
    };
    flow::update_client(&h.a, "report-app", change, &settings().scopes)
        .await
        .unwrap();
    assert_eq!(
        h.token(&code, None, false, &[]).await.error(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn spent_codes_are_purged() {
    let h = harness().await;
    assert_eq!(
        h.token(&h.code(&[]).await, None, false, &[]).await.status,
        StatusCode::OK
    );
    h.code(&[]).await;
    assert_eq!(h.a.codes().len(), 1);
}

#[tokio::test]
async fn body_shapes() {
    let h = harness().await;
    let code = h.code(&[]).await;
    let repeated = format!(
        "{}&redirect_uri=https%3A%2F%2Fapp.example.edu%2Fother",
        form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", "report-app"),
            ("client_secret", &h.secret),
        ])
    );
    let r = h
        .post_form("a.test", "/auth/oidc/token", repeated, &[])
        .await;
    assert_eq!(r.error(), "invalid_request");
    let r = h
        .post_json("a.test", "/auth/oidc/token", None, json!([1]))
        .await;
    assert_eq!(r.error(), "invalid_request");
    let r = h
        .token(&code, None, false, &[("grant_type", Some("password"))])
        .await;
    assert_eq!(r.error(), "unsupported_grant_type");
    let r = h
        .post_json(
            "a.test",
            "/auth/oidc/token",
            None,
            json!({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                   "client_id": "report-app", "client_secret": h.secret}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn failed_token_calls_are_throttled() {
    use rustango::auth::login_throttle::{LoginLimits, LoginThrottle};
    let limits = LoginLimits::default().with_global_limit(3);
    let h = harness_with(
        settings(),
        rustango_oidc_provider::TokenThrottle::Own(LoginThrottle::new(limits)),
    )
    .await;
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(h.token("nope", Some("wrong"), false, &[]).await.status);
    }
    assert_eq!(statuses[0], StatusCode::UNAUTHORIZED);
    assert_eq!(
        *statuses.last().unwrap(),
        StatusCode::TOO_MANY_REQUESTS,
        "{statuses:?}"
    );
}

fn token_from(ip: [u8; 4], fields: &[(&str, &str)]) -> axum::http::Request<axum::body::Body> {
    let mut r = axum::http::Request::post("/auth/oidc/token")
        .header("host", "a.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(form(fields)))
        .unwrap();
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            ip, 4000,
        ))));
    r
}

#[tokio::test]
async fn strangers_cannot_lock_out_a_client() {
    use rustango::auth::login_throttle::{LoginLimits, LoginThrottle};
    let limits = LoginLimits::default().with_global_limit(3);
    let h = harness_with(
        settings(),
        rustango_oidc_provider::TokenThrottle::Own(LoginThrottle::new(limits)),
    )
    .await;
    let code = h.code(&[]).await;
    // Wrong secrets and unknown clients, from many addresses and from one.
    for i in 0..12u8 {
        for (ip, id) in [([10, 0, 0, i], "nope"), ([10, 0, 1, 1], "report-app")] {
            let fields = [
                ("grant_type", "authorization_code"),
                ("code", "x"),
                ("redirect_uri", REDIRECT),
                ("client_id", id),
                ("client_secret", "bad"),
            ];
            h.send(token_from(ip, &fields)).await;
        }
    }
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", "x"),
        ("redirect_uri", REDIRECT),
        ("client_id", "report-app"),
        ("client_secret", "bad"),
    ];
    // The address that kept failing is throttled...
    let r = h.send(token_from([10, 0, 1, 1], &fields)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // ...the client itself is not, from that address or any other.
    for ip in [[10, 0, 1, 1], [192, 168, 1, 1]] {
        let code = if ip[0] == 10 {
            h.code(&[]).await
        } else {
            code.clone()
        };
        let good = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("client_id", "report-app"),
            ("client_secret", h.secret.as_str()),
        ];
        let r = h.send(token_from(ip, &good)).await;
        assert_eq!(r.status, StatusCode::OK, "{ip:?} {}", r.text);
    }
}

/// A stranger can send junk codes through a client's own callback.
#[tokio::test]
async fn junk_codes_do_not_block_a_confidential_client() {
    use rustango::auth::login_throttle::{LoginLimits, LoginThrottle};
    let limits = LoginLimits::default().with_global_limit(3);
    let h = harness_with(
        settings(),
        rustango_oidc_provider::TokenThrottle::Own(LoginThrottle::new(limits)),
    )
    .await;
    let redeem = async |code: &str| {
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", "report-app"),
            ("client_secret", h.secret.as_str()),
        ];
        h.send(token_from([10, 0, 2, 1], &fields)).await
    };
    for _ in 0..12 {
        let r = redeem("junk").await;
        assert_eq!(
            (r.status, r.error().as_str()),
            (StatusCode::BAD_REQUEST, "invalid_grant")
        );
    }
    let r = redeem(&h.code(&[]).await).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Anyone can name a public client: its bad codes still count, per address.
    let public = async |ip: [u8; 4]| {
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", "junk"),
            ("redirect_uri", REDIRECT),
            ("client_id", "browser-app"),
        ];
        h.send(token_from(ip, &fields)).await.status
    };
    for _ in 0..12 {
        public([10, 0, 2, 2]).await;
    }
    assert_eq!(public([10, 0, 2, 2]).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(public([10, 0, 2, 3]).await, StatusCode::BAD_REQUEST);
}

// Userinfo

#[tokio::test]
async fn userinfo_shows_only_the_granted_claims() {
    let h = harness().await;
    let r = h
        .userinfo_on("a.test", &h.id_token("openid email").await)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(
        r.json(),
        json!({"sub": "7", "email": "testuser@example.com"})
    );
    let r = h.userinfo_on("a.test", &h.id_token("openid").await).await;
    assert_eq!(r.json(), json!({"sub": "7"}));
}

#[tokio::test]
async fn userinfo_refuses_a_token_whose_client_is_off() {
    let h = harness().await;
    let token = h.id_token("openid email").await;
    let off = ClientUpdate {
        active: Some(false),
        ..ClientUpdate::default()
    };
    flow::update_client(&h.a, "report-app", off, &settings().scopes)
        .await
        .unwrap();
    let r = h.userinfo_on("a.test", &token).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("invalid_token"));
}

#[tokio::test]
async fn userinfo_refuses_a_missing_or_bad_token() {
    let h = harness().await;
    let r = h.get("a.test", "/auth/oidc/userinfo", &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers["www-authenticate"], "Bearer");
    let r = h.userinfo_on("a.test", "not-a-token").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("invalid_token"));
}

// Keys

#[tokio::test]
async fn rotation_keeps_the_old_key_published_until_its_tokens_expire() {
    let h = harness().await;
    let token = h.id_token("openid").await;
    let tenant = rustango_oidc_provider::Tenant {
        id: "a".into(),
        issuer: "https://a.test".into(),
        store: Arc::new(h.a.clone()),
        extensions: axum::http::Extensions::new(),
    };
    let old = decode_parts(&token).0["kid"].as_str().unwrap().to_owned();
    let new = h.provider.rotate_keys(&tenant).await.unwrap();
    assert_ne!(old, new);
    let jwks = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert!(kids.contains(&old.as_str()) && kids.contains(&new.as_str()));
    // A token from the old key still works; new tokens use the new key.
    assert_eq!(h.userinfo_on("a.test", &token).await.status, StatusCode::OK);
    let next = h.id_token("openid").await;
    assert_eq!(decode_parts(&next).0["kid"], Value::String(new));
    // Long after, the old key is gone.
    let mut keys = h.a.keys().await.unwrap();
    for k in &mut keys {
        if k.kid == old {
            h.a.delete_key(&k.kid).await.unwrap();
            k.retired_at = Some(chrono::DateTime::from_timestamp(946_684_800, 0).unwrap());
            h.a.insert_key(k).await.unwrap();
        }
    }
    let jwks = h
        .get("a.test", "/auth/oidc/.well-known/jwks.json", &[])
        .await
        .json();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
    assert_eq!(
        h.userinfo_on("a.test", &token).await.status,
        StatusCode::UNAUTHORIZED
    );
}
