//! What a deployment may tune.

use std::time::Duration;

use crate::keys::{Algorithm, KeyPolicy};

/// Claims the provider sets itself. A user's claims never replace them,
/// and [`Settings::scope_claims`] can't unlock them.
pub const RESERVED_CLAIMS: [&str; 12] = [
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "scope",
    "sub",
    "nonce",
    "azp",
    "auth_time",
    "at_hash",
];

/// Whether the provider sets this claim itself.
#[must_use]
pub fn is_reserved_claim(name: &str) -> bool {
    RESERVED_CLAIMS.contains(&name)
}

/// The standard OpenID Connect scopes and the claims each one unlocks
/// (OpenID Connect Core 1.0, section 5.4).
#[must_use]
pub fn standard_scope_claims() -> Vec<(String, Vec<String>)> {
    let row = |scope: &str, claims: &[&str]| {
        (
            scope.to_owned(),
            claims.iter().map(|c| (*c).to_owned()).collect(),
        )
    };
    vec![
        row("openid", &[]),
        row(
            "profile",
            &[
                "name",
                "family_name",
                "given_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "profile",
                "picture",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "updated_at",
            ],
        ),
        row("email", &["email", "email_verified"]),
        row("address", &["address"]),
        row("phone", &["phone_number", "phone_number_verified"]),
    ]
}

/// Provider settings. [`Settings::default`] suits most apps.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Where the endpoints are mounted, such as `/oidc`.
    pub prefix: String,
    /// Also serve discovery at `/.well-known/openid-configuration`, where
    /// clients look for it when the issuer has no path.
    pub root_discovery: bool,
    /// Scopes clients may be allowed. `openid` is always required.
    pub scopes: Vec<String>,
    /// Which claims each scope unlocks. A scope missing here unlocks none.
    /// Reserved claims ([`RESERVED_CLAIMS`]) listed here are ignored.
    pub scope_claims: Vec<(String, Vec<String>)>,
    /// How long a code may wait to be exchanged.
    pub code_lifetime: Duration,
    /// How long an id_token (and the access token, the same token) lives.
    pub token_lifetime: Duration,
    /// The algorithm new signing keys use.
    pub algorithm: Algorithm,
    /// A signing key older than this is replaced when it is next needed.
    pub key_max_age: Option<Duration>,
    /// Clock skew allowed when publishing retired keys.
    pub clock_skew: Duration,
    /// The realm in the `WWW-Authenticate: Basic` challenge of /token.
    pub basic_realm: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            prefix: "/oidc".to_owned(),
            root_discovery: true,
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            scope_claims: standard_scope_claims(),
            code_lifetime: Duration::from_secs(600),
            token_lifetime: Duration::from_secs(600),
            algorithm: Algorithm::Rs256,
            key_max_age: Some(Duration::from_secs(90 * 24 * 3600)),
            clock_skew: Duration::from_secs(300),
            basic_realm: "oidc".to_owned(),
        }
    }
}

impl Settings {
    /// The key policy these settings make.
    #[must_use]
    pub fn key_policy(&self) -> KeyPolicy {
        KeyPolicy {
            algorithm: self.algorithm,
            max_age: self.key_max_age,
            publish_after_retired: self.token_lifetime + self.clock_skew,
        }
    }

    /// The claims `scopes` unlock, never a reserved one.
    #[must_use]
    pub fn claims_for(&self, scopes: &[String]) -> Vec<String> {
        self.scope_claims
            .iter()
            .filter(|(scope, _)| scopes.contains(scope))
            .flat_map(|(_, claims)| claims.iter().cloned())
            .filter(|c| !is_reserved_claim(c))
            .collect()
    }

    pub(crate) fn path(&self, tail: &str) -> String {
        format!("{}{tail}", self.prefix.trim_end_matches('/'))
    }
}
