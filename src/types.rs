//! Limits, vocabularies and request shapes, with their checks.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::{Map, Value};

pub const CLIENT_ID_MIN: usize = 3;
pub const CLIENT_ID_MAX: usize = 64;
pub const CLIENT_NAME_MAX: usize = 255;
pub const REDIRECT_URI_MAX: usize = 2000;
pub const REDIRECT_URIS_MAX: usize = 20;
pub const STATE_MAX: usize = 512;
pub const NONCE_MAX: usize = 255;
/// RFC 7636: a verifier is 43 to 128 characters; an S256 challenge is 43.
pub const CODE_VERIFIER_MIN: usize = 43;
pub const CODE_VERIFIER_MAX: usize = 128;
pub const CODE_CHALLENGE_LENGTH: usize = 43;
pub const CODE_CHALLENGE_METHOD_MAX: usize = 16;
pub const SCOPE_MAX: usize = 255;
pub const CODE_MAX: usize = 255;
pub const CLIENT_SECRET_MAX: usize = 255;

/// The scope every request must carry.
pub const OPENID: &str = "openid";
/// The only PKCE method: "plain" would hand the verifier to anyone who sees the request.
pub const S256: &str = "S256";
/// The only response type.
pub const RESPONSE_TYPE_CODE: &str = "code";
/// The only response mode: the answer goes in the redirect's query string.
pub const RESPONSE_MODE_QUERY: &str = "query";
/// The only grant type.
pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
/// Hosts where a plain http redirect is allowed, for local development.
pub const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// One problem with a request body: where it is, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Path to the field, such as `["redirect_uris", "0"]`; empty for the body itself.
    pub loc: Vec<String>,
    pub msg: String,
}

impl Problem {
    fn at(loc: &[&str], msg: impl Into<String>) -> Self {
        Self {
            loc: loc.iter().map(|s| (*s).to_owned()).collect(),
            msg: msg.into(),
        }
    }

    /// `loc: msg`, or just `msg` at the top.
    #[must_use]
    pub fn line(&self) -> String {
        if self.loc.is_empty() {
            self.msg.clone()
        } else {
            format!("{}: {}", self.loc.join("."), self.msg)
        }
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.line())
    }
}

/// Whether `uri` may be registered: ASCII, absolute, no fragment, https
/// (http only for this machine). Returns the trimmed value.
///
/// # Errors
/// What is wrong with it.
pub fn check_redirect_uri(uri: &str) -> Result<String, String> {
    let uri = uri.trim();
    if uri.is_empty() {
        return Err("String should have at least 1 character".into());
    }
    if uri.len() > REDIRECT_URI_MAX {
        return Err(format!(
            "String should have at most {REDIRECT_URI_MAX} characters"
        ));
    }
    if !uri.is_ascii() {
        return Err("must be ASCII; percent-encode other characters".into());
    }
    let Ok(parsed) = url::Url::parse(uri) else {
        return Err("must be an absolute URL with no #fragment".into());
    };
    if parsed.fragment().is_some() || uri.contains('#') || !parsed.has_host() {
        return Err("must be an absolute URL with no #fragment".into());
    }
    let loopback = parsed
        .host_str()
        .is_some_and(|h| LOOPBACK_HOSTS.contains(&h));
    let scheme = parsed.scheme();
    if scheme != "https" && !(scheme == "http" && loopback) {
        return Err("must use https (http only for localhost)".into());
    }
    Ok(uri.to_owned())
}

/// Whether `id` may name a client: 3 to 64 of `a-z 0-9 . _ -`, starting
/// with a letter or digit. Returns the trimmed value.
///
/// # Errors
/// What is wrong with it.
pub fn check_client_id(id: &str) -> Result<String, String> {
    let id = id.trim();
    if id.len() < CLIENT_ID_MIN {
        return Err(format!(
            "String should have at least {CLIENT_ID_MIN} characters"
        ));
    }
    if id.len() > CLIENT_ID_MAX {
        return Err(format!(
            "String should have at most {CLIENT_ID_MAX} characters"
        ));
    }
    let first_ok = id
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if !(first_ok && rest_ok) {
        return Err("String should match pattern '^[a-z0-9][a-z0-9._-]*$'".into());
    }
    Ok(id.to_owned())
}

fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("String should have at least 1 character".into());
    }
    if name.chars().count() > CLIENT_NAME_MAX {
        return Err(format!(
            "String should have at most {CLIENT_NAME_MAX} characters"
        ));
    }
    Ok(name.to_owned())
}

fn check_uris(v: &Value) -> Result<Vec<String>, Problem> {
    let Value::Array(items) = v else {
        return Err(Problem::at(
            &["redirect_uris"],
            "Input should be a valid list",
        ));
    };
    if items.is_empty() {
        return Err(Problem::at(
            &["redirect_uris"],
            "List should have at least 1 item after validation, not 0",
        ));
    }
    if items.len() > REDIRECT_URIS_MAX {
        return Err(Problem::at(
            &["redirect_uris"],
            format!(
                "List should have at most {REDIRECT_URIS_MAX} items after validation, not {}",
                items.len()
            ),
        ));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let at = i.to_string();
            let Value::String(s) = item else {
                return Err(Problem::at(
                    &["redirect_uris", &at],
                    "Input should be a valid string",
                ));
            };
            check_redirect_uri(s).map_err(|m| Problem::at(&["redirect_uris", &at], m))
        })
        .collect()
}

fn check_scopes(v: &Value, supported: &[String]) -> Result<Vec<String>, Problem> {
    let Value::Array(items) = v else {
        return Err(Problem::at(
            &["allowed_scopes"],
            "Input should be a valid list",
        ));
    };
    if items.is_empty() {
        return Err(Problem::at(
            &["allowed_scopes"],
            "List should have at least 1 item after validation, not 0",
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = i.to_string();
        match item {
            Value::String(s) if supported.iter().any(|x| x == s) => out.push(s.clone()),
            _ => {
                let names: Vec<String> = supported.iter().map(|s| format!("'{s}'")).collect();
                return Err(Problem::at(
                    &["allowed_scopes", &at],
                    format!("Input should be {}", names.join(", ")),
                ));
            }
        }
    }
    if !out.iter().any(|s| s == OPENID) {
        return Err(Problem::at(&["allowed_scopes"], "must include openid"));
    }
    if out.iter().collect::<HashSet<_>>().len() != out.len() {
        return Err(Problem::at(
            &["allowed_scopes"],
            "must not list a scope twice",
        ));
    }
    Ok(out)
}

fn object(body: &Value) -> Result<&Map<String, Value>, Problem> {
    match body {
        Value::Object(m) => Ok(m),
        _ => Err(Problem::at(
            &[],
            "Input should be a valid dictionary or object",
        )),
    }
}

fn no_extra(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), Problem> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(Problem::at(&[k], "Extra inputs are not permitted")),
        None => Ok(()),
    }
}

fn string_field(m: &Map<String, Value>, key: &str) -> Result<Option<String>, Problem> {
    match m.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Problem::at(&[key], "Input should be a valid string")),
    }
}

fn bool_field(m: &Map<String, Value>, key: &str) -> Result<Option<bool>, Problem> {
    match m.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(Problem::at(&[key], "Input should be a valid boolean")),
    }
}

/// A new client. A public one (a browser or mobile app) has no secret and must use PKCE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCreate {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub is_public: bool,
}

impl ClientCreate {
    /// Read and check a JSON body. Unknown fields are refused.
    ///
    /// # Errors
    /// The first problem found.
    pub fn parse(body: &Value, supported_scopes: &[String]) -> Result<Self, Problem> {
        let m = object(body)?;
        no_extra(
            m,
            &[
                "client_id",
                "name",
                "redirect_uris",
                "allowed_scopes",
                "is_public",
            ],
        )?;
        let client_id = string_field(m, "client_id")?
            .ok_or_else(|| Problem::at(&["client_id"], "Field required"))
            .and_then(|s| check_client_id(&s).map_err(|e| Problem::at(&["client_id"], e)))?;
        let name = string_field(m, "name")?
            .ok_or_else(|| Problem::at(&["name"], "Field required"))
            .and_then(|s| check_name(&s).map_err(|e| Problem::at(&["name"], e)))?;
        let redirect_uris = check_uris(
            m.get("redirect_uris")
                .ok_or_else(|| Problem::at(&["redirect_uris"], "Field required"))?,
        )?;
        let allowed_scopes = match m.get("allowed_scopes") {
            None => vec![OPENID.to_owned()],
            Some(v) => check_scopes(v, supported_scopes)?,
        };
        let is_public = bool_field(m, "is_public")?.unwrap_or(false);
        Ok(Self {
            client_id,
            name,
            redirect_uris,
            allowed_scopes,
            is_public,
        })
    }
}

impl ClientCreate {
    /// Run the checks of [`ClientCreate::parse`] on a value built in code.
    ///
    /// # Errors
    /// The first problem found.
    pub fn check(&self, supported_scopes: &[String]) -> Result<Self, Problem> {
        let body = serde_json::json!({
            "client_id": self.client_id,
            "name": self.name,
            "redirect_uris": self.redirect_uris,
            "allowed_scopes": self.allowed_scopes,
            "is_public": self.is_public,
        });
        Self::parse(&body, supported_scopes)
    }
}

/// What an admin may change. Whether a client is public is fixed at creation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientUpdate {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub allowed_scopes: Option<Vec<String>>,
    pub active: Option<bool>,
}

impl ClientUpdate {
    /// Read and check a JSON body. Unknown fields are refused; `null` means "leave it".
    ///
    /// # Errors
    /// The first problem found.
    pub fn parse(body: &Value, supported_scopes: &[String]) -> Result<Self, Problem> {
        let m = object(body)?;
        no_extra(m, &["name", "redirect_uris", "allowed_scopes", "active"])?;
        let present = |k: &str| m.get(k).filter(|v| !v.is_null());
        let name = match present("name") {
            None => None,
            Some(_) => Some(
                string_field(m, "name")?
                    .map(|s| check_name(&s).map_err(|e| Problem::at(&["name"], e)))
                    .transpose()?
                    .unwrap_or_default(),
            ),
        };
        Ok(Self {
            name,
            redirect_uris: present("redirect_uris").map(check_uris).transpose()?,
            allowed_scopes: present("allowed_scopes")
                .map(|v| check_scopes(v, supported_scopes))
                .transpose()?,
            active: match present("active") {
                None => None,
                Some(_) => bool_field(m, "active")?,
            },
        })
    }
}

impl ClientUpdate {
    /// Run the checks of [`ClientUpdate::parse`] on a value built in code.
    ///
    /// # Errors
    /// The first problem found.
    pub fn check(&self, supported_scopes: &[String]) -> Result<Self, Problem> {
        let mut body = Map::new();
        if let Some(v) = &self.name {
            body.insert("name".into(), Value::from(v.as_str()));
        }
        if let Some(v) = &self.redirect_uris {
            body.insert("redirect_uris".into(), Value::from(v.clone()));
        }
        if let Some(v) = &self.allowed_scopes {
            body.insert("allowed_scopes".into(), Value::from(v.clone()));
        }
        if let Some(v) = self.active {
            body.insert("active".into(), Value::Bool(v));
        }
        Self::parse(&Value::Object(body), supported_scopes)
    }
}

/// An authorization request, from the query string or the consent page.
/// Plain strings, so an unknown value gets its own OAuth error, not a parse error.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct AuthorizeParams {
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default = "default_response_type")]
    pub response_type: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_method: Option<String>,
}

fn default_response_type() -> String {
    RESPONSE_TYPE_CODE.to_owned()
}

fn default_scope() -> String {
    OPENID.to_owned()
}

fn too_long(field: &str, max: usize) -> Problem {
    Problem::at(
        &[field],
        format!("String should have at most {max} characters"),
    )
}

impl AuthorizeParams {
    /// Read from single-valued fields; other fields are ignored.
    ///
    /// # Errors
    /// The first problem found.
    pub fn from_fields(fields: &Map<String, Value>) -> Result<Self, Problem> {
        let get = |k: &str| -> Result<Option<String>, Problem> {
            match fields.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(Problem::at(&[k], "Input should be a valid string")),
            }
        };
        let required = |k: &str| get(k)?.ok_or_else(|| Problem::at(&[k], "Field required"));
        let p = Self {
            client_id: required("client_id")?,
            redirect_uri: required("redirect_uri")?,
            response_type: get("response_type")?.unwrap_or_else(default_response_type),
            scope: get("scope")?.unwrap_or_else(default_scope),
            state: get("state")?,
            nonce: get("nonce")?,
            code_challenge: get("code_challenge")?,
            code_challenge_method: get("code_challenge_method")?,
        };
        p.check_shape()?;
        Ok(p)
    }

    fn check_shape(&self) -> Result<(), Problem> {
        let limits = [
            ("client_id", Some(&self.client_id), CLIENT_ID_MAX),
            ("redirect_uri", Some(&self.redirect_uri), REDIRECT_URI_MAX),
            ("scope", Some(&self.scope), SCOPE_MAX),
            ("state", self.state.as_ref(), STATE_MAX),
            ("nonce", self.nonce.as_ref(), NONCE_MAX),
            (
                "code_challenge_method",
                self.code_challenge_method.as_ref(),
                CODE_CHALLENGE_METHOD_MAX,
            ),
        ];
        for (field, value, max) in limits {
            if value.is_some_and(|v| v.chars().count() > max) {
                return Err(too_long(field, max));
            }
        }
        if let Some(c) = &self.code_challenge {
            if c.len() != CODE_CHALLENGE_LENGTH
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Problem::at(
                    &["code_challenge"],
                    format!("must be {CODE_CHALLENGE_LENGTH} base64url characters"),
                ));
            }
        }
        Ok(())
    }
}

/// A token request. The client may also authenticate with HTTP Basic.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenParams {
    pub grant_type: String,
    pub code: String,
    pub redirect_uri: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
}

/// Hides the code, the secret and the verifier, so a log line can't leak them.
impl std::fmt::Debug for TokenParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenParams")
            .field("grant_type", &self.grant_type)
            .field("redirect_uri", &self.redirect_uri)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl TokenParams {
    /// Read from single-valued fields; other fields are ignored.
    ///
    /// # Errors
    /// The first problem found.
    pub fn from_fields(fields: &Map<String, Value>) -> Result<Self, Problem> {
        let get = |k: &str, max: usize| -> Result<Option<String>, Problem> {
            match fields.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.chars().count() > max => Err(too_long(k, max)),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(Problem::at(&[k], "Input should be a valid string")),
            }
        };
        let required =
            |k: &str, max: usize| get(k, max)?.ok_or_else(|| Problem::at(&[k], "Field required"));
        let code = required("code", CODE_MAX)?;
        if code.is_empty() {
            return Err(Problem::at(
                &["code"],
                "String should have at least 1 character",
            ));
        }
        let code_verifier = get("code_verifier", CODE_VERIFIER_MAX)?;
        if let Some(v) = &code_verifier {
            let ok_chars = v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
            if v.len() < CODE_VERIFIER_MIN || !ok_chars {
                return Err(Problem::at(
                    &["code_verifier"],
                    format!(
                        "must be {CODE_VERIFIER_MIN} to {CODE_VERIFIER_MAX} characters of A-Z a-z 0-9 . _ ~ -"
                    ),
                ));
            }
        }
        Ok(Self {
            grant_type: required("grant_type", usize::MAX)?,
            code,
            redirect_uri: required("redirect_uri", REDIRECT_URI_MAX)?,
            client_id: get("client_id", CLIENT_ID_MAX)?,
            client_secret: get("client_secret", CLIENT_SECRET_MAX)?,
            code_verifier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scopes() -> Vec<String> {
        vec!["openid".into(), "profile".into(), "email".into()]
    }

    #[test]
    fn redirect_rules() {
        assert!(check_redirect_uri("https://app.example.edu/cb").is_ok());
        assert!(check_redirect_uri("http://localhost:5173/cb").is_ok());
        assert!(check_redirect_uri("http://127.0.0.1/cb").is_ok());
        for bad in [
            "http://app.example.edu/cb",
            "https://app.example.edu/cb#frag",
            "/relative",
            "javascript:alert(1)",
            "https://app.example.edu/caf\u{e9}",
            "",
        ] {
            assert!(check_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_ids() {
        assert!(check_client_id("report-app").is_ok());
        assert!(check_client_id("Has Spaces").is_err());
        assert!(check_client_id("ab").is_err());
        assert!(check_client_id("-ab").is_err());
    }

    #[test]
    fn create_checks_scopes_and_extras() {
        let ok = ClientCreate::parse(
            &json!({"client_id": "new-app", "name": "New", "redirect_uris": ["https://a.example/cb"]}),
            &scopes(),
        )
        .unwrap();
        assert_eq!(ok.allowed_scopes, ["openid"]);
        assert!(!ok.is_public);
        let base = json!({"client_id": "new-app", "name": "New", "redirect_uris": ["https://a.example/cb"]});
        let with = |k: &str, v: Value| {
            let mut b = base.clone();
            b[k] = v;
            ClientCreate::parse(&b, &scopes())
        };
        assert_eq!(
            with("allowed_scopes", json!(["email"])).unwrap_err().line(),
            "allowed_scopes: must include openid"
        );
        assert!(with("allowed_scopes", json!(["openid", "openid"])).is_err());
        assert!(with("allowed_scopes", json!(["admin"])).is_err());
        assert!(with("redirect_uris", json!([])).is_err());
        assert_eq!(
            with("extra", json!(1)).unwrap_err().line(),
            "extra: Extra inputs are not permitted"
        );
    }

    #[test]
    fn update_refuses_is_public() {
        assert!(ClientUpdate::parse(&json!({"is_public": true}), &scopes()).is_err());
        let u = ClientUpdate::parse(&json!({"active": false}), &scopes()).unwrap();
        assert_eq!(u.active, Some(false));
    }

    #[test]
    fn debug_hides_what_a_token_request_proves() {
        let verifier = "v".repeat(43);
        let fields = json!({"grant_type": "authorization_code", "code": "the-code",
            "redirect_uri": "https://a.example/cb", "client_id": "report-app",
            "client_secret": "the-secret", "code_verifier": verifier});
        let shown = format!(
            "{:?}",
            TokenParams::from_fields(fields.as_object().unwrap()).unwrap()
        );
        assert!(shown.contains("report-app"), "{shown}");
        for hidden in ["the-code", "the-secret", verifier.as_str()] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }

    #[test]
    fn authorize_params_limits() {
        let mut m = Map::new();
        m.insert("client_id".into(), json!("a"));
        m.insert("redirect_uri".into(), json!("https://x"));
        let p = AuthorizeParams::from_fields(&m).unwrap();
        assert_eq!(
            (p.response_type.as_str(), p.scope.as_str()),
            ("code", "openid")
        );
        m.insert("code_challenge".into(), json!("short"));
        assert!(AuthorizeParams::from_fields(&m).is_err());
    }
}
