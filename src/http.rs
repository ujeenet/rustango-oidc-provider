//! The endpoints: discovery, JWKS, authorize (page and answer), token, userinfo.

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, get_service, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustango::auth::jwt::{Claims, Validation};
use rustango::auth::login_throttle::{ClientIp, LoginRefused, LoginScope};
use serde_json::{json, Map, Value};

use crate::consent::ConsentContext;
use crate::error::{ErrorCode, Failure, OidcError};
use crate::flow;
use crate::provider::{Provider, Tenant};
use crate::types::{
    AuthorizeParams, TokenParams, OPENID, RESPONSE_MODE_QUERY, RESPONSE_TYPE_CODE, S256,
};

/// Largest request body read.
const BODY_MAX: usize = 64 * 1024;

/// The provider's routers. Mount [`Routes::into_router`], or mount the
/// parts yourself to put your own middleware in front of the consent answer.
pub struct Routes {
    /// Discovery, JWKS, token and userinfo: no sign-in.
    pub public: Router,
    /// `GET {prefix}/authorize`: the consent page. No sign-in needed to see it.
    pub page: Router,
    /// `POST {prefix}/authorize`: the user's answer. It needs the user
    /// signed in, so this is where an app's auth middleware goes.
    pub consent: Router,
    /// The path `page` and `consent` share.
    pub authorize_path: String,
}

impl Routes {
    /// Everything on one router.
    pub fn into_router(self) -> Router {
        Self::join(self.public, self.page, self.consent, &self.authorize_path)
    }

    /// Join the parts on one router, with the page and the answer
    /// dispatched by method on the shared path. Use it after wrapping
    /// `consent` (or `page`) in middleware.
    pub fn join(public: Router, page: Router, consent: Router, authorize_path: &str) -> Router {
        public.route(authorize_path, get_service(page).post_service(consent))
    }
}

impl Provider {
    /// The provider's routes.
    #[must_use]
    pub fn routes(&self) -> Routes {
        let s = &self.0.settings;
        let mut public = Router::new()
            .route(&s.path("/.well-known/openid-configuration"), get(discovery))
            .route(&s.path("/.well-known/jwks.json"), get(jwks))
            .route(&s.path("/token"), post(token))
            .route(&s.path("/userinfo"), get(userinfo).post(userinfo));
        if s.root_discovery && !s.prefix.trim_end_matches('/').is_empty() {
            public = public.route("/.well-known/openid-configuration", get(discovery));
        }
        let authorize_path = s.path("/authorize");
        Routes {
            public: public.with_state(self.clone()),
            page: Router::new()
                .route(&authorize_path, get(get_authorize))
                .with_state(self.clone()),
            consent: Router::new()
                .route(&authorize_path, post(post_authorize))
                .with_state(self.clone()),
            authorize_path,
        }
    }
}

// Answers

/// An OAuth error answer: the error code and its description, as JSON.
#[must_use]
pub fn oauth_error(code: ErrorCode, description: &str, status: StatusCode) -> Response {
    (
        status,
        Json(json!({"error": code.as_str(), "error_description": description})),
    )
        .into_response()
}

/// Answers that carry credentials: nothing on the way may keep a copy.
fn no_store(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn plain(status: StatusCode, text: &str) -> Response {
    let mut resp = (status, text.to_owned()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn server_error(e: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %e, "oidc provider failed");
    oauth_error(
        ErrorCode::ServerError,
        "The server could not answer",
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

fn redirect(status: StatusCode, location: &str) -> Response {
    let mut resp = status.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp
}

/// The redirect URI with these values added to its query string.
#[must_use]
pub fn with_query(uri: &str, values: &[(&str, Option<&str>)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in values {
        if let Some(v) = v {
            ser.append_pair(k, v);
        }
    }
    let extra = ser.finish();
    let (base, fragment) = match uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (uri, None),
    };
    let mut out = match base.split_once('?') {
        Some((_, q)) if !q.is_empty() => format!("{base}&{extra}"),
        Some((path, _)) => format!("{path}?{extra}"),
        None => format!("{base}?{extra}"),
    };
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Each parameter once, as OAuth requires; a repeat could smuggle a second value.
fn single_values(pairs: Vec<(String, String)>) -> Result<Map<String, Value>, OidcError> {
    let mut out = Map::new();
    let mut repeated: Vec<String> = Vec::new();
    for (k, v) in pairs {
        if out.contains_key(&k) {
            if !repeated.contains(&k) {
                repeated.push(k);
            }
        } else {
            out.insert(k, Value::String(v));
        }
    }
    if repeated.is_empty() {
        Ok(out)
    } else {
        repeated.sort();
        Err(OidcError::new(
            ErrorCode::InvalidRequest,
            format!("Parameter sent more than once: {}", repeated.join(", ")),
        ))
    }
}

fn form_pairs(bytes: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(bytes).into_owned().collect()
}

fn content_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

fn is_json(ct: &str) -> bool {
    ct == "application/json" || (ct.starts_with("application/") && ct.ends_with("+json"))
}

async fn tenant_of(p: &Provider, parts: &mut Parts) -> Result<Tenant, Response> {
    p.0.tenants.resolve(parts).await
}

// Discovery and keys

async fn discovery(State(p): State<Provider>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let tenant = match tenant_of(&p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let s = &p.0.settings;
    let at = |tail: &str| format!("{}{}", tenant.issuer, s.path(tail));
    let mut claims = vec!["sub".to_owned(), "iss".to_owned(), "aud".to_owned()];
    claims.extend(s.claims_for(&s.scopes));
    let mut resp = Json(json!({
        "issuer": tenant.issuer,
        "authorization_endpoint": at("/authorize"),
        "token_endpoint": at("/token"),
        "userinfo_endpoint": at("/userinfo"),
        "jwks_uri": at("/.well-known/jwks.json"),
        "response_types_supported": [RESPONSE_TYPE_CODE],
        "response_modes_supported": [RESPONSE_MODE_QUERY],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [s.algorithm.name()],
        "scopes_supported": s.scopes,
        "claims_supported": claims,
        "code_challenge_methods_supported": [S256],
        // `request_uri` counts as supported unless discovery says otherwise.
        "request_uri_parameter_supported": false,
        "request_parameter_supported": false,
        "claims_parameter_supported": false,
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            // Public clients send no secret and prove themselves with PKCE.
            "none",
        ],
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

async fn jwks(State(p): State<Provider>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let tenant = match tenant_of(&p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let policy = p.0.settings.key_policy();
    let mut keys = match crate::keys::published_keys(tenant.store.as_ref(), &policy).await {
        Ok(k) => k,
        Err(e) => return server_error(&e),
    };
    if keys.is_empty() {
        // The first visit makes the tenant's key, so clients can cache it early.
        match crate::keys::rotate(
            tenant.store.as_ref(),
            p.0.sealer.as_ref(),
            &tenant.id,
            &policy,
        )
        .await
        {
            Ok(k) => keys.push(k),
            Err(e) => return server_error(&e),
        }
    }
    Json(crate::keys::jwks(&keys)).into_response()
}

// Authorize

fn refusal_redirect(params: &AuthorizeParams, e: &OidcError) -> Response {
    let target = with_query(
        &params.redirect_uri,
        &[
            ("error", Some(e.code.as_str())),
            ("error_description", Some(&e.description)),
            ("state", params.state.as_deref()),
        ],
    );
    redirect(StatusCode::FOUND, &target)
}

/// Show the consent page, for a registered client and redirect only.
/// No answer here may be framed, whichever page rendered it.
async fn get_authorize(State(p): State<Provider>, req: Request) -> Response {
    let mut resp = authorize_page(&p, req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // Added beside any policy the page sets; browsers apply both.
    h.append(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    resp
}

async fn authorize_page(p: &Provider, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let tenant = match tenant_of(p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let query = parts.uri.query().unwrap_or("").as_bytes().to_vec();
    let fields = match single_values(form_pairs(&query)) {
        Err(e) => return plain(StatusCode::BAD_REQUEST, &e.description),
        Ok(fields) => fields,
    };
    let params = match AuthorizeParams::from_fields(&fields) {
        Ok(params) => params,
        Err(problem) => return plain(StatusCode::BAD_REQUEST, &problem.line()),
    };
    let store = tenant.store.as_ref();
    // Never redirect to a URI we haven't matched: show the error here instead.
    match flow::check_client_and_redirect(store, &params).await {
        Ok(_) => {}
        Err(Failure::Refused(e)) => return plain(StatusCode::BAD_REQUEST, &e.description),
        Err(Failure::Internal(e)) => return server_error(&e),
    }
    // The redirect is registered, so the client hears about other problems there.
    if let Err(e) = flow::check_unsupported(&fields) {
        return refusal_redirect(&params, &e);
    }
    let client = match flow::check_authorize(store, &params).await {
        Ok(c) => c,
        Err(Failure::Refused(e)) => return refusal_redirect(&params, &e),
        Err(Failure::Internal(e)) => return server_error(&e),
    };
    let subject = match p.0.accounts.signed_in(&parts, &tenant).await {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    if subject.is_none() {
        let here = parts
            .uri
            .path_and_query()
            .map_or_else(String::new, |pq| pq.as_str().to_owned());
        if let Some(login) = p.0.accounts.login_url(&tenant, &here) {
            return redirect(StatusCode::FOUND, &login);
        }
    }
    let (csrf_token, set_cookie) =
        rustango::forms::csrf::ensure_token(&parts.headers, rustango::forms::csrf::CSRF_COOKIE);
    let action = p.0.settings.path("/authorize");
    let mut resp = p.0.consent.render(&ConsentContext {
        tenant: &tenant,
        client: &client,
        params: &params,
        action: &action,
        csrf_token: &csrf_token,
        denied_error: ErrorCode::AccessDenied.as_str(),
        subject: subject.as_deref(),
    });
    if let Some(cookie) = set_cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn origin_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .filter(|o| o != "null")
}

/// Where the browser says a request came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A page on the issuer's own origin.
    Issuer,
    /// Any other page, a sibling subdomain included.
    Foreign,
    /// The caller sent neither header: not a browser, or a very old one.
    Unsaid,
}

/// `Origin` and `Sec-Fetch-Site`, which no page can set itself. The CSRF
/// cookie alone proves little: a sibling subdomain can write it.
fn source_of(headers: &HeaderMap, issuer: &str) -> Source {
    let site = headers.get("sec-fetch-site");
    if site.is_some_and(|s| s != "same-origin") {
        return Source::Foreign;
    }
    match headers.get(header::ORIGIN) {
        Some(sent) => {
            let sent = sent.to_str().ok().and_then(origin_of);
            if sent.is_some() && sent == origin_of(issuer) {
                Source::Issuer
            } else {
                Source::Foreign
            }
        }
        None if site.is_some() => Source::Issuer,
        None => Source::Unsaid,
    }
}

/// Whether `sent` is the token in rustango's CSRF cookie.
fn csrf_token_ok(headers: &HeaderMap, sent: Option<&str>) -> bool {
    let expected = cookie(headers, rustango::forms::csrf::CSRF_COOKIE);
    matches!((sent, expected), (Some(s), Some(c)) if !c.is_empty() && same(s, &c))
}

/// A JSON answer must come from the issuer's origin. A caller that does not
/// say where it is from needs the `X-CSRF-Token` header, which another
/// origin can't send without a preflight.
fn json_csrf_ok(headers: &HeaderMap, issuer: &str) -> bool {
    let token = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
    match source_of(headers, issuer) {
        Source::Issuer => true,
        Source::Foreign => false,
        Source::Unsaid => csrf_token_ok(headers, token),
    }
}

/// A form needs both: the token, and the issuer's origin. Any page can post
/// a form, so the token alone is not enough.
fn form_csrf_ok(headers: &HeaderMap, issuer: &str, token: Option<&str>) -> bool {
    source_of(headers, issuer) == Source::Issuer && csrf_token_ok(headers, token)
}

/// Issue a code for the signed-in user, once the request checks out.
async fn post_authorize(State(p): State<Provider>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let tenant = match tenant_of(&p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let subject = match p.0.accounts.signed_in(&parts, &tenant).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "User not authenticated"})),
            )
                .into_response()
        }
        Err(e) => return server_error(&e),
    };
    let Ok(bytes) = to_bytes(body, BODY_MAX).await else {
        return oauth_error(
            ErrorCode::InvalidRequest,
            "The body is too large",
            StatusCode::BAD_REQUEST,
        );
    };
    match content_type(&parts.headers).as_str() {
        "application/x-www-form-urlencoded" => {
            return consent_form(&p, &tenant, &parts, &bytes, &subject).await
        }
        "application/json" => {}
        _ => {
            return oauth_error(
                ErrorCode::InvalidRequest,
                "Send a form or application/json",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            )
        }
    }
    if !json_csrf_ok(&parts.headers, &tenant.issuer) {
        return plain(StatusCode::FORBIDDEN, "CSRF check failed");
    }
    // A page that signs in by itself sends the checked fields as JSON.
    let mut fields = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => m,
        _ => {
            return oauth_error(
                ErrorCode::InvalidRequest,
                "Input should be a valid dictionary or object",
                StatusCode::BAD_REQUEST,
            )
        }
    };
    let approved = match fields.remove("decision") {
        Some(Value::String(d)) if d == "approve" => true,
        Some(Value::String(d)) if d == "deny" => false,
        _ => {
            return oauth_error(
                ErrorCode::InvalidRequest,
                "decision must be approve or deny",
                StatusCode::BAD_REQUEST,
            )
        }
    };
    let params = match AuthorizeParams::from_fields(&fields) {
        Ok(params) => params,
        Err(problem) => {
            return oauth_error(
                ErrorCode::InvalidRequest,
                &problem.line(),
                StatusCode::BAD_REQUEST,
            )
        }
    };
    let store = tenant.store.as_ref();
    if !approved {
        match flow::check_client_and_redirect(store, &params).await {
            Ok(_) => {}
            Err(Failure::Refused(e)) => {
                return oauth_error(e.code, &e.description, StatusCode::BAD_REQUEST)
            }
            Err(Failure::Internal(e)) => return server_error(&e),
        }
        let e = ErrorCode::AccessDenied.as_str();
        let target = with_query(
            &params.redirect_uri,
            &[("error", Some(e)), ("state", params.state.as_deref())],
        );
        return no_store(
            Json(json!({"error": e, "state": params.state, "redirect_uri": target}))
                .into_response(),
        );
    }
    let client = match flow::check_authorize(store, &params).await {
        Ok(c) => c,
        Err(Failure::Refused(e)) => {
            return oauth_error(e.code, &e.description, StatusCode::BAD_REQUEST)
        }
        Err(Failure::Internal(e)) => return server_error(&e),
    };
    let code = match flow::issue_code(store, &p.0.settings, &client, &params, &subject).await {
        Ok(c) => c,
        Err(Failure::Refused(e)) => {
            return oauth_error(e.code, &e.description, StatusCode::BAD_REQUEST)
        }
        Err(Failure::Internal(e)) => return server_error(&e),
    };
    let target = with_query(
        &params.redirect_uri,
        &[("code", Some(&code)), ("state", params.state.as_deref())],
    );
    no_store(
        Json(json!({"code": code, "state": params.state, "redirect_uri": target})).into_response(),
    )
}

/// The default page's form answer: checked like the JSON one, answered with a redirect.
async fn consent_form(
    p: &Provider,
    tenant: &Tenant,
    parts: &Parts,
    bytes: &[u8],
    subject: &str,
) -> Response {
    let mut fields = match single_values(form_pairs(bytes)) {
        Ok(f) => f,
        Err(e) => return plain(StatusCode::BAD_REQUEST, &e.description),
    };
    let token = fields.remove(rustango::forms::csrf::CSRF_FORM_FIELD);
    let token = token.as_ref().and_then(Value::as_str);
    if !form_csrf_ok(&parts.headers, &tenant.issuer, token) {
        return plain(StatusCode::FORBIDDEN, "CSRF check failed");
    }
    let decision = fields
        .remove("decision")
        .and_then(|v| v.as_str().map(str::to_owned));
    let params = match AuthorizeParams::from_fields(&fields) {
        Ok(params) => params,
        Err(problem) => return plain(StatusCode::BAD_REQUEST, &problem.line()),
    };
    let store = tenant.store.as_ref();
    match flow::check_client_and_redirect(store, &params).await {
        Ok(_) => {}
        Err(Failure::Refused(e)) => return plain(StatusCode::BAD_REQUEST, &e.description),
        Err(Failure::Internal(e)) => return server_error(&e),
    }
    if decision.as_deref() != Some("approve") {
        let e = OidcError::new(ErrorCode::AccessDenied, "The user refused");
        return refusal_redirect(&params, &e);
    }
    let client = match flow::check_authorize(store, &params).await {
        Ok(c) => c,
        Err(Failure::Refused(e)) => return refusal_redirect(&params, &e),
        Err(Failure::Internal(e)) => return server_error(&e),
    };
    match flow::issue_code(store, &p.0.settings, &client, &params, subject).await {
        Ok(code) => redirect(
            StatusCode::SEE_OTHER,
            &with_query(
                &params.redirect_uri,
                &[("code", Some(&code)), ("state", params.state.as_deref())],
            ),
        ),
        Err(Failure::Refused(e)) => refusal_redirect(&params, &e),
        Err(Failure::Internal(e)) => server_error(&e),
    }
}

// Token

/// HTTP Basic credentials: `(username, password)`.
fn basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(rest.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// Clients send a form, as OAuth says; a JSON object is still accepted.
fn token_fields(headers: &HeaderMap, bytes: &[u8]) -> Result<Map<String, Value>, OidcError> {
    let ct = content_type(headers);
    if ct == "application/x-www-form-urlencoded" {
        let pairs = form_pairs(bytes);
        if !pairs.is_empty() {
            return single_values(pairs);
        }
    }
    if !is_json(&ct) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(Value::Null) | Err(_) => Ok(Map::new()),
        Ok(_) => Err(OidcError::new(
            ErrorCode::InvalidRequest,
            "The body must be a form or a JSON object",
        )),
    }
}

struct TokenRequest {
    params: TokenParams,
    secret: Option<String>,
}

fn token_request(
    headers: &HeaderMap,
    bytes: &[u8],
    basic: Option<&(String, String)>,
) -> Result<TokenRequest, OidcError> {
    let mut data = token_fields(headers, bytes)?;
    let secret = match basic {
        None => data
            .get("client_secret")
            .and_then(Value::as_str)
            .map(str::to_owned),
        Some((user, pass)) => {
            let sent = data.get("client_id").filter(|v| !v.is_null());
            if sent.is_some_and(|v| v.as_str() != Some(user.as_str())) {
                return Err(OidcError::new(
                    ErrorCode::InvalidClient,
                    flow::CLIENT_AUTH_FAILED,
                ));
            }
            data.insert("client_id".into(), Value::String(user.clone()));
            Some(pass.clone())
        }
    };
    let params = TokenParams::from_fields(&data)
        .map_err(|p| OidcError::new(ErrorCode::InvalidRequest, p.line()))?;
    Ok(TokenRequest { params, secret })
}

fn token_refusal(p: &Provider, e: &OidcError, used_basic: bool) -> Response {
    let status = if e.code == ErrorCode::InvalidClient {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_REQUEST
    };
    let mut resp = no_store(oauth_error(e.code, &e.description, status));
    if status == StatusCode::UNAUTHORIZED && used_basic {
        let challenge = format!("Basic realm=\"{}\"", p.0.settings.basic_realm);
        if let Ok(v) = HeaderValue::from_str(&challenge) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
        }
    }
    resp
}

fn throttled(r: LoginRefused) -> Response {
    let retry = match r {
        LoginRefused::Throttled { retry_after_secs } => retry_after_secs,
        _ => 1,
    };
    let mut resp = no_store(oauth_error(
        ErrorCode::InvalidRequest,
        "Too many failed attempts; try again later",
        StatusCode::TOO_MANY_REQUESTS,
    ));
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry));
    resp
}

/// Exchange a code for an id_token. Each code works once.
async fn token(State(p): State<Provider>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let tenant = match tenant_of(&p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let basic = basic_auth(&parts.headers);
    let used_basic = basic.is_some();
    let Ok(bytes) = to_bytes(body, BODY_MAX).await else {
        let e = OidcError::new(ErrorCode::InvalidRequest, "The body is too large");
        return token_refusal(&p, &e, used_basic);
    };
    let request = match token_request(&parts.headers, &bytes, basic.as_ref()) {
        Ok(r) => r,
        Err(e) => return token_refusal(&p, &e, used_basic),
    };
    if let Err(e) = flow::check_grant_type(&request.params) {
        return token_refusal(&p, &e, used_basic);
    }
    let store = tenant.store.as_ref();
    let throttle = p.0.throttle.get();
    let ip = ClientIp::from_parts(&parts.extensions, &parts.headers);
    let ip_key = rustango::middleware::real_ip::client_ip(&parts.extensions, &parts.headers)
        .map_or_else(|| "unknown".to_owned(), |a| a.to_string());
    // The client first: a hash compare, cheap. Only then the throttle, so
    // strangers' failures never count against a client that signs in.
    let client = match flow::authenticate(
        store,
        request.params.client_id.as_deref(),
        request.secret.as_deref(),
    )
    .await
    {
        Ok(c) => c,
        Err(Failure::Refused(e)) => {
            // Counted against the caller's address only.
            if let Some(t) = throttle {
                let scope = LoginScope::Sso(format!("oidc-token/{}/ip/{ip_key}", tenant.id));
                match t.begin(&scope, &ip, "").await {
                    Ok(a) => a.failed().await,
                    Err(r) => return throttled(r),
                }
            }
            return token_refusal(&p, &e, used_basic);
        }
        Err(Failure::Internal(e)) => return no_store(server_error(&e)),
    };
    // Anyone can name a public client, so its bad codes count, per address.
    // A confidential client proved its secret: its bad codes may come from a
    // stranger at its callback, and must not block it.
    let attempt = match throttle.filter(|_| client.is_public) {
        None => None,
        Some(t) => {
            let id = &client.client_id;
            let key = format!("oidc-token/{}/client/{id}/ip/{ip_key}", tenant.id);
            match t.begin(&LoginScope::Sso(key), &ip, id).await {
                Ok(a) => Some(a),
                Err(r) => return throttled(r),
            }
        }
    };
    let result = issue_tokens(&p, &tenant, client, &request).await;
    if let Some(a) = attempt {
        match &result {
            Err(Failure::Refused(e)) if e.code == ErrorCode::InvalidGrant => a.failed().await,
            _ => a.succeeded().await,
        }
    }
    match result {
        Ok(body) => no_store(Json(body).into_response()),
        Err(Failure::Refused(e)) => token_refusal(&p, &e, used_basic),
        Err(Failure::Internal(e)) => no_store(server_error(&e)),
    }
}

async fn issue_tokens(
    p: &Provider,
    tenant: &Tenant,
    client: crate::store::Client,
    r: &TokenRequest,
) -> Result<Value, Failure> {
    let store = tenant.store.as_ref();
    let s = &p.0.settings;
    let code = flow::check_code(store, client, &r.params).await?;
    // Opened before the code is spent: a key that does not open must not cost
    // the user the sign-in.
    let key =
        crate::keys::signing_key(store, p.0.sealer.as_ref(), &tenant.id, &s.key_policy()).await?;
    let redeemed = code.spend(store, s).await?;
    let gone = || {
        Failure::from(OidcError::new(
            ErrorCode::InvalidGrant,
            "Invalid or expired code",
        ))
    };
    let user =
        p.0.accounts
            .claims(tenant, s, &redeemed.subject, &redeemed.scopes)
            .await?
            .ok_or_else(gone)?;
    let now = chrono::Utc::now();
    let lifetime = s.token_lifetime.as_secs();
    let mut claims = Claims::empty();
    // The user's claims first, so the provider's own always win.
    for (k, v) in user {
        if !crate::settings::is_reserved_claim(&k) {
            claims.set(k, v);
        }
    }
    claims.set("iss", &tenant.issuer);
    claims.set("aud", &redeemed.client.client_id);
    claims.set("iat", now.timestamp());
    // The token lives as long as its grant.
    claims.set("exp", redeemed.expires_at.timestamp());
    claims.set("jti", &redeemed.token_id);
    // Kept so /userinfo shows no more than the token allowed.
    claims.set("scope", redeemed.scopes.join(" "));
    claims.set("sub", &redeemed.subject);
    if let Some(nonce) = redeemed.nonce.as_deref().filter(|n| !n.is_empty()) {
        claims.set("nonce", nonce);
    }
    let id_token = rustango::auth::jwt::encode_with_key(&claims, &key)
        .map_err(|e| Failure::Internal(e.to_string().into()))?;
    Ok(json!({
        "id_token": id_token,
        // The id_token doubles as the bearer token for /userinfo, and opens nothing else.
        "access_token": id_token,
        "token_type": "Bearer",
        "expires_in": lifetime,
        "scope": redeemed.scopes.join(" "),
    }))
}

// Userinfo

/// A 401 in the form RFC 6750 asks for.
fn bearer_refusal(description: &str) -> Response {
    let challenge = format!("Bearer error=\"invalid_token\", error_description=\"{description}\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "invalid_token", "error_description": description})),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

/// The signed-in user's claims, limited to what the token's scopes allow.
async fn userinfo(State(p): State<Provider>, req: Request<Body>) -> Response {
    let (mut parts, _) = req.into_parts();
    let tenant = match tenant_of(&p, &mut parts).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let auth = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (scheme, token) = auth.split_once(' ').unwrap_or((auth, ""));
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_request"})),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
    }
    match userinfo_claims(&p, &tenant, token).await {
        Ok(Ok(claims)) => no_store(Json(Value::Object(claims)).into_response()),
        Ok(Err(why)) => bearer_refusal(why),
        Err(e) => server_error(&e),
    }
}

async fn userinfo_claims(
    p: &Provider,
    tenant: &Tenant,
    token: &str,
) -> Result<Result<Map<String, Value>, &'static str>, crate::error::BoxError> {
    let store = tenant.store.as_ref();
    let s = &p.0.settings;
    let invalid = "The token is invalid or expired";
    let Some(key) = crate::keys::verifying_key(store, &s.key_policy(), token).await? else {
        return Ok(Err(invalid));
    };
    let check = Validation::new().issuer(&tenant.issuer);
    let claims = match rustango::auth::jwt::decode_with_key(token, &key, &check) {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(error = %e, "userinfo refused a token");
            return Ok(Err(invalid));
        }
    };
    let (Some(aud), Some(sub)) = (
        claims.get::<String>("aud"),
        claims.subject().map(str::to_owned),
    ) else {
        return Ok(Err(invalid));
    };
    // A token stops working here once its client is switched off or removed.
    if !store.client(&aud).await?.is_some_and(|c| c.active) {
        return Ok(Err("The token's client is no longer active"));
    }
    if let Some(jti) = claims.get::<String>("jti") {
        if store.grant(&jti).await?.is_some_and(|g| g.revoked) {
            return Ok(Err("The token has been revoked"));
        }
    }
    let scopes: Vec<String> = claims
        .get::<String>("scope")
        .unwrap_or_else(|| OPENID.to_owned())
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    match p.0.accounts.claims(tenant, s, &sub, &scopes).await? {
        Some(mut c) => {
            c.retain(|k, _| !crate::settings::is_reserved_claim(k));
            c.insert("sub".into(), Value::String(sub));
            Ok(Ok(c))
        }
        None => Ok(Err("The token's user no longer exists")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_is_added_like_urlencode() {
        assert_eq!(
            with_query(
                "https://a.example/cb",
                &[("code", Some("x y")), ("state", None)]
            ),
            "https://a.example/cb?code=x+y"
        );
        assert_eq!(
            with_query("https://a.example/cb?k=1", &[("code", Some("c"))]),
            "https://a.example/cb?k=1&code=c"
        );
    }

    #[test]
    fn repeats_are_named() {
        let e = single_values(vec![
            ("b".into(), "1".into()),
            ("a".into(), "1".into()),
            ("b".into(), "2".into()),
            ("a".into(), "2".into()),
        ])
        .unwrap_err();
        assert_eq!(e.description, "Parameter sent more than once: a, b");
    }
}
