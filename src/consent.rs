//! The page that asks a signed-in user whether a client may sign them in.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse as _, Response};
use serde_json::Value;

use crate::provider::Tenant;
use crate::store::Client;
use crate::types::AuthorizeParams;

/// What a consent page needs. Every value here was checked by the server:
/// a page must send back only these, never its own address bar.
pub struct ConsentContext<'a> {
    pub tenant: &'a Tenant,
    pub client: &'a Client,
    pub params: &'a AuthorizeParams,
    /// Where the page posts the answer.
    pub action: &'a str,
    /// The token a form post carries in `_csrf`, or a JSON post in the
    /// `X-CSRF-Token` header (rustango's double-submit cookie).
    pub csrf_token: &'a str,
    /// The error code a refusal sends back (`access_denied`).
    pub denied_error: &'static str,
    /// The user's subject, when someone is signed in.
    pub subject: Option<&'a str>,
}

/// Renders the consent page.
///
/// A page answers with `POST {action}` in one of two ways:
/// - a form (`application/x-www-form-urlencoded`): the checked fields,
///   `_csrf`, and `decision=approve` or `deny`. The browser must say the
///   form came from the issuer's origin, so don't serve the page with
///   `Referrer-Policy: no-referrer` (browsers then send `Origin: null`).
///   Answered with a redirect.
/// - JSON (`application/json`), from a page that signs in on its own: the
///   checked fields and `"decision": "approve"` or `"deny"`. It must come
///   from the issuer's own origin (the browser's `Origin` header); a caller
///   that sends no `Origin` needs `X-CSRF-Token: {csrf_token}`. Answered with
///   `{code, state, redirect_uri}`, or `{error, state, redirect_uri}`.
///
/// Any other content type gets `415`.
pub trait ConsentPage: Send + Sync {
    fn render(&self, ctx: &ConsentContext<'_>) -> Response;
}

/// Escape text for HTML element content and quoted attributes.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// JSON that is safe inside a `<script>` element: `<`, `>`, `&` and `'`
/// are written as `\u` escapes, so a value can't close the tag.
#[must_use]
pub fn script_json(value: &Value) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\'' => out.push_str("\\u0027"),
            _ => out.push(c),
        }
    }
    out
}

/// An HTML answer that no one caches and no one frames.
#[must_use]
pub fn html_response(body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

/// A plain form: the client's name, the scopes, Allow and Deny. It needs a
/// signed-in user; set [`crate::Accounts::login_url`] so others are sent to sign in.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultConsentPage;

impl ConsentPage for DefaultConsentPage {
    fn render(&self, ctx: &ConsentContext<'_>) -> Response {
        let p = ctx.params;
        let mut hidden = String::new();
        let mut field = |name: &str, value: &str| {
            hidden.push_str(&format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
                escape_html(name),
                escape_html(value)
            ));
        };
        field("_csrf", ctx.csrf_token);
        field("client_id", &p.client_id);
        field("redirect_uri", &p.redirect_uri);
        field("response_type", &p.response_type);
        field("scope", &p.scope);
        for (name, value) in [
            ("state", &p.state),
            ("nonce", &p.nonce),
            ("code_challenge", &p.code_challenge),
            ("code_challenge_method", &p.code_challenge_method),
        ] {
            if let Some(v) = value {
                field(name, v);
            }
        }
        let scopes: String = p
            .scope
            .split_whitespace()
            .map(|s| format!("<li>{}</li>", escape_html(s)))
            .collect();
        let body = match ctx.subject {
            None => "<p>Sign in first, then open this page again.</p>".to_owned(),
            Some(_) => format!(
                "<form method=\"post\" action=\"{action}\">\n{hidden}\
                 <button type=\"submit\" name=\"decision\" value=\"approve\">Allow</button>\n\
                 <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\n</form>",
                action = escape_html(ctx.action),
            ),
        };
        html_response(format!(
            "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <title>Sign in to {name}</title></head><body>\n\
             <h1>{name} wants to sign you in</h1>\n\
             <p>It asks to see:</p><ul>{scopes}</ul>\n{body}\n</body></html>\n",
            name = escape_html(&ctx.client.name),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn script_json_cannot_close_a_tag() {
        let s = script_json(&json!({"state": "</script><b>"}));
        assert!(!s.contains("</script>"));
        assert!(s.contains("\\u003c/script\\u003e"));
    }

    #[test]
    fn html_is_escaped() {
        assert_eq!(
            escape_html("<a href='x'>&"),
            "&lt;a href=&#x27;x&#x27;&gt;&amp;"
        );
    }
}
