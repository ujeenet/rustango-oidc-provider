//! Tenants from rustango's tenancy: one issuer, one store per tenant.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::FromRequestParts as _;
use axum::http::request::Parts;
use axum::response::{IntoResponse as _, Response};
use rustango::core::tenant::Org;
use rustango::sql::Pool;
use rustango::tenancy::extractors::TenantScope;

use crate::provider::{Tenant, TenantResolver};
use crate::store::Store;

type MakeStore = dyn Fn(&Pool) -> Arc<dyn Store> + Send + Sync;
type IssuerOf = dyn Fn(&Org) -> Option<String> + Send + Sync;

/// Resolves the tenant the way rustango's `TenantScope` does, by host or
/// port, and opens its store on the tenant's own pool. Tenants found by a
/// path prefix (`example.com/acme`) are not supported in 0.1.
///
/// The issuer never comes from the request. It is, in order:
/// - what [`RustangoTenants::issuer`] returns for the tenant;
/// - `{scheme}://{host_pattern}{path_prefix}`, when the tenant has a fixed
///   `host_pattern` (no `*`).
///
/// A tenant with neither gets a `500` and an error in the log.
/// The tenant's pool is put in [`Tenant::extensions`] for the app's
/// [`crate::Accounts`].
pub struct RustangoTenants {
    scheme: String,
    make_store: Arc<MakeStore>,
    issuer_of: Option<Arc<IssuerOf>>,
}

impl RustangoTenants {
    /// Issuers on `https`, stores made by `make_store` on the tenant's pool.
    pub fn new(make_store: impl Fn(&Pool) -> Arc<dyn Store> + Send + Sync + 'static) -> Self {
        Self {
            scheme: "https".to_owned(),
            make_store: Arc::new(make_store),
            issuer_of: None,
        }
    }

    /// Use another scheme for issuers made from `host_pattern`, such as
    /// `http` in local development.
    #[must_use]
    pub fn scheme(mut self, scheme: impl Into<String>) -> Self {
        self.scheme = scheme.into();
        self
    }

    /// Each tenant's issuer, such as `https://acme.example.com`: the whole
    /// URL tokens carry as `iss`, with no trailing `/`. Return `None` to
    /// use the tenant's `host_pattern`. Needed for tenants found by a
    /// wildcard host or a port.
    #[must_use]
    pub fn issuer(
        mut self,
        issuer_of: impl Fn(&Org) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.issuer_of = Some(Arc::new(issuer_of));
        self
    }
}

/// The issuer from the hook, else from a fixed host pattern; never from the request.
fn issuer_for(
    hooked: Option<String>,
    host_pattern: Option<&str>,
    path_prefix: Option<&str>,
    scheme: &str,
) -> Option<String> {
    if let Some(issuer) = hooked.filter(|i| !i.trim().is_empty()) {
        return Some(issuer.trim().trim_end_matches('/').to_owned());
    }
    let host = host_pattern.filter(|h| !h.is_empty() && !h.contains('*'))?;
    let prefix = path_prefix.map_or("", |p| p.trim_end_matches('/'));
    Some(format!("{scheme}://{host}{prefix}"))
}

#[async_trait]
impl TenantResolver for RustangoTenants {
    async fn resolve(&self, parts: &mut Parts) -> Result<Tenant, Response> {
        let scope = TenantScope::from_request_parts(parts, &())
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
        let org = &scope.org;
        let hooked = self.issuer_of.as_ref().and_then(|f| f(org));
        let issuer = issuer_for(
            hooked,
            org.host_pattern.as_deref(),
            org.path_prefix.as_deref(),
            &self.scheme,
        );
        let Some(issuer) = issuer else {
            tracing::error!(
                tenant = %org.slug,
                "oidc provider: the tenant has no issuer; set RustangoTenants::issuer or a fixed host_pattern"
            );
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "The provider is not configured for this tenant",
            )
                .into_response());
        };
        let pool = scope.pool().clone();
        let mut extensions = axum::http::Extensions::new();
        extensions.insert(pool.clone());
        Ok(Tenant {
            id: org.slug.clone(),
            issuer,
            store: (self.make_store)(&pool),
            extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::issuer_for;

    #[test]
    fn the_issuer_never_comes_from_the_request() {
        let hook = Some("https://id.example.com/t/".to_owned());
        assert_eq!(
            issuer_for(hook, Some("x.example.com"), None, "https").as_deref(),
            Some("https://id.example.com/t")
        );
        assert_eq!(
            issuer_for(None, Some("acme.example.com"), Some("/a/"), "https").as_deref(),
            Some("https://acme.example.com/a")
        );
        // No fixed host and no hook: no issuer at all.
        assert_eq!(issuer_for(None, Some("*.example.com"), None, "https"), None);
        assert_eq!(issuer_for(None, Some(""), None, "https"), None);
        assert_eq!(issuer_for(None, None, Some("/a"), "https"), None);
        assert_eq!(issuer_for(Some(" ".into()), None, None, "https"), None);
    }
}
