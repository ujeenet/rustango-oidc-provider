//! Tenants from rustango's tenancy: one issuer, one store per tenant.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::FromRequestParts as _;
use axum::http::request::Parts;
use axum::response::{IntoResponse as _, Response};
use rustango::sql::Pool;
use rustango::tenancy::extractors::TenantScope;

use crate::provider::{Tenant, TenantResolver};
use crate::store::Store;

type MakeStore = dyn Fn(&Pool) -> Arc<dyn Store> + Send + Sync;

/// Resolves the tenant the way rustango's `TenantScope` does (host, port
/// or path prefix), and opens its store on the tenant's own pool.
///
/// The issuer is `{scheme}://{host}{path_prefix}`, from the tenant's
/// registered host (`host_pattern`), so it does not change with the host a
/// request came in on. A tenant without one uses the request's `Host`.
/// The tenant's pool is put in [`Tenant::extensions`] for the app's
/// [`crate::Accounts`].
pub struct RustangoTenants {
    scheme: String,
    make_store: Arc<MakeStore>,
}

impl RustangoTenants {
    /// Issuers on `https`, stores made by `make_store` on the tenant's pool.
    pub fn new(make_store: impl Fn(&Pool) -> Arc<dyn Store> + Send + Sync + 'static) -> Self {
        Self {
            scheme: "https".to_owned(),
            make_store: Arc::new(make_store),
        }
    }

    /// Use another scheme for issuers, such as `http` in local development.
    #[must_use]
    pub fn scheme(mut self, scheme: impl Into<String>) -> Self {
        self.scheme = scheme.into();
        self
    }
}

#[async_trait]
impl TenantResolver for RustangoTenants {
    async fn resolve(&self, parts: &mut Parts) -> Result<Tenant, Response> {
        let scope = TenantScope::from_request_parts(parts, &())
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
        let org = &scope.org;
        let host = org
            .host_pattern
            .clone()
            .filter(|h| !h.is_empty() && !h.contains('*'))
            .or_else(|| {
                parts
                    .headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            });
        let Some(host) = host else {
            return Err((axum::http::StatusCode::BAD_REQUEST, "No host").into_response());
        };
        let prefix = org
            .path_prefix
            .as_deref()
            .map(|p| p.trim_end_matches('/'))
            .unwrap_or_default();
        let pool = scope.pool().clone();
        let mut extensions = axum::http::Extensions::new();
        extensions.insert(pool.clone());
        Ok(Tenant {
            id: org.slug.clone(),
            issuer: format!("{}://{host}{prefix}", self.scheme),
            store: (self.make_store)(&pool),
            extensions,
        })
    }
}
