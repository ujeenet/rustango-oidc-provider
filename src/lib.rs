//! A multi-tenant OpenID Connect provider for [rustango] apps.
//!
//! It lets other apps sign your users in: the authorization code flow with
//! PKCE, id_tokens signed per tenant (RS256 or ES256), discovery, a JWKS
//! with key rotation, and `/userinfo`.
//!
//! What an app plugs in:
//! - [`TenantResolver`]: which tenant a request is for, its issuer and its
//!   [`Store`]. [`RustangoTenants`] uses rustango's tenancy.
//! - [`Accounts`]: who is signed in, and the user's claims.
//! - [`ConsentPage`]: the page that asks the user (default: [`DefaultConsentPage`]).
//! - [`KeySealer`]: how private keys are sealed at rest (default:
//!   [`SecretKeySealer`], under `RUSTANGO_SECRET_KEY`).
//! - [`Store`]: [`SqlStore`] (any rustango backend), [`MemoryStore`], or your own.
//!
//! The `testing` feature adds `testing`, a two-tenant harness for an app's
//! own tests. Enable it in `[dev-dependencies]` only.
//!
//! ```ignore
//! let provider = Provider::builder(
//!     RustangoTenants::new(|pool| Arc::new(SqlStore::new(pool.clone()))),
//!     MyAccounts,
//! )
//! .build();
//! let app = Router::new().merge(provider.routes().into_router());
//! ```
//!
//! The rules it keeps: S256 PKCE only, and required of public clients;
//! redirect URIs matched exactly, https except on loopback; client secrets
//! and codes stored as SHA-256; codes short-lived and single-use, and a
//! replayed code revokes the token it bought; `state` and `nonce` passed
//! through; failed `/token` calls throttled per address.
//!
//! [rustango]: https://github.com/ujeenet/rustango

pub mod consent;
pub mod error;
pub mod flow;
pub mod http;
pub mod keys;
pub mod memory;
pub mod provider;
pub mod settings;
pub mod sql;
pub mod store;
pub mod tenancy;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod types;

pub use consent::{ConsentContext, ConsentPage, DefaultConsentPage};
pub use error::{BoxError, ClientError, ErrorCode, Failure, OidcError};
pub use http::Routes;
pub use keys::{Algorithm, KeySealer, SecretKeySealer};
pub use memory::MemoryStore;
pub use provider::{Accounts, Provider, ProviderBuilder, Tenant, TenantResolver, TokenThrottle};
pub use settings::Settings;
pub use sql::SqlStore;
pub use store::{Client, Code, Grant, NewCode, SigningKey, Store};
pub use tenancy::RustangoTenants;
pub use types::{AuthorizeParams, ClientCreate, ClientUpdate, Problem, TokenParams};
