//! Add "Sign in with *Your App*" to a [rustango] app.
//!
//! This crate makes your rustango app an OpenID Connect (OIDC) provider: a
//! sign-in server for *other* apps, the way Google is one for every site
//! with a "Sign in with Google" button. Your app keeps the accounts; the
//! other apps send users to it and get back a signed token saying who the
//! user is. Any ordinary OIDC library or product works on their side.
//!
//! Each tenant of a multi-tenant app is its own provider, with its own
//! registered apps and signing keys.
//!
//! Start with the guide and the glossary of terms in the repository:
//! <https://github.com/ujeenet/rustango-oidc-provider/blob/main/docs/guide.md>.
//!
//! What it serves, under `/oidc` by default: discovery, the public keys
//! (JWKS), `/authorize` (sign-in and the consent page), `/token` (the
//! authorization code flow with PKCE, giving an id_token) and `/userinfo`.
//!
//! What an app plugs in:
//! - [`TenantResolver`]: which tenant a request is for, its issuer and its
//!   [`Store`]. [`RustangoTenants`] uses rustango's tenancy; set each
//!   tenant's issuer with [`RustangoTenants::issuer`].
//! - [`Accounts`]: who is signed in, and the user's claims.
//! - [`ConsentPage`]: the page that asks the user (default: [`DefaultConsentPage`]).
//! - [`KeySealer`]: how private keys are sealed at rest (default:
//!   [`SecretKeySealer`], under `RUSTANGO_SECRET_KEY`).
//! - [`Store`]: [`SqlStore`] (any rustango backend), [`MemoryStore`], or your own.
//!
//! ```ignore
//! let provider = Provider::builder(
//!     RustangoTenants::new(|pool| Arc::new(SqlStore::new(pool.clone())))
//!         .issuer(|org| Some(format!("https://{}.example.com", org.slug))),
//!     MyAccounts,
//! )
//! .build();
//! let app = Router::new().merge(provider.routes().into_router());
//! ```
//!
//! The rules it keeps: S256 PKCE only, and required of public clients;
//! redirect URIs matched exactly, https except on loopback; client secrets
//! and codes stored as SHA-256; codes short-lived and single-use, and a
//! replayed code revokes the token it bought; the issuer never taken from
//! the request; reserved claims always the provider's; the consent answer
//! checked for CSRF; failed `/token` calls throttled without letting
//! strangers lock out a client.
//!
//! The `testing` feature adds `testing`, a two-tenant harness for an app's
//! own tests. Enable it in `[dev-dependencies]` only.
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
