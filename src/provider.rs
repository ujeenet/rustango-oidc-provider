//! The pieces an app plugs in, and the provider built from them.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::request::Parts;
use axum::response::Response;
use rustango::auth::login_throttle::LoginThrottle;
use serde_json::{Map, Value};

use crate::consent::{ConsentPage, DefaultConsentPage};
use crate::error::BoxError;
use crate::keys::{KeySealer, SecretKeySealer};
use crate::settings::Settings;
use crate::store::Store;

/// The tenant a request belongs to: its issuer and its storage.
#[derive(Clone)]
pub struct Tenant {
    /// A stable id: names the tenant in sealed keys and throttle buckets.
    pub id: String,
    /// The issuer URL, such as `https://acme.example.com`. Tokens carry it
    /// as `iss`, and are only accepted back on the same issuer. Fixed per
    /// tenant: never build it from the request's `Host` or other headers.
    pub issuer: String,
    /// This tenant's storage.
    pub store: Arc<dyn Store>,
    /// Anything else the resolver found, for the app's own [`Accounts`]
    /// (such as the tenant's database pool).
    pub extensions: axum::http::Extensions,
}

/// Finds the tenant of a request.
#[async_trait]
pub trait TenantResolver: Send + Sync {
    /// The tenant, or the response that refuses the request (unknown host).
    async fn resolve(&self, parts: &mut Parts) -> Result<Tenant, Response>;
}

/// The app's users: who is signed in, and what a client may learn about them.
#[async_trait]
pub trait Accounts: Send + Sync {
    /// The user signed in on this request, as the `sub` tokens will carry.
    /// The default reads rustango's `AuthenticatedUser`, which rustango's
    /// auth middleware (sessions, JWT, API keys) puts on the request.
    ///
    /// # Errors
    /// A lookup failure.
    async fn signed_in(&self, parts: &Parts, _tenant: &Tenant) -> Result<Option<String>, BoxError> {
        Ok(parts
            .extensions
            .get::<rustango::auth::AuthenticatedUser>()
            .map(|u| u.id().get().to_string()))
    }

    /// Where to send someone who is not signed in at `GET /authorize`,
    /// given the URL to come back to. `None`: show the consent page anyway
    /// (a page that signs in by itself).
    fn login_url(&self, _tenant: &Tenant, _return_to: &str) -> Option<String> {
        None
    }

    /// Everything the app may tell a client about `subject` (`name`,
    /// `email`, ...). `None` when the user no longer exists or may not sign in.
    ///
    /// # Errors
    /// A lookup failure.
    async fn user_claims(
        &self,
        tenant: &Tenant,
        subject: &str,
    ) -> Result<Option<Map<String, Value>>, BoxError>;

    /// The claims a client granted `scopes` may see. The default keeps the
    /// claims [`Settings::scope_claims`] lists for those scopes, plus `sub`.
    /// Override it to map scopes another way.
    ///
    /// # Errors
    /// A lookup failure.
    async fn claims(
        &self,
        tenant: &Tenant,
        settings: &Settings,
        subject: &str,
        scopes: &[String],
    ) -> Result<Option<Map<String, Value>>, BoxError> {
        let Some(all) = self.user_claims(tenant, subject).await? else {
            return Ok(None);
        };
        let allowed = settings.claims_for(scopes);
        let mut out = Map::new();
        out.insert("sub".into(), Value::String(subject.to_owned()));
        for (k, v) in all {
            if allowed.contains(&k) {
                out.insert(k, v);
            }
        }
        Ok(Some(out))
    }
}

/// Which throttle limits failed `/token` calls.
pub enum TokenThrottle {
    /// rustango's process-wide throttle (`login_throttle::shared()`), the
    /// one its logins use. Configure it with a shared cache at boot when
    /// more than one replica runs.
    Shared,
    /// A throttle of the provider's own.
    Own(LoginThrottle),
    /// No limit.
    Off,
}

impl TokenThrottle {
    pub(crate) fn get(&self) -> Option<&LoginThrottle> {
        match self {
            Self::Shared => Some(rustango::auth::login_throttle::shared()),
            Self::Own(t) => Some(t),
            Self::Off => None,
        }
    }
}

pub(crate) struct Inner {
    pub tenants: Arc<dyn TenantResolver>,
    pub accounts: Arc<dyn Accounts>,
    pub consent: Arc<dyn ConsentPage>,
    pub sealer: Arc<dyn KeySealer>,
    pub settings: Settings,
    pub throttle: TokenThrottle,
}

/// The OpenID Connect provider. Cheap to clone.
#[derive(Clone)]
pub struct Provider(pub(crate) Arc<Inner>);

impl Provider {
    /// Start building a provider for these tenants and accounts.
    pub fn builder(
        tenants: impl TenantResolver + 'static,
        accounts: impl Accounts + 'static,
    ) -> ProviderBuilder {
        ProviderBuilder {
            tenants: Arc::new(tenants),
            accounts: Arc::new(accounts),
            consent: Arc::new(DefaultConsentPage),
            sealer: Arc::new(SecretKeySealer),
            settings: Settings::default(),
            throttle: TokenThrottle::Shared,
        }
    }

    /// The settings in use.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.0.settings
    }

    /// The key sealer in use.
    #[must_use]
    pub fn sealer(&self) -> &dyn KeySealer {
        self.0.sealer.as_ref()
    }

    /// Replace a tenant's signing key now. The old one stays published
    /// until the tokens it signed have expired.
    ///
    /// # Errors
    /// The generator's, the sealer's or the store's.
    pub async fn rotate_keys(&self, tenant: &Tenant) -> Result<String, BoxError> {
        let key = crate::keys::rotate(
            tenant.store.as_ref(),
            self.0.sealer.as_ref(),
            &tenant.id,
            &self.0.settings.key_policy(),
        )
        .await?;
        Ok(key.kid)
    }
}

/// Builds a [`Provider`].
pub struct ProviderBuilder {
    tenants: Arc<dyn TenantResolver>,
    accounts: Arc<dyn Accounts>,
    consent: Arc<dyn ConsentPage>,
    sealer: Arc<dyn KeySealer>,
    settings: Settings,
    throttle: TokenThrottle,
}

impl ProviderBuilder {
    /// The page that asks the user to consent (default: [`DefaultConsentPage`]).
    #[must_use]
    pub fn consent_page(mut self, page: impl ConsentPage + 'static) -> Self {
        self.consent = Arc::new(page);
        self
    }

    /// How private keys are sealed at rest (default: [`SecretKeySealer`]).
    #[must_use]
    pub fn key_sealer(mut self, sealer: impl KeySealer + 'static) -> Self {
        self.sealer = Arc::new(sealer);
        self
    }

    #[must_use]
    pub fn settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// The limits on failed `/token` calls (default: [`TokenThrottle::Shared`]).
    #[must_use]
    pub fn token_throttle(mut self, throttle: TokenThrottle) -> Self {
        self.throttle = throttle;
        self
    }

    #[must_use]
    pub fn build(self) -> Provider {
        Provider(Arc::new(Inner {
            tenants: self.tenants,
            accounts: self.accounts,
            consent: self.consent,
            sealer: self.sealer,
            settings: self.settings,
            throttle: self.throttle,
        }))
    }
}
