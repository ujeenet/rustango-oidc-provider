//! OAuth error codes, and the errors the store and the provider raise.

/// The OAuth 2.0 error codes the provider answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    InvalidScope,
    UnsupportedGrantType,
    UnsupportedResponseType,
    /// The `request` parameter (a signed request object).
    RequestNotSupported,
    /// The `request_uri` parameter.
    RequestUriNotSupported,
    AccessDenied,
    ServerError,
}

impl ErrorCode {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::RequestNotSupported => "request_not_supported",
            Self::RequestUriNotSupported => "request_uri_not_supported",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
        }
    }
}

/// A refused request: the OAuth error code and a description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcError {
    pub code: ErrorCode,
    pub description: String,
}

impl OidcError {
    #[must_use]
    pub fn new(code: ErrorCode, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.description)
    }
}

impl std::error::Error for OidcError {}

/// Any error from a store, a key sealer or an account lookup.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Why a protocol step did not finish: a refusal the client hears about,
/// or a failure on our side.
#[derive(Debug)]
pub enum Failure {
    Refused(OidcError),
    Internal(BoxError),
}

impl From<OidcError> for Failure {
    fn from(e: OidcError) -> Self {
        Self::Refused(e)
    }
}

impl From<BoxError> for Failure {
    fn from(e: BoxError) -> Self {
        Self::Internal(e)
    }
}

/// Why an admin change to a client failed.
#[derive(Debug)]
pub enum ClientError {
    /// No client has this id.
    NotFound(String),
    /// A client with this id already exists.
    Exists(String),
    /// A public client has no secret to replace.
    PublicHasNoSecret,
    /// The data breaks a rule: a bad id, name, redirect URI or scope.
    Invalid(crate::types::Problem),
    Store(BoxError),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "Client {id} not found"),
            Self::Exists(id) => write!(f, "Client {id} already exists"),
            Self::PublicHasNoSecret => f.write_str("A public client has no secret"),
            Self::Invalid(p) => write!(f, "{p}"),
            Self::Store(e) => write!(f, "store: {e}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<BoxError> for ClientError {
    fn from(e: BoxError) -> Self {
        Self::Store(e)
    }
}
