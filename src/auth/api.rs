use serde::de::DeserializeOwned;

use crate::prelude::*;

// bump this on incompatible changes
pub const PROTOCOL_VERSION: &str = "2026-10-session-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub op: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl Response {
    #[must_use]
    pub fn new(id: String, result: Result<Value, ApiError>) -> Self {
        match result {
            Ok(result) => Self {
                id,
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => Self {
                id,
                ok: false,
                result: None,
                error: Some(error),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UnknownOperation,
    Unauthenticated,
    Forbidden,
    // covers wrong secrets, ineligible accounts and lockouts, deliberately vague
    InvalidCredentials,
    PasswordExpired,
    RateLimited,
    PasskeysUnavailable,
    WrongClient,
    SetupComplete,
    SetupIncomplete,
    NotFound,
    Conflict,
    ActionFailed,
    QueueFull,
    ReauthRequired,
    LimitReached,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<i64>,
}

impl ApiError {
    pub fn new<M: Into<String>>(code: ErrorCode, message: M) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    #[must_use]
    pub fn rate_limited(retry_after: i64) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            message: "too many attempts; try again later".into(),
            retry_after: Some(retry_after),
        }
    }

    #[must_use]
    pub fn invalid_credentials() -> Self {
        Self::new(ErrorCode::InvalidCredentials, "invalid credentials")
    }

    #[must_use]
    pub fn unauthenticated() -> Self {
        Self::new(
            ErrorCode::Unauthenticated,
            "a valid session token is required; log in again",
        )
    }

    pub fn forbidden<M: Into<String>>(message: M) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn bad_request<M: std::fmt::Display>(message: M) -> Self {
        Self::new(ErrorCode::BadRequest, message.to_string())
    }
}

// log the full error and send a generic one so host details don't leak to
// clients
impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        eprintln!("internal error handling a request: {error:#}");
        Self::new(ErrorCode::Internal, "internal error; see the Tetra journal")
    }
}

pub type ApiResult = Result<Value, ApiError>;

pub fn params<T: DeserializeOwned>(params: &Value) -> Result<T, ApiError> {
    let empty = Value::Object(serde_json::Map::new());
    let params = if params.is_null() { &empty } else { params };
    T::deserialize(params)
        .map_err(|error| ApiError::bad_request(format!("invalid params: {error}")))
}
