//! Sanitized HTTP error mapping from domain, SQLx, and internal failures.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use common::{ApiErrorBody, ApiErrorEnvelope, DomainError, ErrorCode};
use uuid::Uuid;

use crate::http::middleware::current_request_id;

#[derive(Debug)]
enum ErrorLog {
    Debug(String),
    Warn(String),
    Error(String),
}

#[derive(Debug)]
struct AppErrorInner {
    status: StatusCode,
    code: ErrorCode,
    client_message: String,
    details: Option<serde_json::Value>,
    request_id: Option<String>,
    retry_after_secs: Option<u64>,
    log: ErrorLog,
}

/// Sanitized HTTP API error carrying an [`ErrorCode`], safe message, and internal log context.
#[derive(Debug)]
pub struct AppError(Box<AppErrorInner>);

impl AppError {
    fn from_inner(inner: AppErrorInner) -> Self {
        Self(Box::new(inner))
    }

    pub fn new(code: ErrorCode, client_message: impl Into<String>) -> Self {
        let msg = client_message.into();
        let status = status_for_code(code);
        let log = match code {
            ErrorCode::NotFound => ErrorLog::Debug(msg.clone()),
            ErrorCode::UpstreamTimeout | ErrorCode::InternalError => ErrorLog::Error(msg.clone()),
            _ => ErrorLog::Warn(msg.clone()),
        };
        Self::from_inner(AppErrorInner {
            status,
            code,
            client_message: msg,
            details: None,
            request_id: None,
            retry_after_secs: None,
            log,
        })
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.0.details = Some(details);
        self
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.0.request_id = Some(request_id.into());
        self
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        let mut err = Self::new(ErrorCode::RateLimited, "rate limit exceeded");
        err.0.retry_after_secs = Some(retry_after_secs);
        err
    }

    pub fn service_unavailable(client_message: impl Into<String>) -> Self {
        let msg = client_message.into();
        Self::from_inner(AppErrorInner {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: ErrorCode::AgentUnreachable,
            client_message: msg.clone(),
            details: None,
            request_id: None,
            retry_after_secs: Some(2),
            log: ErrorLog::Warn(msg),
        })
    }

    pub const fn code(&self) -> ErrorCode {
        self.0.code
    }

    pub const fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn message(&self) -> &str {
        &self.0.client_message
    }
}

const fn status_for_code(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::InvalidInput | ErrorCode::InvalidCursor => StatusCode::BAD_REQUEST,
        ErrorCode::Unauthorized | ErrorCode::TokenExpired | ErrorCode::MfaRequired => {
            StatusCode::UNAUTHORIZED
        }
        ErrorCode::Forbidden | ErrorCode::StepUpRequired | ErrorCode::HostShellDisabled => {
            StatusCode::FORBIDDEN
        }
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Conflict | ErrorCode::TunnelAlreadyActive => StatusCode::CONFLICT,
        ErrorCode::UnprocessableEntity => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::AgentUnreachable => StatusCode::BAD_GATEWAY,
        ErrorCode::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
        ErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl From<DomainError> for AppError {
    fn from(err: DomainError) -> Self {
        let code = err.error_code();
        match err {
            DomainError::NotFound(msg) => Self::from_inner(AppErrorInner {
                status: StatusCode::NOT_FOUND,
                code,
                client_message: msg.clone(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Debug(msg),
            }),
            DomainError::Internal(internal) => Self::from_inner(AppErrorInner {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: ErrorCode::InternalError,
                client_message: "an internal server error occurred".to_owned(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Error(format!("domain internal error: {internal}")),
            }),
            DomainError::UpstreamTimeout(msg) => Self::from_inner(AppErrorInner {
                status: StatusCode::GATEWAY_TIMEOUT,
                code,
                client_message: msg.clone(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Error(msg),
            }),
            other => {
                let msg = other.to_string();
                Self::from_inner(AppErrorInner {
                    status: status_for_code(code),
                    code,
                    client_message: msg.clone(),
                    details: None,
                    request_id: None,
                    retry_after_secs: None,
                    log: ErrorLog::Warn(msg),
                })
            }
        }
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => Self::from_inner(AppErrorInner {
                status: StatusCode::NOT_FOUND,
                code: ErrorCode::NotFound,
                client_message: "resource not found".to_owned(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Debug("sqlx::Error::RowNotFound".to_owned()),
            }),
            sqlx::Error::PoolTimedOut => Self::from_inner(AppErrorInner {
                status: StatusCode::GATEWAY_TIMEOUT,
                code: ErrorCode::UpstreamTimeout,
                client_message: "database connection timed out".to_owned(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Error("sqlx::Error::PoolTimedOut".to_owned()),
            }),
            sqlx::Error::Database(db_err) => {
                let sqlstate = db_err.code();
                match sqlstate.as_deref() {
                    Some("23505") => Self::from_inner(AppErrorInner {
                        status: StatusCode::CONFLICT,
                        code: ErrorCode::Conflict,
                        client_message: "resource already exists".to_owned(),
                        details: None,
                        request_id: None,
                        retry_after_secs: None,
                        log: ErrorLog::Warn(format!(
                            "postgres unique violation (23505): {}",
                            db_err.message()
                        )),
                    }),
                    Some("23503") => Self::from_inner(AppErrorInner {
                        status: StatusCode::BAD_REQUEST,
                        code: ErrorCode::InvalidInput,
                        client_message: "referenced resource does not exist".to_owned(),
                        details: None,
                        request_id: None,
                        retry_after_secs: None,
                        log: ErrorLog::Warn(format!(
                            "postgres foreign key violation (23503): {}",
                            db_err.message()
                        )),
                    }),
                    Some("23514") => Self::from_inner(AppErrorInner {
                        status: StatusCode::BAD_REQUEST,
                        code: ErrorCode::InvalidInput,
                        client_message: "input violates constraints".to_owned(),
                        details: None,
                        request_id: None,
                        retry_after_secs: None,
                        log: ErrorLog::Warn(format!(
                            "postgres check violation (23514): {}",
                            db_err.message()
                        )),
                    }),
                    Some("22P02") => Self::from_inner(AppErrorInner {
                        status: StatusCode::BAD_REQUEST,
                        code: ErrorCode::InvalidInput,
                        client_message: "invalid input format".to_owned(),
                        details: None,
                        request_id: None,
                        retry_after_secs: None,
                        log: ErrorLog::Warn(format!(
                            "postgres invalid text representation (22P02): {}",
                            db_err.message()
                        )),
                    }),
                    other_state => Self::from_inner(AppErrorInner {
                        status: StatusCode::INTERNAL_SERVER_ERROR,
                        code: ErrorCode::InternalError,
                        client_message: "an internal server error occurred".to_owned(),
                        details: None,
                        request_id: None,
                        retry_after_secs: None,
                        log: ErrorLog::Error(format!(
                            "unhandled database error (sqlstate={other_state:?}): {}",
                            db_err.message()
                        )),
                    }),
                }
            }
            other => Self::from_inner(AppErrorInner {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: ErrorCode::InternalError,
                client_message: "an internal server error occurred".to_owned(),
                details: None,
                request_id: None,
                retry_after_secs: None,
                log: ErrorLog::Error(format!("unhandled sqlx error: {other}")),
            }),
        }
    }
}

impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        Self::from_inner(AppErrorInner {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: ErrorCode::InternalError,
            client_message: "an internal server error occurred".to_owned(),
            details: None,
            request_id: None,
            retry_after_secs: None,
            log: ErrorLog::Error(format!("{err:#}")),
        })
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let inner = *self.0;
        let request_id = inner
            .request_id
            .or_else(current_request_id)
            .unwrap_or_else(|| Uuid::now_v7().to_string());

        match &inner.log {
            ErrorLog::Debug(detail) => {
                tracing::debug!(request_id = %request_id, code = %inner.code, detail = %detail, "request not found");
            }
            ErrorLog::Warn(detail) => {
                tracing::warn!(request_id = %request_id, code = %inner.code, detail = %detail, "request failed validation or state check");
            }
            ErrorLog::Error(err) => {
                tracing::error!(request_id = %request_id, code = %inner.code, ?err, "internal or upstream request failure");
            }
        }

        let envelope = ApiErrorEnvelope {
            error: ApiErrorBody {
                code: inner.code,
                message: inner.client_message,
                request_id,
                details: inner.details,
            },
        };

        let mut response = (inner.status, Json(envelope)).into_response();
        if let Some(secs) = inner.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, val);
        }
        response
    }
}
