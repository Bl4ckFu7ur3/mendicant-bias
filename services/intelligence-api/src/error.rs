//! Error type shared by the data layer.
//!
//! Every variant is safe to log: no query text, no payload, no credentials.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("database error: {0}")]
    Database(String),

    #[error("no tenant context set; refusing to run a tenant-scoped query")]
    MissingTenantContext,

    #[error("validation failed: {0}")]
    Validation(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),
}

impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        // Database errors can carry the failing statement; keep only the kind
        // and the SQLSTATE so a log line cannot leak a payload.
        let sqlstate = error
            .code()
            .map(|code| code.code().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        Error::Database(format!("sqlstate {sqlstate}"))
    }
}

pub type Result<T> = std::result::Result<T, Error>;
