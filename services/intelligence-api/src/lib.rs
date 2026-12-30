//! Phase 3 intelligence network MVP: data model and tenant-safe persistence.
//!
//! Scope of this crate: the foundation the API needs — versioned models,
//! migrations, tenant-scoped database access, and the workflow state machine.
//! It deliberately contains no HTTP layer, no signing, no bundle distribution.
//!
//! Design rules that the code enforces rather than documents:
//!
//! * every tenant-owned query runs inside a transaction that sets
//!   `app.tenant_id`, so PostgreSQL RLS can do its job (ADR-0006);
//! * a missing tenant context yields zero rows, never all rows;
//! * raw incident data lives only in `tenant_data` and is unreachable from the
//!   public feed role;
//! * approval state transitions require a human role and, for stable releases,
//!   two distinct approvers (ADR-0008).

pub mod db;
pub mod error;
pub mod model;
pub mod workflow;

pub use error::Error;

/// Schema version of the models in this crate. Bumped whenever a serialized
/// field changes meaning, so clients can reject what they do not understand.
pub const SCHEMA_VERSION: &str = "1.0.0";
