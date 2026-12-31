//! Phase 3 intelligence network MVP: data model, tenant-safe persistence and the
//! HTTP surface for slice C.
//!
//! Scope: versioned models, migrations, tenant-scoped database access, the workflow
//! state machine, and an HTTP layer that terminates mTLS and derives the device
//! identity from the verified client certificate. It deliberately contains no
//! signing, no bundle distribution and no billing.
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

pub mod consent;
pub mod db;
pub mod devices;
pub mod enrollment;
pub mod error;
pub mod http;
pub mod identity;
pub mod incidents;
pub mod intelligence;
pub mod model;
pub mod public;
pub mod ratelimit;
pub mod research;
pub mod revocation;
pub mod tls;
pub mod workflow;

pub use error::Error;

/// Schema version of the models in this crate. Bumped whenever a serialized
/// field changes meaning, so clients can reject what they do not understand.
pub const SCHEMA_VERSION: &str = "1.0";
