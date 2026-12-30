//! Versioned data model for the intelligence network MVP.
//!
//! Three boundaries are visible in the types themselves:
//!
//! * [`Device`], [`IncidentReport`], [`ResearchCase`] live in `tenant_data` and
//!   always carry a `tenant_id`;
//! * [`IntelligenceRecord`] lives in `public_intel`, has **no** tenant or device
//!   column, and can only be published after review;
//! * [`ApprovalEvent`] and [`AuditEvent`] live in `audit` and are append-only.
//!
//! Raw incident payloads are represented as minimized indicators only. There is
//! deliberately no field for logs, keystrokes, file contents or full inventories.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Roles that may act on the system. `ai_worker` is not a human role and carries
/// no approval or signing rights (ADR-0008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Device,
    Analyst,
    Curator,
    Admin,
    AiWorker,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Analyst => "analyst",
            Self::Curator => "curator",
            Self::Admin => "admin",
            Self::AiWorker => "ai_worker",
        }
    }

    /// Only humans may approve global intelligence.
    pub fn may_approve(self) -> bool {
        matches!(self, Self::Curator)
    }

    /// No role signs inside this service; signing lives outside the API process
    /// (ADR-0008) and is not implemented.
    pub fn may_sign(self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Fingerprint of the device key. The key itself never reaches the server
    /// database; there is no hostname or user name field.
    pub public_key_fingerprint: String,
    pub client_version: String,
    pub status: DeviceStatus,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Incident categories a client can consent to separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentCategory {
    SuspiciousProcess,
    UnexpectedNetworkListener,
    IntegrityMismatch,
    AuthenticationAnomaly,
}

impl IncidentCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuspiciousProcess => "suspicious_process",
            Self::UnexpectedNetworkListener => "unexpected_network_listener",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::AuthenticationAnomaly => "authentication_anomaly",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "suspicious_process" => Some(Self::SuspiciousProcess),
            "unexpected_network_listener" => Some(Self::UnexpectedNetworkListener),
            "integrity_mismatch" => Some(Self::IntegrityMismatch),
            "authentication_anomaly" => Some(Self::AuthenticationAnomaly),
            _ => None,
        }
    }
}

/// Explicit, per-category consent. A report is only accepted when the category it
/// carries is enabled here; absence is not consent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Consent {
    #[serde(default)]
    pub categories: Vec<String>,
}

impl Consent {
    pub fn allows(&self, category: IncidentCategory) -> bool {
        self.categories
            .iter()
            .any(|entry| entry == category.as_str())
    }
}

/// Minimized indicators, shaped exactly like
/// `schemas/incidents/incident-report.create.schema.json`.
///
/// Every field is intentionally narrow: no free text blobs, no file contents, no
/// command lines, no user names. `packages` is a list of objects (name, optional
/// version and ecosystem) because the schema the partner agent confirmed uses
/// that shape — the earlier reconstruction assumed plain strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indicators {
    /// SHA-256 hex digests, optionally prefixed with "sha256:". Never file content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<String>,
    /// Package identity, if the finding is package-related.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<IndicatorPackage>,
    /// Ports observed listening, no addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndicatorPackage {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentReport {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub category: IncidentCategory,
    /// "1.0" — the value the confirmed request schema pins with `const`.
    pub schema_version: String,
    /// When the device observed the event. Kept separate from `received_at` so a
    /// skewed clock cannot masquerade as server time.
    pub occurred_at: DateTime<Utc>,
    /// Server receipt time; never taken from the request.
    pub received_at: DateTime<Utc>,
    pub summary: String,
    pub indicators: Indicators,
    /// Client-generated, used for tenant-scoped idempotency and dedup.
    pub client_event_id: String,
    /// Consent version the submission was accepted under.
    pub consent_version: i32,
    pub status: WorkflowState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowState {
    Received,
    Quarantined,
    Triaged,
    Researching,
    ValidationPending,
    CuratorReview,
    Approved,
    Rejected,
    NeedsMoreEvidence,
}

impl WorkflowState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Quarantined => "quarantined",
            Self::Triaged => "triaged",
            Self::Researching => "researching",
            Self::ValidationPending => "validation_pending",
            Self::CuratorReview => "curator_review",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::NeedsMoreEvidence => "needs_more_evidence",
        }
    }
}

/// Research roles from the architecture. A case is assigned to one role at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResearchRole {
    Collector,
    Researcher,
    PatternAnalyst,
    DefenseEngineer,
    ValidationAgent,
    Curator,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchCase {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub state: WorkflowState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<ResearchRole>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Provenance of a public record. No free-form source text, only references.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    /// Stable source identifiers, e.g. "osv:GHSA-…" or "kev:CVE-2024-11053".
    pub source_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceRecord {
    pub id: Uuid,
    pub schema_version: String,
    pub kind: String,
    pub product: String,
    pub version_scope: String,
    pub provenance: Provenance,
    pub confidence: f32,
    pub valid_from: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<DateTime<Utc>>,
    pub modified_at: DateTime<Utc>,
    pub review_state: ReviewState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<DateTime<Utc>>,
    /// Cursor for pagination; monotonic per table.
    pub seq: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Draft,
    InReview,
    Approved,
    Revoked,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalEvent {
    pub id: uuid::Uuid,
    pub object_type: String,
    pub object_id: uuid::Uuid,
    pub actor_id: uuid::Uuid,
    pub actor_role: String,
    pub decision: String,
    pub object_digest: String,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub id: uuid::Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<uuid::Uuid>,
    pub actor_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<uuid::Uuid>,
    pub action: String,
    pub object_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<uuid::Uuid>,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
}
