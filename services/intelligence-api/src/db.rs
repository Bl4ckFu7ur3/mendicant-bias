//! Database access: pool, migrations, tenant-scoped queries.
//!
//! Deliberately no generic "run this closure with a tenant transaction" API: a
//! borrowed `Transaction` inside a closure fights Rust's lifetime and variance
//! rules and pushes callers towards `Box<dyn Future>`. Concrete, typed methods
//! are easier to read and to test, and each one sets the tenant context itself.
//!
//! Every tenant-scoped method: takes a pooled connection, opens a transaction,
//! sets `app.tenant_id` for that transaction (`set_config(…, true)`), runs the
//! query — row level security filters it — and commits only on success.
//! Forgetting the setting is not possible from outside: the method does it.

use crate::error::{Error, Result};
use crate::model::{Device, DeviceStatus};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use std::path::Path;
use tokio_postgres::NoTls;
use uuid::Uuid;

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    pub fn connect(database_url: &str, max_size: usize) -> Result<Self> {
        let config: tokio_postgres::Config = database_url
            .parse()
            .map_err(|error| Error::Database(format!("invalid database URL: {error}")))?;
        let manager = Manager::from_config(
            config,
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .max_size(max_size)
            .build()
            .map_err(|error| Error::Database(format!("pool build failed: {error}")))?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Apply every `*.sql` file in `dir` in lexical order, once each.
    ///
    /// Guarded by a session-scoped advisory lock: parallel callers (integration
    /// tests run concurrently, CI may start two jobs) would otherwise race on
    /// `CREATE SCHEMA` and fail with an opaque "db error".
    pub async fn migrate(&self, dir: &Path) -> Result<Vec<String>> {
        let mut client = self.connection().await?;
        client
            .execute(
                "SELECT pg_advisory_lock(hashtext('mendicant_bias_migrate'))",
                &[],
            )
            .await?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS public.schema_migrations (
                     file text PRIMARY KEY,
                     applied_at timestamptz NOT NULL DEFAULT now()
                 )",
            )
            .await?;

        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|error| Error::Validation(format!("cannot read {dir:?}: {error}")))?
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().map(|ext| ext == "sql").unwrap_or(false))
            .collect();
        entries.sort();

        let mut applied = Vec::new();
        for path in entries {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| Error::Validation("migration file name is not UTF-8".to_string()))?
                .to_string();
            let already = client
                .query(
                    "SELECT 1 FROM public.schema_migrations WHERE file = $1",
                    &[&name],
                )
                .await?;
            if !already.is_empty() {
                continue;
            }
            let sql = std::fs::read_to_string(&path)
                .map_err(|error| Error::Validation(format!("cannot read {name}: {error}")))?;
            let transaction = client.transaction().await?;
            transaction
                .batch_execute(&sql)
                .await
                .map_err(|error| Error::Database(format!("migration {name} failed: {error}")))?;
            transaction
                .execute(
                    "INSERT INTO public.schema_migrations (file) VALUES ($1)",
                    &[&name],
                )
                .await?;
            transaction.commit().await?;
            applied.push(name);
        }

        client
            .execute(
                "SELECT pg_advisory_unlock(hashtext('mendicant_bias_migrate'))",
                &[],
            )
            .await?;
        Ok(applied)
    }

    // ------------------------------------------------------------ tenant data

    /// Devices visible to a tenant. RLS decides which rows those are.
    pub async fn list_devices(&self, tenant_id: Uuid) -> Result<Vec<Device>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let rows = transaction
            .query(
                "SELECT id, tenant_id, public_key_fingerprint, client_version,
                        status, created_at, revoked_at
                 FROM tenant_data.device ORDER BY created_at",
                &[],
            )
            .await?;
        transaction.commit().await?;
        Ok(rows.iter().map(device_from_row).collect())
    }

    /// Number of devices visible to a tenant. Used by the isolation tests.
    pub async fn count_devices(&self, tenant_id: Uuid) -> Result<i64> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let row = transaction
            .query_one("SELECT count(*) FROM tenant_data.device", &[])
            .await?;
        transaction.commit().await?;
        Ok(row.get(0))
    }

    /// Create a tenant with one device. Used by tests and by the future
    /// enrolment path; the caller must already be trusted to create tenants.
    pub async fn insert_tenant_and_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        fingerprint: &str,
        client_version: &str,
    ) -> Result<()> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        transaction
            .execute(
                "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, $2)
                 ON CONFLICT (id) DO NOTHING",
                &[&tenant_id, &format!("tenant-{tenant_id}")],
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO tenant_data.device
                    (id, tenant_id, public_key_fingerprint, client_version)
                 VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
                &[&device_id, &tenant_id, &fingerprint, &client_version],
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Columns of a table. Used to prove that the public feed carries no tenant
    /// or device columns; reads `information_schema`, not tenant data.
    pub async fn table_columns(&self, schema: &str, table: &str) -> Result<Vec<String>> {
        let client = self.connection().await?;
        let rows = client
            .query(
                "SELECT column_name FROM information_schema.columns
                 WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
                &[&schema, &table],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }

    /// Active consent version for a device and category, resolved under the tenant
    /// context so RLS scopes it.
    ///
    /// Returns `None` when there is no row, the row is disabled, or it is revoked or
    /// expired. The caller compares the returned version with the submitted one.
    pub async fn active_consent_version(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        category: &str,
    ) -> Result<Option<i32>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let rows = transaction
            .query(
                "SELECT version FROM tenant_data.consent
                  WHERE tenant_id = $1 AND device_id = $2 AND category = $3
                    AND enabled
                    AND revoked_at IS NULL
                    AND (expires_at IS NULL OR expires_at > now())",
                &[&tenant_id, &device_id, &category],
            )
            .await?;
        transaction.commit().await?;
        Ok(rows.first().map(|row| row.get("version")))
    }

    /// Is this device's consent current *for the published text*, not just present?
    ///
    /// The database function answers the whole question: row exists, enabled, not revoked,
    /// not expired, the submitted version matches, and no newer consent text has been
    /// published since. Checking only the device row (the previous behaviour) meant that
    /// publishing a new consent text changed nothing.
    pub async fn consent_is_current(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        category: &str,
        submitted_version: i32,
    ) -> Result<bool> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let row = transaction
            .query_one(
                "SELECT tenant_data.consent_is_current($1, $2, $3, $4)",
                &[
                    &tenant_id,
                    &device_id,
                    &category.to_string(),
                    &submitted_version,
                ],
            )
            .await?;
        let current: bool = row.get(0);
        transaction.commit().await?;
        Ok(current)
    }

    /// Insert an incident, returning `(id, received_at, was_duplicate)`.
    ///
    /// Deduplication is the database's job: the unique index on
    /// (tenant_id, device_id, client_event_id) decides, so two concurrent
    /// submissions cannot both create a report.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_incident(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        category: &str,
        schema_version: &str,
        occurred_at: chrono::DateTime<chrono::Utc>,
        summary: &str,
        indicators: &serde_json::Value,
        consent_version: i32,
        client_event_id: &str,
        dedup_hash: &str,
    ) -> Result<(Uuid, chrono::DateTime<chrono::Utc>, bool)> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let inserted = transaction
            .query_opt(
                "INSERT INTO tenant_data.incident_report
                    (id, tenant_id, device_id, category, schema_version, occurred_at,
                     summary, indicators, consent_version, client_event_id, dedup_hash, status)
                 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'quarantined')
                 ON CONFLICT (tenant_id, device_id, client_event_id) DO NOTHING
                 RETURNING id, received_at",
                &[
                    &tenant_id,
                    &device_id,
                    &category,
                    &schema_version,
                    &occurred_at,
                    &summary,
                    indicators,
                    &consent_version,
                    &client_event_id,
                    &dedup_hash,
                ],
            )
            .await?;

        let result = match inserted {
            Some(row) => (row.get("id"), row.get("received_at"), false),
            None => {
                // the same client_event_id already exists: return the stored row
                let row = transaction
                    .query_one(
                        "SELECT id, received_at FROM tenant_data.incident_report
                          WHERE tenant_id = $1 AND device_id = $2 AND client_event_id = $3",
                        &[&tenant_id, &device_id, &client_event_id],
                    )
                    .await?;
                (row.get("id"), row.get("received_at"), true)
            }
        };
        transaction.commit().await?;
        Ok(result)
    }

    /// Attach an accepted incident to a quarantined research case and write the
    /// audit trail. Both happen in one transaction: a report without its audit event
    /// would be untraceable.
    pub async fn quarantine_incident(&self, tenant_id: Uuid, incident_id: Uuid) -> Result<Uuid> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let case = transaction
            .query_one(
                "INSERT INTO tenant_data.research_case (id, tenant_id, state)
                 VALUES (gen_random_uuid(), $1, 'quarantined')
                 RETURNING id",
                &[&tenant_id],
            )
            .await?;
        let case_id: Uuid = case.get("id");

        transaction
            .execute(
                "INSERT INTO tenant_data.case_report (case_id, report_id) VALUES ($1, $2)",
                &[&case_id, &incident_id],
            )
            .await?;

        transaction
            .execute(
                "INSERT INTO audit.audit_event
                    (id, tenant_id, actor_type, action, object_type, object_id)
                 VALUES (gen_random_uuid(), $1, 'device', 'incident.quarantined',
                         'incident_report', $2)",
                &[&tenant_id, &incident_id],
            )
            .await?;

        transaction.commit().await?;
        Ok(case_id)
    }

    // ------------------------------------------------------------ consent

    /// Consent rows of one device, read under the tenant context.
    pub async fn list_consents(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
    ) -> Result<Vec<crate::consent::ConsentState>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let rows = transaction
            .query(
                "SELECT category, enabled, version, set_by, updated_at, revoked_at, expires_at
                   FROM tenant_data.consent
                  WHERE tenant_id = $1 AND device_id = $2
                  ORDER BY category",
                &[&tenant_id, &device_id],
            )
            .await?;
        transaction.commit().await?;
        Ok(rows
            .iter()
            .map(crate::consent::ConsentState::from_row)
            .collect())
    }

    /// Set consent for a device and category through the database function, which
    /// writes the audit event in the same transaction.
    pub async fn set_consent(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        category: &str,
        enabled: bool,
        version: i32,
        set_by: &str,
    ) -> Result<crate::consent::ConsentState> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        // the function raises for a foreign device, an unknown category or a
        // non-positive version; those surface as database errors and are never
        // echoed to the caller
        let row = transaction
            .query_one(
                "SELECT version, enabled, document_digest, updated_at FROM tenant_data.set_consent($1,$2,$3,$4,$5,$6)",
                &[&tenant_id, &device_id, &category, &enabled, &version, &set_by],
            )
            .await?;

        let state = crate::consent::ConsentState {
            category: category.to_string(),
            enabled: row.get("enabled"),
            version: row.get("version"),
            set_by: set_by.to_string(),
            document_digest: row.get("document_digest"),
            updated_at: row.get("updated_at"),
            revoked_at: None,
            expires_at: None,
        };
        transaction.commit().await?;
        Ok(state)
    }

    /// Resolve an admin certificate fingerprint to its tenant and role.
    pub async fn resolve_admin(&self, fingerprint: &str) -> Result<Option<(Uuid, String)>> {
        if !crate::identity::is_sha256_hex(fingerprint) {
            return Ok(None);
        }
        let client = match self.pool().get().await {
            Ok(client) => client,
            Err(_) => return Err(Error::Database("pool unavailable".to_string())),
        };
        let rows = client
            .query(
                "SELECT tenant_id, role FROM tenant_data.resolve_admin($1)",
                &[&fingerprint],
            )
            .await?;
        Ok(rows
            .first()
            .map(|row| (row.get("tenant_id"), row.get::<_, String>("role"))))
    }

    // ---------------------------------------------------------------- research

    /// Cases of one tenant, optionally filtered by state.
    pub async fn list_cases(
        &self,
        tenant_id: Uuid,
        state_filter: Option<&str>,
    ) -> Result<Vec<crate::research::CaseSummary>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let rows = transaction
            .query(
                "SELECT id, state, assigned_role, created_at, updated_at
                   FROM tenant_data.research_case
                  WHERE tenant_id = $1
                    AND ($2::text IS NULL OR state = $2::text)
                  ORDER BY created_at DESC
                  LIMIT 200",
                &[&tenant_id, &state_filter],
            )
            .await?;
        transaction.commit().await?;
        Ok(rows
            .iter()
            .map(|row| crate::research::CaseSummary {
                id: row.get("id"),
                state: row.get("state"),
                assigned_role: row.get("assigned_role"),
                created_at: row.get("created_at"),
                updated_at: row.get("updated_at"),
            })
            .collect())
    }

    /// One case with its report ids and recorded approvals.
    ///
    /// Returns `None` for a case of another tenant: the caller must not learn that
    /// it exists.
    pub async fn get_case(
        &self,
        tenant_id: Uuid,
        case_id: Uuid,
    ) -> Result<Option<crate::research::CaseDetail>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let Some(row) = transaction
            .query_opt(
                "SELECT id, state, assigned_role, created_at, updated_at, review_round
                   FROM tenant_data.research_case
                  WHERE id = $1 AND tenant_id = $2",
                &[&case_id, &tenant_id],
            )
            .await?
        else {
            transaction.commit().await?;
            return Ok(None);
        };

        let reports: Vec<Uuid> = transaction
            .query(
                "SELECT report_id FROM tenant_data.case_report WHERE case_id = $1",
                &[&case_id],
            )
            .await?
            .iter()
            .map(|row| row.get("report_id"))
            .collect();

        let approvals: Vec<crate::research::ApprovalRecord> = transaction
            .query(
                "SELECT actor_id, actor_role, decision, object_digest, review_round, occurred_at,
                        actor_person
                   FROM audit.case_approval
                  WHERE case_id = $1
                  ORDER BY occurred_at",
                &[&case_id],
            )
            .await?
            .iter()
            .map(|row| crate::research::ApprovalRecord {
                actor_id: row.get("actor_id"),
                actor_role: row.get("actor_role"),
                actor_person: row.get("actor_person"),
                decision: row.get("decision"),
                object_digest: row.get("object_digest"),
                review_round: row.get("review_round"),
                occurred_at: row.get("occurred_at"),
            })
            .collect();

        let round: i32 = row.get("review_round");

        transaction.commit().await?;
        Ok(Some(crate::research::CaseDetail {
            id: row.get("id"),
            state: row.get("state"),
            assigned_role: row.get("assigned_role"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
            review_round: round,
            report_ids: reports,
            approvals,
        }))
    }

    /// Current state of a case of this tenant, or `None`.
    pub async fn case_state(
        &self,
        tenant_id: Uuid,
        case_id: Uuid,
    ) -> Result<Option<crate::model::WorkflowState>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let row = transaction
            .query_opt(
                "SELECT state FROM tenant_data.research_case WHERE id = $1 AND tenant_id = $2",
                &[&case_id, &tenant_id],
            )
            .await?;
        transaction.commit().await?;
        Ok(row.and_then(|row| {
            let state: String = row.get("state");
            [
                crate::model::WorkflowState::Received,
                crate::model::WorkflowState::Quarantined,
                crate::model::WorkflowState::Triaged,
                crate::model::WorkflowState::Researching,
                crate::model::WorkflowState::ValidationPending,
                crate::model::WorkflowState::CuratorReview,
                crate::model::WorkflowState::Approved,
                crate::model::WorkflowState::Rejected,
                crate::model::WorkflowState::NeedsMoreEvidence,
            ]
            .into_iter()
            .find(|candidate| candidate.as_str() == state)
        }))
    }

    /// Move a case and write the audit event in one transaction.
    pub async fn transition_case(
        &self,
        tenant_id: Uuid,
        case_id: Uuid,
        target: crate::model::WorkflowState,
        actor: &str,
    ) -> Result<()> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let updated = transaction
            .execute(
                "UPDATE tenant_data.research_case
                    SET state = $1::text, updated_at = now()
                  WHERE id = $2 AND tenant_id = $3",
                &[&target.as_str(), &case_id, &tenant_id],
            )
            .await?;
        if updated == 0 {
            transaction.rollback().await.ok();
            return Err(Error::NotFound);
        }

        transaction
            .execute(
                "INSERT INTO audit.audit_event
                    (id, tenant_id, actor_type, action, object_type, object_id, detail)
                 VALUES (gen_random_uuid(), $1, 'admin', 'case.transitioned',
                         'research_case', $2, jsonb_build_object('to', $3::text, 'actor', $4::text))",
                &[&tenant_id, &case_id, &target.as_str(), &actor],
            )
            .await?;

        transaction.commit().await?;
        Ok(())
    }

    /// Record one decision and return the current round plus every decision of it.
    ///
    /// The round and the digest are taken from the case and the request by the database
    /// function, so a client cannot vote in a round it did not see.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_approval(
        &self,
        tenant_id: Uuid,
        case_id: Uuid,
        actor: &str,
        actor_role: &str,
        decision: crate::workflow::Decision,
        object_digest: &str,
    ) -> Result<(i32, Vec<crate::research::ApprovalRecord>)> {
        let decision_text = match decision {
            crate::workflow::Decision::Approve => "approve",
            crate::workflow::Decision::Reject => "reject",
            crate::workflow::Decision::RequestChanges => "request_changes",
        };

        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let row = transaction
            .query_one(
                "SELECT review_round FROM tenant_data.record_case_approval($1,$2,$3,$4,$5,$6) LIMIT 1",
                &[&tenant_id, &case_id, &actor.to_string(), &actor_role.to_string(),
                  &decision_text.to_string(), &object_digest.to_string()],
            )
            .await?;
        let round: i32 = row.get("review_round");

        let records: Vec<crate::research::ApprovalRecord> = transaction
            .query(
                "SELECT actor_id, actor_role, decision, object_digest, review_round, occurred_at,
                        actor_person
                   FROM audit.case_approval
                  WHERE case_id = $1 AND review_round = $2
                  ORDER BY occurred_at",
                &[&case_id, &round],
            )
            .await?
            .iter()
            .map(|row| crate::research::ApprovalRecord {
                actor_id: row.get("actor_id"),
                actor_role: row.get("actor_role"),
                actor_person: row.get("actor_person"),
                decision: row.get("decision"),
                object_digest: row.get("object_digest"),
                review_round: row.get("review_round"),
                occurred_at: row.get("occurred_at"),
            })
            .collect();

        transaction.commit().await?;
        // Every row is returned, including two approvals by the same person: the record shows
        // what happened. Counting people is `workflow::decide`, which is where the rule lives.
        Ok((round, records))
    }

    /// Revoke a device of this tenant.
    ///
    /// Returns `None` when the device does not belong to this tenant (or does not
    /// exist) - the caller must not be able to tell those apart.
    /// Returns `Some(already_revoked)` otherwise; the call is idempotent.
    pub async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        actor: &str,
        reason: &str,
    ) -> Result<Option<bool>> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;

        let row = transaction
            .query_opt(
                "SELECT status FROM tenant_data.device
                  WHERE id = $1 AND tenant_id = $2",
                &[&device_id, &tenant_id],
            )
            .await?;
        let Some(row) = row else {
            transaction.commit().await?;
            return Ok(None);
        };
        let already: bool = row.get::<_, String>("status") == "revoked";

        if !already {
            transaction
                .execute(
                    "UPDATE tenant_data.device
                        SET status = 'revoked', revoked_at = now()
                      WHERE id = $1 AND tenant_id = $2",
                    &[&device_id, &tenant_id],
                )
                .await?;
        }

        // the audit event is written even for a repeated call: "someone tried to
        // revoke this again at time X" is information worth keeping
        transaction
                .execute(
                    "INSERT INTO audit.audit_event
                        (id, tenant_id, actor_type, action, object_type, object_id, detail)
                     VALUES (gen_random_uuid(), $1, 'admin', 'device.revoked',
                             'device', $2, jsonb_build_object('actor', $3::text, 'reason', $4::text))",
                    &[&tenant_id, &device_id, &actor.to_string(), &reason.to_string()],
                )
                .await?;

        transaction.commit().await?;
        Ok(Some(already))
    }

    // ---------------------------------------------------------------- public feed
    /// Published records after a cursor. The `approved` filter lives in the database
    /// function, so this caller cannot forget it.
    pub async fn public_records(
        &self,
        after_seq: i64,
        limit: i32,
    ) -> Result<Vec<(crate::intelligence::PublicRecord, i64)>> {
        let client = self.connection().await?;
        let rows = client
            .query(
                "SELECT id, kind, product, version_scope, confidence, valid_from,
                        valid_until, published_at, seq
                   FROM public_intel.records_after($1, $2)",
                &[&after_seq, &limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| {
                (
                    crate::intelligence::PublicRecord {
                        id: row.get("id"),
                        kind: row.get("kind"),
                        product: row.get("product"),
                        version_scope: row.get("version_scope"),
                        confidence: row.get("confidence"),
                        valid_from: row.get("valid_from"),
                        valid_until: row.get("valid_until"),
                        published_at: row.get("published_at"),
                    },
                    row.get("seq"),
                )
            })
            .collect())
    }

    /// One published record, or `None` - a draft is indistinguishable from a missing id.
    pub async fn public_record(
        &self,
        record_id: Uuid,
    ) -> Result<Option<crate::intelligence::PublicRecord>> {
        let client = self.connection().await?;
        let rows = client
            .query(
                "SELECT id, kind, product, version_scope, confidence, valid_from,
                        valid_until, published_at
                   FROM public_intel.intelligence_record
                  WHERE id = $1 AND review_state = 'approved'",
                &[&record_id],
            )
            .await?;
        Ok(rows.first().map(|row| crate::intelligence::PublicRecord {
            id: row.get("id"),
            kind: row.get("kind"),
            product: row.get("product"),
            version_scope: row.get("version_scope"),
            confidence: row.get("confidence"),
            valid_from: row.get("valid_from"),
            valid_until: row.get("valid_until"),
            published_at: row.get("published_at"),
        }))
    }

    // ---------------------------------------------------------------- enrollment

    /// Create a single-use invitation. Only the hash of the secret is stored.
    pub async fn create_invitation(
        &self,
        tenant_id: Uuid,
        secret_hash: &str,
        created_by: &str,
        label: &str,
        valid_minutes: i64,
    ) -> Result<(Uuid, chrono::DateTime<chrono::Utc>)> {
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let row = transaction
            .query_one(
                "INSERT INTO tenant_data.device_enrollment
                    (id, tenant_id, secret_hash, created_by, expires_at)
                 VALUES (gen_random_uuid(), $1, $2, $3, now() + make_interval(mins => $4))
                 RETURNING id, expires_at",
                &[
                    &tenant_id,
                    &secret_hash.to_string(),
                    &format!("{created_by}:{label}"),
                    &(valid_minutes as i32),
                ],
            )
            .await?;
        let result = (row.get("id"), row.get("expires_at"));
        transaction.commit().await?;
        Ok(result)
    }

    /// Resolve an invitation secret to (tenant, enrollment) if it is still usable.
    async fn resolve_invitation(&self, secret_hash: &str) -> Result<Option<(Uuid, Uuid)>> {
        let client = match self.pool().get().await {
            Ok(client) => client,
            // a pool that cannot be reached must not read as "invitation unknown"
            Err(_) => return Err(Error::Database("pool unavailable".to_string())),
        };
        let rows = client
            .query(
                "SELECT enrollment_id, tenant_id, expired, used
                   FROM tenant_data.resolve_enrollment($1)",
                &[&secret_hash.to_string()],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if row.get::<_, bool>("expired") || row.get::<_, bool>("used") {
            return Ok(None);
        }
        Ok(Some((row.get("tenant_id"), row.get("enrollment_id"))))
    }

    /// Consume one attempt and store the challenge.
    ///
    /// The public key is validated here, not only in the HTTP handler: a database layer
    /// that stores whatever string it is handed would let any future caller (a job, a
    /// second endpoint, a test) bind a value that is not a key at all. The review found
    /// exactly that - the existing tests bound `pk-<uuid>` values.
    pub async fn claim_invitation(
        &self,
        secret_hash: &str,
        challenge: &str,
        public_key: &str,
    ) -> Result<Option<(Uuid, chrono::DateTime<chrono::Utc>)>> {
        if crate::enrollment::parse_public_key(public_key).is_none() {
            return Err(Error::Validation(
                "public_key must be a strong base64 Ed25519 key".to_string(),
            ));
        }
        let Some((tenant_id, _)) = self.resolve_invitation(secret_hash).await? else {
            return Ok(None);
        };

        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let claimed = transaction
            .query_opt(
                "SELECT enrollment_id, tenant_id FROM tenant_data.claim_enrollment($1, $2, $3, 5, $4)",
                &[&secret_hash.to_string(), &challenge.to_string(), &tenant_id, &public_key.to_string()],
            )
            .await?;
        let Some(row) = claimed else {
            transaction.commit().await?;
            return Ok(None);
        };
        let enrollment_id: Uuid = row.get("enrollment_id");
        let expiry = transaction
            .query_one(
                "SELECT expires_at FROM tenant_data.device_enrollment WHERE id = $1",
                &[&enrollment_id],
            )
            .await?;
        let expires_at = expiry.get("expires_at");
        transaction.commit().await?;
        Ok(Some((enrollment_id, expires_at)))
    }

    /// The public key stored on an invitation at claim time.
    ///
    /// `None` for unknown, expired or used invitations - the caller must not be able to
    /// tell those apart.
    pub async fn enrollment_public_key(&self, secret_hash: &str) -> Result<Option<String>> {
        let Some((tenant_id, enrollment_id)) = self.resolve_invitation(secret_hash).await? else {
            return Ok(None);
        };
        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let row = transaction
            .query_one(
                "SELECT public_key FROM tenant_data.device_enrollment WHERE id = $1",
                &[&enrollment_id],
            )
            .await?;
        let key: Option<String> = row.get("public_key");
        transaction.commit().await?;
        Ok(key)
    }

    /// Finalise with the challenge, the verified fingerprint and the proven public key.
    pub async fn complete_enrollment(
        &self,
        secret_hash: &str,
        challenge: &str,
        fingerprint: &str,
        client_version: &str,
    ) -> Result<Option<crate::enrollment::Enrolled>> {
        let Some((tenant_id, enrollment_id)) = self.resolve_invitation(secret_hash).await? else {
            return Ok(None);
        };
        let device_id = Uuid::new_v4();

        let mut client = self.connection().await?;
        let transaction = client.transaction().await?;
        set_tenant(&transaction, tenant_id).await?;
        let result = transaction
            .query_opt(
                // six arguments, as M2 requires; the public key is read by the database
                // function from the invitation it consumes, not passed by the caller
                "SELECT * FROM tenant_data.finalize_enrollment_with_challenge($1,$2,$3,$4,$5,$6)",
                &[
                    &enrollment_id,
                    &tenant_id,
                    &device_id,
                    &fingerprint.to_string(),
                    &client_version.to_string(),
                    &challenge.to_string(),
                ],
            )
            .await?;
        let Some(row) = result else {
            transaction.commit().await?;
            return Ok(None);
        };
        let bound: Uuid = row.get("device_id");
        transaction.commit().await?;

        Ok(Some(crate::enrollment::Enrolled {
            device_id: bound,
            tenant_id,
            status: "active".to_string(),
        }))
    }

    async fn connection(&self) -> Result<deadpool_postgres::Client> {
        self.pool
            .get()
            .await
            .map_err(|error| Error::Database(format!("pool exhausted: {error}")))
    }
}

/// Set the tenant for the current transaction. `true` makes it transaction-local,
/// so a pooled connection never carries a tenant into the next request.
async fn set_tenant(
    transaction: &deadpool_postgres::Transaction<'_>,
    tenant_id: Uuid,
) -> Result<()> {
    transaction
        .execute(
            "SELECT set_config('app.tenant_id', $1, true)",
            &[&tenant_id.to_string()],
        )
        .await?;
    Ok(())
}

fn device_from_row(row: &tokio_postgres::Row) -> Device {
    let status: String = row.get("status");
    Device {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        public_key_fingerprint: row.get("public_key_fingerprint"),
        client_version: row.get("client_version"),
        status: if status == "revoked" {
            DeviceStatus::Revoked
        } else {
            DeviceStatus::Active
        },
        created_at: row.get("created_at"),
        revoked_at: row.get("revoked_at"),
    }
}
