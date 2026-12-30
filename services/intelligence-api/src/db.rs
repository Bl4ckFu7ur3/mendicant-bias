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
                "SELECT version, enabled, updated_at FROM tenant_data.set_consent($1,$2,$3,$4,$5,$6)",
                &[&tenant_id, &device_id, &category, &enabled, &version, &set_by],
            )
            .await?;

        let state = crate::consent::ConsentState {
            category: category.to_string(),
            enabled: row.get("enabled"),
            version: row.get("version"),
            set_by: set_by.to_string(),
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
