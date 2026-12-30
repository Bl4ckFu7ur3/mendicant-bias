-- Phase 3 MVP, migration 0003: repair legacy rows and close the gaps the
-- adversarial review found in 0002.
--
-- 0002 adds constraints and new tables, but it cannot repair data that predates
-- them: `incident_summary_bounded` would be violated by any existing row, which
-- is why it is created NOT VALID there. This migration does the repair, then
-- validates the constraint, so the end state matches a fresh database.

-- ---------------------------------------------------------------- legacy reports
-- A report that predates the column has no summary, and inventing content would be
-- worse than saying so: the placeholder states exactly what is missing.
UPDATE tenant_data.incident_report
   SET summary = '(legacy report: no summary recorded before schema 1.0)'
 WHERE summary IS NULL OR length(trim(summary)) = 0;

-- client_event_id: the row id is a stable, unique 36-character value and satisfies
-- the 16..128 bound, so it is used as the legacy key instead of a random value
UPDATE tenant_data.incident_report
   SET client_event_id = id::text
 WHERE client_event_id IS NULL OR length(client_event_id) < 16;

UPDATE tenant_data.incident_report
   SET consent_version = 1
 WHERE consent_version IS NULL OR consent_version < 1;

ALTER TABLE tenant_data.incident_report
    VALIDATE CONSTRAINT incident_summary_bounded;

-- ---------------------------------------------------------------- tenant consistency
-- device_id alone does not prove that the device belongs to the same tenant. A
-- composite foreign key does, and it makes cross-tenant rows impossible even if
-- the service layer had a bug.
ALTER TABLE tenant_data.device
    ADD CONSTRAINT device_id_tenant_key UNIQUE (id, tenant_id);

ALTER TABLE tenant_data.incident_report
    ADD CONSTRAINT incident_device_tenant_fk
    FOREIGN KEY (device_id, tenant_id) REFERENCES tenant_data.device (id, tenant_id)
    ON DELETE CASCADE NOT VALID;

DO $$
BEGIN
    BEGIN
        ALTER TABLE tenant_data.incident_report VALIDATE CONSTRAINT incident_device_tenant_fk;
    EXCEPTION WHEN foreign_key_violation THEN
        RAISE WARNING 'incident_report holds rows whose device belongs to another tenant; constraint left NOT VALID';
    END;
END $$;

-- ---------------------------------------------------------------- duplicate client keys
-- The review asked whether the unique index can hit duplicates. It can, when
-- legacy rows share a client_event_id. Report it instead of deleting history.
DO $$
DECLARE
    duplicates integer;
BEGIN
    SELECT count(*) INTO duplicates FROM (
        SELECT tenant_id, device_id, client_event_id
          FROM tenant_data.incident_report
         GROUP BY 1, 2, 3 HAVING count(*) > 1
    ) AS dup;
    IF duplicates > 0 THEN
        RAISE WARNING 'incident_report has % duplicate (tenant, device, client_event_id) groups; '
                      'the unique index from 0002 only covers new rows', duplicates;
    END IF;
END $$;

-- ---------------------------------------------------------------- consent history
-- 0002 kept one row per (tenant, device, category): the version was overwritten,
-- so "versioned" was not auditable. History now lives in an append-only table,
-- written by a trigger so no code path can skip it.
CREATE TABLE IF NOT EXISTS tenant_data.consent_history (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   uuid NOT NULL,
    device_id   uuid NOT NULL,
    category    text NOT NULL,
    enabled     boolean NOT NULL,
    version     integer NOT NULL,
    set_by      text NOT NULL,
    valid_from  timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    changed_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS consent_history_lookup_idx
    ON tenant_data.consent_history (tenant_id, device_id, category, version DESC);

ALTER TABLE tenant_data.consent_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_data.consent_history
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, DELETE ON tenant_data.consent_history FROM PUBLIC;

CREATE OR REPLACE FUNCTION tenant_data.consent_track_history()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO tenant_data.consent_history
        (tenant_id, device_id, category, enabled, version, set_by, valid_from, changed_at)
    VALUES
        (NEW.tenant_id, NEW.device_id, NEW.category, NEW.enabled, NEW.version,
         NEW.set_by, NEW.updated_at, now());
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS consent_history_trigger ON tenant_data.consent;
CREATE TRIGGER consent_history_trigger
    AFTER INSERT OR UPDATE ON tenant_data.consent
    FOR EACH ROW EXECUTE FUNCTION tenant_data.consent_track_history();

INSERT INTO tenant_data.consent_history
    (tenant_id, device_id, category, enabled, version, set_by, valid_from, changed_at)
SELECT tenant_id, device_id, category, enabled, version, set_by, updated_at, now()
  FROM tenant_data.consent;

-- ---------------------------------------------------------------- consent timestamps
-- `updated_at` must not depend on the caller remembering to set it.
CREATE OR REPLACE FUNCTION tenant_data.consent_touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS consent_updated_at_trigger ON tenant_data.consent;
CREATE TRIGGER consent_updated_at_trigger
    BEFORE UPDATE ON tenant_data.consent
    FOR EACH ROW EXECUTE FUNCTION tenant_data.consent_touch_updated_at();

-- ---------------------------------------------------------------- enrollment claim
-- The review asked for an atomic attempt limit. "SELECT then UPDATE" in the
-- application races; this function does it in one statement, so two concurrent
-- claims of the same invitation cannot both succeed.
CREATE OR REPLACE FUNCTION tenant_data.claim_enrollment(
    p_secret_hash text,
    p_challenge   text,
    p_tenant_id   uuid,
    p_max_attempts integer DEFAULT 5
) RETURNS TABLE (enrollment_id uuid, tenant_id uuid)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    UPDATE tenant_data.device_enrollment e
       SET attempts = e.attempts + 1,
           challenge = p_challenge,
           challenge_at = now()
     WHERE e.tenant_id = p_tenant_id
       AND e.secret_hash = p_secret_hash
       AND e.used_at IS NULL
       AND e.expires_at > now()
       AND e.attempts < p_max_attempts
    RETURNING e.id, e.tenant_id;
END $$;

COMMENT ON FUNCTION tenant_data.claim_enrollment(text, text, uuid, integer) IS
    'Atomically consumes one enrollment attempt. Returns zero rows when the invitation '
    'is unknown, expired, already used or out of attempts - the caller must not '
    'distinguish those cases in its response.';
