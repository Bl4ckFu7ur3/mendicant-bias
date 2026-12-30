-- Phase 3 MVP, migration 0002: align the incident table with the confirmed
-- request schema and add the slice C tables (consent, enrollment, idempotency).
--
-- Why additive instead of editing 0001: 0001 is already applied on every CI run
-- and on any developer database. Rewriting an applied migration is how schemas
-- silently diverge between environments.
--
-- Schema source: schemas/incidents/incident-report.create.schema.json as
-- confirmed by the partner agent's decision supplement.

-- ---------------------------------------------------------------- incident shape
ALTER TABLE tenant_data.incident_report
    ADD COLUMN IF NOT EXISTS occurred_at     timestamptz,
    ADD COLUMN IF NOT EXISTS summary         text,
    ADD COLUMN IF NOT EXISTS client_event_id text,
    ADD COLUMN IF NOT EXISTS consent_version integer;

-- existing rows (test data only) inherit the receipt time as a stand-in
UPDATE tenant_data.incident_report
   SET occurred_at = COALESCE(occurred_at, event_window_from, received_at),
       summary = COALESCE(summary, ''),
       client_event_id = COALESCE(client_event_id, id::text),
       consent_version = COALESCE(consent_version, 1)
 WHERE occurred_at IS NULL OR summary IS NULL
    OR client_event_id IS NULL OR consent_version IS NULL;

ALTER TABLE tenant_data.incident_report
    ALTER COLUMN occurred_at SET NOT NULL,
    ALTER COLUMN summary SET NOT NULL,
    ALTER COLUMN client_event_id SET NOT NULL,
    ALTER COLUMN consent_version SET NOT NULL,
    -- NOT VALID: existing rows predate the column and cannot satisfy the bound.
    -- 0003_legacy_repair.sql repairs them and validates the constraint. Adding it
    -- as VALID here aborts the whole migration on any database that already holds
    -- incident rows - reproduced against a seeded database.
    ADD CONSTRAINT incident_summary_bounded CHECK (length(summary) BETWEEN 1 AND 2000) NOT VALID,
    ADD CONSTRAINT incident_client_event_id_bounded
        CHECK (char_length(client_event_id) BETWEEN 16 AND 128),
    ADD CONSTRAINT incident_consent_version_positive CHECK (consent_version >= 1);

-- the old window columns and the client-supplied confidence are gone: the schema
-- carries `occurred_at`, and a device does not get to score its own report
ALTER TABLE tenant_data.incident_report
    DROP COLUMN IF EXISTS event_window_from,
    DROP COLUMN IF EXISTS event_window_to,
    DROP COLUMN IF EXISTS source_confidence,
    -- client_rule and the old jsonb consent block are superseded: the request
    -- schema carries no rule metadata, and consent is now its own versioned table
    DROP COLUMN IF EXISTS client_rule,
    DROP COLUMN IF EXISTS consent;

-- tenant-scoped idempotency: the same client_event_id from the same device must
-- not create a second report, and the same id with a different body is a conflict
CREATE UNIQUE INDEX IF NOT EXISTS incident_client_event_idx
    ON tenant_data.incident_report (tenant_id, device_id, client_event_id);

-- ---------------------------------------------------------------- consent
-- Consent is a server-side, versioned record, never a request field.
CREATE TABLE IF NOT EXISTS tenant_data.consent (
    tenant_id   uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    device_id   uuid NOT NULL REFERENCES tenant_data.device(id) ON DELETE CASCADE,
    category    text NOT NULL CHECK (category IN ('security_event', 'process_metadata',
                                                  'network_metadata', 'package_inventory')),
    enabled     boolean NOT NULL DEFAULT false,
    version     integer NOT NULL CHECK (version >= 1),
    set_by      text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz,
    revoked_at  timestamptz,
    PRIMARY KEY (tenant_id, device_id, category)
);

ALTER TABLE tenant_data.consent ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_data.consent
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------- enrollment
-- Only a hash of the invitation secret is stored; the secret itself is returned
-- once and never persisted.
CREATE TABLE IF NOT EXISTS tenant_data.device_enrollment (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    secret_hash   text NOT NULL,
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    attempts      integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    challenge     text,
    challenge_at  timestamptz,
    CONSTRAINT enrollment_expiry_sane CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS device_enrollment_hash_idx
    ON tenant_data.device_enrollment (tenant_id, secret_hash);

ALTER TABLE tenant_data.device_enrollment ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_data.device_enrollment
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------- device certificate
-- The SHA-256 fingerprint of the enrolled client certificate. Identity is the
-- certificate, never a request header.
ALTER TABLE tenant_data.device
    ADD COLUMN IF NOT EXISTS certificate_fingerprint text;

CREATE UNIQUE INDEX IF NOT EXISTS device_certificate_idx
    ON tenant_data.device (certificate_fingerprint)
    WHERE certificate_fingerprint IS NOT NULL;

GRANT SELECT, INSERT, UPDATE ON tenant_data.consent TO mb_incident_write, mb_analyst;
GRANT SELECT, INSERT, UPDATE ON tenant_data.device_enrollment TO mb_incident_write;
