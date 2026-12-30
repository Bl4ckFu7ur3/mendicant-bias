-- Phase 3 MVP, migration 0001: schemas, roles, tables, row level security.
--
-- Separation is structural, not a convention:
--   public_intel  reviewed, shareable intelligence (readable by a public role)
--   tenant_data   devices, incident submissions, research cases (tenant-scoped)
--   audit         approval and security events (append-only)
--
-- Every tenant-owned row carries a non-null tenant_id, enforced by the service
-- layer and by RLS. A missing app.tenant_id setting makes the policy return no
-- rows (fail closed), it never widens access.

CREATE SCHEMA IF NOT EXISTS public_intel;
CREATE SCHEMA IF NOT EXISTS tenant_data;
CREATE SCHEMA IF NOT EXISTS audit;

-- ---------------------------------------------------------------- roles
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_public_read') THEN
        CREATE ROLE mb_public_read NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_incident_write') THEN
        CREATE ROLE mb_incident_write NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_analyst') THEN
        CREATE ROLE mb_analyst NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_curator') THEN
        CREATE ROLE mb_curator NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public_intel FROM PUBLIC;
REVOKE ALL ON SCHEMA tenant_data FROM PUBLIC;
REVOKE ALL ON SCHEMA audit FROM PUBLIC;

GRANT USAGE ON SCHEMA public_intel TO mb_public_read, mb_incident_write, mb_analyst, mb_curator;
-- the public role has no USAGE on tenant_data at all: not even a filtered read
GRANT USAGE ON SCHEMA tenant_data TO mb_incident_write, mb_analyst, mb_curator;
GRANT USAGE ON SCHEMA audit TO mb_analyst, mb_curator;

-- ---------------------------------------------------------------- tenant
CREATE TABLE tenant_data.tenant (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenant_data.device (
    id                     uuid PRIMARY KEY,
    tenant_id              uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    public_key_fingerprint text NOT NULL,
    client_version         text NOT NULL,
    status                 text NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active', 'revoked')),
    created_at             timestamptz NOT NULL DEFAULT now(),
    revoked_at             timestamptz,
    -- a revoked device must carry the revocation time
    CONSTRAINT device_revoked_consistency
        CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    -- no hostname, no user name: the identity is the key fingerprint
    UNIQUE (tenant_id, public_key_fingerprint)
);

CREATE INDEX device_tenant_idx ON tenant_data.device (tenant_id);

-- ---------------------------------------------------------------- incidents
CREATE TABLE tenant_data.incident_report (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    device_id         uuid NOT NULL REFERENCES tenant_data.device(id) ON DELETE CASCADE,
    category          text NOT NULL,
    schema_version    text NOT NULL,
    event_window_from timestamptz NOT NULL,
    event_window_to   timestamptz NOT NULL,
    -- minimized indicators only; never raw logs, keystrokes or file contents
    indicators        jsonb NOT NULL DEFAULT '{}'::jsonb,
    source_confidence real NOT NULL CHECK (source_confidence BETWEEN 0 AND 1),
    client_rule       jsonb NOT NULL DEFAULT '{}'::jsonb,
    consent           jsonb NOT NULL,
    status            text NOT NULL DEFAULT 'received'
                      CHECK (status IN ('received', 'quarantined', 'triaged',
                                        'researching', 'validation_pending',
                                        'curator_review', 'approved',
                                        'rejected', 'needs_more_evidence')),
    -- normalized, non-sensitive fingerprint for duplicate detection
    dedup_hash        text NOT NULL,
    received_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT incident_window_order CHECK (event_window_from <= event_window_to)
);

CREATE INDEX incident_tenant_idx ON tenant_data.incident_report (tenant_id, received_at DESC);
CREATE UNIQUE INDEX incident_dedup_idx ON tenant_data.incident_report (tenant_id, device_id, dedup_hash);

CREATE TABLE tenant_data.research_case (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    state         text NOT NULL DEFAULT 'triaged'
                  CHECK (state IN ('received', 'quarantined', 'triaged', 'researching',
                                   'validation_pending', 'curator_review', 'approved',
                                   'rejected', 'needs_more_evidence')),
    assigned_role text CHECK (assigned_role IN ('collector', 'researcher',
                                                'pattern_analyst', 'defense_engineer',
                                                'validation_agent', 'curator')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenant_data.case_report (
    case_id   uuid NOT NULL REFERENCES tenant_data.research_case(id) ON DELETE CASCADE,
    report_id uuid NOT NULL REFERENCES tenant_data.incident_report(id) ON DELETE CASCADE,
    PRIMARY KEY (case_id, report_id)
);

-- ---------------------------------------------------------------- public intel
CREATE TABLE public_intel.intelligence_record (
    id              uuid PRIMARY KEY,
    schema_version  text NOT NULL,
    kind            text NOT NULL,
    product         text NOT NULL,
    version_scope   text NOT NULL,
    provenance      jsonb NOT NULL,
    confidence      real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    valid_from      timestamptz NOT NULL,
    valid_until     timestamptz,
    modified_at     timestamptz NOT NULL DEFAULT now(),
    review_state    text NOT NULL DEFAULT 'draft'
                    CHECK (review_state IN ('draft', 'in_review', 'approved', 'revoked')),
    published_at    timestamptz,
    -- monotonic per record family, used for cursor pagination
    seq             bigint GENERATED ALWAYS AS IDENTITY,
    -- deliberately no tenant_id, no device_id, no raw payload column
    CONSTRAINT approved_needs_publish_time
        CHECK ((review_state = 'approved') = (published_at IS NOT NULL))
);

CREATE INDEX intelligence_seq_idx ON public_intel.intelligence_record (seq);
CREATE INDEX intelligence_published_idx ON public_intel.intelligence_record (published_at DESC)
    WHERE review_state = 'approved';

-- ---------------------------------------------------------------- audit
CREATE TABLE audit.approval_event (
    id            uuid PRIMARY KEY,
    object_type   text NOT NULL,
    object_id     uuid NOT NULL,
    actor_id      uuid NOT NULL,
    actor_role    text NOT NULL CHECK (actor_role IN ('analyst', 'curator', 'admin')),
    decision      text NOT NULL CHECK (decision IN ('approve', 'reject', 'request_changes')),
    object_digest text NOT NULL,
    occurred_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit.audit_event (
    id          uuid PRIMARY KEY,
    tenant_id   uuid,
    actor_type  text NOT NULL CHECK (actor_type IN ('device', 'analyst', 'curator',
                                                    'admin', 'ai_worker', 'system')),
    actor_id    uuid,
    action      text NOT NULL,
    object_type text NOT NULL,
    object_id   uuid,
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_event_time_idx ON audit.audit_event (occurred_at DESC);
CREATE INDEX approval_object_idx ON audit.approval_event (object_type, object_id);

-- append-only: no update, no delete
REVOKE UPDATE, DELETE ON audit.audit_event FROM PUBLIC;
REVOKE UPDATE, DELETE ON audit.approval_event FROM PUBLIC;

-- ---------------------------------------------------------------- RLS
ALTER TABLE tenant_data.tenant           ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_data.device           ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_data.incident_report  ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_data.research_case    ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_data.case_report      ENABLE ROW LEVEL SECURITY;

-- current_setting(..., true) returns NULL when unset, and "tenant_id = NULL"
-- is false, so an unset context yields zero rows instead of all rows.
-- USING filters reads, WITH CHECK gates writes. Without WITH CHECK an INSERT is
-- refused (RLS is on, no insert policy) - and a policy without WITH CHECK would
-- let a tenant write rows for another tenant.
CREATE POLICY tenant_isolation ON tenant_data.tenant
    USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON tenant_data.device
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON tenant_data.incident_report
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON tenant_data.research_case
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON tenant_data.case_report
    USING (EXISTS (
        SELECT 1 FROM tenant_data.research_case rc
        WHERE rc.id = case_report.case_id
          AND rc.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    ));

-- ---------------------------------------------------------------- grants
GRANT SELECT ON public_intel.intelligence_record TO mb_public_read;
GRANT SELECT, INSERT ON tenant_data.incident_report TO mb_incident_write;
GRANT SELECT ON tenant_data.device TO mb_incident_write;
GRANT SELECT, INSERT, UPDATE ON tenant_data.research_case TO mb_analyst;
GRANT SELECT, INSERT ON tenant_data.case_report TO mb_analyst;
GRANT SELECT ON tenant_data.incident_report TO mb_analyst;
GRANT SELECT, INSERT ON audit.audit_event TO mb_incident_write, mb_analyst;
GRANT SELECT, INSERT ON audit.approval_event TO mb_curator;
GRANT SELECT ON public_intel.intelligence_record TO mb_analyst, mb_curator;
GRANT INSERT, UPDATE ON public_intel.intelligence_record TO mb_curator;
