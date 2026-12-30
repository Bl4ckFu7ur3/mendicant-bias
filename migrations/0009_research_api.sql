-- Migration 0009: research roles and the approval trail.
--
-- The workflow state machine already exists in code (`workflow.rs`), but nothing
-- calls it. Two things are missing for the research API:
--
-- 1. an `analyst` role - someone who may move a case but may not approve it;
-- 2. a place to record approvals that is separate from the case row, so "two
--    distinct curators" can be checked against evidence rather than a counter.

-- ---------------------------------------------------------------- roles
-- A separate CHECK constraint can only be replaced by dropping it, and its
-- generated name is not stable, so find it first.
DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT conname INTO constraint_name
      FROM pg_constraint
     WHERE conrelid = 'tenant_data.admin_certificate'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%consent_admin%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE tenant_data.admin_certificate DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

ALTER TABLE tenant_data.admin_certificate
    ADD CONSTRAINT admin_certificate_role_check
    CHECK (role IN ('consent_admin', 'analyst', 'curator'));

-- ---------------------------------------------------------------- approvals
-- One row per decision. `object_digest` binds the approval to the exact artifact
-- that was reviewed, so an approval cannot be replayed against a changed case.
CREATE TABLE IF NOT EXISTS audit.case_approval (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL,
    case_id       uuid NOT NULL REFERENCES tenant_data.research_case(id) ON DELETE CASCADE,
    actor_id      text NOT NULL,          -- admin certificate fingerprint prefix
    actor_role    text NOT NULL CHECK (actor_role IN ('analyst', 'curator')),
    decision      text NOT NULL CHECK (decision IN ('approve', 'reject', 'request_changes')),
    object_digest text NOT NULL,
    occurred_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS case_approval_case_idx
    ON audit.case_approval (case_id, occurred_at);

-- append-only: an approval that can be edited is not an approval
REVOKE UPDATE, DELETE ON audit.case_approval FROM PUBLIC;

ALTER TABLE audit.case_approval ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit.case_approval
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------- case listing
-- Listing is by tenant and state; the index keeps it from being a scan.
CREATE INDEX IF NOT EXISTS research_case_tenant_state_idx
    ON tenant_data.research_case (tenant_id, state, created_at DESC);

-- ---------------------------------------------------------------- audit of transitions
-- The transition endpoint writes here, in the same transaction as the state change.
COMMENT ON TABLE audit.case_approval IS
    'Append-only record of who approved what. The publication rule (two distinct '
    'curators for stable) is checked against these rows, not against a counter on '
    'the case.';
