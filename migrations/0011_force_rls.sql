-- Migration 0011: make row level security actually apply to the owner.
--
-- The review found the gap and I confirmed it against a running database:
-- `relforcerowsecurity` was false on every tenant table. A table owner - and the
-- migrator and the service share one DSN - bypasses every policy. The promised
-- "RLS as a second layer" was therefore inert in every runnable configuration. It
-- only looked fine because every write test ran as the owner.
--
-- FORCE makes the policies apply to the owner too. That has a price the code must pay:
-- a connection without a tenant context now sees nothing, including the owner's. Every
-- legitimate cross-tenant operation has to go through a SECURITY DEFINER function
-- (the resolvers already do).
--
-- The second half of the finding: the API role was missing grants it needs. The
-- service could not have run as `mb_incident_write` at all - it had no access to
-- schema `audit`, and no INSERT on research_case, case_report or case_approval.

-- ---------------------------------------------------------------- FORCE RLS
-- Forced only where a policy exists. `audit.audit_event` and `audit.approval_event`
-- have no policy of their own - forcing RLS there makes them unreadable rather than
-- safe, because "RLS on, no policy" means "nobody, including the owner".
DO $$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT c.relname AS tablename
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'tenant_data'
           AND c.relkind = 'r'
           AND EXISTS (SELECT 1 FROM pg_policies p
                        WHERE p.schemaname = 'tenant_data' AND p.tablename = c.relname)
    LOOP
        EXECUTE format('ALTER TABLE tenant_data.%I FORCE ROW LEVEL SECURITY', target.tablename);
    END LOOP;
END $$;

-- The public feed is deliberately NOT forced: it is read by a role that must see all
-- approved records without a tenant context. It has no tenant column, so RLS has
-- nothing to filter there.

-- ---------------------------------------------------------------- missing grants
-- The service writes audit events from several code paths; without USAGE on the schema
-- it cannot even resolve the table name.
GRANT USAGE ON SCHEMA audit TO mb_incident_write;
GRANT SELECT, INSERT ON audit.audit_event TO mb_incident_write;

-- quarantine_incident() creates a case and a link as the runtime role.
GRANT SELECT, INSERT, UPDATE ON tenant_data.research_case TO mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.case_report TO mb_incident_write;
GRANT SELECT ON tenant_data.incident_report TO mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.incident_quarantine TO mb_incident_write;

-- the research endpoints read and write approvals
GRANT USAGE ON SCHEMA audit TO mb_analyst, mb_curator;
GRANT SELECT, INSERT ON audit.case_approval TO mb_analyst, mb_curator;
GRANT SELECT, INSERT ON audit.audit_event TO mb_analyst, mb_curator;
GRANT SELECT, UPDATE ON tenant_data.research_case TO mb_analyst, mb_curator;

-- ---------------------------------------------------------------- a login role
-- The API needs a role it can actually log in as. It is a member of the three
-- functional roles rather than a superuser, so FORCE RLS applies to it exactly as it
-- applies to them.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_api') THEN
        -- NOINHERIT would be safer still, but every request would then have to SET ROLE
        -- explicitly; that is a follow-up, not something to smuggle in here.
        CREATE ROLE mb_api LOGIN PASSWORD 'mb_api_local_dev_only';
    END IF;
END $$;

GRANT mb_incident_write TO mb_api;
GRANT mb_analyst TO mb_api;
GRANT mb_curator TO mb_api;

-- ---------------------------------------------------------------- assertions
-- A migration that silently fails to force RLS is the exact failure this migration
-- exists to prevent, so assert the result - for the tables that have a policy.
DO $$
DECLARE
    unforced text;
BEGIN
    SELECT string_agg(c.relname, ', ') INTO unforced
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'tenant_data'
       AND c.relkind = 'r'
       AND EXISTS (SELECT 1 FROM pg_policies p
                    WHERE p.schemaname = 'tenant_data' AND p.tablename = c.relname)
       AND NOT c.relforcerowsecurity;
    IF unforced IS NOT NULL THEN
        RAISE EXCEPTION 'RLS is still not forced on: %', unforced;
    END IF;
END $$;

COMMENT ON ROLE mb_api IS
    'Local development login role for the API. Member of mb_incident_write, mb_analyst '
    'and mb_curator. Not a superuser and not a table owner, so FORCE ROW LEVEL SECURITY '
    'applies to it. The password is a placeholder for local runs only.';

-- ---------------------------------------------------------------- a non-superuser owner
-- FORCE ROW LEVEL SECURITY binds the *owner*. It does not bind a superuser, and the
-- migration role (`postgres`) is one. As long as the tables belong to a superuser,
-- "the service runs as the owner" means "no policy applies" no matter what FORCE says.
--
-- Handing ownership to a dedicated NOLOGIN role is what makes the guarantee real: if
-- someone ever runs the service with the owner's credentials, RLS still applies.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_owner') THEN
        CREATE ROLE mb_owner NOLOGIN;
    END IF;
END $$;

GRANT USAGE, CREATE ON SCHEMA tenant_data TO mb_owner;
GRANT USAGE, CREATE ON SCHEMA audit TO mb_owner;

DO $$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT schemaname, tablename
          FROM pg_tables
         WHERE schemaname IN ('tenant_data', 'audit')
    LOOP
        EXECUTE format('ALTER TABLE %I.%I OWNER TO mb_owner',
                       target.schemaname, target.tablename);
    END LOOP;

    -- The resolvers keep mb_resolver: that role exists so identity lookup is a
    -- separate, minimal privilege. Reassigning them to mb_owner here would silently
    -- undo the whole SECURITY DEFINER hardening from 0007 - which is exactly what
    -- happened on the first attempt and what the consent test caught.
    FOR target IN
        SELECT n.nspname, p.proname, pg_get_function_identity_arguments(p.oid) AS args
          FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'tenant_data'
           AND p.proname NOT LIKE 'resolve\_%'
           AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = 'mb_resolver')
    LOOP
        EXECUTE format('ALTER FUNCTION %I.%I(%s) OWNER TO mb_owner',
                       target.nspname, target.proname, target.args);
    END LOOP;
END $$;

-- The resolvers keep their own owner on purpose: mb_resolver exists so that identity
-- lookup is a separate, minimal privilege. Giving it to mb_owner would undo that.

-- Assertion: the owner must not be able to bypass RLS.
DO $$
DECLARE
    super_owner text;
BEGIN
    SELECT string_agg(DISTINCT r.rolname, ', ') INTO super_owner
      FROM pg_tables t
      JOIN pg_class c ON c.relname = t.tablename
                     AND c.relnamespace = quote_ident(t.schemaname)::regnamespace
      JOIN pg_roles r ON r.oid = c.relowner
     WHERE t.schemaname IN ('tenant_data', 'audit')
       AND r.rolsuper;
    IF super_owner IS NOT NULL THEN
        RAISE EXCEPTION 'a superuser still owns RLS-protected tables: %', super_owner;
    END IF;
END $$;

-- ---------------------------------------------------------------- complete grant matrix
-- Derived from the statements db.rs actually runs, not from guesswork. The review found
-- the gaps by comparing the two; this is that comparison made explicit.
--
--   insert_tenant_and_device   INSERT tenant, INSERT/SELECT device
--   insert_incident            INSERT incident_report
--   quarantine_incident        INSERT research_case, INSERT case_report, INSERT audit_event
--   list_consents/active_*     SELECT consent
--   set_consent()              INSERT/UPDATE consent, INSERT audit_event
--   revoke_device              SELECT/UPDATE device, INSERT audit_event
--   create_invitation          INSERT device_enrollment
--   claim/complete_enrollment  SELECT/UPDATE device_enrollment, INSERT/UPDATE device
--   list_cases/get_case        SELECT research_case, case_report
--   transition_case            UPDATE research_case, INSERT audit_event
--   record_approval            SELECT/INSERT case_approval

GRANT SELECT, INSERT ON tenant_data.tenant TO mb_incident_write;
GRANT SELECT, INSERT, UPDATE ON tenant_data.device TO mb_incident_write;
GRANT SELECT, INSERT, UPDATE ON tenant_data.device_enrollment TO mb_incident_write;
GRANT SELECT, INSERT, UPDATE ON tenant_data.consent TO mb_incident_write;
GRANT SELECT ON tenant_data.consent_history TO mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.incident_report TO mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.incident_quarantine TO mb_incident_write;
GRANT SELECT, INSERT, UPDATE ON tenant_data.research_case TO mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.case_report TO mb_incident_write;

-- The history trigger writes into consent_history. The application must NOT get INSERT
-- on that table - a history an application can write is a history an application can
-- forge. The trigger function therefore runs as its owner (SECURITY DEFINER), which is
-- the same pattern the resolvers use: a narrow, named capability instead of a broad
-- table grant.
ALTER FUNCTION tenant_data.consent_track_history() SECURITY DEFINER;
ALTER FUNCTION tenant_data.consent_touch_updated_at() SECURITY DEFINER;

-- A SECURITY DEFINER function still runs under FORCE RLS as its owner, and an audit
-- trigger fires in contexts where app.tenant_id is not set. `row_security = off` cannot
-- help here: PostgreSQL refuses it for an owner whose table has FORCE RLS ("query would
-- be affected by a row-level security policy").
--
-- The honest solution is an explicit INSERT policy for the owner role. It is narrow by
-- construction: mb_owner is NOLOGIN, is not a member of any API role, and reaches this
-- table only through the trigger.
DROP POLICY IF EXISTS audit_trigger_writes ON tenant_data.consent_history;
CREATE POLICY audit_trigger_writes ON tenant_data.consent_history
    FOR INSERT TO mb_owner
    WITH CHECK (true);

-- Sequences: `consent_history.id` is GENERATED ALWAYS AS IDENTITY, and the history
-- trigger inserts into it on every consent change. Without USAGE on that sequence the
-- INSERT fails with 42501 - a failure that only appears once the trigger fires, which is
-- why a plain table-grant review misses it.
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant_data TO mb_incident_write;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant_data TO mb_analyst, mb_curator;

-- future sequences inherit the same rights
ALTER DEFAULT PRIVILEGES FOR ROLE mb_owner IN SCHEMA tenant_data
    GRANT USAGE, SELECT ON SEQUENCES TO mb_incident_write, mb_analyst, mb_curator;

-- The analyst role reads and moves cases; the curator role also approves. Both see
-- consent state and the audit trail they write.
GRANT SELECT ON tenant_data.tenant TO mb_analyst, mb_curator;
GRANT SELECT ON tenant_data.device TO mb_analyst, mb_curator;
GRANT SELECT ON tenant_data.incident_report TO mb_analyst, mb_curator;
GRANT SELECT, INSERT, UPDATE ON tenant_data.consent TO mb_analyst, mb_curator;
GRANT SELECT ON tenant_data.consent_history TO mb_analyst, mb_curator;
GRANT SELECT, UPDATE ON tenant_data.research_case TO mb_analyst, mb_curator;
GRANT SELECT, INSERT ON tenant_data.case_report TO mb_analyst, mb_curator;
GRANT SELECT, INSERT ON audit.case_approval TO mb_analyst, mb_curator;
GRANT SELECT, INSERT ON audit.audit_event TO mb_analyst, mb_curator;

-- mb_api is a member of all three; it must not be a superuser and must not own tables,
-- so FORCE RLS applies to it exactly as to anyone else.
