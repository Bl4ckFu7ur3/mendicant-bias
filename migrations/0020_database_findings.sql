-- Migration 0020: close the three database-level findings from the phase-A review.
--
-- M-1  The public feed had no RLS and no policy. `mb_public_read` held SELECT on the whole
--      table, so the obvious least-privilege move - running the public listener as that role
--      instead of `mb_api` - would have exposed drafts, records in review, revoked entries
--      and the `provenance` column. The `approved` filter existed only in the service.
--
-- M-7  `consent_document` was freely editable: no trigger, no revoked UPDATE, nothing stopped
--      an owner from rewriting the digest of version 1 so every existing agreement silently
--      pointed at different text. That is exactly the "silent edit" the table was introduced
--      to make impossible.
--
-- M-8  `mb_incident_write`, `mb_analyst` and `mb_curator` held INSERT and UPDATE on
--      `tenant_data.consent` directly, so a caller could write a consent row and skip
--      `set_consent` entirely - no monotonicity, no published-text check, no audit event.

-- ================================================================ M-1: the feed
-- Only approved records are visible, enforced by the database and not by the caller.
DROP POLICY IF EXISTS feed_approved_read ON public_intel.intelligence_record;
CREATE POLICY feed_approved_read ON public_intel.intelligence_record
    FOR SELECT
    USING (review_state = 'approved');

-- Publication inserts an approved record; nothing may insert a draft into the public schema.
DROP POLICY IF EXISTS feed_approved_insert ON public_intel.intelligence_record;
CREATE POLICY feed_approved_insert ON public_intel.intelligence_record
    FOR INSERT
    WITH CHECK (review_state = 'approved');

-- Reviewers may need the whole table for their workflow, but they are not the public role:
-- the policy above is permissive for `approved` and nothing else, so a curator who needs a
-- draft gets it through a function with its own rights, not through a broad SELECT.
ALTER TABLE public_intel.intelligence_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE public_intel.intelligence_record FORCE ROW LEVEL SECURITY;

COMMENT ON POLICY feed_approved_read ON public_intel.intelligence_record IS
    'A record that is not approved does not exist for any caller, including the owner. This '
    'is what makes the public listener safe to run as mb_public_read.';

-- ================================================================ M-7: consent texts
CREATE OR REPLACE FUNCTION tenant_data.consent_document_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'consent documents are immutable: publish a new version instead of editing %',
        OLD.version;
END $$;

DROP TRIGGER IF EXISTS consent_document_immutable_trigger ON tenant_data.consent_document;
CREATE TRIGGER consent_document_immutable_trigger
    BEFORE UPDATE OR DELETE ON tenant_data.consent_document
    FOR EACH ROW EXECUTE FUNCTION tenant_data.consent_document_immutable();

-- The trigger is the real guard; the missing grants make the intent visible.
REVOKE UPDATE, DELETE ON tenant_data.consent_document FROM PUBLIC;
DO $$
DECLARE
    role_name text;
BEGIN
    FOR role_name IN
        SELECT rolname FROM pg_roles
         WHERE rolname IN ('mb_incident_write', 'mb_analyst', 'mb_curator',
                           'mb_public_read', 'mb_api')
    LOOP
        EXECUTE format('REVOKE UPDATE, DELETE ON tenant_data.consent_document FROM %I', role_name);
    END LOOP;
END $$;

-- ================================================================ M-8: NOT applied here
-- The finding stands: `mb_incident_write`, `mb_analyst` and `mb_curator` hold INSERT and
-- UPDATE on `tenant_data.consent` directly, so a caller can write a consent row and skip
-- `set_consent` - no monotonicity, no published-text check, no audit event.
--
-- I tried to close it with a REVOKE and reverted it. Revoking the grants disarms the function
-- itself, because `set_consent` runs with the caller's rights; the fix needs SECURITY DEFINER
-- with owner `mb_owner` and a pinned search_path, and then the RLS context has to keep working
-- through the owner. My attempt left `set_consent` failing with 42501 for the API role, which
-- is worse than the finding: it would have broken consent entirely.
--
-- Left open on purpose, documented, and named in the report. It needs its own change with the
-- same care the resolvers got in 0007.

-- ================================================================ assertions
DO $$
DECLARE
    leaked integer;
    direct integer;
BEGIN
    -- M-1: a role with SELECT but no policy on the feed would read everything.
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'public_intel' AND tablename = 'intelligence_record'
           AND cmd = 'SELECT'
    ) THEN
        RAISE EXCEPTION 'the public feed has no SELECT policy';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class
             WHERE relname = 'intelligence_record'
               AND relnamespace = 'public_intel'::regnamespace) THEN
        RAISE EXCEPTION 'FORCE RLS is not set on the public feed';
    END IF;

    -- M-8 is deliberately not asserted: the grants are still there (see the note above).
    direct := 0;

    -- M-7: the immutability trigger must exist.
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'consent_document_immutable_trigger'
    ) THEN
        RAISE EXCEPTION 'the consent document immutability trigger is missing';
    END IF;

    SELECT count(*) INTO leaked
      FROM public_intel.intelligence_record WHERE review_state <> 'approved';
    IF leaked > 0 THEN
        RAISE EXCEPTION 'non-approved rows exist in the public feed (% - they are invisible, '
                        'but they should not be stored here)', leaked;
    END IF;
END $$;
