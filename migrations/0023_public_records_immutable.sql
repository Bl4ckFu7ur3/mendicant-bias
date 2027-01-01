-- Migration 0023: a published record's content cannot be changed.
--
-- Review finding N-6. `mb_curator` (and `mb_api` through it) held UPDATE on
-- `public_intel.intelligence_record`, so a published entry could be rewritten in place. The
-- "irreversible feed" was a convention, not a property - and a feed whose entries can change
-- after publication is worthless as evidence: two readers who fetched the same record id at
-- different times could hold different content, with nothing recording that it changed.
--
-- Two different things are being protected, and they must not be confused:
--
--   * the **content** of a published record (kind, product, version scope, provenance,
--     confidence, validity, publication time, source case) - never changeable;
--   * its **review state** - a record may be withdrawn, and a withdrawal is not an edit. It is
--     the one transition that has to stay possible, because otherwise a wrong publication could
--     never be corrected.
--
-- So: DELETE is refused outright, and UPDATE is allowed only as approved -> revoked with every
-- content column unchanged. The trigger enforces it for every role, including the owner.

CREATE OR REPLACE FUNCTION public_intel.record_content_is_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'a published intelligence record is never deleted; revoke it (review_state = revoked)';
    END IF;

    -- The one allowed change: withdrawing a published record.
    IF OLD.review_state = 'approved' AND NEW.review_state = 'revoked' THEN
        IF NEW.kind           IS DISTINCT FROM OLD.kind
        OR NEW.product        IS DISTINCT FROM OLD.product
        OR NEW.version_scope  IS DISTINCT FROM OLD.version_scope
        OR NEW.provenance     IS DISTINCT FROM OLD.provenance
        OR NEW.confidence     IS DISTINCT FROM OLD.confidence
        OR NEW.valid_from     IS DISTINCT FROM OLD.valid_from
        OR NEW.valid_until    IS DISTINCT FROM OLD.valid_until
        OR NEW.published_at   IS DISTINCT FROM OLD.published_at
        OR NEW.source_case_id IS DISTINCT FROM OLD.source_case_id
        OR NEW.seq            IS DISTINCT FROM OLD.seq
        THEN
            RAISE EXCEPTION
                'withdrawing a record may not change its content - only review_state';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'a published intelligence record is immutable (attempted % -> %)',
        OLD.review_state, NEW.review_state;
END $$;

DROP TRIGGER IF EXISTS record_immutable_trigger ON public_intel.intelligence_record;
CREATE TRIGGER record_immutable_trigger
    BEFORE UPDATE OR DELETE ON public_intel.intelligence_record
    FOR EACH ROW EXECUTE FUNCTION public_intel.record_content_is_immutable();

-- An UPDATE policy is needed for the withdrawal to reach the trigger at all.
--
-- Without it, RLS filters every row out of the UPDATE and the statement reports "0 rows
-- affected" - a silent refusal that looks like success to the caller and never reaches the
-- trigger. The policy allows a row to be updated while it is approved; the trigger above then
-- decides what may actually change.
DROP POLICY IF EXISTS feed_approved_update ON public_intel.intelligence_record;
CREATE POLICY feed_approved_update ON public_intel.intelligence_record
    FOR UPDATE
    USING (review_state = 'approved')
    WITH CHECK (true);

-- Deleting is never legitimate, so the grant can go entirely. UPDATE stays for the
-- withdrawal above, which the trigger narrows to exactly one transition.
REVOKE DELETE ON public_intel.intelligence_record FROM PUBLIC;
DO $$
DECLARE
    role_name text;
BEGIN
    FOR role_name IN
        SELECT rolname FROM pg_roles
         WHERE rolname IN ('mb_incident_write', 'mb_analyst', 'mb_curator',
                           'mb_public_read', 'mb_api')
    LOOP
        EXECUTE format('REVOKE DELETE ON public_intel.intelligence_record FROM %I', role_name);
    END LOOP;
END $$;

COMMENT ON TABLE public_intel.intelligence_record IS
    'Reviewed, shareable intelligence. Content is immutable once published; the only '
    'permitted change is approved -> revoked, which withdraws without editing. Reads are '
    'restricted to approved records by policy.';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'record_immutable_trigger'
    ) THEN
        RAISE EXCEPTION 'the record immutability trigger is missing';
    END IF;
END $$;
