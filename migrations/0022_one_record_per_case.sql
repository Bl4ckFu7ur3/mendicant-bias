-- Migration 0022: one public record per case, enforced by the database.
--
-- Review finding N-2. `publish_from_case` checked whether a record for the case already
-- existed and inserted one if not - in two statements. Two callers arriving between the check
-- and the insert both see "not there yet" and both insert, so a single case produces two
-- entries in a public, irreversible feed. The same class of defect as the enrolment race in
-- 0021: a check without a constraint is not a guarantee.
--
-- The fix is structural. The case is now a column with a unique index instead of a key inside
-- `provenance`, so the database refuses the second insert itself and the function can react to
-- that instead of hoping the window stays closed.

ALTER TABLE public_intel.intelligence_record
    ADD COLUMN IF NOT EXISTS source_case_id uuid;

COMMENT ON COLUMN public_intel.intelligence_record.source_case_id IS
    'The research case this record was published from. Unique, so one case cannot produce two '
    'public entries - not null for records created since 0021, NULL for older rows.';

-- A plain unique index: NULL values do not collide, so records that were not published from a
-- case (and rows from before this migration) are unaffected.
CREATE UNIQUE INDEX IF NOT EXISTS intelligence_source_case_idx
    ON public_intel.intelligence_record (source_case_id);

CREATE OR REPLACE FUNCTION public_intel.publish_from_case(
    p_case_id   uuid,
    p_tenant_id uuid,
    p_actor     text
) RETURNS TABLE (record_id uuid, created boolean)
LANGUAGE plpgsql
AS $$
DECLARE
    case_state     text;
    case_round     integer;
    digest         text;
    approvers      integer;
    existing       uuid;
    new_record     uuid;
BEGIN
    SELECT rc.state, rc.review_round
      INTO case_state, case_round
      FROM tenant_data.research_case rc
     WHERE rc.id = p_case_id AND rc.tenant_id = p_tenant_id;

    IF case_state IS NULL THEN
        RAISE EXCEPTION 'case not found for this tenant';
    END IF;
    IF case_state <> 'published' THEN
        RAISE EXCEPTION 'only a published case can reach the public feed (state is %)', case_state;
    END IF;

    SELECT a.object_digest INTO digest
      FROM audit.case_approval a
     WHERE a.case_id = p_case_id
       AND a.review_round = case_round
       AND a.decision = 'approve'
     ORDER BY a.occurred_at DESC
     LIMIT 1;

    IF digest IS NULL THEN
        RAISE EXCEPTION 'no approval recorded for round % - nothing to publish', case_round;
    END IF;

    SELECT count(DISTINCT a.actor_id) INTO approvers
      FROM audit.case_approval a
     WHERE a.case_id = p_case_id
       AND a.review_round = case_round
       AND a.decision = 'approve'
       AND a.actor_role = 'curator'
       AND a.object_digest = digest;

    IF approvers < 2 THEN
        RAISE EXCEPTION
            'publication needs two distinct curators over the current artifact (found %)',
            approvers;
    END IF;

    -- Idempotent by constraint, not by check: the INSERT either wins or conflicts, and a
    -- conflict returns the row that already exists. Two simultaneous callers cannot both win.
    INSERT INTO public_intel.intelligence_record
        (id, schema_version, kind, product, version_scope, provenance, confidence,
         valid_from, review_state, published_at, source_case_id)
    VALUES
        (gen_random_uuid(), '1.0', 'case_publication',
         COALESCE((SELECT rc.subject FROM tenant_data.research_case rc WHERE rc.id = p_case_id),
                  'unknown'),
         'current',
         jsonb_build_object('case_id', p_case_id, 'artifact_digest', digest,
                            'review_round', case_round, 'published_by', p_actor),
         0.5,
         now(), 'approved', now(), p_case_id)
    ON CONFLICT (source_case_id) DO NOTHING
    RETURNING id INTO new_record;

    IF new_record IS NULL THEN
        -- Another caller published this case first. Return its record, unchanged.
        SELECT ir.id INTO new_record
          FROM public_intel.intelligence_record ir
         WHERE ir.source_case_id = p_case_id;

        IF new_record IS NULL THEN
            -- The conflict was on something else; that is an error, not idempotency.
            RAISE EXCEPTION 'publication conflicted but no record for case % exists', p_case_id;
        END IF;
        RETURN QUERY SELECT new_record, false;
        RETURN;
    END IF;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id, 'admin', 'intelligence.published',
         'intelligence_record', new_record,
         jsonb_build_object('case_id', p_case_id, 'artifact_digest', digest,
                            'review_round', case_round, 'actor', p_actor));

    RETURN QUERY SELECT new_record, true;
END $$;

REVOKE ALL ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) TO mb_curator;

COMMENT ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) IS
    'Publishes a case once. The unique index on source_case_id is what makes it once - the '
    'function returns the existing record on a conflict instead of relying on a prior SELECT.';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
         WHERE schemaname = 'public_intel' AND indexname = 'intelligence_source_case_idx'
    ) THEN
        RAISE EXCEPTION 'the unique index on source_case_id is missing';
    END IF;
END $$;
