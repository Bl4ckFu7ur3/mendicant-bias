-- Migration 0025: publish_from_case could never publish anything.
--
-- Found while writing a test for M-6, and it is the more serious of the two. Two defects, both
-- mine from migration 0022:
--
--   * it required `state = 'published'`, a value the CHECK constraint on `research_case` does
--     not allow. The terminal state is `approved`. Every call raised, always.
--   * it read `rc.subject`, a column `research_case` does not have. Had the first check passed,
--     the INSERT would have failed on the missing column instead.
--
-- Neither was caught because every test around publication asserted a *refusal*. A test that
-- only ever checks that something does not work cannot tell a correct refusal from a function
-- that is broken outright. That is the real lesson here, more than the code change.
--
-- M-6 (two certificates of one person counting as two curators) is NOT fixed by this migration.
-- The change that would fix it - an `admin_certificate.person_id` and person-based counting -
-- was written and reverted: it made `record_case_approval` fail with 42501 for the API role,
-- because the function reads `admin_certificate` and that table's privileges do not cover it.
-- Same shape as M-8: a function that needs rights its caller does not have. Open, documented,
-- and it needs its own careful change rather than being bolted onto this one.

CREATE OR REPLACE FUNCTION public_intel.publish_from_case(
    p_case_id   uuid,
    p_tenant_id uuid,
    p_actor     text
) RETURNS TABLE (record_id uuid, created boolean)
LANGUAGE plpgsql
AS $$
DECLARE
    case_state text;
    case_round integer;
    digest     text;
    approvers  integer;
    new_record uuid;
BEGIN
    SELECT rc.state, rc.review_round
      INTO case_state, case_round
      FROM tenant_data.research_case rc
     WHERE rc.id = p_case_id AND rc.tenant_id = p_tenant_id;

    IF case_state IS NULL THEN
        RAISE EXCEPTION 'case not found for this tenant';
    END IF;

    -- The terminal state is `approved`; `published` is not a value the schema allows.
    IF case_state <> 'approved' THEN
        RAISE EXCEPTION 'only an approved case can reach the public feed (state is %)', case_state;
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

    -- Two distinct curators over that exact digest. Person-level counting (M-6) is not in
    -- place yet, so this still counts certificates - honestly, not silently.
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

    INSERT INTO public_intel.intelligence_record
        (id, schema_version, kind, product, version_scope, provenance, confidence,
         valid_from, review_state, published_at, source_case_id)
    VALUES
        (gen_random_uuid(), '1.0', 'case_publication',
         -- `research_case` has no subject column. The case id is the only stable label.
         'case ' || left(p_case_id::text, 8),
         'current',
         jsonb_build_object('case_id', p_case_id, 'artifact_digest', digest,
                            'review_round', case_round, 'published_by', p_actor),
         0.5,
         now(), 'approved', now(), p_case_id)
    ON CONFLICT (source_case_id) DO NOTHING
    RETURNING id INTO new_record;

    IF new_record IS NULL THEN
        SELECT ir.id INTO new_record
          FROM public_intel.intelligence_record ir
         WHERE ir.source_case_id = p_case_id;
        IF new_record IS NULL THEN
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
    'Publishes an approved case exactly once. Requires two distinct curator certificates over '
    'the digest of the current review round; person-level counting is not implemented yet (M-6).';
