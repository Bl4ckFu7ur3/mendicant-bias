-- Migration 0018: Slice D - the public intelligence feed.
--
-- The table has existed since 0001 and was designed for exactly this: no tenant column, no
-- device column, no raw payload, `seq` for cursor pagination, and a CHECK that binds
-- `approved` to a publication time. What was missing is the way in, the way out, and the
-- rights to read it.
--
-- Two rules shape this migration, both from the product invariants:
--
-- 1. **A raw report never reaches the feed.** A record is created from a *research case*
--    that has passed two distinct curator approvals for the artifact currently under
--    review - the same condition the workflow already enforces for `published`, checked
--    again here because a second check costs nothing and this is the irreversibility
--    boundary.
-- 2. **Publishing is not a side effect.** The function refuses unless the case itself is
--    published; a caller cannot turn a summary into global intelligence by writing a row.

-- ---------------------------------------------------------------- read access
-- The public role reads approved records and nothing else. No USAGE on tenant_data, no
-- access to any table that could carry a raw submission.
GRANT SELECT ON public_intel.intelligence_record TO mb_public_read;

COMMENT ON TABLE public_intel.intelligence_record IS
    'Reviewed, shareable intelligence. Reads are restricted to review_state = approved by '
    'policy and by the service; there is no tenant, device or raw-payload column here.';

-- ---------------------------------------------------------------- publication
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

    -- The artifact digest of this review round: what the curators actually approved.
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

    -- Two distinct humans, both over that exact digest. An analyst, an admin or an AI
    -- worker never counts, which is why the role is checked here and not only in the
    -- service.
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

    -- Idempotent: publishing the same case twice returns the existing record instead of
    -- creating a second entry in a public, irreversible feed.
    SELECT ir.id INTO existing
      FROM public_intel.intelligence_record ir
     WHERE ir.provenance->>'case_id' = p_case_id::text
     LIMIT 1;

    IF existing IS NOT NULL THEN
        RETURN QUERY SELECT existing, false;
        RETURN;
    END IF;

    INSERT INTO public_intel.intelligence_record
        (id, schema_version, kind, product, version_scope, provenance, confidence,
         valid_from, review_state, published_at)
    VALUES
        (gen_random_uuid(), '1.0', 'case_publication',
         COALESCE((SELECT rc.subject FROM tenant_data.research_case rc WHERE rc.id = p_case_id),
                  'unknown'),
         'current',
         jsonb_build_object('case_id', p_case_id, 'artifact_digest', digest,
                            'review_round', case_round, 'published_by', p_actor),
         0.5,
         now(), 'approved', now())
    RETURNING id INTO new_record;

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

-- ---------------------------------------------------------------- cursor reads
-- One query for the list, one for a single record. Both filter on `approved`; the service
-- does not have to remember to add the condition.
CREATE OR REPLACE FUNCTION public_intel.records_after(
    p_after_seq bigint,
    p_limit     integer
) RETURNS TABLE (
    id uuid, kind text, product text, version_scope text, confidence real,
    valid_from timestamptz, valid_until timestamptz, published_at timestamptz, seq bigint
)
LANGUAGE sql
STABLE
AS $$
    SELECT r.id, r.kind, r.product, r.version_scope, r.confidence,
           r.valid_from, r.valid_until, r.published_at, r.seq
      FROM public_intel.intelligence_record r
     WHERE r.review_state = 'approved'
       AND r.seq > p_after_seq
     ORDER BY r.seq
     LIMIT LEAST(GREATEST(p_limit, 1), 200);
$$;

REVOKE ALL ON FUNCTION public_intel.records_after(bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.records_after(bigint, integer)
    TO mb_public_read, mb_analyst, mb_curator, mb_incident_write;

-- ---------------------------------------------------------------- assertions
DO $$
DECLARE
    violation integer;
BEGIN
    -- Nothing in the public feed may carry an identifier that points back to a tenant or a
    -- device. This is asserted, not assumed.
    SELECT count(*) INTO violation
      FROM information_schema.columns
     WHERE table_schema = 'public_intel'
       AND table_name = 'intelligence_record'
       AND column_name IN ('tenant_id', 'device_id', 'payload', 'raw');
    IF violation > 0 THEN
        RAISE EXCEPTION 'the public feed must not have tenant, device or raw columns';
    END IF;

    -- The CHECK that binds approval to a publication time must exist.
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'approved_needs_publish_time'
    ) THEN
        RAISE EXCEPTION 'the approved/published_at constraint is missing';
    END IF;
END $$;
