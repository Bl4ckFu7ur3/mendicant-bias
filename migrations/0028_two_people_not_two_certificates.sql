-- Migration 0028: two curators means two people, not two certificates.
--
-- Review finding M-6, third attempt. The first two failed with 42501 because mb_owner - the
-- owner of the function and of the tables - could not read `admin_certificate`. Migration 0026
-- fixed that role, so the change can be made now.
--
-- The rule "two different curators must approve" was checked by counting distinct `actor_id`
-- values, and `actor_id` is a certificate fingerprint prefix. One operator holding two
-- certificates satisfied the two-person rule alone: the database counted certificates and called
-- them people.
--
-- The default stays conservative on purpose. Each certificate gets its own `person_id`, so
-- nothing changes until an operator explicitly says "these two certificates belong to the same
-- human". Guessing which certificates belong together would turn a safeguard into decoration.

-- ---------------------------------------------------------------- the person behind a cert
ALTER TABLE tenant_data.admin_certificate
    ADD COLUMN IF NOT EXISTS person_id uuid NOT NULL DEFAULT gen_random_uuid();

CREATE INDEX IF NOT EXISTS admin_certificate_person_idx
    ON tenant_data.admin_certificate (tenant_id, person_id);

COMMENT ON COLUMN tenant_data.admin_certificate.person_id IS
    'The human behind this certificate. Certificates sharing a person_id count as one curator, '
    'so one operator cannot approve a publication twice. Default: one person per certificate - '
    'merging them is an explicit, auditable act.';

ALTER TABLE audit.case_approval
    ADD COLUMN IF NOT EXISTS actor_person uuid;

COMMENT ON COLUMN audit.case_approval.actor_person IS
    'The person behind the approving certificate. NULL for decisions recorded before 0028; '
    'counting falls back to actor_id for those rather than guessing which human they were.';

-- ---------------------------------------------------------------- recording an approval
-- SECURITY DEFINER so the function can read `admin_certificate` regardless of the caller's
-- grants, and so the person is always derived from the table rather than trusted from a request.
CREATE OR REPLACE FUNCTION tenant_data.record_case_approval(
    p_tenant_id uuid,
    p_case_id   uuid,
    p_actor     text,
    p_role      text,
    p_decision  text,
    p_digest    text
) RETURNS TABLE (review_round integer, decision text, actor_id text)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    current_round   integer;
    resolved_person uuid;
BEGIN
    SELECT rc.review_round INTO current_round
      FROM tenant_data.research_case rc
     WHERE rc.id = p_case_id AND rc.tenant_id = p_tenant_id;

    IF current_round IS NULL THEN
        RAISE EXCEPTION 'case not found for this tenant';
    END IF;
    IF current_round = 0 THEN
        RAISE EXCEPTION 'case has no open review round';
    END IF;
    IF p_digest IS NULL OR length(p_digest) = 0 THEN
        RAISE EXCEPTION 'an approval must name the artifact digest it reviewed';
    END IF;

    -- p_actor is 'admin:<first 16 characters of the fingerprint>'. The person is looked up, never
    -- taken from the caller: a request must not be able to claim somebody else's identity.
    SELECT ac.person_id INTO resolved_person
      FROM tenant_data.admin_certificate ac
     WHERE p_actor = 'admin:' || left(ac.fingerprint, 16)
       AND ac.tenant_id = p_tenant_id
       AND ac.revoked_at IS NULL
     LIMIT 1;

    -- No raise on a missing certificate: an approval recorded for an actor that is not in the
    -- certificate table keeps `actor_person` NULL and falls back to its actor_id when counting.
    -- Refusing here would make the function unusable for every path that does not go through
    -- HTTP, and it would turn an attribution gap into an outage.

    INSERT INTO audit.case_approval
        (id, tenant_id, case_id, actor_id, actor_role, decision, object_digest, review_round,
         actor_person)
    VALUES
        (gen_random_uuid(), p_tenant_id, p_case_id, p_actor, p_role, p_decision,
         p_digest, current_round, resolved_person);

    RETURN QUERY
        SELECT a.review_round, a.decision, a.actor_id
          FROM audit.case_approval a
         WHERE a.case_id = p_case_id AND a.review_round = current_round;
END $$;

ALTER FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    OWNER TO mb_owner;
ALTER FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    SET search_path = pg_catalog, tenant_data, audit;

REVOKE ALL ON FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    TO mb_incident_write, mb_analyst, mb_curator;

-- ---------------------------------------------------------------- counting people
CREATE OR REPLACE FUNCTION public_intel.publish_from_case(
    p_case_id   uuid,
    p_tenant_id uuid,
    p_actor     text
) RETURNS TABLE (record_id uuid, created boolean)
LANGUAGE plpgsql
AS $$
DECLARE
    case_state TEXT;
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

    -- Distinct *people*. A row from before 0028 has no person and falls back to its certificate:
    -- it cannot be attributed to a human, and merging it with one would be a guess.
    SELECT count(DISTINCT COALESCE(a.actor_person::text, 'cert:' || a.actor_id))
      INTO approvers
      FROM audit.case_approval a
     WHERE a.case_id = p_case_id
       AND a.review_round = case_round
       AND a.decision = 'approve'
       AND a.actor_role = 'curator'
       AND a.object_digest = digest;

    IF approvers < 2 THEN
        RAISE EXCEPTION
            'publication needs two distinct people as curators over the current artifact '
            '(found %)', approvers;
    END IF;

    INSERT INTO public_intel.intelligence_record
        (id, schema_version, kind, product, version_scope, provenance, confidence,
         valid_from, review_state, published_at, source_case_id)
    VALUES
        (gen_random_uuid(), '1.0', 'case_publication',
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
    'Publishes an approved case exactly once. Requires two distinct *people* as curators over the '
    'digest of the current review round, so one operator with two certificates cannot publish '
    'alone.';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'tenant_data' AND table_name = 'admin_certificate'
           AND column_name = 'person_id'
    ) THEN
        RAISE EXCEPTION 'admin_certificate.person_id is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'audit' AND table_name = 'case_approval'
           AND column_name = 'actor_person'
    ) THEN
        RAISE EXCEPTION 'case_approval.actor_person is missing';
    END IF;
END $$;
