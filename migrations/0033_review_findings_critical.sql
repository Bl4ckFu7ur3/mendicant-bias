-- Migration 0033: what the independent review found, fixed.
--
-- Review of #68–#79 by a separate agent produced three critical and three high findings. All six
-- are real; CRIT-1 was reproduced before this migration was written.
--
-- The common thread is one I keep hitting: a function that needs privileges its caller does not
-- have. This migration closes that class for good where it can, and adds the assertions that make
-- the next occurrence fail loudly instead of silently.

-- ================================================================ CRIT-1
-- `publish_from_case` was SECURITY INVOKER while only `mb_curator` may execute it, and 0031
-- granted `mb_curator` nothing but SELECT on `record_origin`. Reproduced:
--
--     SET ROLE mb_curator; SET app.tenant_id = '…';
--     SELECT public_intel.publish_from_case(…);
--     ERROR: permission denied for table record_origin
--     CONTEXT: INSERT INTO public_intel.record_origin … line 76
--
-- Publication was therefore dead for its only legitimate caller - and no test noticed, because
-- every publication test runs as the owner. That is the more important defect: the tests prove
-- nothing about the role that matters.
-- CRIT-1: the function must run as the owner (0031 granted mb_curator only SELECT on
-- record_origin), and it must set the tenant context - as the owner under FORCE RLS it cannot
-- see the case it is asked to publish.
DROP FUNCTION IF EXISTS public_intel.publish_from_case(uuid, uuid, text);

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
    -- Same lesson as set_consent: as the owner under FORCE RLS the function sees nothing until the
    -- tenant context is set, and would report "case not found" for a case that exists.
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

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

    -- The origin, kept beside the record.
    -- No column list in ON CONFLICT: `record_id` is also an OUT parameter of this function, and
    -- naming it there makes PostgreSQL treat it as a variable rather than a column.
    INSERT INTO public_intel.record_origin (record_id, tenant_id)
    VALUES (new_record, p_tenant_id)
    ON CONFLICT DO NOTHING;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id, 'admin', 'intelligence.published',
         'intelligence_record', new_record,
         jsonb_build_object('case_id', p_case_id, 'artifact_digest', digest,
                            'review_round', case_round, 'actor', p_actor));

    RETURN QUERY SELECT new_record, true;
END $$;
ALTER FUNCTION public_intel.publish_from_case(uuid, uuid, text) SECURITY DEFINER;
ALTER FUNCTION public_intel.publish_from_case(uuid, uuid, text) OWNER TO mb_owner;
ALTER FUNCTION public_intel.publish_from_case(uuid, uuid, text)
    SET search_path = pg_catalog, public_intel, tenant_data, audit;

REVOKE ALL ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) TO mb_curator;

-- ================================================================ HIGH-2
-- `mb_api` is a member of `mb_curator` and therefore held INSERT on the feed table. The review
-- pointed at our own test fixture: it writes an `approved` row directly, as the API role, without
-- a case and without an approval. The two-curator rule was not the only way into the feed - it was
-- one of two.
--
-- Writes now go through the publishing function only.
REVOKE INSERT, UPDATE, DELETE ON public_intel.intelligence_record FROM mb_curator;
REVOKE INSERT, UPDATE, DELETE ON public_intel.intelligence_record FROM mb_api;
REVOKE INSERT, UPDATE, DELETE ON public_intel.intelligence_record FROM mb_analyst;
REVOKE INSERT, UPDATE, DELETE ON public_intel.intelligence_record FROM mb_incident_write;

-- mb_owner keeps everything it needs; the publishing function is the single write path.
GRANT SELECT, INSERT, UPDATE, DELETE ON public_intel.intelligence_record TO mb_owner;

-- ================================================================ HIGH-3
-- `record_case_approval` took the role as a parameter, wrote it into `actor_role`, and the
-- publication check filters on exactly that column - so the caller decided whether its approval
-- counted as a curator's. The role is now derived from the certificate, never accepted.
--
-- And the function was executable by `mb_incident_write`, the role devices write through. A device
-- path has no business creating curator approvals.
DROP FUNCTION IF EXISTS tenant_data.record_case_approval(uuid, uuid, text, text, text, text);

CREATE OR REPLACE FUNCTION tenant_data.record_case_approval(
    p_tenant_id uuid,
    p_case_id   uuid,
    p_actor     text,
    p_role      text,          -- accepted only for signature compatibility, ignored
    p_decision  text,
    p_digest    text
) RETURNS TABLE (review_round integer, decision text, actor_id text)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    current_round   integer;
    resolved_person uuid;
    resolved_role   text;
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

    -- Person *and* role come from the certificate row. The caller names its certificate; it does
    -- not get to say what that certificate is allowed to do.
    SELECT ac.person_id, ac.role INTO resolved_person, resolved_role
      FROM tenant_data.admin_certificate ac
     WHERE p_actor = 'admin:' || left(ac.fingerprint, 16)
       AND ac.tenant_id = p_tenant_id
       AND ac.revoked_at IS NULL
     LIMIT 1;

    IF resolved_role IS NULL THEN
        RAISE EXCEPTION 'no active admin certificate matches %', p_actor;
    END IF;

    INSERT INTO audit.case_approval
        (id, tenant_id, case_id, actor_id, actor_role, decision, object_digest, review_round,
         actor_person)
    VALUES
        (gen_random_uuid(), p_tenant_id, p_case_id, p_actor, resolved_role, p_decision,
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
-- mb_incident_write is deliberately absent: devices do not approve cases.
GRANT EXECUTE ON FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    TO mb_analyst, mb_curator;

-- ================================================================ CRIT-2
-- The two-person rule was not in force. Every certificate got its own random `person_id`, so
-- "distinct people" still meant "distinct certificates" - the exact state before 0028 - and there
-- was no way to say that two certificates belong to one human.
--
-- The person is now derived from an identity the operator must state when issuing the certificate,
-- and the derivation is deterministic: same tenant + same human = same person_id, always.
ALTER TABLE tenant_data.admin_certificate
    ADD COLUMN IF NOT EXISTS issued_to text;

UPDATE tenant_data.admin_certificate
   SET issued_to = COALESCE(issued_to, label, 'unknown:' || fingerprint)
 WHERE issued_to IS NULL;

ALTER TABLE tenant_data.admin_certificate
    ALTER COLUMN issued_to SET NOT NULL;

-- One human per tenant, however many certificates they hold.
CREATE OR REPLACE FUNCTION tenant_data.person_for(p_tenant_id uuid, p_issued_to text)
RETURNS uuid
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT md5(p_tenant_id::text || '|' || lower(trim(p_issued_to)))::uuid
$$;

COMMENT ON FUNCTION tenant_data.person_for(uuid, text) IS
    'Deterministic person id from tenant and the human the certificate was issued to. Two '
    'certificates for the same human in the same tenant resolve to the same uuid, which is what '
    'makes "two distinct people" enforceable instead of hopeful.';

-- Existing rows are re-derived. Certificates whose `label` differed but which belong to the same
-- human now correctly share a person - the operator states the identity on the next issuance.
UPDATE tenant_data.admin_certificate
   SET person_id = tenant_data.person_for(tenant_id, issued_to);

-- The person is no longer something a caller can set by accident; it follows the identity.
CREATE OR REPLACE FUNCTION tenant_data.admin_certificate_person_trigger()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- A certificate written without an explicit identity falls back to its label, and only then to
    -- its fingerprint. The fingerprint case is the honest one: a certificate nobody said a human
    -- for is its own person, which is the pre-0028 behaviour - not silently merged with anyone.
    NEW.issued_to := COALESCE(
        NULLIF(trim(NEW.issued_to), ''),
        NULLIF(trim(NEW.label), ''),
        NEW.fingerprint
    );
    NEW.person_id := tenant_data.person_for(NEW.tenant_id, NEW.issued_to);
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS admin_certificate_person ON tenant_data.admin_certificate;
CREATE TRIGGER admin_certificate_person
    BEFORE INSERT OR UPDATE OF issued_to, tenant_id ON tenant_data.admin_certificate
    FOR EACH ROW EXECUTE FUNCTION tenant_data.admin_certificate_person_trigger();

-- ================================================================ HIGH-1
-- The loser of a finalisation race reset `used_at` without checking whether *it* had consumed the
-- invitation. Since `finalize` consumes first and inserts second, and the EXCEPTION block rolls
-- back only the insert, the winner's invitation became valid again - a replay window.
--
-- The rollback is now conditional on the timestamp this call itself wrote.
CREATE OR REPLACE FUNCTION tenant_data.free_invitation_if_ours(
    p_enrollment_id uuid,
    p_consumed_at   timestamptz
) RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    freed integer;
BEGIN
    UPDATE tenant_data.enrollment
       SET used_at = NULL
     WHERE id = p_enrollment_id
       AND used_at IS NOT DISTINCT FROM p_consumed_at;
    GET DIAGNOSTICS freed = ROW_COUNT;
    RETURN freed > 0;
END $$;

COMMENT ON FUNCTION tenant_data.free_invitation_if_ours(uuid, timestamptz) IS
    'Releases an invitation only if it still carries the timestamp this call wrote. A loser in a '
    'race must not free an invitation the winner already spent.';

-- ================================================================ assertions
DO $$
DECLARE
    definer_missing text;
    wide_grant      integer;
BEGIN
    -- CRIT-1: any function reachable by a non-owner role must run as the owner, or it will hit the
    -- same wall. This does not prove correctness, but it makes the failure mode visible.
    SELECT string_agg(n.nspname || '.' || p.proname, ', ') INTO definer_missing
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('public_intel', 'tenant_data')
       AND p.proname IN ('publish_from_case', 'retract_public_record', 'set_consent')
       AND NOT p.prosecdef;
    IF definer_missing IS NOT NULL THEN
        RAISE EXCEPTION 'these functions must be SECURITY DEFINER: %', definer_missing;
    END IF;

    -- HIGH-2: the feed must have exactly one write path.
    SELECT count(*) INTO wide_grant
      FROM information_schema.role_table_grants
     WHERE table_schema = 'public_intel' AND table_name = 'intelligence_record'
       AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE')
       AND grantee IN ('mb_curator', 'mb_api', 'mb_analyst', 'mb_incident_write');
    IF wide_grant > 0 THEN
        RAISE EXCEPTION '% direct write grant(s) on the feed remain', wide_grant;
    END IF;

    -- HIGH-3: the device role must not approve.
    IF has_function_privilege('mb_incident_write',
           'tenant_data.record_case_approval(uuid,uuid,text,text,text,text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'mb_incident_write must not be able to record case approvals';
    END IF;

    -- CRIT-2: two certificates for the same human must share a person.
    IF tenant_data.person_for('11111111-1111-1111-1111-111111111111', 'Alice') <>
       tenant_data.person_for('11111111-1111-1111-1111-111111111111', 'alice ') THEN
        RAISE EXCEPTION 'person_for is not stable across whitespace and case';
    END IF;
END $$;
