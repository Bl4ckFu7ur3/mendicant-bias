-- Migration 0031: a record remembers where it came from, without leaking it.
--
-- The withdrawal works but writes no audit event. The reason is a hen-and-egg: the function must
-- write an audit row, the audit table needs a tenant, and the tenant is only reachable through
-- `research_case` - which is invisible under RLS until a tenant context exists. The context cannot
-- be set without knowing the tenant.
--
-- The obvious fix - a `source_tenant_id` column on the record itself - would put a tenant
-- identifier into a table the public role can read. The feed object would not expose it, but the
-- column would be there for anyone holding SELECT on that table, which is exactly the property
-- 0020 was written to remove.
--
-- So the origin lives beside the record, in a table the public role cannot touch.

CREATE TABLE IF NOT EXISTS public_intel.record_origin (
    record_id uuid PRIMARY KEY
        REFERENCES public_intel.intelligence_record (id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE public_intel.record_origin IS
    'Which tenant a published record came from. Kept out of the record itself so the public feed '
    'carries no tenant column, and readable only by the operator roles - the withdrawal needs it '
    'for its audit event.';

CREATE INDEX IF NOT EXISTS record_origin_tenant_idx ON public_intel.record_origin (tenant_id);

-- RLS with a policy that names the operator roles; `mb_public_read` is deliberately absent.
ALTER TABLE public_intel.record_origin ENABLE ROW LEVEL SECURITY;
ALTER TABLE public_intel.record_origin FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS record_origin_operators ON public_intel.record_origin;
CREATE POLICY record_origin_operators ON public_intel.record_origin
    FOR ALL
    TO mb_owner, mb_curator, mb_analyst, mb_api, mb_incident_write
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON public_intel.record_origin FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public_intel.record_origin TO mb_owner;
GRANT SELECT ON public_intel.record_origin TO mb_curator, mb_analyst, mb_api, mb_incident_write;

-- ---------------------------------------------------------------- publication records origin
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

REVOKE ALL ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.publish_from_case(uuid, uuid, text) TO mb_curator;

-- ---------------------------------------------------------------- withdrawal writes its trail
CREATE OR REPLACE FUNCTION public_intel.retract_public_record(
    p_record_id uuid,
    p_actor     text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    current_state text;
    owning_tenant uuid;
BEGIN
    SELECT review_state INTO current_state
      FROM public_intel.intelligence_record
     WHERE id = p_record_id;

    IF current_state IS NULL OR current_state = 'revoked' THEN
        RETURN false;
    END IF;
    IF current_state <> 'approved' THEN
        RAISE EXCEPTION 'only an approved record can be withdrawn (state is %)', current_state;
    END IF;

    UPDATE public_intel.intelligence_record
       SET review_state = 'revoked'
     WHERE id = p_record_id
       AND review_state = 'approved';

    -- The tenant from the side table, not from a case lookup: `research_case` is invisible under
    -- RLS until this context is set, and this is what sets it.
    SELECT o.tenant_id INTO owning_tenant
      FROM public_intel.record_origin o
     WHERE o.record_id = p_record_id;

    IF owning_tenant IS NULL THEN
        -- A record published before this migration has no origin row. The withdrawal stands; the
        -- trail cannot be attributed, and that is said rather than invented.
        RAISE WARNING 'no origin recorded for record % - withdrawal is not audited', p_record_id;
        RETURN true;
    END IF;

    PERFORM set_config('app.tenant_id', owning_tenant::text, true);

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), owning_tenant,
         CASE WHEN p_actor LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
         'intelligence.retracted', 'intelligence_record', p_record_id,
         jsonb_build_object('actor', p_actor));

    RETURN true;
END $$;

ALTER FUNCTION public_intel.retract_public_record(uuid, text) OWNER TO mb_owner;
ALTER FUNCTION public_intel.retract_public_record(uuid, text)
    SET search_path = pg_catalog, public_intel, tenant_data, audit;

REVOKE ALL ON FUNCTION public_intel.retract_public_record(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.retract_public_record(uuid, text) TO mb_curator;

DO $$
BEGIN
    -- The public role must have no access to the origin table.
    IF has_table_privilege('mb_public_read', 'public_intel.record_origin', 'SELECT') THEN
        RAISE EXCEPTION 'mb_public_read must not read record_origin - it would see tenant ids';
    END IF;

    -- And the record itself still carries no tenant column.
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'public_intel' AND table_name = 'intelligence_record'
           AND column_name IN ('tenant_id', 'source_tenant_id')
    ) THEN
        RAISE EXCEPTION 'the public record must not carry a tenant column';
    END IF;
END $$;
