-- Migration 0027: the two things that failed on missing privileges, now that the role is whole.
--
-- Migrations 0022-0026 left these open: M-8 (direct consent writes bypass set_consent) and the
-- withdrawal of a published record. Both were attempted before and reverted because the
-- SECURITY DEFINER functions failed with 42501 - which turned out to be mb_owner's privileges,
-- fixed in 0026. This retries them on that foundation.

-- ================================================================ M-8: one consent writer
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    SECURITY DEFINER;
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    OWNER TO mb_owner;
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    SET search_path = pg_catalog, tenant_data, audit;

DO $$
DECLARE
    role_name text;
BEGIN
    FOR role_name IN
        SELECT rolname FROM pg_roles
         WHERE rolname IN ('mb_incident_write', 'mb_analyst', 'mb_curator', 'mb_api')
    LOOP
        EXECUTE format('REVOKE INSERT, UPDATE ON tenant_data.consent FROM %I', role_name);
    END LOOP;
END $$;

COMMENT ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) IS
    'Sets consent for one device and category. SECURITY DEFINER (owner mb_owner, pinned '
    'search_path); callers hold EXECUTE only, so this is the single write path. A grant needs a '
    'higher, published version; a withdrawal needs neither.';

COMMENT ON TABLE tenant_data.consent IS
    'Consent state. Written exclusively through tenant_data.set_consent() - the service roles '
    'hold no INSERT/UPDATE - so monotonicity, the published-text check and the audit event '
    'cannot be bypassed by a caller.';

-- ================================================================ withdrawal
CREATE OR REPLACE FUNCTION public_intel.retract_public_record(
    p_record_id uuid,
    p_actor     text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    current_state text;
    source_case   uuid;
    owning_tenant uuid;
BEGIN
    SELECT review_state, source_case_id
      INTO current_state, source_case
      FROM public_intel.intelligence_record
     WHERE id = p_record_id;

    IF current_state IS NULL THEN
        RETURN false;                    -- unknown id: same answer as "not retractable"
    END IF;
    IF current_state = 'revoked' THEN
        RETURN false;                    -- already withdrawn
    END IF;
    IF current_state <> 'approved' THEN
        RAISE EXCEPTION 'only an approved record can be withdrawn (state is %)', current_state;
    END IF;

    -- Exactly the one transition the immutability trigger permits.
    UPDATE public_intel.intelligence_record
       SET review_state = 'revoked'
     WHERE id = p_record_id
       AND review_state = 'approved';

    -- The audit event belongs to the tenant the case came from; the public record has no tenant.
    IF source_case IS NOT NULL THEN
        SELECT rc.tenant_id INTO owning_tenant
          FROM tenant_data.research_case rc
         WHERE rc.id = source_case;
    END IF;

    IF owning_tenant IS NOT NULL THEN
        INSERT INTO audit.audit_event
            (id, tenant_id, actor_type, action, object_type, object_id, detail)
        VALUES
            (gen_random_uuid(), owning_tenant,
             CASE WHEN p_actor LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
             'intelligence.retracted', 'intelligence_record', p_record_id,
             jsonb_build_object('actor', p_actor, 'case_id', source_case));
    END IF;

    RETURN true;
END $$;

ALTER FUNCTION public_intel.retract_public_record(uuid, text) OWNER TO mb_owner;
ALTER FUNCTION public_intel.retract_public_record(uuid, text)
    SET search_path = pg_catalog, public_intel, tenant_data, audit;

REVOKE ALL ON FUNCTION public_intel.retract_public_record(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.retract_public_record(uuid, text) TO mb_curator;

COMMENT ON FUNCTION public_intel.retract_public_record(uuid, text) IS
    'Withdraws a published record: review_state approved -> revoked and nothing else. Returns '
    'false for an unknown or already withdrawn id, so it cannot be used to probe for records.';

-- ================================================================ assertions
DO $$
DECLARE
    direct integer;
BEGIN
    -- M-8: no service role may write consent directly.
    SELECT count(*) INTO direct
      FROM information_schema.role_table_grants
     WHERE table_schema = 'tenant_data' AND table_name = 'consent'
       AND privilege_type IN ('INSERT', 'UPDATE')
       AND grantee IN ('mb_incident_write', 'mb_analyst', 'mb_curator', 'mb_api');
    IF direct > 0 THEN
        RAISE EXCEPTION '% direct consent write grant(s) remain', direct;
    END IF;

    IF NOT (SELECT prosecdef FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'tenant_data' AND p.proname = 'set_consent') THEN
        RAISE EXCEPTION 'set_consent is not SECURITY DEFINER';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public_intel' AND p.proname = 'retract_public_record'
           AND p.prosecdef
    ) THEN
        RAISE EXCEPTION 'retract_public_record is missing or not SECURITY DEFINER';
    END IF;
END $$;
