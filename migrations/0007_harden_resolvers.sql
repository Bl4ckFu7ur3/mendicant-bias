-- Migration 0007: harden the SECURITY DEFINER resolvers.
--
-- The review granted a conditional approval: the functions may bypass RLS because
-- identity must resolve before a tenant context exists, but they must not run as a
-- superuser, must not be owned by the runtime role, and must expose nothing beyond
-- the exact lookup.
--
-- Before: functions were owned by the migration superuser. That is more power than
-- the job needs - a compromised function body could read or write anything.
--
-- After: a dedicated NOLOGIN role `mb_resolver` owns them, holds SELECT on exactly
-- two tables, is granted a narrow RLS policy for those two tables, and cannot log
-- in. The API role keeps EXECUTE only.

-- ---------------------------------------------------------------- the role
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_resolver') THEN
        CREATE ROLE mb_resolver NOLOGIN;
    END IF;
END $$;

-- The role must not be able to create anything, and must not inherit broadly.
REVOKE ALL ON SCHEMA tenant_data FROM mb_resolver;
GRANT USAGE ON SCHEMA tenant_data TO mb_resolver;

-- Exactly the two tables the lookup needs, read-only.
GRANT SELECT ON tenant_data.device TO mb_resolver;
GRANT SELECT ON tenant_data.device_enrollment TO mb_resolver;

-- ---------------------------------------------------------------- narrow RLS policy
-- RLS is NOT disabled. The resolver gets an explicit, documented policy for the two
-- tables it must read across tenants, and nothing else. A tenant-scoped role cannot
-- borrow it: the policy names mb_resolver as its target role.
DROP POLICY IF EXISTS resolver_lookup ON tenant_data.device;
CREATE POLICY resolver_lookup ON tenant_data.device
    FOR SELECT TO mb_resolver
    USING (true);

DROP POLICY IF EXISTS resolver_lookup ON tenant_data.device_enrollment;
CREATE POLICY resolver_lookup ON tenant_data.device_enrollment
    FOR SELECT TO mb_resolver
    USING (true);

-- ---------------------------------------------------------------- rebuild the functions
-- Recreated (not ALTERed) so ownership is unambiguous, with a pinned search_path.
DROP FUNCTION IF EXISTS tenant_data.resolve_device(text);
CREATE FUNCTION tenant_data.resolve_device(p_fingerprint text)
RETURNS TABLE (tenant_id uuid, device_id uuid, status text)
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = tenant_data, pg_temp
AS $$
    SELECT d.tenant_id, d.id, d.status
      FROM tenant_data.device d
     WHERE d.certificate_fingerprint = p_fingerprint
       AND d.certificate_fingerprint IS NOT NULL
       -- an empty fingerprint must never match, even if a row somehow holds one
       AND length(p_fingerprint) = 64
$$;

ALTER FUNCTION tenant_data.resolve_device(text) OWNER TO mb_resolver;
REVOKE ALL ON FUNCTION tenant_data.resolve_device(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.resolve_device(text) TO mb_incident_write;

DROP FUNCTION IF EXISTS tenant_data.resolve_enrollment(text);
CREATE FUNCTION tenant_data.resolve_enrollment(p_secret_hash text)
RETURNS TABLE (enrollment_id uuid, tenant_id uuid, expired boolean, used boolean)
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = tenant_data, pg_temp
AS $$
    SELECT e.id, e.tenant_id, (e.expires_at <= now()), (e.used_at IS NOT NULL)
      FROM tenant_data.device_enrollment e
     WHERE e.secret_hash = p_secret_hash
       AND length(p_secret_hash) BETWEEN 16 AND 128
$$;

ALTER FUNCTION tenant_data.resolve_enrollment(text) OWNER TO mb_resolver;
REVOKE ALL ON FUNCTION tenant_data.resolve_enrollment(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.resolve_enrollment(text) TO mb_incident_write;

COMMENT ON FUNCTION tenant_data.resolve_device(text) IS
    'Owned by the NOLOGIN role mb_resolver, which holds SELECT on device and '
    'device_enrollment only and is granted a read policy for exactly those tables. '
    'Returns zero rows for unknown, empty or malformed fingerprints.';

-- ---------------------------------------------------------------- assertions
-- A migration that silently leaves the wrong owner behind is the failure mode this
-- migration exists to prevent, so check it here.
DO $$
DECLARE
    wrong_owner text;
    public_execute boolean;
BEGIN
    SELECT r.rolname INTO wrong_owner
      FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
     WHERE p.proname = 'resolve_device';
    IF wrong_owner IS DISTINCT FROM 'mb_resolver' THEN
        RAISE EXCEPTION 'resolve_device is owned by %, expected mb_resolver', wrong_owner;
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM pg_proc p
         CROSS JOIN LATERAL aclexplode(p.proacl) AS acl
         WHERE p.proname = 'resolve_device'
           AND acl.grantee = 0            -- PUBLIC
           AND p.proacl IS NOT NULL
    ) INTO public_execute;
    IF public_execute THEN
        RAISE EXCEPTION 'resolve_device still grants EXECUTE to PUBLIC';
    END IF;
END $$;
