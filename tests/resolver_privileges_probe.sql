-- PR 1.1: prove the SECURITY DEFINER hardening with separate non-superuser roles.
--
--   psql -d <db> -v ON_ERROR_STOP=1 -f tests/resolver_privileges_probe.sql
--
-- What must hold:
--   * the functions are owned by the NOLOGIN role mb_resolver, not by a superuser
--     and not by the API runtime role
--   * PUBLIC holds no EXECUTE
--   * the API role can call the exact lookup, but cannot read the tables directly
--     across tenants
--   * an unrelated role can neither call nor read nor replace anything
--   * empty, short and unknown identifiers resolve to nothing

\set ON_ERROR_STOP on

-- ---------------------------------------------------------------- fixtures
INSERT INTO tenant_data.tenant (id, name) VALUES
    ('11111111-1111-1111-1111-111111111111', 'resolver-tenant')
ON CONFLICT (id) DO NOTHING;

INSERT INTO tenant_data.device
    (id, tenant_id, public_key_fingerprint, client_version, certificate_fingerprint,
     status, revoked_at)
VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111',
     'pk-active', '0.1.0', repeat('a', 64), 'active', NULL),
    -- revoked devices carry a revocation timestamp (device_revoked_consistency)
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '11111111-1111-1111-1111-111111111111',
     'pk-revoked', '0.1.0', repeat('b', 64), 'revoked', now())
ON CONFLICT (id) DO UPDATE
    SET certificate_fingerprint = EXCLUDED.certificate_fingerprint,
        status = EXCLUDED.status,
        revoked_at = EXCLUDED.revoked_at;

-- ---------------------------------------------------------------- ownership
\echo '--- ownership and PUBLIC grant'
DO $$
DECLARE
    owner_name text;
    public_can_execute boolean;
BEGIN
    SELECT r.rolname INTO owner_name
      FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
     WHERE p.proname = 'resolve_device'
       AND p.pronamespace = 'tenant_data'::regnamespace;

    IF owner_name IS DISTINCT FROM 'mb_resolver' THEN
        RAISE EXCEPTION 'resolve_device owner is %, expected mb_resolver', owner_name;
    END IF;

    SELECT EXISTS (
        SELECT 1
          FROM pg_proc p, aclexplode(COALESCE(p.proacl, '{}'::aclitem[])) AS acl
         WHERE p.proname = 'resolve_device'
           AND p.pronamespace = 'tenant_data'::regnamespace
           AND acl.grantee = 0
    ) INTO public_can_execute;
    IF public_can_execute THEN
        RAISE EXCEPTION 'PUBLIC still holds EXECUTE on resolve_device';
    END IF;
END $$;

\echo '--- mb_resolver cannot log in'
DO $$
DECLARE can_login boolean;
BEGIN
    SELECT rolcanlogin INTO can_login FROM pg_roles WHERE rolname = 'mb_resolver';
    IF can_login THEN
        RAISE EXCEPTION 'mb_resolver must be NOLOGIN';
    END IF;
END $$;

-- ---------------------------------------------------------------- API role
\echo '--- the API role may call the lookup but not read the tables'
SET ROLE mb_incident_write;

DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.resolve_device(repeat('a', 64));
    IF visible <> 1 THEN
        RAISE EXCEPTION 'API role resolved % rows for a known fingerprint, expected 1', visible;
    END IF;
END $$;

DO $$
BEGIN
    -- no tenant context is set: a direct read must yield nothing, proving the API
    -- role does not silently see all devices
    IF (SELECT count(*) FROM tenant_data.device) <> 0 THEN
        RAISE EXCEPTION 'API role can read devices without a tenant context';
    END IF;
EXCEPTION
    WHEN insufficient_privilege THEN
        NULL; -- also acceptable: no SELECT privilege at all
END $$;

RESET ROLE;

-- ---------------------------------------------------------------- stranger role
\echo '--- an unrelated role can neither call nor read nor replace'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_stranger') THEN
        CREATE ROLE mb_stranger NOLOGIN;
    END IF;
END $$;

SET ROLE mb_stranger;

DO $$
BEGIN
    BEGIN
        PERFORM tenant_data.resolve_device(repeat('a', 64));
        RAISE EXCEPTION 'unrelated role was able to call resolve_device';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'unrelated role denied on the function, as expected';
    END;
END $$;

DO $$
BEGIN
    BEGIN
        PERFORM count(*) FROM tenant_data.device;
        RAISE EXCEPTION 'unrelated role was able to read the device table';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'unrelated role denied on the table, as expected';
    END;
END $$;

DO $$
BEGIN
    BEGIN
        CREATE TABLE tenant_data.should_not_exist (id int);
        RAISE EXCEPTION 'unrelated role was able to create an object in tenant_data';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'unrelated role denied CREATE, as expected';
    END;
END $$;

RESET ROLE;

-- ---------------------------------------------------------------- lookup behaviour
\echo '--- empty, short and unknown fingerprints resolve to nothing'
DO $$
DECLARE
    hits integer;
BEGIN
    SELECT count(*) INTO hits FROM tenant_data.resolve_device('');
    IF hits <> 0 THEN
        RAISE EXCEPTION 'empty fingerprint resolved % rows', hits;
    END IF;

    SELECT count(*) INTO hits FROM tenant_data.resolve_device('abc');
    IF hits <> 0 THEN
        RAISE EXCEPTION 'short fingerprint resolved % rows', hits;
    END IF;

    SELECT count(*) INTO hits FROM tenant_data.resolve_device(repeat('f', 64));
    IF hits <> 0 THEN
        RAISE EXCEPTION 'unknown fingerprint resolved % rows', hits;
    END IF;

    -- a revoked device still resolves, but its status is not 'active'; the API
    -- layer refuses it. The function must report the truth, not hide it.
    SELECT count(*) INTO hits FROM tenant_data.resolve_device(repeat('b', 64));
    IF hits <> 1 THEN
        RAISE EXCEPTION 'a revoked device must still resolve, got % rows', hits;
    END IF;
END $$;

\echo '--- resolver privileges probe passed'
