-- Tenant isolation probe. Run against a live instance after 0001_initial.sql:
--   psql -h /tmp -p 55432 -U postgres -v ON_ERROR_STOP=1 -f tests/isolation_probe.sql
--
-- The probe uses a NON-superuser role on purpose: a superuser bypasses RLS, which
-- would make this test pass without proving anything.

\set ON_ERROR_STOP on

DROP ROLE IF EXISTS mb_probe;
CREATE ROLE mb_probe LOGIN PASSWORD 'probe' IN ROLE mb_incident_write;
GRANT SELECT, INSERT ON tenant_data.tenant, tenant_data.device,
      tenant_data.incident_report TO mb_probe;

-- Seed two tenants and one device each, as the owner (bypasses RLS).
INSERT INTO tenant_data.tenant (id, name) VALUES
    ('11111111-1111-1111-1111-111111111111', 'tenant-a'),
    ('22222222-2222-2222-2222-222222222222', 'tenant-b');

INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint, client_version) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'fp-a', '0.1.0'),
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 'fp-b', '0.1.0');

-- From here on: non-superuser, RLS applies.
SET ROLE mb_probe;

\echo '--- tenant A context: must see exactly its own device'
SET app.tenant_id = '11111111-1111-1111-1111-111111111111';
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.device;
    IF visible <> 1 THEN
        RAISE EXCEPTION 'tenant A sees % devices, expected 1', visible;
    END IF;
    IF EXISTS (SELECT 1 FROM tenant_data.device WHERE tenant_id <> '11111111-1111-1111-1111-111111111111') THEN
        RAISE EXCEPTION 'tenant A can see another tenant''s device';
    END IF;
END $$;

\echo '--- tenant B context: must see exactly its own device'
SET app.tenant_id = '22222222-2222-2222-2222-222222222222';
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.device;
    IF visible <> 1 THEN
        RAISE EXCEPTION 'tenant B sees % devices, expected 1', visible;
    END IF;
END $$;

\echo '--- unset context: must see nothing (fail closed)'
RESET app.tenant_id;
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.device;
    IF visible <> 0 THEN
        RAISE EXCEPTION 'unset tenant context returned % rows, expected 0', visible;
    END IF;
END $$;

\echo '--- empty context: must see nothing, not raise'
SET app.tenant_id = '';
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.device;
    IF visible <> 0 THEN
        RAISE EXCEPTION 'empty tenant context returned % rows, expected 0', visible;
    END IF;
END $$;

\echo '--- writing into another tenant must fail'
SET app.tenant_id = '11111111-1111-1111-1111-111111111111';
DO $$
BEGIN
    INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint, client_version)
    VALUES ('cccccccc-cccc-cccc-cccc-cccccccccccc',
            '22222222-2222-2222-2222-222222222222', 'fp-injected', '0.1.0');
    RAISE EXCEPTION 'cross-tenant insert was accepted';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'cross-tenant insert rejected as expected';
END $$;

RESET ROLE;

\echo '--- public-feed role must not reach tenant_data'
SET ROLE mb_public_read;
DO $$
BEGIN
    PERFORM count(*) FROM tenant_data.incident_report;
    RAISE EXCEPTION 'public role could read tenant_data';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'public role denied on tenant_data as expected';
END $$;
RESET ROLE;

\echo '--- public feed must not expose tenant columns'
SELECT count(*) AS tenant_id_columns_in_public_intel
FROM information_schema.columns
WHERE table_schema = 'public_intel' AND column_name IN ('tenant_id', 'device_id');
