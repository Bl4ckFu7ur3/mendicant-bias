-- Creates the login role used by the integration tests.
--
-- The role is deliberately NOT a superuser: a superuser bypasses row level
-- security, which would make every isolation test pass without proving anything.
--
--   psql -d <db> -f tests/setup_probe_role.sql

\set ON_ERROR_STOP on

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mb_probe') THEN
        CREATE ROLE mb_probe LOGIN PASSWORD 'probe';
    END IF;
END $$;

GRANT mb_incident_write TO mb_probe;
GRANT SELECT, INSERT ON tenant_data.tenant TO mb_probe;
GRANT SELECT, INSERT ON tenant_data.device TO mb_probe;
GRANT SELECT, INSERT ON tenant_data.incident_report TO mb_probe;
GRANT SELECT ON public_intel.intelligence_record TO mb_probe;
