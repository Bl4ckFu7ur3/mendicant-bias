-- Migration 0026: mb_owner must be able to do what its functions need.
--
-- The root of three separate failures. `mb_owner` is the NOLOGIN role that owns the tables and
-- the SECURITY DEFINER functions - the pattern established in 0007 for the resolvers. Every
-- attempt to add another definer function (consent in M-8, the feed retraction, person-based
-- approval counting for M-6) failed with 42501, and each time I fixed the symptom I happened to
-- see instead of the role.
--
-- What was actually wrong, measured rather than assumed:
--
--   * `tenant_data.consent_document` still belonged to `postgres` - the only table that 0011
--     missed. Any definer function that reads it (set_consent does) fails.
--   * `public_intel.intelligence_record` belonged to `postgres` until 0024 and mb_owner had no
--     privileges on it at all.
--
-- This migration makes the role consistent: mb_owner owns every table in the three application
-- schemas and holds explicit privileges on all of them. Explicit, even where ownership would
-- imply it, because "it works because it owns it" is exactly the reasoning that hid these gaps.
--
-- The assertions afterwards are the point: they fail the migration if any table in these schemas
-- is still owned by a superuser or is unusable by mb_owner. A property that is not checked by a
-- migration gets lost in the next one.

-- ---------------------------------------------------------------- ownership
DO $$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname, c.relname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'r'
           AND n.nspname IN ('tenant_data', 'audit', 'public_intel')
           AND pg_get_userbyid(c.relowner) <> 'mb_owner'
    LOOP
        EXECUTE format('ALTER TABLE %I.%I OWNER TO mb_owner', target.nspname, target.relname);
    END LOOP;
END $$;

-- Sequences belong to the tables that use them; without ownership, inserts into an identity
-- column fail for the owner.
DO $$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname, c.relname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'S'
           AND n.nspname IN ('tenant_data', 'audit', 'public_intel')
           AND pg_get_userbyid(c.relowner) <> 'mb_owner'
    LOOP
        EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO mb_owner', target.nspname, target.relname);
    END LOOP;
END $$;

-- ---------------------------------------------------------------- privileges
-- Schema usage on all three, once and for all.
GRANT USAGE ON SCHEMA tenant_data, audit, public_intel TO mb_owner;

-- Explicit privileges on everything that exists now. Ownership already implies these; naming
-- them means the next reader does not have to reason about ownership to answer "may it?".
GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA tenant_data TO mb_owner;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA audit TO mb_owner;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA public_intel TO mb_owner;

-- And for anything created later by a migration.
ALTER DEFAULT PRIVILEGES IN SCHEMA tenant_data
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mb_owner;
ALTER DEFAULT PRIVILEGES IN SCHEMA audit
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mb_owner;
ALTER DEFAULT PRIVILEGES IN SCHEMA public_intel
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mb_owner;

COMMENT ON ROLE mb_owner IS
    'Owner of the application tables and of the SECURITY DEFINER functions (NOLOGIN). The '
    'service never connects as this role: it is reached only through definer functions, which '
    'is why it must hold every privilege those functions need.';

-- ---------------------------------------------------------------- assertions
DO $$
DECLARE
    wrong_owner text;
    unusable     text;
BEGIN
    -- Nothing in these schemas may belong to a superuser: FORCE RLS does not bind one.
    SELECT string_agg(n.nspname || '.' || c.relname || ' (' || pg_get_userbyid(c.relowner) || ')',
                      ', ')
      INTO wrong_owner
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'S')
       AND n.nspname IN ('tenant_data', 'audit', 'public_intel')
       AND pg_get_userbyid(c.relowner) IN (SELECT rolname FROM pg_roles WHERE rolsuper);
    IF wrong_owner IS NOT NULL THEN
        RAISE EXCEPTION 'still owned by a superuser: %', wrong_owner;
    END IF;

    -- Every table must be fully usable by mb_owner, which is what its functions assume.
    SELECT string_agg(n.nspname || '.' || c.relname, ', ')
      INTO unusable
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname IN ('tenant_data', 'audit', 'public_intel')
       AND NOT (
           has_table_privilege('mb_owner', c.oid, 'SELECT')
       AND has_table_privilege('mb_owner', c.oid, 'INSERT')
       AND has_table_privilege('mb_owner', c.oid, 'UPDATE')
       AND has_table_privilege('mb_owner', c.oid, 'DELETE')
       );
    IF unusable IS NOT NULL THEN
        RAISE EXCEPTION 'mb_owner lacks privileges on: %', unusable;
    END IF;

    -- And it must not be able to log in: it is a function owner, not a service account.
    IF (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'mb_owner') THEN
        RAISE EXCEPTION 'mb_owner must not be able to log in';
    END IF;
END $$;
