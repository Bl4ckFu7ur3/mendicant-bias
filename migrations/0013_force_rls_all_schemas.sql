-- Migration 0013: FORCE RLS across every schema that has a policy.
--
-- The M1 review found the gap: migration 0011 forced RLS only for `tenant_data`, but
-- `audit.case_approval` has had a policy since 0009. As owner (mb_owner) that policy was
-- inert, so the invariant "every tenant-scoped table with a policy has FORCE RLS"
-- (gate 2B.1) did not hold for it.
--
-- The migration asserts the property across all non-system schemas afterwards, so a
-- future policy without FORCE fails the migration instead of the review.

DO $$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT p.schemaname, p.tablename
          FROM pg_policies p
          JOIN pg_class c ON c.relname = p.tablename
                         AND c.relnamespace = quote_ident(p.schemaname)::regnamespace
         WHERE p.schemaname NOT IN ('pg_catalog', 'information_schema')
           AND c.relkind = 'r'
         GROUP BY p.schemaname, p.tablename
    LOOP
        EXECUTE format('ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY',
                       target.schemaname, target.tablename);
    END LOOP;
END $$;

-- Assertion: no table with a policy may remain unforced.
DO $$
DECLARE
    unforced text;
BEGIN
    SELECT string_agg(c.relname, ', ') INTO unforced
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname NOT IN ('pg_catalog', 'information_schema')
       AND EXISTS (SELECT 1 FROM pg_policies p
                    WHERE p.schemaname = n.nspname AND p.tablename = c.relname)
       AND NOT c.relforcerowsecurity;
    IF unforced IS NOT NULL THEN
        RAISE EXCEPTION 'RLS is not forced on tables that have a policy: %', unforced;
    END IF;
END $$;

-- The feed role must still read approved records without a tenant context, and
-- public_intel carries no policy - it is untouched by the loop above on purpose.
COMMENT ON SCHEMA public_intel IS
    'Reviewed, shareable intelligence. No tenant column and no policy: the feed role '
    'reads it without a tenant context by design.';
