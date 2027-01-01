-- Migration 0024: the public feed table never moved to mb_owner.
--
-- Found while trying to fix M-8 and the missing withdrawal path. Migration 0011 transferred
-- ownership of every table in `tenant_data` and `audit` to `mb_owner` so that FORCE RLS would
-- actually bind the owner - `public_intel` was left out. The feed table still belonged to
-- `postgres`, and `mb_owner` had no privileges on it at all.
--
-- That went unnoticed because nothing ran as `mb_owner` in that schema until a SECURITY DEFINER
-- function owned by `mb_owner` tried to. It is a real inconsistency: the schema that feeds the
-- public internet was the one place where the "no table in superuser hands" property from gate
-- 2B.1 did not hold.
--
-- The retraction function and the consent work are NOT part of this migration - see the note at
-- the end.

ALTER TABLE public_intel.intelligence_record OWNER TO mb_owner;

-- Ownership of a table does not imply USAGE on its schema.
GRANT USAGE ON SCHEMA public_intel TO mb_owner;

-- As owner, mb_owner needs no explicit table grants - but it had none before, and being
-- explicit costs nothing and makes the intent visible.
GRANT SELECT, INSERT, UPDATE ON public_intel.intelligence_record TO mb_owner;

COMMENT ON TABLE public_intel.intelligence_record IS
    'Reviewed, shareable intelligence. Owner mb_owner (NOLOGIN), FORCE RLS, content immutable '
    'once published. Reads are restricted to approved records by policy.';

-- Assertion: no table outside pg_catalog may be owned by a superuser while carrying a policy.
DO $$
DECLARE
    wrong_owner text;
BEGIN
    SELECT string_agg(c.relname || ' owned by ' || pg_get_userbyid(c.relowner), ', ')
      INTO wrong_owner
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname NOT IN ('pg_catalog', 'information_schema')
       AND EXISTS (SELECT 1 FROM pg_policies p
                    WHERE p.schemaname = n.nspname AND p.tablename = c.relname)
       AND pg_get_userbyid(c.relowner) IN (
           SELECT rolname FROM pg_roles WHERE rolsuper
       );
    IF wrong_owner IS NOT NULL THEN
        RAISE EXCEPTION 'tables with a policy are owned by a superuser: %', wrong_owner;
    END IF;
END $$;

-- ================================================================ NOT in this migration
--
-- M-8 (direct consent writes) and the record withdrawal are open. Three attempts, three
-- different blockers, each one real:
--
--   1. A plain REVOKE of INSERT/UPDATE on `tenant_data.consent` disarms `set_consent` itself,
--      because it runs with the caller's rights.
--   2. SECURITY DEFINER with owner mb_owner fixed that in psql - and then failed on the table
--      privilege above, which turned out to be this migration's bug.
--   3. After the owner fix the withdrawal still reports "permission denied for table
--      intelligence_record" from inside the definer function, which I have not explained yet.
--
-- Each attempt was reverted rather than shipped half-working. Consent and the feed are the two
-- places where a half-working permission change is worst.
