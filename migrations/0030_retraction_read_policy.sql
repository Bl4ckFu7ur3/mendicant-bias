-- Migration 0030: the withdrawal needs a read policy that survives the transition.
--
-- The root cause, found by isolating it instead of guessing: under row-level security an UPDATE
-- has to satisfy the SELECT policy for the *new* row as well. The public read policy is
-- `review_state = 'approved'`; a withdrawal sets the row to `revoked`, so the new row is invisible
-- under that policy and PostgreSQL refuses with "new row violates row-level security policy" -
-- even though the UPDATE policy's WITH CHECK is `true`.
--
-- That message sent me chasing policies three times. The isolation showed it in minutes:
--
--   SELECT policy + UPDATE policy   -> refused
--   UPDATE policy alone             -> "UPDATE 0"  (the row is not visible to update it)
--
-- Both are needed, and they have to agree on the states involved.
--
-- The fix keeps the public surface exactly as it is and adds a second, role-scoped policy for the
-- operators who perform the withdrawal. `mb_public_read` - the role the public listener should
-- run as - still sees approved records and nothing else.

-- The public read policy stays: approved only, for every role.
-- Adding a *permissive* policy only widens access for the roles it names, because permissive
-- policies are OR-ed.
CREATE POLICY feed_operator_read ON public_intel.intelligence_record
    FOR SELECT
    TO mb_owner, mb_curator, mb_api, mb_analyst
    USING (review_state IN ('approved', 'revoked'));

COMMENT ON POLICY feed_operator_read ON public_intel.intelligence_record IS
    'Operators may read withdrawn records - the withdrawal transition needs the new row to be '
    'visible under a SELECT policy. mb_public_read is deliberately not in this list: the public '
    'feed stays approved-only.';

-- The service reads the feed through `records_after` and `public_record`, both of which filter on
-- approved in SQL. The wider policy does not change what the feed returns; it only lets the
-- withdrawal complete.
COMMENT ON FUNCTION public_intel.records_after(bigint, integer) IS
    'Published records only. The SQL filter is authoritative for the feed, independent of which '
    'read policies the calling role holds.';

DO $$
DECLARE
    public_sees text;
BEGIN
    -- mb_public_read must not have gained visibility on withdrawn records.
    SELECT string_agg(policyname, ', ') INTO public_sees
      FROM pg_policies
     WHERE schemaname = 'public_intel' AND tablename = 'intelligence_record'
       AND cmd = 'SELECT'
       AND 'mb_public_read'::name = ANY (roles);
    IF public_sees IS NOT NULL THEN
        RAISE EXCEPTION 'mb_public_read must not have its own read policy (found %)', public_sees;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'public_intel' AND tablename = 'intelligence_record'
           AND policyname = 'feed_operator_read'
    ) THEN
        RAISE EXCEPTION 'feed_operator_read is missing';
    END IF;
END $$;
