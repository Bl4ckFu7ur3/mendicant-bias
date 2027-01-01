-- Migration 0029: the withdrawal was blocked by a check constraint, not by RLS.
--
-- `retract_public_record` failed with "new row violates row-level security policy" - which sent
-- me looking at policies three times. Reproducing it outside the function showed the real cause:
--
--     ERROR: new row for relation "intelligence_record" violates check constraint
--            "approved_needs_publish_time"
--
-- The constraint said `(review_state = 'approved') = (published_at IS NOT NULL)`, so a record
-- could only be `approved` with a publication time and only non-approved without one. Withdrawing
-- sets `review_state = 'revoked'` and keeps `published_at` - correct, because the record *was*
-- published and the withdrawal must not rewrite its history - and that violated the constraint.
--
-- The constraint encoded an assumption that only two states exist. It now says what was meant:
-- an approved record must have a publication time; other states may or may not.

ALTER TABLE public_intel.intelligence_record
    DROP CONSTRAINT IF EXISTS approved_needs_publish_time;

ALTER TABLE public_intel.intelligence_record
    ADD CONSTRAINT approved_needs_publish_time CHECK (
        review_state <> 'approved' OR published_at IS NOT NULL
    );

COMMENT ON CONSTRAINT approved_needs_publish_time ON public_intel.intelligence_record IS
    'An approved record must carry a publication time. A withdrawn record keeps it: the record '
    'was published, and the withdrawal must not rewrite that.';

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

    IF source_case IS NULL THEN
        RETURN true;                     -- nothing to attribute the withdrawal to
    END IF;

    SELECT rc.tenant_id INTO owning_tenant
      FROM tenant_data.research_case rc
     WHERE rc.id = source_case;

    IF owning_tenant IS NULL THEN
        RETURN true;
    END IF;

    -- The audit table is under FORCE RLS with a tenant policy. A definer function arrives with
    -- no context, so the insert would be filtered away and the call would abort after the
    -- update had already happened. Set it here, scoped to this transaction.
    PERFORM set_config('app.tenant_id', owning_tenant::text, true);

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), owning_tenant,
         CASE WHEN p_actor LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
         'intelligence.retracted', 'intelligence_record', p_record_id,
         jsonb_build_object('actor', p_actor, 'case_id', source_case));

    RETURN true;
END $$;

ALTER FUNCTION public_intel.retract_public_record(uuid, text) OWNER TO mb_owner;
ALTER FUNCTION public_intel.retract_public_record(uuid, text)
    SET search_path = pg_catalog, public_intel, tenant_data, audit;

REVOKE ALL ON FUNCTION public_intel.retract_public_record(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public_intel.retract_public_record(uuid, text) TO mb_curator;

COMMENT ON FUNCTION public_intel.retract_public_record(uuid, text) IS
    'Withdraws a published record: review_state approved -> revoked, nothing else. Returns false '
    'for an unknown or already withdrawn id so it cannot be used to probe. Sets the tenant '
    'context for its own audit insert, which a definer function does not inherit.';
