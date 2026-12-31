-- Migration 0012: M1 completion — approval rounds, enrollment overloads, PUBLIC ACL.
--
-- Covers the review findings 2, 3 and 5, and the M1 gate sections 2C and 2D.

-- ================================================================ review rounds
-- Finding: `object_digest` was stored but never compared, and any historical `reject`
-- blocked a case forever. Both are the same missing concept - a *review round*.
--
-- A round is opened explicitly by the state transition into `curator_review`. Decisions
-- belong to the round that was open when they were made; a new round starts with a
-- higher number, and only decisions of the current round count. Old decisions stay as
-- immutable history.

ALTER TABLE tenant_data.research_case
    ADD COLUMN IF NOT EXISTS review_round integer NOT NULL DEFAULT 0;

ALTER TABLE audit.case_approval
    ADD COLUMN IF NOT EXISTS review_round integer NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS case_approval_round_idx
    ON audit.case_approval (case_id, review_round, occurred_at);

COMMENT ON COLUMN tenant_data.research_case.review_round IS
    'Number of the review round currently open. Incremented on every transition into '
    'curator_review, so a rejection blocks only the round it was made in.';

-- ---------------------------------------------------------------- state -> round
-- The increment lives in the database so no code path can forget it.
CREATE OR REPLACE FUNCTION tenant_data.open_review_round()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.state = 'curator_review'
       AND (TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM 'curator_review') THEN
        NEW.review_round := COALESCE(OLD.review_round, 0) + 1;
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS research_case_round_trigger ON tenant_data.research_case;
CREATE TRIGGER research_case_round_trigger
    BEFORE INSERT OR UPDATE ON tenant_data.research_case
    FOR EACH ROW EXECUTE FUNCTION tenant_data.open_review_round();

-- ---------------------------------------------------------------- approval consistency
-- An approval must name the round it belongs to and the artifact it reviewed. Both are
-- taken from the case at write time, never from the request, so a client cannot claim a
-- digest it did not see.
CREATE OR REPLACE FUNCTION tenant_data.record_case_approval(
    p_tenant_id uuid,
    p_case_id   uuid,
    p_actor     text,
    p_role      text,
    p_decision  text,
    p_digest    text
) RETURNS TABLE (review_round integer, decision text, actor_id text)
LANGUAGE plpgsql
AS $$
DECLARE
    current_round integer;
BEGIN
    SELECT rc.review_round INTO current_round
      FROM tenant_data.research_case rc
     WHERE rc.id = p_case_id AND rc.tenant_id = p_tenant_id;

    IF current_round IS NULL THEN
        RAISE EXCEPTION 'case not found for this tenant';
    END IF;
    IF current_round = 0 THEN
        RAISE EXCEPTION 'case has no open review round';
    END IF;
    IF p_digest IS NULL OR length(p_digest) = 0 THEN
        RAISE EXCEPTION 'an approval must name the artifact digest it reviewed';
    END IF;

    INSERT INTO audit.case_approval
        (id, tenant_id, case_id, actor_id, actor_role, decision, object_digest, review_round)
    VALUES
        (gen_random_uuid(), p_tenant_id, p_case_id, p_actor, p_role, p_decision,
         p_digest, current_round);

    RETURN QUERY
        SELECT a.review_round, a.decision, a.actor_id
          FROM audit.case_approval a
         WHERE a.case_id = p_case_id AND a.review_round = current_round;
END $$;

REVOKE ALL ON FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.record_case_approval(uuid, uuid, text, text, text, text)
    TO mb_incident_write, mb_analyst, mb_curator;

-- ================================================================ PUBLIC EXECUTE
-- Gate 2D.5: every sensitive overload, not just the resolvers. These functions run with
-- the caller's rights, so PUBLIC EXECUTE was not exploitable today - but it is the wrong
-- default and becomes a hole the moment one of them is switched to SECURITY DEFINER.
REVOKE ALL ON FUNCTION tenant_data.claim_enrollment(text, text, uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.claim_enrollment(text, text, uuid, integer) TO mb_incident_write;

REVOKE ALL ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write, mb_analyst, mb_curator;

REVOKE ALL ON FUNCTION tenant_data.finalize_enrollment(uuid, uuid, uuid, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tenant_data.finalize_enrollment_with_challenge(uuid, uuid, uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.finalize_enrollment_with_challenge(uuid, uuid, uuid, text, text, text)
    TO mb_incident_write;

-- Gate 2D.4: the five-argument overload is not called by the service and its challenge
-- check is weaker (NOT NULL instead of equality). Removing it deletes a privileged code
-- path that nothing tests. The six-argument variant stays.
DROP FUNCTION IF EXISTS tenant_data.finalize_enrollment(uuid, uuid, uuid, text, text);

-- ================================================================ assertions
DO $$
DECLARE
    public_execute text;
BEGIN
    SELECT string_agg(p.proname, ', ') INTO public_execute
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'tenant_data'
       AND p.proname IN ('claim_enrollment', 'set_consent',
                         'finalize_enrollment_with_challenge', 'record_case_approval')
       AND EXISTS (
           SELECT 1 FROM aclexplode(COALESCE(p.proacl, '{}'::aclitem[])) AS acl
            WHERE acl.grantee = 0
       );
    IF public_execute IS NOT NULL THEN
        RAISE EXCEPTION 'PUBLIC still holds EXECUTE on: %', public_execute;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'tenant_data' AND p.proname = 'finalize_enrollment') THEN
        RAISE EXCEPTION 'the unused five-argument finalize_enrollment overload still exists';
    END IF;
END $$;
