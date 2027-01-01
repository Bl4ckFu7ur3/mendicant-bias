-- Migration 0021: a failed enrolment must not consume the invitation.
--
-- The concurrency test failed in CI with "exactly one invitation must be consumed
-- (first=true, second=true)": both racers reported success, and both invitations were gone.
--
-- Cause, and it is mine from migration 0016: `finalize_enrollment_with_challenge` consumes the
-- invitation first
--
--     UPDATE tenant_data.device_enrollment SET used_at = now() WHERE ... RETURNING e.id
--
-- and only then inserts the device. When two enrolments race for the same certificate, the
-- second INSERT hits `device_certificate_idx` and raises `unique_violation`. In PL/pgSQL an
-- EXCEPTION block is a subtransaction: catching the error rolls back the *insert* only, and
-- the `used_at` from the UPDATE survives.
--
-- The result is the worst combination: the caller gets "enrolment failed", and the invitation
-- it would retry with is consumed. A device that loses a race is locked out of its own
-- invitation.
--
-- Fix: on the conflict, put the invitation back before returning. The `written IS NULL` path
-- already did this; the exception path did not.

CREATE OR REPLACE FUNCTION tenant_data.finalize_enrollment_with_challenge(
    p_enrollment_id uuid,
    p_tenant_id     uuid,
    p_device_id     uuid,
    p_fingerprint   text,
    p_client_version text,
    p_challenge     text
) RETURNS TABLE (device_id uuid, tenant_id uuid)
LANGUAGE plpgsql
AS $$
DECLARE
    consumed uuid;
    written  uuid;
    bound_key text;
BEGIN
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.id = p_device_id AND d.tenant_id <> p_tenant_id
    ) THEN
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.certificate_fingerprint = p_fingerprint
           AND d.id <> p_device_id
    ) THEN
        RETURN;
    END IF;

    SELECT e.public_key INTO bound_key
      FROM tenant_data.device_enrollment e
     WHERE e.id = p_enrollment_id;

    IF bound_key IS NOT NULL AND EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.public_key = bound_key
           AND d.id <> p_device_id
    ) THEN
        RETURN;
    END IF;

    UPDATE tenant_data.device_enrollment e
       SET used_at = now()
     WHERE e.id = p_enrollment_id
       AND e.tenant_id = p_tenant_id
       AND e.used_at IS NULL
       AND e.expires_at > now()
       AND e.challenge IS NOT NULL
       AND e.challenge = p_challenge
    RETURNING e.id INTO consumed;

    IF consumed IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint,
                                        client_version, certificate_fingerprint, status,
                                        public_key)
        VALUES (p_device_id, p_tenant_id, p_fingerprint, p_client_version,
                p_fingerprint, 'active', bound_key)
        ON CONFLICT (id) DO UPDATE
            SET certificate_fingerprint = EXCLUDED.certificate_fingerprint,
                public_key_fingerprint  = EXCLUDED.public_key_fingerprint,
                client_version          = EXCLUDED.client_version,
                status                  = 'active',
                revoked_at              = NULL,
                public_key              = EXCLUDED.public_key
            WHERE tenant_data.device.tenant_id = p_tenant_id
        RETURNING tenant_data.device.id INTO written;
    EXCEPTION
        WHEN unique_violation THEN
            -- The certificate or key is bound to a device this caller cannot see, or the
            -- other racer won. Hand the invitation back: the subtransaction already rolled
            -- the insert back, but the UPDATE that consumed it is outside this block.
            UPDATE tenant_data.device_enrollment e
               SET used_at = NULL
             WHERE e.id = p_enrollment_id;
            RETURN;
    END;

    IF written IS NULL THEN
        UPDATE tenant_data.device_enrollment e SET used_at = NULL WHERE e.id = p_enrollment_id;
        RETURN;
    END IF;

    RETURN QUERY SELECT p_device_id, p_tenant_id;
END $$;

REVOKE ALL ON FUNCTION tenant_data.finalize_enrollment_with_challenge(
    uuid, uuid, uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.finalize_enrollment_with_challenge(
    uuid, uuid, uuid, text, text, text) TO mb_incident_write;

COMMENT ON FUNCTION tenant_data.finalize_enrollment_with_challenge(
    uuid, uuid, uuid, text, text, text) IS
    'Finalises an enrolment in one statement. Every failure - wrong tenant, wrong fingerprint, '
    'wrong challenge, used or expired invitation, key bound anywhere, or a lost race on the '
    'certificate index - returns no row AND leaves the invitation unused, so the caller can '
    'retry with the same invitation.';

DO $$
DECLARE
    overloads integer;
BEGIN
    SELECT count(*) INTO overloads
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'tenant_data' AND p.proname = 'finalize_enrollment_with_challenge';
    IF overloads <> 1 THEN
        RAISE EXCEPTION 'expected exactly one finalisation overload, found %', overloads;
    END IF;
END $$;
