-- Migration 0010: enrollment finalisation that also requires the challenge.
--
-- `finalize_enrollment()` (0005) proves possession of the invitation secret. The
-- possession of the *certificate key* is proven by the TLS handshake itself: the
-- device cannot complete mTLS without it. What the challenge adds is a binding
-- between the two steps - a caller cannot skip the claim phase and finalise with the
-- secret alone, and a nonce cannot be reused.
--
-- Additive on purpose: `finalize_enrollment()` stays as it is, with its tests.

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
BEGIN
    -- a device id owned by another tenant is refused before anything is consumed
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.id = p_device_id AND d.tenant_id <> p_tenant_id
    ) THEN
        RETURN;
    END IF;

    -- a fingerprint already bound elsewhere is refused before consumption
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.certificate_fingerprint = p_fingerprint
           AND d.id <> p_device_id
    ) THEN
        RETURN;
    END IF;

    -- consume the invitation, but only with the matching challenge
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

    INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint,
                                    client_version, certificate_fingerprint, status)
    VALUES (p_device_id, p_tenant_id, p_fingerprint, p_client_version,
            p_fingerprint, 'active')
    ON CONFLICT (id) DO UPDATE
        SET certificate_fingerprint = EXCLUDED.certificate_fingerprint,
            public_key_fingerprint  = EXCLUDED.public_key_fingerprint,
            client_version          = EXCLUDED.client_version,
            status                  = 'active',
            revoked_at              = NULL
        WHERE tenant_data.device.tenant_id = p_tenant_id
    RETURNING tenant_data.device.id INTO written;

    -- a refused device write must not cost the invitation
    IF written IS NULL THEN
        UPDATE tenant_data.device_enrollment e SET used_at = NULL WHERE e.id = p_enrollment_id;
        RETURN;
    END IF;

    RETURN QUERY SELECT p_device_id, p_tenant_id;
END $$;

GRANT EXECUTE ON FUNCTION tenant_data.finalize_enrollment_with_challenge(
    uuid, uuid, uuid, text, text, text) TO mb_incident_write;

COMMENT ON FUNCTION tenant_data.finalize_enrollment_with_challenge(
    uuid, uuid, uuid, text, text, text) IS
    'Finalises an enrollment only when the invitation, the tenant and the challenge '
    'all match. Key possession is proven by the TLS handshake, not by a signature '
    'in the body; the challenge binds claim and complete into one sequence.';
