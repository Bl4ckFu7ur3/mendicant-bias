-- Migration 0005: close the cross-tenant write in finalize_enrollment().
--
-- Reproduced before the fix: tenant A calls finalize_enrollment() with its own
-- invitation but tenant B's device_id. The ON CONFLICT (id) DO UPDATE clause fires,
-- rewrites tenant B's certificate_fingerprint and client_version, sets status back
-- to 'active' (silently undoing a revocation) and consumes A's invitation.
--
-- Three separate guards, because each one alone leaves a hole:
--   1. a device_id owned by another tenant is refused before anything is consumed;
--   2. the upsert itself is restricted to rows of the calling tenant (defence in
--      depth: if guard 1 were ever removed, the WHERE clause still cannot match);
--   3. if the upsert matched no row, the invitation is released again - an
--      invitation must not be burned by a failed device write.

CREATE OR REPLACE FUNCTION tenant_data.finalize_enrollment(
    p_enrollment_id uuid,
    p_tenant_id     uuid,
    p_device_id     uuid,
    p_fingerprint   text,
    p_client_version text
) RETURNS TABLE (device_id uuid, tenant_id uuid)
LANGUAGE plpgsql
AS $$
DECLARE
    consumed uuid;
    written  uuid;
BEGIN
    -- Guard 1a: the target device must not belong to a different tenant. Refusing
    -- here means nothing has been consumed yet, so the invitation stays usable.
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
        WHERE d.id = p_device_id
          AND d.tenant_id <> p_tenant_id
    ) THEN
        RETURN;
    END IF;

    -- Guard 1b: a fingerprint is unique across all tenants (device_certificate_idx):
    -- one certificate is one device. If it is already bound to a different device,
    -- the invitation must not be consumed at all.
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
        WHERE d.certificate_fingerprint = p_fingerprint
          AND d.id <> p_device_id
    ) THEN
        RETURN;
    END IF;

    -- Consume the invitation: one statement, so the row lock decides the winner.
    UPDATE tenant_data.device_enrollment e
       SET used_at = now()
     WHERE e.id = p_enrollment_id
       AND e.tenant_id = p_tenant_id
       AND e.used_at IS NULL
       AND e.expires_at > now()
       AND e.challenge IS NOT NULL
    RETURNING e.id INTO consumed;

    IF consumed IS NULL THEN
        -- unknown, expired, already used, wrong tenant or no challenge requested:
        -- the caller must not be told which of those it was
        RETURN;
    END IF;

    -- Guard 2: the upsert may only touch rows of the calling tenant.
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

    -- Guard 3: a device write that did not happen must not cost the invitation.
    IF written IS NULL THEN
        UPDATE tenant_data.device_enrollment e
           SET used_at = NULL
         WHERE e.id = p_enrollment_id;
        RETURN;
    END IF;

    RETURN QUERY SELECT p_device_id, p_tenant_id;
END $$;

COMMENT ON FUNCTION tenant_data.finalize_enrollment(uuid, uuid, uuid, text, text) IS
    'Atomically consumes an enrollment and binds the certificate fingerprint to exactly '
    'one active device of the calling tenant. Returns zero rows when the invitation is '
    'unknown, expired, used, bound to another tenant or has no challenge, when the '
    'device_id belongs to another tenant, or when the fingerprint is already bound '
    'elsewhere. A refused call never consumes the invitation.';
