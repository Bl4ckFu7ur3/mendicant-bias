-- Migration 0016: a public key already bound elsewhere is a clean refusal, not a crash.
--
-- The M2 review found the gap: `device_public_key_idx` is unique across the whole table,
-- but the pre-check inside `finalize_enrollment_with_challenge` runs under FORCE RLS and
-- therefore only sees rows of the caller's tenant. When another tenant had already bound
-- the same key, the pre-check passed, the INSERT hit the index, the transaction aborted and
-- the caller received HTTP 500.
--
-- Two problems with that. First, the API contract says a conflicting enrollment is refused
-- with 403, and a 500 is a bug report, not an answer. Second, the difference between 403
-- and 500 was an oracle across tenants: it told a caller whether a given public key was
-- enrolled anywhere, which is exactly what the tenant isolation is meant to hide.
--
-- The fix keeps the global uniqueness - one key, one device, across all tenants - and turns
-- the violation into the same silent refusal every other failed condition produces. The
-- caller cannot tell "already bound here", "already bound elsewhere" and "invitation no
-- longer valid" apart, which is the point.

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

    -- Tenant-scoped pre-check: catches the common case early and without a failed insert.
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
            -- The key is bound to a device the caller cannot see. Refuse the same way as
            -- any other failed condition: no verdict, no oracle, and the invitation goes
            -- back to being usable because the whole statement is rolled back here.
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
    'Finalises an enrollment in one statement. Every failure - wrong tenant, wrong '
    'fingerprint, wrong challenge, used or expired invitation, key already bound anywhere - '
    'returns no row. The caller cannot distinguish the cases, which keeps the key '
    'namespace from becoming a cross-tenant oracle.';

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
