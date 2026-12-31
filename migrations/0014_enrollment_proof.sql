-- Migration 0014: the device proves possession of its key by signing the challenge.
--
-- Until now the only proof was the TLS handshake: a client that completed mTLS with the
-- certificate it was enrolling could be assumed to hold that certificate's key. That is
-- still true, but it answers a different question than the one enrollment asks. The
-- device must prove it holds *its own* account key, the one it will keep after the
-- certificate is renewed - and that proof has to be checkable by the server, not inferred
-- from the transport.
--
-- With this migration the device:
--   1. generates an Ed25519 key pair locally and never exports the private half,
--   2. sends the public key with the claim,
--   3. receives a challenge and returns a signature over it,
--   4. the server verifies the signature against the public key it stored at claim time.
--
-- The signature is verified in Rust before the database function is called. There is no
-- signature arithmetic in SQL - the database stores the key and the challenge, nothing
-- more.

ALTER TABLE tenant_data.device_enrollment
    ADD COLUMN IF NOT EXISTS public_key text;

ALTER TABLE tenant_data.device
    ADD COLUMN IF NOT EXISTS public_key text;

-- A public key is only useful if it is unambiguous: one key, one device.
CREATE UNIQUE INDEX IF NOT EXISTS device_public_key_idx
    ON tenant_data.device (public_key)
    WHERE public_key IS NOT NULL;

COMMENT ON COLUMN tenant_data.device_enrollment.public_key IS
    'Base64 Ed25519 public key presented at claim time. The matching signature over the '
    'challenge is verified by the service before finalisation.';
COMMENT ON COLUMN tenant_data.device.public_key IS
    'The device account key, bound at enrollment. Survives certificate renewal.';

-- ---------------------------------------------------------------- finalisation
-- The six-argument function stays the only finalisation path and keeps its signature -
-- M2 requires exactly this overload. The public key therefore does not become a
-- parameter; the function reads it from the invitation it is consuming. That is also the
-- safer direction: the key comes from the row that was challenged, never from the caller.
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

    SELECT e.public_key INTO bound_key
      FROM tenant_data.device_enrollment e
     WHERE e.id = p_enrollment_id;

    -- a public key already bound to another device is refused as well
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

-- ---------------------------------------------------------------- claim with key
-- The claim stores the public key alongside the challenge, so finalisation can check
-- that the same key that asked for the challenge is the one that answered it.
CREATE OR REPLACE FUNCTION tenant_data.claim_enrollment(
    p_secret_hash text,
    p_challenge   text,
    p_tenant_id   uuid,
    p_max_attempts integer DEFAULT 5,
    p_public_key  text DEFAULT NULL
) RETURNS TABLE (enrollment_id uuid, tenant_id uuid)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    UPDATE tenant_data.device_enrollment e
       SET attempts = e.attempts + 1,
           challenge = p_challenge,
           challenge_at = now(),
           public_key = COALESCE(p_public_key, e.public_key)
     WHERE e.tenant_id = p_tenant_id
       AND e.secret_hash = p_secret_hash
       AND e.used_at IS NULL
       AND e.expires_at > now()
       AND e.attempts < p_max_attempts
    RETURNING e.id, e.tenant_id;
END $$;

REVOKE ALL ON FUNCTION tenant_data.claim_enrollment(text, text, uuid, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.claim_enrollment(text, text, uuid, integer, text)
    TO mb_incident_write;

-- The four-argument variant must go: with `p_public_key DEFAULT NULL` present, a
-- four-argument call becomes ambiguous ("function is not unique"), and the SQL probes
-- call it that way. Dropping it leaves exactly one entry point.
DROP FUNCTION IF EXISTS tenant_data.claim_enrollment(text, text, uuid, integer);

-- ---------------------------------------------------------------- assertions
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

    IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'tenant_data' AND p.proname = 'finalize_enrollment') THEN
        RAISE EXCEPTION 'the five-argument overload came back; it must stay removed';
    END IF;
END $$;
