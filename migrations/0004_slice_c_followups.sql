-- Migration 0004: the two follow-ups the review required.
--
-- 1. Enrollment needs an atomic one-time finalisation. claim_enrollment() in 0003
--    increments attempts and stores a challenge but never sets used_at, so nothing
--    stopped two concurrent requests from both completing the same invitation.
--
-- 2. 0003 adds the composite FK (device_id, tenant_id) as NOT VALID and catches a
--    foreign_key_violation during validation. On a database that actually holds
--    cross-tenant rows the constraint therefore stays unvalidated and the only
--    signal is a WARNING. Legacy rows must be quarantined, not deleted and not
--    silently rewritten.

-- ================================================================ enrollment
-- Finalisation is one statement, inside the caller's transaction: the invitation
-- row is locked by the UPDATE, so exactly one concurrent caller can see used_at
-- unset. The device row is created (or reactivated) only after that update
-- returned a row - a failed proof cannot bind a device.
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
BEGIN
    -- A fingerprint is unique across all tenants (device_certificate_idx): one
    -- certificate is one device. If it is already bound to a different device, the
    -- invitation must not be consumed at all - otherwise a caller could burn an
    -- invitation with a certificate it does not own.
    IF EXISTS (
        SELECT 1 FROM tenant_data.device d
        WHERE d.certificate_fingerprint = p_fingerprint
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
    RETURNING e.id INTO consumed;

    IF consumed IS NULL THEN
        -- unknown, expired, already used, wrong tenant, or no challenge requested:
        -- the caller must not be told which of those it was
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
            revoked_at              = NULL;

    RETURN QUERY SELECT p_device_id, p_tenant_id;
END $$;

COMMENT ON FUNCTION tenant_data.finalize_enrollment(uuid, uuid, uuid, text, text) IS
    'Atomically consumes an enrollment and binds the certificate fingerprint to one '
    'active device. Returns zero rows when the invitation is unknown, expired, used, '
    'bound to another tenant or has no challenge - the caller must not distinguish '
    'these cases in its response.';

GRANT EXECUTE ON FUNCTION tenant_data.finalize_enrollment(uuid, uuid, uuid, text, text)
    TO mb_incident_write;

-- ================================================================ legacy quarantine
-- Cross-tenant incident rows cannot satisfy the composite FK. They are moved into
-- an explicit quarantine table with the full row preserved: nothing is deleted and
-- nothing is rewritten, so an operator can review each row and decide.
CREATE TABLE IF NOT EXISTS tenant_data.incident_quarantine (
    report_id      uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL,
    device_id      uuid NOT NULL,
    reason         text NOT NULL,
    quarantined_at timestamptz NOT NULL DEFAULT now(),
    -- the complete original row, so a decision stays reversible
    payload        jsonb NOT NULL
);

ALTER TABLE tenant_data.incident_quarantine ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_data.incident_quarantine
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
DECLARE
    offenders integer;
BEGIN
    SELECT count(*) INTO offenders
      FROM tenant_data.incident_report r
     WHERE NOT EXISTS (
           SELECT 1 FROM tenant_data.device d
            WHERE d.id = r.device_id AND d.tenant_id = r.tenant_id
       );

    IF offenders = 0 THEN
        RAISE NOTICE 'no cross-tenant incident rows; nothing to quarantine';
    ELSE
        INSERT INTO tenant_data.incident_quarantine (report_id, tenant_id, device_id, reason, payload)
        SELECT r.id, r.tenant_id, r.device_id,
               'device belongs to another tenant; moved out of the live table before the composite FK was validated',
               to_jsonb(r)
          FROM tenant_data.incident_report r
         WHERE NOT EXISTS (
               SELECT 1 FROM tenant_data.device d
                WHERE d.id = r.device_id AND d.tenant_id = r.tenant_id
         )
        ON CONFLICT (report_id) DO NOTHING;

        DELETE FROM tenant_data.incident_report r
         WHERE NOT EXISTS (
               SELECT 1 FROM tenant_data.device d
                WHERE d.id = r.device_id AND d.tenant_id = r.tenant_id
         );

        RAISE NOTICE 'quarantined % cross-tenant incident rows (payload preserved, nothing deleted outright)', offenders;
    END IF;
END $$;

-- now the constraint can be validated for real; if this still fails, the migration
-- fails loudly instead of leaving an unvalidated constraint behind
ALTER TABLE tenant_data.incident_report
    VALIDATE CONSTRAINT incident_device_tenant_fk;

-- a validation that silently did not happen is the bug we are fixing, so assert it
DO $$
DECLARE
    validated boolean;
BEGIN
    SELECT convalidated INTO validated
      FROM pg_constraint WHERE conname = 'incident_device_tenant_fk';
    IF validated IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'incident_device_tenant_fk is still NOT VALID after 0004';
    END IF;
END $$;
