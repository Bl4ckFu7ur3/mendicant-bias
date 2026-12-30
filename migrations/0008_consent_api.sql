-- Migration 0008: consent administration by a human operator.
--
-- The consent API has two sides. A device reads its own consent state (it already
-- has an identity from its certificate). An operator *sets* consent - and an
-- operator is a human, not a device. There is no OIDC provider in this release, so
-- the human identity is a certificate too, registered in its own table with its own
-- role. That keeps one rule intact: identity always comes from a verified
-- certificate, never from a header or a body field.
--
-- A device certificate can never act as an admin certificate: the two tables are
-- disjoint, and `device.certificate_fingerprint` is not consulted here.

CREATE TABLE IF NOT EXISTS tenant_data.admin_certificate (
    fingerprint text PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenant_data.tenant(id) ON DELETE CASCADE,
    -- an operator may set consent; nobody in this table may publish intelligence
    role        text NOT NULL CHECK (role IN ('consent_admin', 'curator')),
    label       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz
);

CREATE INDEX IF NOT EXISTS admin_certificate_tenant_idx
    ON tenant_data.admin_certificate (tenant_id);

ALTER TABLE tenant_data.admin_certificate ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_data.admin_certificate
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------- resolution
-- Same chicken-and-egg as device resolution: the operator's tenant must be found
-- before a tenant context exists. Narrow SECURITY DEFINER, owned by mb_resolver.
CREATE OR REPLACE FUNCTION tenant_data.resolve_admin(p_fingerprint text)
RETURNS TABLE (tenant_id uuid, role text)
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = tenant_data, pg_temp
AS $$
    SELECT a.tenant_id, a.role
      FROM tenant_data.admin_certificate a
     WHERE a.fingerprint = p_fingerprint
       AND a.revoked_at IS NULL
       AND length(p_fingerprint) = 64
$$;

ALTER FUNCTION tenant_data.resolve_admin(text) OWNER TO mb_resolver;
REVOKE ALL ON FUNCTION tenant_data.resolve_admin(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.resolve_admin(text) TO mb_incident_write;

-- the resolver needs to read the table it resolves against
GRANT SELECT ON tenant_data.admin_certificate TO mb_resolver;
DROP POLICY IF EXISTS resolver_lookup ON tenant_data.admin_certificate;
CREATE POLICY resolver_lookup ON tenant_data.admin_certificate
    FOR SELECT TO mb_resolver
    USING (true);

-- ---------------------------------------------------------------- consent write
-- Setting consent is one transaction: the state row, the history entry and the
-- audit event. The history trigger lives on the table, so the history entry cannot
-- be skipped by any code path; the audit event is written here because it records
-- the operator, not the row.
CREATE OR REPLACE FUNCTION tenant_data.set_consent(
    p_tenant_id  uuid,
    p_device_id  uuid,
    p_category   text,
    p_enabled    boolean,
    p_version    integer,
    p_set_by     text
) RETURNS TABLE (version integer, enabled boolean, updated_at timestamptz)
LANGUAGE plpgsql
AS $$
DECLARE
    resulting tenant_data.consent%ROWTYPE;
BEGIN
    IF p_version < 1 THEN
        RAISE EXCEPTION 'consent version must be at least 1';
    END IF;
    IF p_category NOT IN ('security_event', 'process_metadata',
                          'network_metadata', 'package_inventory') THEN
        RAISE EXCEPTION 'unknown consent category %', p_category;
    END IF;

    -- the device must belong to this tenant; a cross-tenant write is refused here
    -- as well as by the composite key on insertion
    IF NOT EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.id = p_device_id AND d.tenant_id = p_tenant_id
    ) THEN
        RAISE EXCEPTION 'device does not belong to this tenant';
    END IF;

    INSERT INTO tenant_data.consent
        (tenant_id, device_id, category, enabled, version, set_by,
         revoked_at, expires_at)
    VALUES
        (p_tenant_id, p_device_id, p_category, p_enabled, p_version, p_set_by,
         CASE WHEN p_enabled THEN NULL ELSE now() END,
         NULL)
    ON CONFLICT (tenant_id, device_id, category) DO UPDATE
        SET enabled    = EXCLUDED.enabled,
            version    = EXCLUDED.version,
            set_by     = EXCLUDED.set_by,
            revoked_at = CASE WHEN EXCLUDED.enabled THEN NULL ELSE now() END
    RETURNING * INTO resulting;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id,
         CASE WHEN p_set_by LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
         CASE WHEN p_enabled THEN 'consent.granted' ELSE 'consent.revoked' END,
         'consent', p_device_id,
         jsonb_build_object('category', p_category, 'version', p_version,
                            'enabled', p_enabled, 'actor', p_set_by));

    RETURN QUERY SELECT resulting.version, resulting.enabled, resulting.updated_at;
END $$;

GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write;

COMMENT ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) IS
    'Sets consent for one device and category, writes the audit event in the same '
    'transaction, and relies on the consent_history trigger for the version history. '
    'Refuses a device that does not belong to the given tenant.';
