-- Migration 0015: consent versions must move forward.
--
-- M2 requires that a new consent version is never accepted silently and that earlier
-- consent is not overwritten. Two properties follow from that, and both belong in the
-- database rather than in the caller:
--
--   1. a version may not go backwards - a client or operator cannot re-issue an old
--      version number and thereby make a stale consent look current;
--   2. re-issuing the *same* version is not a no-op: it is refused, because "same number,
--      new content" is exactly how a silent change would look.
--
-- History stays append-only (the trigger from 0003 keeps every row), so nothing is lost
-- when a change is refused - it simply does not happen.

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
    existing integer;
    resulting tenant_data.consent%ROWTYPE;
BEGIN
    IF p_version < 1 THEN
        RAISE EXCEPTION 'consent version must be at least 1';
    END IF;
    IF p_category NOT IN ('security_event', 'process_metadata',
                          'network_metadata', 'package_inventory') THEN
        RAISE EXCEPTION 'unknown consent category %', p_category;
    END IF;

    -- the device must belong to this tenant
    IF NOT EXISTS (
        SELECT 1 FROM tenant_data.device d
         WHERE d.id = p_device_id AND d.tenant_id = p_tenant_id
    ) THEN
        RAISE EXCEPTION 'device does not belong to this tenant';
    END IF;

    SELECT c.version INTO existing
      FROM tenant_data.consent c
     WHERE c.tenant_id = p_tenant_id AND c.device_id = p_device_id
       AND c.category = p_category;

    -- A new consent must be a *new* version. Not equal, not lower.
    IF existing IS NOT NULL AND p_version <= existing THEN
        RAISE EXCEPTION 'consent version must increase (current %, requested %)',
            existing, p_version;
    END IF;

    INSERT INTO tenant_data.consent
        (tenant_id, device_id, category, enabled, version, set_by, revoked_at, expires_at)
    VALUES
        (p_tenant_id, p_device_id, p_category, p_enabled, p_version, p_set_by,
         CASE WHEN p_enabled THEN NULL ELSE now() END, NULL)
    ON CONFLICT (tenant_id, device_id, category) DO UPDATE
        SET enabled    = EXCLUDED.enabled,
            version    = EXCLUDED.version,
            set_by     = EXCLUDED.set_by,
            revoked_at = CASE WHEN EXCLUDED.enabled THEN NULL ELSE now() END,
            -- a fresh grant must not inherit an old expiry
            expires_at = NULL
    RETURNING * INTO resulting;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id,
         CASE WHEN p_set_by LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
         CASE WHEN p_enabled THEN 'consent.granted' ELSE 'consent.revoked' END,
         'consent', p_device_id,
         jsonb_build_object('category', p_category, 'version', p_version,
                            'previous_version', existing, 'enabled', p_enabled,
                            'actor', p_set_by));

    RETURN QUERY SELECT resulting.version, resulting.enabled, resulting.updated_at;
END $$;

REVOKE ALL ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write, mb_analyst, mb_curator;

COMMENT ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) IS
    'Sets consent for one device and category. The version must increase: an equal or '
    'lower version is refused, so consent cannot be silently reaffirmed or rolled back. '
    'Every change writes an audit event; the table trigger keeps the full history.';
