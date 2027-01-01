-- Migration 0032: set_consent needs the tenant context it now requires.
--
-- Found by the end-to-end test, not by any unit test. Migration 0027 made `set_consent`
-- SECURITY DEFINER so the service roles no longer need write access to the table. What it did not
-- do is give the function the tenant context RLS demands: running as `mb_owner` with no
-- `app.tenant_id`, it cannot see a single device, so the first check fails with
--
--     ERROR: device does not belong to this tenant
--
-- a correct message for a wrong reason - and consent would have been broken on the first call in
-- production.
--
-- The body is taken from 0019, which is the version that carries the withdrawal fix (H-2). The
-- first attempt at this migration copied the body from 0015 and silently reverted that fix: the
-- end-to-end test caught it at step 8 with "consent version must increase". That is exactly what
-- this test exists for.

DROP FUNCTION IF EXISTS tenant_data.set_consent(uuid, uuid, text, boolean, integer, text);

CREATE OR REPLACE FUNCTION tenant_data.set_consent(
    p_tenant_id  uuid,
    p_device_id  uuid,
    p_category   text,
    p_enabled    boolean,
    p_version    integer,
    p_set_by     text
) RETURNS TABLE (version integer, enabled boolean, document_digest text, updated_at timestamptz)
LANGUAGE plpgsql
AS $$
DECLARE
    existing integer;
    published_digest text;
    resulting tenant_data.consent%ROWTYPE;
BEGIN
    -- Under RLS the function cannot see any device or consent row without a tenant context, and
    -- since 0027 it runs as mb_owner (SECURITY DEFINER). The context comes from the argument; the
    -- policies still verify that the device really belongs to that tenant. This widens nothing -
    -- it lets the existing checks run at all.
    PERFORM set_config('app.tenant_id', p_tenant_id::text, true);

    IF p_version < 1 THEN
        RAISE EXCEPTION 'consent version must be at least 1';
    END IF;
    IF p_category NOT IN ('security_event', 'process_metadata',
                          'network_metadata', 'package_inventory') THEN
        RAISE EXCEPTION 'unknown consent category %', p_category;
    END IF;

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

    IF p_enabled THEN
        -- Granting: the version must be published and must move forward.
        SELECT d.text_digest INTO published_digest
          FROM tenant_data.consent_document d
         WHERE d.category = p_category AND d.version = p_version;
        IF published_digest IS NULL THEN
            RAISE EXCEPTION 'consent version % for category % is not published',
                p_version, p_category;
        END IF;
        IF existing IS NOT NULL AND p_version <= existing THEN
            RAISE EXCEPTION 'consent version must increase (current %, requested %)',
                existing, p_version;
        END IF;
    ELSE
        -- Withdrawing: ends an agreement, so any version at or above the current one is
        -- acceptable and no published text is required. Requiring a new consent document in
        -- order to stop transmitting would be a trap.
        IF existing IS NOT NULL AND p_version < existing THEN
            RAISE EXCEPTION 'a withdrawal must not name an older version (current %, given %)',
                existing, p_version;
        END IF;
        -- the digest of the text that was agreed to, so history stays meaningful
        SELECT c.document_digest INTO published_digest
          FROM tenant_data.consent c
         WHERE c.tenant_id = p_tenant_id AND c.device_id = p_device_id
           AND c.category = p_category;
    END IF;

    INSERT INTO tenant_data.consent
        (tenant_id, device_id, category, enabled, version, set_by, revoked_at, expires_at,
         document_version, document_digest)
    VALUES
        (p_tenant_id, p_device_id, p_category, p_enabled, p_version, p_set_by,
         CASE WHEN p_enabled THEN NULL ELSE now() END, NULL,
         CASE WHEN published_digest IS NULL THEN NULL ELSE p_version END, published_digest)
    ON CONFLICT (tenant_id, device_id, category) DO UPDATE
        SET enabled          = EXCLUDED.enabled,
            version          = GREATEST(EXCLUDED.version, tenant_data.consent.version),
            set_by           = EXCLUDED.set_by,
            revoked_at       = CASE WHEN EXCLUDED.enabled THEN NULL ELSE now() END,
            expires_at       = NULL,
            document_digest  = COALESCE(EXCLUDED.document_digest, tenant_data.consent.document_digest)
    RETURNING * INTO resulting;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id,
         CASE WHEN p_set_by LIKE 'admin:%' THEN 'admin'
              WHEN p_set_by LIKE 'device:%' THEN 'device'
              ELSE 'system' END,
         CASE WHEN p_enabled THEN 'consent.granted' ELSE 'consent.revoked' END,
         'consent', p_device_id,
         jsonb_build_object('category', p_category, 'version', p_version,
                            'previous_version', existing, 'enabled', p_enabled,
                            'document_digest', published_digest, 'actor', p_set_by));

    RETURN QUERY SELECT resulting.version, resulting.enabled,
                        resulting.document_digest, resulting.updated_at;
END $$;

-- DROP removed the SECURITY DEFINER flag that 0027 had set, so it is re-applied here. Without it
-- the service roles would need write access to the table again, undoing M-8.
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    SECURITY DEFINER;
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    OWNER TO mb_owner;
ALTER FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    SET search_path = pg_catalog, tenant_data, audit;

REVOKE ALL ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write, mb_analyst, mb_curator, mb_api;

DO $$
BEGIN
    IF NOT (SELECT prosecdef FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'tenant_data' AND p.proname = 'set_consent') THEN
        RAISE EXCEPTION 'set_consent is not SECURITY DEFINER';
    END IF;
END $$;
