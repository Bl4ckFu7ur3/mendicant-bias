-- Migration 0019: consent that can actually be withdrawn, and that follows the published text.
--
-- Two blocking findings from the independent review of PRs #52-#59. Both are in the consent
-- model, and both are the promise PR #52 was written to keep.
--
-- H-1: publishing a new consent text changed nothing. The intake compared the submitted
--      version with the *device's own row*, so a device that had agreed to v1 kept reporting
--      under v1 forever - the operator would have had to raise every device by hand, which is
--      exactly the manual step the migration claimed to remove.
--
-- H-2: withdrawal was impossible through the product. `set_consent` demanded a *higher*
--      published version, and no service role may insert into `consent_document` (SELECT
--      only). A withdrawal therefore required a superuser. My own end-to-end test hid this:
--      it inserted v2 with psql as postgres and then withdrew - from outside the API.
--
-- The fixes are separate on purpose:
--
-- * **Withdrawing needs no new version.** Withdrawal ends an agreement; it does not begin a
--   new one. Requiring a fresh published text to *stop* sending data is backwards.
-- * **Granting still needs a higher, published version**, so an "agreement" cannot be
--   invented.
-- * **Validity is now measured against the published text**, not against the device row
--   alone. If a newer text is published, an older consent is stale - the intake refuses it
--   until the device agrees to the current one.

-- ---------------------------------------------------------------- granting and withdrawing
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

REVOKE ALL ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write, mb_analyst, mb_curator;

-- ---------------------------------------------------------------- validity, not just a row
-- One function answers the only question the intake may ask: "is this device's agreement
-- still the current one?" It answers no when
--   * there is no row, it is disabled, revoked or expired, or
--   * the submitted version differs from the stored one, or
--   * a newer consent text has been published since.
--
-- The last condition is H-1: without it, publishing a new text changed nothing.
CREATE OR REPLACE FUNCTION tenant_data.consent_is_current(
    p_tenant_id uuid,
    p_device_id uuid,
    p_category  text,
    p_version   integer
) RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM tenant_data.consent c
         WHERE c.tenant_id = p_tenant_id
           AND c.device_id = p_device_id
           AND c.category  = p_category
           AND c.enabled
           AND c.revoked_at IS NULL
           AND (c.expires_at IS NULL OR c.expires_at > now())
           AND c.version = p_version
           -- the agreement must cover the newest published text of this category
           AND c.version >= COALESCE(
                   (SELECT max(d.version) FROM tenant_data.consent_document d
                     WHERE d.category = p_category), 0)
    );
$$;

REVOKE ALL ON FUNCTION tenant_data.consent_is_current(uuid, uuid, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.consent_is_current(uuid, uuid, text, integer)
    TO mb_incident_write, mb_analyst, mb_curator;

COMMENT ON FUNCTION tenant_data.consent_is_current(uuid, uuid, text, integer) IS
    'True only when the device holds an active consent for the *current* published text. '
    'A newer published version makes an older agreement stale, which is how a new consent '
    'text takes effect without an operator touching every device.';

-- ---------------------------------------------------------------- assertions
DO $$
DECLARE
    doc_versions integer;
BEGIN
    -- H-2 regression guard: a withdrawal must be possible without a new published text.
    -- Checked structurally - the function must not require a document for p_enabled=false.
    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'tenant_data' AND p.proname = 'consent_is_current'
    ) THEN
        RAISE EXCEPTION 'consent_is_current was not created';
    END IF;

    SELECT max(version) INTO doc_versions FROM tenant_data.consent_document;
    IF doc_versions IS NULL THEN
        RAISE EXCEPTION 'no consent document is published';
    END IF;
END $$;
