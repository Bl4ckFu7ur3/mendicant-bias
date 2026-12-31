-- Migration 0017: a consent version must name a published document.
--
-- M2 shipped monotonic versions - an equal or lower version is refused - but the version
-- was a free integer with no relation to any text. The remaining gap, named in the M2
-- report: when a new consent text is published, telemetry keeps running under the old
-- agreement until an operator manually increments, and nobody can prove *what* a device
-- agreed to.
--
-- This migration closes that:
--
--   * `consent_document` is the registry of published texts. A version exists there or it
--     does not; the registry stores the SHA-256 of the exact text and when it was published.
--   * `tenant_data.consent` records `document_version` *and* `document_digest`, so the
--     agreement is bound to bytes, not to a number.
--   * `set_consent` refuses a version that is not published, and derives the digest from
--     the registry rather than trusting the caller.
--
-- The effect: a new consent text is published as a new version; devices that have not
-- agreed to *that* version are in a state the intake refuses. Nothing changes silently.

CREATE TABLE IF NOT EXISTS tenant_data.consent_document (
    category     text NOT NULL,
    version      integer NOT NULL CHECK (version >= 1),
    -- SHA-256 of the exact published text. Two documents with different wording must not
    -- share a version.
    text_digest  text NOT NULL CHECK (text_digest ~ '^[0-9a-f]{64}$'),
    published_at timestamptz NOT NULL DEFAULT now(),
    -- the URL or archive reference an auditor can follow to the text itself
    source       text NOT NULL,
    PRIMARY KEY (category, version)
);

COMMENT ON TABLE tenant_data.consent_document IS
    'Published consent texts. A version that is not registered here cannot be granted: the '
    'agreement is bound to the digest of the text, not to a number.';

ALTER TABLE tenant_data.consent
    ADD COLUMN IF NOT EXISTS document_version integer;

ALTER TABLE tenant_data.consent
    ADD COLUMN IF NOT EXISTS document_digest text;

-- A consent row without a document is only legitimate for rows written before this
-- migration; new writes go through set_consent, which requires both.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'consent_document_pair'
    ) THEN
        ALTER TABLE tenant_data.consent
            ADD CONSTRAINT consent_document_pair CHECK (
                (document_version IS NULL) = (document_digest IS NULL)
            );
    END IF;
END $$;

-- The registry is read by set_consent and by anyone who has to explain what a device
-- agreed to. Without this grant the function fails for the API role with insufficient
-- privilege - caught by the RLS test, not by reading the code.
GRANT SELECT ON tenant_data.consent_document
    TO mb_incident_write, mb_analyst, mb_curator;

-- ---------------------------------------------------------------- set_consent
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
    IF p_version < 1 THEN
        RAISE EXCEPTION 'consent version must be at least 1';
    END IF;
    IF p_category NOT IN ('security_event', 'process_metadata',
                          'network_metadata', 'package_inventory') THEN
        RAISE EXCEPTION 'unknown consent category %', p_category;
    END IF;

    -- The version must exist. This is the rule that makes a published text meaningful:
    -- a client or operator cannot invent a version and thereby "agree" to nothing.
    SELECT d.text_digest INTO published_digest
      FROM tenant_data.consent_document d
     WHERE d.category = p_category AND d.version = p_version;
    IF published_digest IS NULL THEN
        RAISE EXCEPTION
            'consent version % for category % is not published',
            p_version, p_category;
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

    IF existing IS NOT NULL AND p_version <= existing THEN
        RAISE EXCEPTION 'consent version must increase (current %, requested %)',
            existing, p_version;
    END IF;

    INSERT INTO tenant_data.consent
        (tenant_id, device_id, category, enabled, version, set_by, revoked_at, expires_at,
         document_version, document_digest)
    VALUES
        (p_tenant_id, p_device_id, p_category, p_enabled, p_version, p_set_by,
         CASE WHEN p_enabled THEN NULL ELSE now() END, NULL,
         p_version, published_digest)
    ON CONFLICT (tenant_id, device_id, category) DO UPDATE
        SET enabled          = EXCLUDED.enabled,
            version          = EXCLUDED.version,
            set_by           = EXCLUDED.set_by,
            revoked_at       = CASE WHEN EXCLUDED.enabled THEN NULL ELSE now() END,
            expires_at       = NULL,
            document_version = EXCLUDED.document_version,
            document_digest  = EXCLUDED.document_digest
    RETURNING * INTO resulting;

    INSERT INTO audit.audit_event
        (id, tenant_id, actor_type, action, object_type, object_id, detail)
    VALUES
        (gen_random_uuid(), p_tenant_id,
         CASE WHEN p_set_by LIKE 'admin:%' THEN 'admin' ELSE 'system' END,
         CASE WHEN p_enabled THEN 'consent.granted' ELSE 'consent.revoked' END,
         'consent', p_device_id,
         jsonb_build_object('category', p_category, 'version', p_version,
                            'previous_version', existing,
                            'document_digest', published_digest,
                            'enabled', p_enabled, 'actor', p_set_by));

    RETURN QUERY SELECT resulting.version, resulting.enabled,
                        resulting.document_digest, resulting.updated_at;
END $$;

REVOKE ALL ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.set_consent(uuid, uuid, text, boolean, integer, text)
    TO mb_incident_write, mb_analyst, mb_curator;

-- ---------------------------------------------------------------- published texts
-- The four categories at version 1: the texts as they stand today. Their digests pin the
-- current wording, so a later change of mind becomes a new version rather than a silent
-- edit.
INSERT INTO tenant_data.consent_document (category, version, text_digest, source)
VALUES
    ('security_event', 1,
     encode(sha256(convert_to('mendicant-bias consent v1: security_event — the agent may report security-relevant events (process execution metadata, file integrity events, authentication failures) with host identifiers removed where they are not required for correlation.', 'UTF8')), 'hex'),
     'docs/CONSENT.md#security_event-v1'),
    ('process_metadata', 1,
     encode(sha256(convert_to('mendicant-bias consent v1: process_metadata — the agent may report process names, arguments and parent relationships to identify executed software.', 'UTF8')), 'hex'),
     'docs/CONSENT.md#process_metadata-v1'),
    ('network_metadata', 1,
     encode(sha256(convert_to('mendicant-bias consent v1: network_metadata — the agent may report destination addresses, ports and protocol metadata of outbound connections.', 'UTF8')), 'hex'),
     'docs/CONSENT.md#network_metadata-v1'),
    ('package_inventory', 1,
     encode(sha256(convert_to('mendicant-bias consent v1: package_inventory — the agent may report installed package names and versions so advisories can be matched.', 'UTF8')), 'hex'),
     'docs/CONSENT.md#package_inventory-v1')
ON CONFLICT (category, version) DO NOTHING;

-- ---------------------------------------------------------------- assertions
DO $$
DECLARE
    missing integer;
BEGIN
    SELECT count(*) INTO missing
      FROM tenant_data.consent c
     WHERE c.document_version IS NOT NULL
       AND NOT EXISTS (
           SELECT 1 FROM tenant_data.consent_document d
            WHERE d.category = c.category AND d.version = c.document_version
       );
    IF missing > 0 THEN
        RAISE EXCEPTION '% consent rows name a document version that is not published', missing;
    END IF;

    IF (SELECT count(*) FROM tenant_data.consent_document) < 4 THEN
        RAISE EXCEPTION 'the four baseline consent documents must be registered';
    END IF;
END $$;
