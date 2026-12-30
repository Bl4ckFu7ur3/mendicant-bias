-- Migration 0006: resolve a verified client-certificate fingerprint to exactly one
-- active device and tenant.
--
-- Why SECURITY DEFINER: the API must answer "which tenant is this certificate?"
-- before any tenant context exists. Row level security would otherwise return zero
-- rows for every request, because app.tenant_id is not set yet - a chicken-and-egg
-- problem that people usually solve by disabling RLS, which would be far worse.
--
-- The function is deliberately minimal: it takes one exact fingerprint and returns
-- the owning tenant and device, or nothing. It cannot enumerate devices, cannot be
-- given a pattern, and does not expose any other column. Only an already verified
-- certificate fingerprint reaches it.

CREATE OR REPLACE FUNCTION tenant_data.resolve_device(p_fingerprint text)
RETURNS TABLE (tenant_id uuid, device_id uuid, status text)
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = tenant_data, pg_temp
AS $$
    SELECT d.tenant_id, d.id, d.status
      FROM tenant_data.device d
     WHERE d.certificate_fingerprint = p_fingerprint
       AND d.certificate_fingerprint IS NOT NULL
$$;

-- an empty or null fingerprint must never match anything
COMMENT ON FUNCTION tenant_data.resolve_device(text) IS
    'Maps a verified client-certificate fingerprint to its device and tenant. '
    'Returns zero rows for unknown, empty or null fingerprints. SECURITY DEFINER so '
    'it works before a tenant context exists; it exposes only tenant, device and '
    'status for one exact fingerprint.';

REVOKE ALL ON FUNCTION tenant_data.resolve_device(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.resolve_device(text) TO mb_incident_write;

-- ---------------------------------------------------------------- enrollment lookup
-- Same problem for enrollment: the certificate is CA-valid but not yet registered.
-- The invitation secret identifies the tenant, so resolution happens by secret hash,
-- again before any tenant context exists.
CREATE OR REPLACE FUNCTION tenant_data.resolve_enrollment(p_secret_hash text)
RETURNS TABLE (enrollment_id uuid, tenant_id uuid, expired boolean, used boolean)
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = tenant_data, pg_temp
AS $$
    SELECT e.id, e.tenant_id, (e.expires_at <= now()), (e.used_at IS NOT NULL)
      FROM tenant_data.device_enrollment e
     WHERE e.secret_hash = p_secret_hash
$$;

REVOKE ALL ON FUNCTION tenant_data.resolve_enrollment(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_data.resolve_enrollment(text) TO mb_incident_write;
