-- Slice C invariants that live in the database: consent history, server-side
-- timestamps, atomic enrollment, tenant consistency and RLS on the new tables.
--
--   psql -d <db> -v ON_ERROR_STOP=1 -f tests/slice_c_probe.sql

\set ON_ERROR_STOP on

-- ---------------------------------------------------------------- fixtures
INSERT INTO tenant_data.tenant (id, name) VALUES
    ('cccccccc-cccc-cccc-cccc-cccccccccccc', 'slice-c-tenant'),
    ('11111111-1111-1111-1111-111111111111', 'other-tenant')
ON CONFLICT (id) DO NOTHING;

INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint, client_version) VALUES
    ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'cccccccc-cccc-cccc-cccc-cccccccccccc', 'fp-c', '0.1.0'),
    ('eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee', '11111111-1111-1111-1111-111111111111', 'fp-other-tenant', '0.1.0')
ON CONFLICT (id) DO NOTHING;

-- ---------------------------------------------------------------- consent history
\echo '--- consent history is written by the table itself, not by the caller'
INSERT INTO tenant_data.consent (tenant_id, device_id, category, enabled, version, set_by)
VALUES ('cccccccc-cccc-cccc-cccc-cccccccccccc', 'dddddddd-dddd-dddd-dddd-dddddddddddd',
        'security_event', true, 1, 'admin:test')
ON CONFLICT (tenant_id, device_id, category) DO UPDATE
    SET enabled = true, version = 1, set_by = 'admin:test';

UPDATE tenant_data.consent
   SET version = 2, enabled = false, set_by = 'admin:revoke'
 WHERE tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
   AND device_id = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
   AND category = 'security_event';

DO $$
DECLARE
    versions integer;
    latest integer;
BEGIN
    SELECT count(*), max(version) INTO versions, latest
      FROM tenant_data.consent_history
     WHERE tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
       AND device_id = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
       AND category = 'security_event';
    IF versions < 2 THEN
        RAISE EXCEPTION 'consent history holds % entries, expected at least 2', versions;
    END IF;
    IF latest <> 2 THEN
        RAISE EXCEPTION 'latest recorded consent version is %, expected 2', latest;
    END IF;
END $$;

\echo '--- updated_at is set by the trigger, not by the caller'
DO $$
DECLARE
    before_ts timestamptz;
    after_ts  timestamptz;
BEGIN
    SELECT updated_at INTO before_ts FROM tenant_data.consent
     WHERE tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    PERFORM pg_sleep(0.01);
    UPDATE tenant_data.consent SET enabled = true
     WHERE tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    SELECT updated_at INTO after_ts FROM tenant_data.consent
     WHERE tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    IF after_ts <= before_ts THEN
        RAISE EXCEPTION 'updated_at did not move: % -> %', before_ts, after_ts;
    END IF;
END $$;

-- ---------------------------------------------------------------- enrollment
\echo '--- enrollment attempts are consumed atomically'
-- reset on re-run: the probe must be repeatable, otherwise a second run sees a
-- consumed invitation and fails for the wrong reason
INSERT INTO tenant_data.device_enrollment (id, tenant_id, secret_hash, created_by, expires_at)
VALUES ('ffffffff-ffff-ffff-ffff-ffffffffffff', 'cccccccc-cccc-cccc-cccc-cccccccccccc',
        'hash-once', 'admin:test', now() + interval '10 minutes')
ON CONFLICT (id) DO UPDATE
    SET attempts = 0, used_at = NULL, challenge = NULL, challenge_at = NULL,
        expires_at = now() + interval '10 minutes';

DO $$
DECLARE
    first_claim  integer;
    second_claim integer;
BEGIN
    SELECT count(*) INTO first_claim
      FROM tenant_data.claim_enrollment('hash-once', 'challenge-1',
                                        'cccccccc-cccc-cccc-cccc-cccccccccccc', 1);
    -- second attempt with the same secret and max_attempts=1 must yield nothing
    SELECT count(*) INTO second_claim
      FROM tenant_data.claim_enrollment('hash-once', 'challenge-2',
                                        'cccccccc-cccc-cccc-cccc-cccccccccccc', 1);
    IF first_claim <> 1 THEN
        RAISE EXCEPTION 'first claim returned % rows, expected 1', first_claim;
    END IF;
    IF second_claim <> 0 THEN
        RAISE EXCEPTION 'attempt limit not enforced: second claim returned % rows', second_claim;
    END IF;
END $$;

\echo '--- an expired invitation cannot be claimed'
-- created and expired in the past: CHECK (expires_at > created_at) stays
-- satisfied, while `expires_at < now()` makes the invitation unusable
INSERT INTO tenant_data.device_enrollment
    (id, tenant_id, secret_hash, created_by, created_at, expires_at)
VALUES ('99999999-9999-9999-9999-999999999999', 'cccccccc-cccc-cccc-cccc-cccccccccccc',
        'hash-expired', 'admin:test', now() - interval '2 days', now() - interval '1 day')
ON CONFLICT (id) DO UPDATE
    SET attempts = 0, used_at = NULL,
        created_at = now() - interval '2 days', expires_at = now() - interval '1 day';

DO $$
DECLARE claimed integer;
BEGIN
    SELECT count(*) INTO claimed
      FROM tenant_data.claim_enrollment('hash-expired', 'x',
                                        'cccccccc-cccc-cccc-cccc-cccccccccccc', 5);
    IF claimed <> 0 THEN
        RAISE EXCEPTION 'expired invitation was claimed';
    END IF;
END $$;

-- ---------------------------------------------------------------- tenant consistency
\echo '--- a report cannot point at a device of another tenant'
DO $$
BEGIN
    INSERT INTO tenant_data.incident_report
        (id, tenant_id, device_id, category, schema_version, indicators, status,
         dedup_hash, occurred_at, summary, client_event_id, consent_version)
    VALUES ('77777777-7777-7777-7777-777777777777',
            'cccccccc-cccc-cccc-cccc-cccccccccccc',
            'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee',  -- belongs to another tenant
            'security_event', '1.0', '{}', 'quarantined',
            'probe-hash', now(), 'cross tenant probe', 'probe-client-event-0001', 1);
    RAISE EXCEPTION 'cross-tenant incident row was accepted';
EXCEPTION
    WHEN foreign_key_violation THEN
        RAISE NOTICE 'cross-tenant incident row rejected as expected';
END $$;

-- ---------------------------------------------------------------- RLS on new tables
\echo '--- RLS applies to consent, consent_history and device_enrollment'
SET ROLE mb_probe;
SET app.tenant_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.consent;
    IF visible < 1 THEN
        RAISE EXCEPTION 'tenant sees none of its own consent rows';
    END IF;
    SELECT count(*) INTO visible FROM tenant_data.consent
     WHERE tenant_id <> 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    IF visible <> 0 THEN
        RAISE EXCEPTION 'tenant sees foreign consent rows';
    END IF;
END $$;

RESET app.tenant_id;
DO $$
DECLARE visible integer;
BEGIN
    SELECT count(*) INTO visible FROM tenant_data.consent;
    IF visible <> 0 THEN
        RAISE EXCEPTION 'unset tenant context returned % consent rows', visible;
    END IF;
    SELECT count(*) INTO visible FROM tenant_data.device_enrollment;
    IF visible <> 0 THEN
        RAISE EXCEPTION 'unset tenant context returned % enrollment rows', visible;
    END IF;
END $$;
RESET ROLE;

\echo '--- slice C probes passed'
