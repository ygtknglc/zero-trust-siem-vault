-- 04_hash_chain_triggers.sql
-- Per-tenant SHA-256 hash-chain triggers, LISTEN/NOTIFY wake-up, and
-- SECURITY DEFINER helpers for pre-tenant AUTH_FAIL logging and BOLA detection.

SET ROLE vault_owner;

-- ------------------------------------------------- canonical serialization
-- Length-prefixed field encoding prevents delimiter-injection collisions when
-- free-text fields (e.g. user_agent, target_resource) contain '|' or ':'.
--   NULL      -> '-'
--   non-NULL  -> '<utf8_byte_length>:<value>'   (empty string '' -> '0:')
CREATE FUNCTION canonical_audit_field(p_val text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN p_val IS NULL THEN '-'
        ELSE pg_catalog.octet_length(p_val)::text || ':' || p_val
    END
$$;

-- --------------------------------------------------- BEFORE INSERT trigger
-- Serializes concurrent appends to the same chain via `SELECT ... FOR UPDATE`
-- on `chain_head`, leaving other tenants' chains completely parallel.
-- IMPORTANT: `NEW.created_at` is intentionally NOT overwritten here because
-- PostgreSQL forbids changing a row's target partition inside a BEFORE ROW
-- trigger; `vault_app_role` has no INSERT privilege on `created_at` anyway.
CREATE FUNCTION audit_logs_hash_chain_trg()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    c_system_chain CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    v_last_seq     bigint;
    v_last_hash    bytea;
    v_canonical    text;
BEGIN
    NEW.chain_id := coalesce(NEW.tenant_id, c_system_chain);

    INSERT INTO public.chain_head (chain_id, last_seq, last_hash, updated_at)
    VALUES (
        NEW.chain_id,
        0,
        extensions.digest(
            pg_catalog.convert_to('GENESIS|' || NEW.chain_id::text, 'UTF8'),
            'sha256'
        ),
        pg_catalog.clock_timestamp()
    )
    ON CONFLICT (chain_id) DO NOTHING;

    SELECT last_seq, last_hash
      INTO v_last_seq, v_last_hash
      FROM public.chain_head
     WHERE chain_id = NEW.chain_id
       FOR UPDATE;

    -- Unconditionally overwrite chain fields regardless of caller-supplied values.
    NEW.chain_seq := v_last_seq + 1;
    NEW.prev_hash := v_last_hash;

    v_canonical :=
        public.canonical_audit_field(NEW.chain_id::text) || '|' ||
        public.canonical_audit_field(NEW.chain_seq::text) || '|' ||
        public.canonical_audit_field(NEW.tenant_id::text) || '|' ||
        public.canonical_audit_field(NEW.actor_id::text) || '|' ||
        public.canonical_audit_field(NEW.api_key_id::text) || '|' ||
        public.canonical_audit_field(NEW.action_type) || '|' ||
        public.canonical_audit_field(NEW.target_resource) || '|' ||
        public.canonical_audit_field(pg_catalog.host(NEW.ip_address)) || '|' ||
        public.canonical_audit_field(NEW.user_agent) || '|' ||
        public.canonical_audit_field(NEW.request_id::text) || '|' ||
        public.canonical_audit_field(
            pg_catalog.to_char(NEW.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        ) || '|' ||
        public.canonical_audit_field(pg_catalog.encode(NEW.prev_hash, 'hex')) || '|' ||
        public.canonical_audit_field(NEW.signer) || '|' ||
        public.canonical_audit_field(NEW.event_id::text) || '|' ||
        public.canonical_audit_field(pg_catalog.encode(NEW.app_sig, 'hex'));

    NEW.curr_hash := extensions.digest(
        pg_catalog.convert_to(v_canonical, 'UTF8'),
        'sha256'
    );

    UPDATE public.chain_head
       SET last_seq   = NEW.chain_seq,
           last_hash  = NEW.curr_hash,
           updated_at = pg_catalog.clock_timestamp()
     WHERE chain_id = NEW.chain_id;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_logs_hash_chain
    BEFORE INSERT ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION audit_logs_hash_chain_trg();

-- ---------------------------------------------- AFTER STATEMENT NOTIFY
CREATE FUNCTION audit_logs_notify_trg()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    PERFORM pg_catalog.pg_notify('audit_events', '');
    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_audit_logs_notify
    AFTER INSERT ON audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION audit_logs_notify_trg();

-- ----------------------------------------------- pre-tenant AUTH_FAIL log
-- Callable without `app.current_tenant_id`: writes `tenant_id = NULL`, which
-- routes the event onto the SYSTEM hash chain (`00000000-0000-0000-0000-000000000000`).
CREATE FUNCTION log_auth_failure(
    p_ip               inet,
    p_user_agent       text,
    p_attempted_prefix text,
    p_request_id       uuid,
    p_app_sig          bytea DEFAULT NULL,
    p_event_id         uuid  DEFAULT NULL,
    p_signed_at        timestamptz DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_target text;
    v_signer text;
BEGIN
    IF p_attempted_prefix IS NOT NULL AND p_attempted_prefix <> '' THEN
        v_target := 'key_prefix:' || p_attempted_prefix;
    ELSE
        v_target := NULL;
    END IF;

    IF p_app_sig IS NOT NULL THEN
        v_signer := 'api';
    ELSE
        v_signer := NULL;
    END IF;

    INSERT INTO public.audit_logs (
        tenant_id,
        actor_id,
        api_key_id,
        action_type,
        target_resource,
        ip_address,
        user_agent,
        request_id,
        event_id,
        signer,
        app_sig,
        signed_at
    )
    VALUES (
        NULL,
        NULL,
        NULL,
        'AUTH_FAIL',
        v_target,
        p_ip,
        p_user_agent,
        p_request_id,
        p_event_id,
        v_signer,
        p_app_sig,
        p_signed_at
    );
END;
$$;

-- ------------------------------------------------- SIEM active-response log
-- Appends an Ed25519-signed (`SIEM_ROW_SIGNING_KEY`, `signer = 'siem'`) ADMIN
-- record onto either the affected tenant's chain or `SYSTEM_CHAIN_ID` (when
-- `p_tenant_id IS NULL`, e.g. unauthenticated IP blocks).
CREATE FUNCTION log_siem_action(
    p_tenant_id    uuid,
    p_action       text,
    p_target       text,
    p_evidence_ref uuid,
    p_app_sig      bytea,
    p_event_id     uuid DEFAULT NULL,
    p_signed_at    timestamptz DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_event_id uuid := coalesce(p_event_id, p_evidence_ref);
    v_target   text := p_action || ':' || p_target;
BEGIN
    IF v_event_id IS NULL THEN
        RAISE EXCEPTION 'log_siem_action requires a non-null event_id or evidence_ref';
    END IF;

    INSERT INTO public.audit_logs (
        tenant_id,
        actor_id,
        api_key_id,
        action_type,
        target_resource,
        ip_address,
        user_agent,
        request_id,
        event_id,
        signer,
        app_sig,
        signed_at
    )
    VALUES (
        p_tenant_id,
        NULL,
        NULL,
        'ADMIN',
        v_target,
        '127.0.0.1'::inet,
        'zerovault-siem',
        p_evidence_ref,
        v_event_id,
        'siem',
        p_app_sig,
        p_signed_at
    );
END;
$$;

-- ---------------------------------------------------- cross-tenant BOLA probe
-- Used when a tenant-scoped lookup returns 0 rows so the API can distinguish
-- a harmless missing UUID from a cross-tenant probe without leaking existence.
CREATE FUNCTION secret_exists(p_secret_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.vault_secrets
        WHERE secret_id = p_secret_id
    )
$$;

RESET ROLE;
