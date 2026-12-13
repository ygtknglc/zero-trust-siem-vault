-- 03_rls_policies.sql
-- Row-Level Security policies and SECURITY DEFINER authentication lookup.
-- Created as vault_owner so every function and policy belongs to the non-login owner.

SET ROLE vault_owner;

-- --------------------------------------------------------- tenant context
-- Returns NULL when unset or empty -> tenant_id = NULL is never true (default deny).
CREATE FUNCTION app_current_tenant()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public
AS $$
    SELECT nullif(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid
$$;

-- ------------------------------------------------------------ auth lookup
-- During API key authentication the tenant is not yet known, so normal RLS on
-- api_keys / users would block the lookup. This SECURITY DEFINER function runs
-- as vault_owner with a pinned search_path and exposes only the columns needed
-- to verify the key hash and revocation flags.
CREATE FUNCTION lookup_api_key(p_prefix text)
RETURNS TABLE (
    key_id          uuid,
    tenant_id       uuid,
    user_id         uuid,
    role            text,
    key_hash        text,
    key_is_revoked  boolean,
    user_is_revoked boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT k.key_id,
           k.tenant_id,
           k.user_id,
           u.role,
           k.key_hash,
           k.is_revoked  AS key_is_revoked,
           u.is_revoked  AS user_is_revoked
    FROM public.api_keys AS k
    JOIN public.users    AS u
      ON u.user_id = k.user_id
     AND u.tenant_id = k.tenant_id
    WHERE k.key_prefix = p_prefix
$$;

-- ---------------------------------------------------- enable & force RLS
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;

ALTER TABLE vault_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_secrets FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE security_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_alerts FORCE ROW LEVEL SECURITY;

-- --------------------------------------------------------- vault_app_role
CREATE POLICY organizations_app_isolation ON organizations
    FOR ALL TO vault_app_role
    USING (tenant_id = app_current_tenant())
    WITH CHECK (tenant_id = app_current_tenant());

CREATE POLICY users_app_isolation ON users
    FOR ALL TO vault_app_role
    USING (tenant_id = app_current_tenant())
    WITH CHECK (tenant_id = app_current_tenant());

CREATE POLICY api_keys_app_isolation ON api_keys
    FOR ALL TO vault_app_role
    USING (tenant_id = app_current_tenant())
    WITH CHECK (tenant_id = app_current_tenant());

CREATE POLICY vault_secrets_app_isolation ON vault_secrets
    FOR ALL TO vault_app_role
    USING (tenant_id = app_current_tenant())
    WITH CHECK (tenant_id = app_current_tenant());

CREATE POLICY audit_logs_app_isolation ON audit_logs
    FOR ALL TO vault_app_role
    USING (tenant_id = app_current_tenant())
    WITH CHECK (
        tenant_id = app_current_tenant()
        AND (signer IS NULL OR signer = 'api')
    );

-- ------------------------------------------------------- siem_worker_role
-- Explicit policies instead of BYPASSRLS for full auditability.
-- Intentionally NO policy on vault_secrets: SIEM must never see secret rows.
CREATE POLICY organizations_siem_select ON organizations
    FOR SELECT TO siem_worker_role
    USING (true);

CREATE POLICY audit_logs_siem_select ON audit_logs
    FOR SELECT TO siem_worker_role
    USING (true);

CREATE POLICY users_siem_select ON users
    FOR SELECT TO siem_worker_role
    USING (true);

-- RLS filters target rows on UPDATE as well; without UPDATE policies,
-- cross-tenant key/user revocation by SIEM would silently update 0 rows.
CREATE POLICY users_siem_update ON users
    FOR UPDATE TO siem_worker_role
    USING (true)
    WITH CHECK (true);

CREATE POLICY api_keys_siem_select ON api_keys
    FOR SELECT TO siem_worker_role
    USING (true);

CREATE POLICY api_keys_siem_update ON api_keys
    FOR UPDATE TO siem_worker_role
    USING (true)
    WITH CHECK (true);

CREATE POLICY security_alerts_siem_all ON security_alerts
    FOR ALL TO siem_worker_role
    USING (true)
    WITH CHECK (true);

-- -------------------------------------------------------- auditor_ro_role
CREATE POLICY audit_logs_auditor_select ON audit_logs
    FOR SELECT TO auditor_ro_role
    USING (tenant_id = app_current_tenant());

CREATE POLICY security_alerts_auditor_select ON security_alerts
    FOR SELECT TO auditor_ro_role
    USING (tenant_id = app_current_tenant());

-- --------------------------------------------------------- vault_kms_role
-- KEK rotation must traverse all tenants to re-wrap DEKs; column-level grants
-- in 05_grants.sql block access to ciphertext, nonces, tags, and secret names.
CREATE POLICY vault_secrets_kms_select ON vault_secrets
    FOR SELECT TO vault_kms_role
    USING (true);

CREATE POLICY vault_secrets_kms_update ON vault_secrets
    FOR UPDATE TO vault_kms_role
    USING (true)
    WITH CHECK (true);

-- ------------------------------------------------------------ vault_owner
-- Because FORCE ROW LEVEL SECURITY is active and vault_owner has NOBYPASSRLS,
-- SECURITY DEFINER functions owned by vault_owner (lookup_api_key) also pass
-- through RLS. vault_owner is NOLOGIN and granted to no role, so this policy
-- is reachable exclusively through vault_owner's SECURITY DEFINER functions.
CREATE POLICY users_owner_definer_select ON users
    FOR SELECT TO vault_owner
    USING (true);

CREATE POLICY api_keys_owner_definer_select ON api_keys
    FOR SELECT TO vault_owner
    USING (true);

CREATE POLICY vault_secrets_owner_definer_select ON vault_secrets
    FOR SELECT TO vault_owner
    USING (true);

-- Scoped strictly to pre-tenant AUTH_FAIL rows written by log_auth_failure().
CREATE POLICY audit_logs_owner_auth_fail_insert ON audit_logs
    FOR INSERT TO vault_owner
    WITH CHECK (
        tenant_id IS NULL
        AND action_type = 'AUTH_FAIL'
        AND (signer IS NULL OR signer = 'api')
    );

-- Scoped strictly to SIEM active-response ADMIN entries written by log_siem_action().
CREATE POLICY audit_logs_owner_siem_admin_insert ON audit_logs
    FOR INSERT TO vault_owner
    WITH CHECK (action_type = 'ADMIN' AND signer = 'siem');

RESET ROLE;
