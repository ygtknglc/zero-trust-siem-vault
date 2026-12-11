-- 05_grants.sql
-- Least-privilege grants. Runs as the bootstrap superuser.
-- Deferred to phase F4: EXECUTE on append_audit_log() / log_auth_failure() (functions do not exist yet).

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES    IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO vault_app_role, siem_worker_role, auditor_ro_role, vault_kms_role;

-- ---------------------------------------------------------- vault_app_role
GRANT SELECT, INSERT, UPDATE, DELETE ON vault_secrets TO vault_app_role;
GRANT SELECT, INSERT ON organizations, users, api_keys TO vault_app_role;
-- audit_logs is append-only for the app: no UPDATE / DELETE / TRUNCATE.
GRANT SELECT, INSERT ON audit_logs TO vault_app_role;
GRANT SELECT ON blocked_ips TO vault_app_role;
-- chain_head: intentionally no grant (only the SECURITY DEFINER trigger touches it).

-- -------------------------------------------------------- siem_worker_role
GRANT SELECT ON audit_logs, organizations, detection_rules TO siem_worker_role;
GRANT SELECT, INSERT ON chain_anchors TO siem_worker_role;
GRANT SELECT, INSERT, UPDATE ON security_alerts TO siem_worker_role;
GRANT SELECT, INSERT, UPDATE ON blocked_ips TO siem_worker_role;
GRANT SELECT ON users, api_keys TO siem_worker_role;
-- Column-level: the worker may only flip revocation state.
GRANT UPDATE (is_revoked, revoked_at, revoked_reason) ON users, api_keys TO siem_worker_role;
-- vault_secrets and chain_head: no grant (SIEM cannot see encrypted data).

-- --------------------------------------------------------- auditor_ro_role
GRANT SELECT ON audit_logs, security_alerts, chain_anchors TO auditor_ro_role;

-- ---------------------------------------------------------- vault_kms_role
-- Column-level SELECT + UPDATE: rotation re-wraps DEKs across tenants without
-- ever being able to read ciphertext, iv_nonce, auth_tag, or secret_name.
GRANT SELECT (secret_id, tenant_id, wrapped_dek, dek_nonce, key_version)
    ON vault_secrets TO vault_kms_role;
GRANT UPDATE (wrapped_dek, dek_nonce, key_version)
    ON vault_secrets TO vault_kms_role;

-- --------------------------------------------------------------- functions
-- RLS policy expressions evaluate app_current_tenant() as the querying role.
GRANT EXECUTE ON FUNCTION app_current_tenant() TO vault_app_role, auditor_ro_role;
-- Pre-tenant API key lookup is strictly for the API service.
GRANT EXECUTE ON FUNCTION lookup_api_key(text) TO vault_app_role;
