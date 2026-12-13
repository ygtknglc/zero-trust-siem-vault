-- 01_roles_and_extensions.sql
-- Roles and extensions. Runs as the bootstrap superuser.
-- NOTE: passwords are DEV-ONLY literals (init SQL cannot read env vars); see .env.example.

-- Owner of all tables and SECURITY DEFINER functions. Never logs in.
-- Application roles must NOT own tables: table owners bypass RLS.
CREATE ROLE vault_owner NOLOGIN;

CREATE ROLE vault_app_role   LOGIN PASSWORD 'vault_app_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
-- Bound app transaction duration (MAX_TX_SECONDS = 30s) so time-based SIEM lookback
-- cannot miss a row whose INSERT timestamp predates a long-delayed COMMIT.
ALTER ROLE vault_app_role SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE vault_app_role SET statement_timeout = '30s';
CREATE ROLE siem_worker_role LOGIN PASSWORD 'siem_worker_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE auditor_ro_role  LOGIN PASSWORD 'auditor_ro_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE vault_kms_role   LOGIN PASSWORD 'vault_kms_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

-- pgcrypto lives in its own schema so that the blanket REVOKE on schema public
-- (05_grants.sql) does not affect it. Only vault_owner (hash-chain trigger, F4) gets access.
CREATE SCHEMA extensions;
CREATE EXTENSION pgcrypto SCHEMA extensions;

GRANT USAGE ON SCHEMA extensions TO vault_owner;
GRANT EXECUTE ON FUNCTION extensions.digest(text, text), extensions.digest(bytea, text)
    TO vault_owner;
