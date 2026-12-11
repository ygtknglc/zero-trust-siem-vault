-- 01_roles_and_extensions.sql
-- Roles and extensions. Runs as the bootstrap superuser.
-- NOTE: passwords are DEV-ONLY literals (init SQL cannot read env vars); see .env.example.

-- Owner of all tables and SECURITY DEFINER functions. Never logs in.
-- Application roles must NOT own tables: table owners bypass RLS.
CREATE ROLE vault_owner NOLOGIN;

CREATE ROLE vault_app_role   LOGIN PASSWORD 'vault_app_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE siem_worker_role LOGIN PASSWORD 'siem_worker_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE auditor_ro_role  LOGIN PASSWORD 'auditor_ro_dev_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
