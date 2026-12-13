-- 06_seed_detection_rules.sql
-- Seed deterministic SIEM detection rules (PROJECT_SPEC §8.2).
-- Runs as vault_owner so rule rows belong to the schema owner.

SET ROLE vault_owner;

INSERT INTO detection_rules (
    rule_id, enabled, severity, window_seconds, threshold, params, mitre_id, description
)
VALUES
    (
        'CHAIN_INTEGRITY',
        true,
        'CRITICAL',
        NULL,
        1,
        '{"lock_writes_on_violation": false}'::jsonb,
        'T1070',
        'Audit hash-chain, row signature, replay, or external Ed25519 anchor integrity violation.'
    ),
    (
        'EVIDENCE_TAMPERED',
        true,
        'CRITICAL',
        NULL,
        1,
        '{"action": "NONE"}'::jsonb,
        'T1565.001',
        'Candidate SIEM detection window contained forged or replayed audit rows; automated response suppressed.'
    ),
    (
        'DEFAULT_PARTITION_HIT',
        true,
        'LOW',
        NULL,
        1,
        '{"action": "NONE"}'::jsonb,
        NULL,
        'Unexpected timestamp landed in audit_logs_default fallback partition.'
    ),
    (
        'INTEGRITY_FAILURE',
        true,
        'CRITICAL',
        NULL,
        1,
        '{"action": "NONE"}'::jsonb,
        'T1565.001',
        'AES-256-GCM decryption failed integrity/AAD verification (InvalidTag or missing KEK).'
    ),
    (
        'EXFIL_BURST',
        true,
        'CRITICAL',
        60,
        50,
        '{"action": "REVOKE_API_KEY"}'::jsonb,
        'T1213',
        'Actor read more secrets within one minute than the tenant exfiltration threshold allows.'
    ),
    (
        'BRUTE_FORCE_IP',
        true,
        'HIGH',
        60,
        10,
        '{"action": "BLOCK_IP", "block_ttl_seconds": 900}'::jsonb,
        'T1110.001',
        'Single source IP generated excessive AUTH_FAIL events within the sliding window.'
    ),
    (
        'BRUTE_FORCE_KEY',
        true,
        'HIGH',
        60,
        10,
        '{"action": "NONE"}'::jsonb,
        'T1110.001',
        'Single API key prefix targeted by repeated AUTH_FAIL guesses (observe-only to prevent DoS).'
    ),
    (
        'CRED_STUFFING',
        true,
        'HIGH',
        60,
        5,
        '{"action": "BLOCK_IP", "block_ttl_seconds": 1800}'::jsonb,
        'T1110.004',
        'Single source IP probed multiple distinct API key prefixes within the sliding window.'
    ),
    (
        'CROSS_TENANT_PROBE',
        true,
        'HIGH',
        60,
        5,
        '{"action": "REVOKE_API_KEY"}'::jsonb,
        'OWASP-API1:2023',
        'Authenticated actor triggered repeated cross-tenant BOLA POLICY_VIOLATION events.'
    )
ON CONFLICT (rule_id) DO NOTHING;

RESET ROLE;
