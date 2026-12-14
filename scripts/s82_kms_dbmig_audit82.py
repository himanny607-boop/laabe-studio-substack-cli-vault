#!/usr/bin/env python3
"""
s82_kms_dbmig_audit82.py -- KmsDbMigAudit82 v9.2.0
Zero-dependency pure-ASCII Python CLI for:
  1) Multi-Cloud KMS Envelope Encryption, CMK Rotation & HSM Deletion Quorum Audit
  2) Zero-Downtime Expand-Contract Database Schema Migration & Lock Guardrail Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 82, #307-#310, CLI #52)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.2.0"


def audit_multicloud_kms_rotation(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("envelope_encryption_aes_gcm_aad_enforced", False):
        flag("KMS-001", "CRITICAL", 25, "Data layer does not enforce KMS envelope encryption (AES-256-GCM with tenant-bound AAD), risking cross-tenant ciphertext replay.")
    if not cfg.get("hsm_quorum_deletion_protection_enabled", False):
        flag("KMS-002", "CRITICAL", 20, "KMS CMK lacks multi-party quorum deletion lock and 30-day pending deletion window against rogue crypto-shredding.")
    if not cfg.get("automatic_cmk_rotation_and_dual_decrypt", False):
        flag("KMS-003", "HIGH", 15, "CMK rotation lacks dual-version decrypt overlap window, causing decryption outages during multi-region key rollovers.")
    if int(cfg.get("dek_cache_ttl_minutes", 1440)) > 15:
        flag("KMS-004", "HIGH", 15, "Plaintext DEK in-memory cache TTL exceeds 15 minutes, widening memory dump exposure and nonce reuse risk.")
    if not cfg.get("plaintext_key_export_and_logging_blocked", False):
        flag("KMS-005", "MEDIUM", 10, "KMS policy fails to block raw key material export and unredacted DEK serialization in telemetry logs.")
    if not cfg.get("cross_cloud_multi_region_replica_keys_ready", False):
        flag("KMS-006", "MEDIUM", 10, "Encrypted disaster-recovery backups lack synchronized multi-region / multi-cloud KMS replica keys for failover.")
    if not cfg.get("dynamic_short_ttl_secret_leases_enforced", False):
        flag("KMS-007", "LOW", 5, "Workloads still use static long-lived database passwords instead of dynamic short-TTL Vault secret leases.")

    if score >= 95:
        status = "PASS_MULTICLOUD_KMS_HARDENED"
    elif score >= 80:
        status = "WARN_MULTICLOUD_KMS_TUNE"
    else:
        status = "FAIL_KMS_CRYPTO_EXPOSED"

    return {
        "domain": "MULTICLOUD_KMS_ENVELOPE_ROTATION",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_zerodowntime_db_migration(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("expand_contract_pattern_enforced", False):
        flag("DBMG-001", "CRITICAL", 25, "Schema migration performs in-place destructive ALTER/RENAME instead of backward-compatible Expand-and-Contract phases.")
    if int(cfg.get("ddl_lock_timeout_seconds", 60)) > 3:
        flag("DBMG-002", "CRITICAL", 20, "Migration session lacks strict lock_timeout <= 3s ceiling, risking ACCESS EXCLUSIVE lock queue pileups.")
    if not cfg.get("concurrent_index_creation_required", False):
        flag("DBMG-003", "HIGH", 15, "Index builds omit CONCURRENTLY / online algorithm, blocking production writes during large table scans.")
    if not cfg.get("throttled_batched_backfill_with_lag_guard", False):
        flag("DBMG-004", "HIGH", 15, "Data backfill runs in an unbounded single transaction without batch throttling or replica replication-lag pause gates.")
    if not cfg.get("dual_write_parity_checksum_verified", False):
        flag("DBMG-005", "MEDIUM", 10, "Cutover lacks automated dual-write row parity verification before flipping production reads to the new column.")
    if not cfg.get("not_null_check_not_valid_then_validate", False):
        flag("DBMG-006", "MEDIUM", 10, "NOT NULL or CHECK constraints are added directly instead of ADD CONSTRAINT ... NOT VALID followed by VALIDATE CONSTRAINT.")
    if not cfg.get("contract_drop_guarded_by_zero_reader_window", False):
        flag("DBMG-007", "LOW", 5, "Contract phase drops legacy columns without verifying a 72h zero-reader observation window in query telemetry.")

    if score >= 95:
        status = "PASS_ZERODOWNTIME_DB_MIGRATION"
    elif score >= 80:
        status = "WARN_DB_MIGRATION_TUNE"
    else:
        status = "FAIL_DB_LOCK_OUTAGE_RISK"

    return {
        "domain": "ZERODOWNTIME_DB_SCHEMA_MIGRATION",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    kms_pass = {
        "envelope_encryption_aes_gcm_aad_enforced": True,
        "hsm_quorum_deletion_protection_enabled": True,
        "automatic_cmk_rotation_and_dual_decrypt": True,
        "dek_cache_ttl_minutes": 5,
        "plaintext_key_export_and_logging_blocked": True,
        "cross_cloud_multi_region_replica_keys_ready": True,
        "dynamic_short_ttl_secret_leases_enforced": True,
    }
    kms_fail = {
        "envelope_encryption_aes_gcm_aad_enforced": False,
        "hsm_quorum_deletion_protection_enabled": False,
        "automatic_cmk_rotation_and_dual_decrypt": False,
        "dek_cache_ttl_minutes": 1440,
        "plaintext_key_export_and_logging_blocked": False,
        "cross_cloud_multi_region_replica_keys_ready": False,
        "dynamic_short_ttl_secret_leases_enforced": False,
    }
    kms_warn = dict(kms_pass, cross_cloud_multi_region_replica_keys_ready=False, dynamic_short_ttl_secret_leases_enforced=False)

    db_pass = {
        "expand_contract_pattern_enforced": True,
        "ddl_lock_timeout_seconds": 2,
        "concurrent_index_creation_required": True,
        "throttled_batched_backfill_with_lag_guard": True,
        "dual_write_parity_checksum_verified": True,
        "not_null_check_not_valid_then_validate": True,
        "contract_drop_guarded_by_zero_reader_window": True,
    }
    db_fail = {
        "expand_contract_pattern_enforced": False,
        "ddl_lock_timeout_seconds": 120,
        "concurrent_index_creation_required": False,
        "throttled_batched_backfill_with_lag_guard": False,
        "dual_write_parity_checksum_verified": False,
        "not_null_check_not_valid_then_validate": False,
        "contract_drop_guarded_by_zero_reader_window": False,
    }
    db_warn = dict(db_pass, not_null_check_not_valid_then_validate=False, contract_drop_guarded_by_zero_reader_window=False)

    r1 = audit_multicloud_kms_rotation(kms_pass)
    r2 = audit_multicloud_kms_rotation(kms_fail)
    r3 = audit_multicloud_kms_rotation(kms_warn)
    r4 = audit_zerodowntime_db_migration(db_pass)
    r5 = audit_zerodowntime_db_migration(db_fail)
    r6 = audit_zerodowntime_db_migration(db_warn)

    checks = [
        ("T1_KMS_ROT_PASS", r1["score"] == 100 and r1["status"] == "PASS_MULTICLOUD_KMS_HARDENED"),
        ("T2_KMS_ROT_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_KMS_CRYPTO_EXPOSED"),
        ("T3_KMS_ROT_WARN", r3["score"] == 85 and r3["status"] == "WARN_MULTICLOUD_KMS_TUNE"),
        ("T4_DB_MIG_PASS", r4["score"] == 100 and r4["status"] == "PASS_ZERODOWNTIME_DB_MIGRATION"),
        ("T5_DB_MIG_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_DB_LOCK_OUTAGE_RISK"),
        ("T6_DB_MIG_WARN", r6["score"] == 85 and r6["status"] == "WARN_DB_MIGRATION_TUNE"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | KmsDbMigAudit82 v{VERSION} (CLI #52)")
    if passed != len(checks):
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="KmsDbMigAudit82 v9.2.0 -- Multi-Cloud KMS Rotation & Zero-Downtime DB Migration CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case verification suite")
    parser.add_argument("--mode", choices=["kms", "dbmig"], default="kms", help="Audit domain")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_multicloud_kms_rotation(cfg) if args.mode == "kms" else audit_zerodowntime_db_migration(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
