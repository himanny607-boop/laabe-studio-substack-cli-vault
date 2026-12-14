#!/usr/bin/env python3
"""
s79_pgdr_edgewaf_audit79.py -- PgDrEdgeWafAudit79 v8.9.0
Zero-dependency pure-ASCII Python CLI for:
  1) Multi-Region PostgreSQL WAL Archiving, PITR & Failover Quorum Audit
  2) Edge WAF JA4 Fingerprinting, Token-Bucket Rate Limiting & Origin Shield Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 79, #295-#298)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "8.9.0"


def audit_postgres_pitr(cfg):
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

    if not cfg.get("continuous_wal_archiving_cross_region", False):
        flag("PGDR-001", "CRITICAL", 25, "PostgreSQL lacks continuous cross-region WAL archiving (pgBackRest/WAL-G) to an immutable object bucket.")
    if not cfg.get("pitr_restore_drill_verified_30d", False):
        flag("PGDR-002", "CRITICAL", 20, "Point-in-Time Recovery (PITR) restore drill has not been verified on isolated hardware within 30 days.")
    if not cfg.get("synchronous_standby_quorum_fencing", False):
        flag("PGDR-003", "HIGH", 15, "Multi-region Patroni/Raft cluster lacks synchronous standby quorum or STONITH split-brain fencing.")
    if int(cfg.get("rpo_target_seconds", 9999)) > 60:
        flag("PGDR-004", "HIGH", 15, "Configured WAL archive timeout / RPO target exceeds 60 seconds.")
    if not cfg.get("backup_object_lock_immutability", False):
        flag("PGDR-005", "MEDIUM", 10, "Backup repository omits WORM Object Lock immutability against ransomware deletion.")
    if not cfg.get("checksums_and_pg_verifybackup_enabled", False):
        flag("PGDR-006", "MEDIUM", 10, "Data checksums or automated pg_verifybackup manifest verification are disabled.")
    if not cfg.get("tls_replication_and_kms_encryption", False):
        flag("PGDR-007", "LOW", 5, "Cross-region WAL streaming or archive at-rest KMS encryption is not enforced.")

    if score >= 95:
        status = "PASS_POSTGRES_PITR_DR_READY"
    elif score >= 80:
        status = "WARN_POSTGRES_PITR_TUNE"
    else:
        status = "FAIL_POSTGRES_DATA_LOSS_RISK"

    return {
        "domain": "MULTI_REGION_POSTGRES_PITR",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_edge_waf(cfg):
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

    if not cfg.get("origin_mtls_ip_lockdown", False):
        flag("EWAF-001", "CRITICAL", 25, "Origin servers accept direct internet traffic without Edge mTLS pull certificates and IP allowlisting.")
    if not cfg.get("l4_anycast_syn_quic_scrubbing", False):
        flag("EWAF-002", "CRITICAL", 20, "Edge POPs lack automated L4 Anycast SYN/QUIC flood and HTTP/2 Rapid Reset scrubbing.")
    if not cfg.get("ja4_tls_bot_fingerprinting", False):
        flag("EWAF-003", "HIGH", 15, "WAF relies only on spoofable User-Agent strings instead of JA4/TLS client fingerprinting.")
    if not cfg.get("token_bucket_rate_limiting_per_asn", False):
        flag("EWAF-004", "HIGH", 15, "Auth and expensive search/GraphQL endpoints lack per-IP/per-ASN token-bucket rate limiting.")
    if not cfg.get("cache_buster_query_normalization", False):
        flag("EWAF-005", "MEDIUM", 10, "Edge cache lacks query-string normalization to prevent random-param DB exhaustion attacks.")
    if not cfg.get("graphql_depth_and_payload_caps", False):
        flag("EWAF-006", "MEDIUM", 10, "API gateway omits strict GraphQL query depth/alias caps and request body size limits.")
    if not cfg.get("structured_waf_telemetry_sampling", False):
        flag("EWAF-007", "LOW", 5, "Blocked/throttled edge WAF events are not streamed to real-time SIEM/Prometheus dashboards.")

    if score >= 95:
        status = "PASS_EDGE_WAF_HARDENED"
    elif score >= 80:
        status = "WARN_EDGE_WAF_TUNE"
    else:
        status = "FAIL_EDGE_ORIGIN_EXPOSED"

    return {
        "domain": "EDGE_WAF_DDOS_RATE_LIMIT",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    pg_pass = {
        "continuous_wal_archiving_cross_region": True,
        "pitr_restore_drill_verified_30d": True,
        "synchronous_standby_quorum_fencing": True,
        "rpo_target_seconds": 30,
        "backup_object_lock_immutability": True,
        "checksums_and_pg_verifybackup_enabled": True,
        "tls_replication_and_kms_encryption": True,
    }
    pg_fail = {
        "continuous_wal_archiving_cross_region": False,
        "pitr_restore_drill_verified_30d": False,
        "synchronous_standby_quorum_fencing": False,
        "rpo_target_seconds": 3600,
        "backup_object_lock_immutability": False,
        "checksums_and_pg_verifybackup_enabled": False,
        "tls_replication_and_kms_encryption": False,
    }
    pg_warn = dict(pg_pass, checksums_and_pg_verifybackup_enabled=False, tls_replication_and_kms_encryption=False)

    waf_pass = {
        "origin_mtls_ip_lockdown": True,
        "l4_anycast_syn_quic_scrubbing": True,
        "ja4_tls_bot_fingerprinting": True,
        "token_bucket_rate_limiting_per_asn": True,
        "cache_buster_query_normalization": True,
        "graphql_depth_and_payload_caps": True,
        "structured_waf_telemetry_sampling": True,
    }
    waf_fail = {
        "origin_mtls_ip_lockdown": False,
        "l4_anycast_syn_quic_scrubbing": False,
        "ja4_tls_bot_fingerprinting": False,
        "token_bucket_rate_limiting_per_asn": False,
        "cache_buster_query_normalization": False,
        "graphql_depth_and_payload_caps": False,
        "structured_waf_telemetry_sampling": False,
    }
    waf_warn = dict(waf_pass, graphql_depth_and_payload_caps=False, structured_waf_telemetry_sampling=False)

    r1 = audit_postgres_pitr(pg_pass)
    r2 = audit_postgres_pitr(pg_fail)
    r3 = audit_postgres_pitr(pg_warn)
    r4 = audit_edge_waf(waf_pass)
    r5 = audit_edge_waf(waf_fail)
    r6 = audit_edge_waf(waf_warn)

    checks = [
        ("T1_POSTGRES_PITR_PASS", r1["score"] == 100 and r1["status"] == "PASS_POSTGRES_PITR_DR_READY"),
        ("T2_POSTGRES_PITR_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_POSTGRES_DATA_LOSS_RISK"),
        ("T3_POSTGRES_PITR_WARN", r3["score"] == 85 and r3["status"] == "WARN_POSTGRES_PITR_TUNE"),
        ("T4_EDGE_WAF_PASS", r4["score"] == 100 and r4["status"] == "PASS_EDGE_WAF_HARDENED"),
        ("T5_EDGE_WAF_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_EDGE_ORIGIN_EXPOSED"),
        ("T6_EDGE_WAF_WARN", r6["score"] == 85 and r6["status"] == "WARN_EDGE_WAF_TUNE"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    if passed != 6:
        print("SELF-TEST FAILED:", checks)
        return 1
    print("PgDrEdgeWafAudit79 v" + VERSION + " self-test: 6/6 PASS (PGDR=100/0/85, EWAF=100/0/85)")
    return 0


def main():
    parser = argparse.ArgumentParser(description="PgDrEdgeWafAudit79 v8.9.0 -- Multi-Region Postgres PITR & Edge WAF Auditor")
    parser.add_argument("--mode", choices=["pgdr", "waf"], help="Audit domain: pgdr or waf")
    parser.add_argument("--input", help="Path to JSON configuration file")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.mode or not args.input:
        parser.print_help()
        sys.exit(2)

    with open(args.input, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    result = audit_postgres_pitr(cfg) if args.mode == "pgdr" else audit_edge_waf(cfg)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    sys.exit(0 if result["score"] >= 80 else 1)


if __name__ == "__main__":
    main()
