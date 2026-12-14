#!/usr/bin/env python3
"""
s111_ri_vault111.py -- RiVault111 CLI #81
Zero-Dependency Python 3 Audit Engine for Secrets-Zero Rotation
and Multi-Tenant Fair-Queue Isolation Guardrails.
Adds 14 Core Rules (SEC-001..007 + MTQ-001..007) -> 892 Cumulative Vault Rules!
Publisher: Laabe Studio / QuanTong Master Inc
"""
import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 81
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 892


def audit_secrets_zero_rotation(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("oidc_ephemeral_token_exchange_enabled", False):
        flag("SEC-001", "CRITICAL", 25, "Static long-lived API keys used instead of ephemeral OIDC/STS token exchange.")
    if cfg.get("secret_lease_max_ttl_hours", 999) > 24:
        flag("SEC-002", "CRITICAL", 25, "Dynamic secret lease TTL exceeds 24-hour dual-key rotation ceiling.")
    if not cfg.get("precommit_ci_secret_scanner_enabled", False):
        flag("SEC-003", "HIGH", 15, "Pre-commit and CI entropy secret scanning gate disabled.")
    if not cfg.get("envelope_kms_byok_encryption_enabled", False):
        flag("SEC-004", "HIGH", 15, "Envelope KMS BYOK/CMK encryption disabled for vault state and backups.")
    if not cfg.get("forbid_plaintext_build_arg_secrets", False):
        flag("SEC-005", "MEDIUM", 10, "Plaintext secrets permitted in container build args or ENV manifests.")
    if cfg.get("break_glass_revocation_sla_minutes", 999) > 15:
        flag("SEC-006", "MEDIUM", 5, "Break-glass emergency credential revocation SLA exceeds 15 minutes.")
    if not cfg.get("worm_secret_audit_sink_enabled", False):
        flag("SEC-007", "LOW", 5, "Immutable WORM secret access audit log sink disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Secrets-Zero Rotation Controls",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_multitenant_fair_queue(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("per_tenant_wfq_shuffle_shard_enabled", False):
        flag("MTQ-001", "CRITICAL", 25, "Per-tenant weighted fair queueing (WFQ) and shuffle-sharding disabled.")
    if cfg.get("tenant_max_concurrency_ceiling", 0) <= 0 or not cfg.get("tenant_token_bucket_enforced", False):
        flag("MTQ-002", "CRITICAL", 25, "Per-tenant ingress concurrency and token-bucket rate limit not enforced.")
    if not cfg.get("isolated_tenant_dlq_quarantine_enabled", False):
        flag("MTQ-003", "HIGH", 15, "Isolated per-tenant dead-letter queue (DLQ) poison-pill quarantine disabled.")
    if cfg.get("queue_shed_load_threshold_pct", 100) > 80:
        flag("MTQ-004", "HIGH", 15, "Queue depth load-shedding circuit breaker exceeds 80% saturation threshold.")
    if not cfg.get("interactive_vs_batch_priority_lanes_enabled", False):
        flag("MTQ-005", "MEDIUM", 10, "Priority lanes separating interactive API jobs from bulk batch backfills disabled.")
    if cfg.get("tenant_p99_queue_wait_slo_ms", 9999) > 250:
        flag("MTQ-006", "MEDIUM", 5, "Per-tenant p99 queue wait latency SLO exceeds 250 ms ceiling.")
    if not cfg.get("signed_tenant_id_payload_binding_enabled", False):
        flag("MTQ-007", "LOW", 5, "Cryptographic tenant_id claim binding on queued payloads disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Multi-Tenant Fair-Queue Isolation",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("sec", "both"):
        reports.append(audit_secrets_zero_rotation(cfg))
    if mode in ("mtq", "both"):
        reports.append(audit_multitenant_fair_queue(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"RiVault111 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "oidc_ephemeral_token_exchange_enabled": True,
        "secret_lease_max_ttl_hours": 12,
        "precommit_ci_secret_scanner_enabled": True,
        "envelope_kms_byok_encryption_enabled": True,
        "forbid_plaintext_build_arg_secrets": True,
        "break_glass_revocation_sla_minutes": 10,
        "worm_secret_audit_sink_enabled": True,
        "per_tenant_wfq_shuffle_shard_enabled": True,
        "tenant_max_concurrency_ceiling": 120,
        "tenant_token_bucket_enforced": True,
        "isolated_tenant_dlq_quarantine_enabled": True,
        "queue_shed_load_threshold_pct": 75,
        "interactive_vs_batch_priority_lanes_enabled": True,
        "tenant_p99_queue_wait_slo_ms": 180,
        "signed_tenant_id_payload_binding_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 892)

    mutations = [
        ("oidc_ephemeral_token_exchange_enabled", False, 0, "SEC-001"),
        ("secret_lease_max_ttl_hours", 72, 0, "SEC-002"),
        ("precommit_ci_secret_scanner_enabled", False, 0, "SEC-003"),
        ("envelope_kms_byok_encryption_enabled", False, 0, "SEC-004"),
        ("break_glass_revocation_sla_minutes", 60, 0, "SEC-006"),
        ("per_tenant_wfq_shuffle_shard_enabled", False, 1, "MTQ-001"),
        ("tenant_token_bucket_enforced", False, 1, "MTQ-002"),
        ("isolated_tenant_dlq_quarantine_enabled", False, 1, "MTQ-003"),
        ("queue_shed_load_threshold_pct", 95, 1, "MTQ-004"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(
        f"SELF-TEST {passed}/10 PASS | RiVault111 v{VERSION} "
        f"(CLI #{CLI_NUMBER} | 14 Core Rules: SEC-001..007 + MTQ-001..007 -> {CUMULATIVE_RULES} Cumulative Rules!)"
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="RiVault111 CLI #81 (892 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["sec", "mtq", "both"], default="both")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.config:
        ap.error("--config is required unless --self-test is passed")
    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    res = run_audit(cfg, args.mode)
    print(json.dumps(res, indent=2))
    return 0 if res["overall_status"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
