#!/usr/bin/env python3
"""
DdlRfp115 CLI #85 (Substack Season 115 · Wave-122)
Zero-Dependency Zero-Downtime Schema Migration DDL & Enterprise FinOps 100K RFP Auditor.
Adds 14 new core rules (DDL-001..DDL-007 + RFP-001..RFP-007) -> 948 Cumulative Vault Rules!
"""

import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 85
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 948


def audit_zero_downtime_ddl(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, severity: str, penalty: int, detail: str):
        findings.append({"rule_id": rule_id, "severity": severity, "penalty": penalty, "detail": detail})

    if not cfg.get("expand_contract_pattern_enforced", False):
        flag("DDL-001", "CRITICAL", 25, "Breaking in-place schema rename/drop detected instead of expand-contract migration.")
    if cfg.get("lock_timeout_ms", 99999) > 2000:
        flag("DDL-002", "CRITICAL", 25, "DDL lock_timeout exceeds 2000ms ceiling, risking AccessExclusiveLock pileup.")
    if not cfg.get("concurrent_index_creation_required", False):
        flag("DDL-003", "HIGH", 15, "Blocking CREATE INDEX used without CONCURRENTLY / online algorithm.")
    if cfg.get("backfill_batch_size_rows", 999999) > 5000:
        flag("DDL-004", "HIGH", 15, "Backfill batch size >5000 rows threatens WAL spike and replication lag.")
    if not cfg.get("replica_lag_throttle_guard_enabled", False):
        flag("DDL-005", "HIGH", 10, "Online backfill worker lacks automatic replica-lag circuit breaker.")
    if not cfg.get("dual_write_parity_verifier_enabled", False):
        flag("DDL-006", "MEDIUM", 5, "Pre-cutover dual-write shadow parity checksum verification disabled.")
    if not cfg.get("instant_rollback_shadow_column_retained", False):
        flag("DDL-007", "LOW", 5, "Legacy column drop scheduled before 72h instant-rollback soak window.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Zero-Downtime Schema Migration & Online DDL Safety",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_enterprise_finops_rfp(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, severity: str, penalty: int, detail: str):
        findings.append({"rule_id": rule_id, "severity": severity, "penalty": penalty, "detail": detail})

    if not cfg.get("three_year_tco_egress_model_verified", False):
        flag("RFP-001", "CRITICAL", 25, "100K+ enterprise RFP lacks 3-year TCO projection including egress & overage fees.")
    if cfg.get("annual_renewal_uplift_cap_pct", 100) > 5:
        flag("RFP-002", "CRITICAL", 25, "Vendor renewal price-cap collar exceeds 5% annual ceiling.")
    if not cfg.get("sovereign_byok_kms_exit_escrow_signed", False):
        flag("RFP-003", "HIGH", 15, "Missing customer-managed KMS (BYOK) & zero-fee data-exit escrow clause.")
    if not cfg.get("soc2_type2_iso27001_evidence_current", False):
        flag("RFP-004", "HIGH", 15, "Vendor SOC2 Type II / ISO 27001 attestation report expired or missing.")
    if cfg.get("contractual_sla_uptime_pct", 0.0) < 99.95:
        flag("RFP-005", "MEDIUM", 10, "Contractual production SLA uptime below 99.95% with financial credits.")
    if cfg.get("breach_notification_sla_hours", 999) > 24:
        flag("RFP-006", "MEDIUM", 5, "Security incident notification SLA exceeds 24-hour enterprise threshold.")
    if not cfg.get("auto_renewal_optout_90d_alert_enabled", False):
        flag("RFP-007", "LOW", 5, "Automated 90-day prior-to-renewal FinOps cancellation alert disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Enterprise FinOps 100K Procurement RFP & Exit Guardrails",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("ddl", "both"):
        reports.append(audit_zero_downtime_ddl(cfg))
    if mode in ("rfp", "both"):
        reports.append(audit_enterprise_finops_rfp(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"DdlRfp115 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "expand_contract_pattern_enforced": True,
        "lock_timeout_ms": 1500,
        "concurrent_index_creation_required": True,
        "backfill_batch_size_rows": 2000,
        "replica_lag_throttle_guard_enabled": True,
        "dual_write_parity_verifier_enabled": True,
        "instant_rollback_shadow_column_retained": True,
        "three_year_tco_egress_model_verified": True,
        "annual_renewal_uplift_cap_pct": 3,
        "sovereign_byok_kms_exit_escrow_signed": True,
        "soc2_type2_iso27001_evidence_current": True,
        "contractual_sla_uptime_pct": 99.99,
        "breach_notification_sla_hours": 12,
        "auto_renewal_optout_90d_alert_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 948)

    mutations = [
        ("expand_contract_pattern_enforced", False, 0, "DDL-001"),
        ("lock_timeout_ms", 10000, 0, "DDL-002"),
        ("concurrent_index_creation_required", False, 0, "DDL-003"),
        ("backfill_batch_size_rows", 50000, 0, "DDL-004"),
        ("replica_lag_throttle_guard_enabled", False, 0, "DDL-005"),
        ("three_year_tco_egress_model_verified", False, 1, "RFP-001"),
        ("annual_renewal_uplift_cap_pct", 18, 1, "RFP-002"),
        ("sovereign_byok_kms_exit_escrow_signed", False, 1, "RFP-003"),
        ("soc2_type2_iso27001_evidence_current", False, 1, "RFP-004"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(
        f"SELF-TEST {passed}/10 PASS | DdlRfp115 v{VERSION} "
        f"(CLI #{CLI_NUMBER} | 14 Core Rules: DDL-001..007 + RFP-001..007 -> {CUMULATIVE_RULES} Cumulative Rules!)"
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="DdlRfp115 CLI #85 (948 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["ddl", "rfp", "both"], default="both")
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
