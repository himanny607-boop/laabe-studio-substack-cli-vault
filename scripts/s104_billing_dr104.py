#!/usr/bin/env python3
"""BillingDR104 (CLI #74): Multi-Region Cloud DR Failover & Usage-Metering Defense Auditor (794 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.4"
BILL_RULE_IDS = [f"BILL-{i:03d}" for i in range(1, 8)]
FAIL_RULE_IDS = [f"FAIL-{i:03d}" for i in range(1, 8)]


def audit_usage_metering_billing(cfg):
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

    if not cfg.get("idempotent_usage_event_key", False):
        flag("BILL-001", "CRITICAL", 25, "Usage-metering events lack idempotency keys; retry loops double-bill tenants.")
    if not cfg.get("hard_spend_circuit_breaker", False):
        flag("BILL-002", "CRITICAL", 25, "Hard per-tenant spend circuit breaker disabled; runaway AI/API loops unbounded.")
    if int(cfg.get("meter_watermark_lag_sec", 9999)) > 60:
        flag("BILL-003", "HIGH", 15, "Usage-metering aggregation watermark lag > 60s delays anomaly cutoff.")
    if not cfg.get("stripe_webhook_reconcile_dlq", False):
        flag("BILL-004", "HIGH", 15, "Billing invoice webhook reconciliation DLQ missing.")
    if float(cfg.get("quota_burst_overage_cap_ratio", 99.0)) > 1.25:
        flag("BILL-005", "HIGH", 10, "Tenant quota burst overage ratio > 1.25 risks surprise bill shock.")
    if not cfg.get("late_event_dedup_window_hours", 0) >= 24:
        flag("BILL-006", "MEDIUM", 5, "Late usage-event deduplication window < 24h.")
    if not cfg.get("pre_invoice_anomaly_hold", False):
        flag("BILL-007", "LOW", 5, "Pre-invoice variance hold (>3x baseline) disabled before finalization.")

    return {
        "audit": "Usage-Metering & Billing Defense",
        "rules_checked": len(BILL_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_multiregion_dr_failover(cfg):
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

    if int(cfg.get("dr_rto_target_sec", 9999)) > 60:
        flag("FAIL-001", "CRITICAL", 25, "Multi-region DR RTO target exceeds 60s SLA ceiling.")
    if int(cfg.get("dr_rpo_target_sec", 9999)) > 15:
        flag("FAIL-002", "CRITICAL", 25, "Multi-region replication RPO lag exceeds 15s.")
    if not cfg.get("epoch_fencing_tokens_enabled", False):
        flag("FAIL-003", "HIGH", 15, "Split-brain epoch fencing tokens disabled on regional primary promotion.")
    if int(cfg.get("active_dr_regions", 0)) < 2:
        flag("FAIL-004", "HIGH", 15, "Fewer than 2 hot-standby/active-active DR regions configured.")
    if not cfg.get("dns_arc_health_quorum_routing", False):
        flag("FAIL-005", "HIGH", 10, "DNS / Application Recovery Controller lacks multi-AZ quorum health checks.")
    if int(cfg.get("chaos_gameday_cadence_days", 999)) > 30:
        flag("FAIL-006", "MEDIUM", 5, "Automated multi-region failover gameday cadence > 30 days.")
    if not cfg.get("wal_replication_compression_enabled", False):
        flag("FAIL-007", "LOW", 5, "Cross-region WAL/CDC replication compression disabled (high egress cost).")

    return {
        "audit": "Multi-Region Cloud DR Failover",
        "rules_checked": len(FAIL_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("billing", "both"):
        reports.append(audit_usage_metering_billing(cfg))
    if mode in ("failover", "both"):
        reports.append(audit_multiregion_dr_failover(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "BillingDR104",
        "cli_number": 74,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 794,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "idempotent_usage_event_key": True,
        "hard_spend_circuit_breaker": True,
        "meter_watermark_lag_sec": 15,
        "stripe_webhook_reconcile_dlq": True,
        "quota_burst_overage_cap_ratio": 1.15,
        "late_event_dedup_window_hours": 48,
        "pre_invoice_anomaly_hold": True,
        "dr_rto_target_sec": 30,
        "dr_rpo_target_sec": 5,
        "epoch_fencing_tokens_enabled": True,
        "active_dr_regions": 2,
        "dns_arc_health_quorum_routing": True,
        "chaos_gameday_cadence_days": 14,
        "wal_replication_compression_enabled": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS" and res_ok["cumulative_core_rules"] == 794)

    for k, val, rid in [
        ("idempotent_usage_event_key", False, "BILL-001"),
        ("hard_spend_circuit_breaker", False, "BILL-002"),
        ("meter_watermark_lag_sec", 300, "BILL-003"),
        ("quota_burst_overage_cap_ratio", 3.5, "BILL-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "billing")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("dr_rto_target_sec", 300, "FAIL-001"),
        ("dr_rpo_target_sec", 120, "FAIL-002"),
        ("epoch_fencing_tokens_enabled", False, "FAIL-003"),
        ("active_dr_regions", 1, "FAIL-004"),
        ("dns_arc_health_quorum_routing", False, "FAIL-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "failover")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | BillingDR104 v{VERSION} (CLI #74 | 14 Core Rules: BILL-001..007 + FAIL-001..007 -> 794 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="BillingDR104 CLI #74 (794 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["billing", "failover", "both"], default="both")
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
