#!/usr/bin/env python3
"""
s97_spot_kms_guard97.py -- SpotKMSGuard97 v10.7.0
Zero-dependency pure-ASCII Python CLI (CLI #67 -- 696 Cumulative Core Rules!):
  1) Cloud RI/Spot Arbitrage & FinOps Audit (7 rules: FINSPOT-001..FINSPOT-007)
  2) Zero-Outage KMS & TLS Secrets Rotation Audit (7 rules: KMSROT-001..KMSROT-007)
Total Core Rules: 14 (682 + 14 = 696 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 97, #367-#370, CLI #67)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.7.0"

FINSPOT_RULE_IDS = [
    "FINSPOT-001", "FINSPOT-002", "FINSPOT-003", "FINSPOT-004",
    "FINSPOT-005", "FINSPOT-006", "FINSPOT-007",
]

KMSROT_RULE_IDS = [
    "KMSROT-001", "KMSROT-002", "KMSROT-003", "KMSROT-004",
    "KMSROT-005", "KMSROT-006", "KMSROT-007",
]


def audit_finspot(cfg):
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

    if int(cfg.get("spot_pool_diversity_count", 1)) < 3:
        flag("FINSPOT-001", "CRITICAL", 25, "Spot node group spans < 3 diverse instance pools; high eviction blast radius")
    if int(cfg.get("on_demand_baseline_pct", 0)) < 20:
        flag("FINSPOT-002", "HIGH", 15, "On-Demand baseline floor below 20%; full Spot preemption triggers 503 outage")
    if int(cfg.get("ri_commitment_coverage_pct", 100)) > 75:
        flag("FINSPOT-003", "HIGH", 15, "Non-convertible RI coverage exceeds 75% P10 baseline; stranded commit risk")
    if not cfg.get("spot_rebalance_120s_drain", False):
        flag("FINSPOT-004", "HIGH", 15, "120-second Spot interruption graceful pod drain handler not enabled")
    if int(cfg.get("orphan_ebs_reap_days", 90)) > 7:
        flag("FINSPOT-005", "MEDIUM", 10, "Unattached EBS volume reap policy exceeds 7 days")
    if int(cfg.get("finops_cost_tag_coverage_pct", 50)) < 95:
        flag("FINSPOT-006", "MEDIUM", 10, "FinOps cost-allocation tag coverage below 95%")
    if not cfg.get("az_local_traffic_routing", False):
        flag("FINSPOT-007", "MEDIUM", 10, "Cross-AZ service traffic routing lacks AZ-locality preference")

    return {
        "audit_domain": "CLOUD_RI_SPOT_ARBITRAGE_FINOPS",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(FINSPOT_RULE_IDS),
        "findings": findings,
    }


def audit_kmsrot(cfg):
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

    if not cfg.get("dual_key_overlap_enabled", False):
        flag("KMSROT-001", "CRITICAL", 25, "Dual-active key IDs (N and N-1) not enabled during rotation")
    if int(cfg.get("kek_overlap_hours", 0)) < 48:
        flag("KMSROT-002", "CRITICAL", 20, "KMS KEK decrypt grace window below 48 hours; breaks in-flight envelopes")
    if int(cfg.get("mtls_leaf_ttl_hours", 720)) > 24:
        flag("KMSROT-003", "HIGH", 15, "Service mesh mTLS leaf certificate TTL exceeds 24 hours")
    if not cfg.get("oidc_ci_ephemeral_auth", False):
        flag("KMSROT-004", "CRITICAL", 15, "CI/CD pipeline still uses static IAM keys instead of short-lived OIDC")
    if not cfg.get("hot_reload_tls_verified", False):
        flag("KMSROT-005", "HIGH", 10, "Zero-downtime TLS SIGHUP/xDS SDS hot-reload not verified")
    if not cfg.get("secrets_drift_canary_armed", False):
        flag("KMSROT-006", "MEDIUM", 10, "Pre-cutover KMS decryption canary probe missing")
    if not cfg.get("immutable_rotation_audit_log", False):
        flag("KMSROT-007", "MEDIUM", 5, "Immutable cryptographic key-rotation audit ledger disabled")

    return {
        "audit_domain": "ZERO_OUTAGE_KMS_TLS_ROTATION",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(KMSROT_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("finspot", "both"):
        reports.append(audit_finspot(cfg))
    if mode in ("kmsrot", "both"):
        reports.append(audit_kmsrot(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "SpotKMSGuard97",
        "version": VERSION,
        "cli_index": 67,
        "cumulative_vault_rules": 696,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "spot_pool_diversity_count": 4,
        "on_demand_baseline_pct": 25,
        "ri_commitment_coverage_pct": 65,
        "spot_rebalance_120s_drain": True,
        "orphan_ebs_reap_days": 7,
        "finops_cost_tag_coverage_pct": 98,
        "az_local_traffic_routing": True,
        "dual_key_overlap_enabled": True,
        "kek_overlap_hours": 72,
        "mtls_leaf_ttl_hours": 24,
        "oidc_ci_ephemeral_auth": True,
        "hot_reload_tls_verified": True,
        "secrets_drift_canary_armed": True,
        "immutable_rotation_audit_log": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("spot_pool_diversity_count", 1, "FINSPOT-001"),
        ("on_demand_baseline_pct", 0, "FINSPOT-002"),
        ("ri_commitment_coverage_pct", 95, "FINSPOT-003"),
        ("spot_rebalance_120s_drain", False, "FINSPOT-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "finspot")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("dual_key_overlap_enabled", False, "KMSROT-001"),
        ("kek_overlap_hours", 12, "KMSROT-002"),
        ("mtls_leaf_ttl_hours", 720, "KMSROT-003"),
        ("oidc_ci_ephemeral_auth", False, "KMSROT-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "kmsrot")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | SpotKMSGuard97 v{VERSION} (CLI #67 | 14 Core Rules: FINSPOT-001..007 + KMSROT-001..007 -> 696 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="SpotKMSGuard97 CLI #67 (696 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["finspot", "kmsrot", "both"], default="both")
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
