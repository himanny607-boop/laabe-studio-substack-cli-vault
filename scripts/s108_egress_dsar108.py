#!/usr/bin/env python3
"""EgressDsar108 (CLI #78): Multi-Cloud NAT Egress FinOps & GDPR DSAR Compliance Auditor (850 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.8"
EGR_RULE_IDS = [f"EGR-{i:03d}" for i in range(1, 8)]
DSAR_RULE_IDS = [f"DSAR-{i:03d}" for i in range(1, 8)]


def audit_nat_egress_finops(cfg):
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

    if not cfg.get("vpc_gateway_endpoints_enabled", False):
        flag("EGR-001", "CRITICAL", 25, "Private VPC Gateway/Interface Endpoints disabled; object-storage traffic routes via paid NAT Gateway.")
    if not cfg.get("topology_aware_routing_enabled", False):
        flag("EGR-002", "CRITICAL", 25, "Cross-AZ Kubernetes topology-aware routing disabled; excessive inter-AZ transfer fees.")
    if int(cfg.get("nat_egress_gb_monthly_limit", 999999)) > 5000:
        flag("EGR-003", "HIGH", 15, "Monthly NAT Gateway egress budget cap exceeds 5,000 GB ceiling without spike circuit-breaker.")
    if not cfg.get("registry_pull_through_cache_enabled", False):
        flag("EGR-004", "HIGH", 15, "Container registry pull-through mirror disabled; repeated public image pulls over NAT.")
    if float(cfg.get("cdn_origin_shield_min_hit_ratio", 0.0)) < 0.90:
        flag("EGR-005", "HIGH", 10, "CDN origin shield cache-hit ratio < 0.90 causes costly origin egress bursts.")
    if not cfg.get("cross_cloud_egress_compression_enabled", False):
        flag("EGR-006", "MEDIUM", 5, "Cross-cloud snapshot & replication payload compression disabled.")
    if not cfg.get("idle_nat_gateways_zero", False):
        flag("EGR-007", "LOW", 5, "Idle NAT Gateways or unattached Elastic IPs detected in unused subnets.")

    return {
        "audit": "Multi-Cloud NAT Egress FinOps",
        "rules_checked": len(EGR_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_gdpr_dsar_compliance(cfg):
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

    if int(cfg.get("dsar_sla_hours_limit", 9999)) > 72:
        flag("DSAR-001", "CRITICAL", 25, "Automated GDPR Art. 15/17 DSAR fulfillment SLA exceeds 72h operational target.")
    if not cfg.get("crypto_shredding_erasure_enabled", False):
        flag("DSAR-002", "CRITICAL", 25, "Per-tenant KMS crypto-shredding erasure disabled across immutable backups/logs.")
    if not cfg.get("eu_residency_pinning_enforced", False):
        flag("DSAR-003", "HIGH", 15, "EU/EEA sovereign data-residency pinning & SCC cross-border guard disabled.")
    if not cfg.get("shadow_pii_discovery_enabled", False):
        flag("DSAR-004", "HIGH", 15, "Automated shadow-PII discovery across object buckets, Kafka & warehouses disabled.")
    if not cfg.get("dsar_audit_receipt_enabled", False):
        flag("DSAR-005", "HIGH", 10, "Immutable cryptographic DSAR erasure audit receipt / tombstone ledger missing.")
    if not cfg.get("subprocessor_erasure_webhook_enabled", False):
        flag("DSAR-006", "MEDIUM", 5, "Downstream subprocessor DSAR erasure propagation webhook disabled.")
    if not cfg.get("ai_corpus_dsar_optout_enforced", False):
        flag("DSAR-007", "LOW", 5, "Vector-DB & AI training corpus PII deletion / opt-out unlearning gate disabled.")

    return {
        "audit": "GDPR DSAR Compliance Defense",
        "rules_checked": len(DSAR_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("egress", "both"):
        reports.append(audit_nat_egress_finops(cfg))
    if mode in ("dsar", "both"):
        reports.append(audit_gdpr_dsar_compliance(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "EgressDsar108",
        "cli_number": 78,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 850,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "vpc_gateway_endpoints_enabled": True,
        "topology_aware_routing_enabled": True,
        "nat_egress_gb_monthly_limit": 2000,
        "registry_pull_through_cache_enabled": True,
        "cdn_origin_shield_min_hit_ratio": 0.95,
        "cross_cloud_egress_compression_enabled": True,
        "idle_nat_gateways_zero": True,
        "dsar_sla_hours_limit": 48,
        "crypto_shredding_erasure_enabled": True,
        "eu_residency_pinning_enforced": True,
        "shadow_pii_discovery_enabled": True,
        "dsar_audit_receipt_enabled": True,
        "subprocessor_erasure_webhook_enabled": True,
        "ai_corpus_dsar_optout_enforced": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 850)
    checks.append(run_audit(clean_cfg, "egress")["reports"][0]["rules_checked"] == 7)
    checks.append(run_audit(clean_cfg, "dsar")["reports"][0]["rules_checked"] == 7)

    mutations = [
        ("vpc_gateway_endpoints_enabled", False, 0, "EGR-001"),
        ("topology_aware_routing_enabled", False, 0, "EGR-002"),
        ("nat_egress_gb_monthly_limit", 25000, 0, "EGR-003"),
        ("dsar_sla_hours_limit", 720, 1, "DSAR-001"),
        ("crypto_shredding_erasure_enabled", False, 1, "DSAR-002"),
        ("shadow_pii_discovery_enabled", False, 1, "DSAR-004"),
        ("ai_corpus_dsar_optout_enforced", False, 1, "DSAR-007"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | EgressDsar108 v{VERSION} (CLI #78 | 14 Core Rules: EGR-001..007 + DSAR-001..007 -> 850 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="EgressDsar108 CLI #78 (850 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["egress", "dsar", "both"], default="both")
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
