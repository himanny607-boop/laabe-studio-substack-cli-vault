#!/usr/bin/env python3
"""
s98_egress_dora_guard98.py -- EgressDORAGuard98 v10.8.0
Zero-dependency pure-ASCII Python CLI (CLI #68 -- 710 Cumulative Core Rules!):
  1) Cloud NAT & Egress FinOps Audit (7 rules: EGRESS-001..EGRESS-007)
  2) EU DORA Operational Resilience Audit (7 rules: DORA-001..DORA-007)
Total Core Rules: 14 (696 + 14 = 710 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 98, #371-#374, CLI #68)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.8.0"

EGRESS_RULE_IDS = [
    "EGRESS-001", "EGRESS-002", "EGRESS-003", "EGRESS-004",
    "EGRESS-005", "EGRESS-006", "EGRESS-007",
]

DORA_RULE_IDS = [
    "DORA-001", "DORA-002", "DORA-003", "DORA-004",
    "DORA-005", "DORA-006", "DORA-007",
]


def audit_egress(cfg):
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
        flag("EGRESS-001", "CRITICAL", 25, "S3/DynamoDB traffic hair-pins through paid NAT Gateways; enable free VPC Gateway Endpoints")
    if not cfg.get("cdn_origin_shield_enabled", False):
        flag("EGRESS-002", "HIGH", 15, "CDN origin shielding disabled; cache-miss storms inflate cloud egress")
    if int(cfg.get("immutable_cache_ttl_sec", 0)) < 86400:
        flag("EGRESS-003", "HIGH", 15, "Immutable static asset Cache-Control TTL below 86400s")
    if not cfg.get("cross_region_wire_compression", False):
        flag("EGRESS-004", "HIGH", 15, "Cross-region replication lacks zstd/lz4 wire compression")
    if int(cfg.get("nat_idle_eip_reap_hours", 720)) > 24:
        flag("EGRESS-005", "MEDIUM", 10, "Unused NAT Gateway & unassociated EIP reap policy exceeds 24 hours")
    if int(cfg.get("egress_budget_alert_pct", 100)) > 80:
        flag("EGRESS-006", "MEDIUM", 10, "Monthly cloud egress anomaly alert threshold exceeds 80%")
    if not cfg.get("private_peering_preferred", False):
        flag("EGRESS-007", "MEDIUM", 10, "Inter-VPC traffic routes over public Internet instead of PrivateLink/Peering")

    return {
        "audit_domain": "CLOUD_NAT_EGRESS_FINOPS",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(EGRESS_RULE_IDS),
        "findings": findings,
    }


def audit_dora(cfg):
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

    if not cfg.get("ict_asset_registry_synced", False):
        flag("DORA-001", "CRITICAL", 25, "EU DORA ICT third-party dependency & asset register not continuously synced")
    if int(cfg.get("major_incident_triage_min", 120)) > 30:
        flag("DORA-002", "CRITICAL", 20, "Major ICT incident initial classification SLA exceeds 30 minutes")
    if int(cfg.get("tier1_rto_minutes", 120)) > 15:
        flag("DORA-003", "HIGH", 15, "Tier-1 critical business service RTO exceeds 15 minutes")
    if not cfg.get("multi_cloud_exit_plan_tested", False):
        flag("DORA-004", "CRITICAL", 15, "Third-party cloud concentration exit & portability plan untested")
    if int(cfg.get("tlpt_chaos_drill_days", 365)) > 90:
        flag("DORA-005", "HIGH", 10, "Threat-Led Penetration / Chaos GameDay interval exceeds 90 days")
    if not cfg.get("immutable_dora_telemetry_log", False):
        flag("DORA-006", "MEDIUM", 10, "WORM/immutable regulatory incident telemetry ledger disabled")
    if int(cfg.get("sbom_supply_chain_coverage_pct", 0)) < 95:
        flag("DORA-007", "MEDIUM", 5, "Production container SBOM & vendor SLA attestation coverage below 95%")

    return {
        "audit_domain": "EU_DORA_OPERATIONAL_RESILIENCE",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(DORA_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("egress", "both"):
        reports.append(audit_egress(cfg))
    if mode in ("dora", "both"):
        reports.append(audit_dora(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "EgressDORAGuard98",
        "version": VERSION,
        "cli_index": 68,
        "cumulative_vault_rules": 710,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "vpc_gateway_endpoints_enabled": True,
        "cdn_origin_shield_enabled": True,
        "immutable_cache_ttl_sec": 86400,
        "cross_region_wire_compression": True,
        "nat_idle_eip_reap_hours": 12,
        "egress_budget_alert_pct": 75,
        "private_peering_preferred": True,
        "ict_asset_registry_synced": True,
        "major_incident_triage_min": 15,
        "tier1_rto_minutes": 10,
        "multi_cloud_exit_plan_tested": True,
        "tlpt_chaos_drill_days": 60,
        "immutable_dora_telemetry_log": True,
        "sbom_supply_chain_coverage_pct": 99,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("vpc_gateway_endpoints_enabled", False, "EGRESS-001"),
        ("cdn_origin_shield_enabled", False, "EGRESS-002"),
        ("immutable_cache_ttl_sec", 60, "EGRESS-003"),
        ("cross_region_wire_compression", False, "EGRESS-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "egress")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("ict_asset_registry_synced", False, "DORA-001"),
        ("major_incident_triage_min", 90, "DORA-002"),
        ("tier1_rto_minutes", 60, "DORA-003"),
        ("multi_cloud_exit_plan_tested", False, "DORA-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "dora")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | EgressDORAGuard98 v{VERSION} (CLI #68 | 14 Core Rules: EGRESS-001..007 + DORA-001..007 -> 710 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="EgressDORAGuard98 CLI #68 (710 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["egress", "dora", "both"], default="both")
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
