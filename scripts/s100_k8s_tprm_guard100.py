#!/usr/bin/env python3
"""
s100_k8s_tprm_guard100.py -- K8sTPRMGuard100 v11.0.0 (Centennial Season 100)
Zero-dependency pure-ASCII Python CLI (CLI #70 -- 738 Cumulative Core Rules!):
  1) Multi-Tenant K8s GPU Fair-Share Audit (7 rules: K8SGPU-001..K8SGPU-007)
  2) SOC2 / ISO27001 Vendor TPRM Audit (7 rules: TPRM-001..TPRM-007)
Total Core Rules: 14 (724 + 14 = 738 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 100, #379-#382, CLI #70)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "11.0.0"

K8SGPU_RULE_IDS = [
    "K8SGPU-001", "K8SGPU-002", "K8SGPU-003", "K8SGPU-004",
    "K8SGPU-005", "K8SGPU-006", "K8SGPU-007",
]

TPRM_RULE_IDS = [
    "TPRM-001", "TPRM-002", "TPRM-003", "TPRM-004",
    "TPRM-005", "TPRM-006", "TPRM-007",
]


def audit_k8sgpu(cfg):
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

    if not cfg.get("namespace_gpu_quota_enforced", False):
        flag("K8SGPU-001", "CRITICAL", 25, "Multi-tenant namespace lacks hard nvidia.com/gpu ResourceQuota")
    if not cfg.get("fair_share_preemption_enabled", False):
        flag("K8SGPU-002", "HIGH", 15, "Kueue/PriorityClass fair-share preemption disabled; noisy neighbor starves inference")
    if not cfg.get("mig_or_timeslicing_enabled", False):
        flag("K8SGPU-003", "HIGH", 15, "Sub-GPU MIG partitioning / time-slicing disabled for lightweight workloads")
    if int(cfg.get("max_vram_limit_pct", 100)) > 90:
        flag("K8SGPU-004", "HIGH", 15, "Pod GPU VRAM LimitRange exceeds 90% safety ceiling")
    if not cfg.get("tenant_network_policy_isolated", False):
        flag("K8SGPU-005", "MEDIUM", 10, "Default-deny NetworkPolicy missing between multi-tenant GPU namespaces")
    if cfg.get("allow_privileged_hostpath", True):
        flag("K8SGPU-006", "MEDIUM", 10, "Privileged hostPath GPU node mounts allowed for untrusted tenant pods")
    if int(cfg.get("idle_gpu_reclaim_minutes", 999)) > 30:
        flag("K8SGPU-007", "MEDIUM", 10, "Idle interactive GPU notebook reclaim timeout exceeds 30 minutes")

    return {
        "audit_domain": "K8S_MULTI_TENANT_GPU_FAIR_SHARE",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(K8SGPU_RULE_IDS),
        "findings": findings,
    }


def audit_tprm(cfg):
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

    if not cfg.get("soc2_type2_verified", False):
        flag("TPRM-001", "CRITICAL", 25, "Tier-1 vendor lacks current SOC2 Type II or ISO27001 attestation")
    if not cfg.get("subprocessor_change_monitor_enabled", False):
        flag("TPRM-002", "HIGH", 15, "Automated subprocessor & AI model-training opt-out drift monitor disabled")
    if int(cfg.get("attestation_max_age_days", 999)) > 365:
        flag("TPRM-003", "HIGH", 15, "Vendor security attestation freshness exceeds 365-day annual gate")
    if not cfg.get("short_lived_oidc_tokens_only", False):
        flag("TPRM-004", "HIGH", 15, "Vendor integration relies on static long-lived API keys instead of OIDC")
    if int(cfg.get("breach_notification_sla_hours", 999)) > 72:
        flag("TPRM-005", "MEDIUM", 10, "Vendor security breach notification SLA exceeds 72-hour regulatory limit")
    if not cfg.get("vendor_exit_plan_tested", False):
        flag("TPRM-006", "MEDIUM", 10, "Data portability & critical vendor exit fallback drill untested")
    if not cfg.get("blast_radius_tier_tagged", False):
        flag("TPRM-007", "MEDIUM", 10, "Vendor inventory lacks explicit PII/payment blast-radius tier classification")

    return {
        "audit_domain": "SOC2_ISO27001_VENDOR_TPRM",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(TPRM_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("k8sgpu", "both"):
        reports.append(audit_k8sgpu(cfg))
    if mode in ("tprm", "both"):
        reports.append(audit_tprm(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "K8sTPRMGuard100",
        "version": VERSION,
        "cli_index": 70,
        "cumulative_vault_rules": 738,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "namespace_gpu_quota_enforced": True,
        "fair_share_preemption_enabled": True,
        "mig_or_timeslicing_enabled": True,
        "max_vram_limit_pct": 85,
        "tenant_network_policy_isolated": True,
        "allow_privileged_hostpath": False,
        "idle_gpu_reclaim_minutes": 20,
        "soc2_type2_verified": True,
        "subprocessor_change_monitor_enabled": True,
        "attestation_max_age_days": 180,
        "short_lived_oidc_tokens_only": True,
        "breach_notification_sla_hours": 48,
        "vendor_exit_plan_tested": True,
        "blast_radius_tier_tagged": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("namespace_gpu_quota_enforced", False, "K8SGPU-001"),
        ("fair_share_preemption_enabled", False, "K8SGPU-002"),
        ("mig_or_timeslicing_enabled", False, "K8SGPU-003"),
        ("max_vram_limit_pct", 100, "K8SGPU-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "k8sgpu")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("soc2_type2_verified", False, "TPRM-001"),
        ("subprocessor_change_monitor_enabled", False, "TPRM-002"),
        ("attestation_max_age_days", 500, "TPRM-003"),
        ("short_lived_oidc_tokens_only", False, "TPRM-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "tprm")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | K8sTPRMGuard100 v{VERSION} (CLI #70 | 14 Core Rules: K8SGPU-001..007 + TPRM-001..007 -> 738 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="K8sTPRMGuard100 CLI #70 (738 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["k8sgpu", "tprm", "both"], default="both")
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
