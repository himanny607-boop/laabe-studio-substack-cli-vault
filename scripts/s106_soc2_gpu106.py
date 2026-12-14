#!/usr/bin/env python3
"""Soc2Gpu106 (CLI #76): Continuous SOC2 Cloud Compliance & K8s GPU Cost Defense Auditor (822 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.6"
SOC_RULE_IDS = [f"SOC-{i:03d}" for i in range(1, 8)]
GPU_RULE_IDS = [f"GPU-{i:03d}" for i in range(1, 8)]


def audit_soc2_compliance(cfg):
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

    if not cfg.get("continuous_evidence_collector_enabled", False):
        flag("SOC-001", "CRITICAL", 25, "Continuous SOC2 Type II evidence collector disabled; manual snapshot gaps detected.")
    if not cfg.get("immutable_audit_log_kms_enabled", False):
        flag("SOC-002", "CRITICAL", 25, "Immutable WORM audit log bucket with customer-managed KMS encryption disabled.")
    if int(cfg.get("privileged_iam_review_days", 999)) > 14:
        flag("SOC-003", "HIGH", 15, "Privileged IAM / SSO role access review cadence exceeds 14-day SOC2 CC6 ceiling.")
    if not cfg.get("opa_gatekeeper_admission_enforced", False):
        flag("SOC-004", "HIGH", 15, "OPA Gatekeeper admission policy blocking unapproved cloud/K8s changes is disabled.")
    if not cfg.get("change_management_pr_signed", False):
        flag("SOC-005", "HIGH", 10, "Cryptographically signed deployment approvals / two-person PR rule missing.")
    if int(cfg.get("vuln_sla_critical_hours", 999)) > 24:
        flag("SOC-006", "MEDIUM", 5, "Critical CVE remediation SLA exceeds 24h continuous compliance threshold.")
    if not cfg.get("vendor_subprocessor_drift_alerts", False):
        flag("SOC-007", "LOW", 5, "Automated vendor subprocessor & egress domain drift alerting disabled.")

    return {
        "audit": "Continuous SOC2 Cloud Compliance",
        "rules_checked": len(SOC_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_k8s_gpu_cost(cfg):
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

    if int(cfg.get("gpu_idle_reclaim_minutes", 9999)) > 15:
        flag("GPU-001", "CRITICAL", 25, "Idle Kubernetes GPU pod reclaim timeout > 15m wastes H100/A100 spend.")
    if not cfg.get("namespace_vram_quota_enforced", False):
        flag("GPU-002", "CRITICAL", 25, "Per-namespace Kubernetes GPU / VRAM ResourceQuota enforcement disabled.")
    if not cfg.get("mig_fractional_slicing_enabled", False):
        flag("GPU-003", "HIGH", 15, "NVIDIA MIG / fractional GPU slicing disabled for low-utilization inference pods.")
    if not cfg.get("spot_checkpoint_fallback_enabled", False):
        flag("GPU-004", "HIGH", 15, "Spot GPU node pool with async checkpointing missing; paying 100% on-demand.")
    if int(cfg.get("karpenter_node_ttl_empty_seconds", 9999)) > 120:
        flag("GPU-005", "HIGH", 10, "Empty GPU node scale-down consolidation TTL > 120s leaves orphan nodes.")
    if not cfg.get("dcgm_sm_utilization_alerts", False):
        flag("GPU-006", "MEDIUM", 5, "DCGM SM occupancy & tensor-core under-utilization telemetry alerts missing.")
    if not cfg.get("per_job_gpu_cost_labels", False):
        flag("GPU-007", "LOW", 5, "Mandatory FinOps team/model GPU job cost-allocation labels missing.")

    return {
        "audit": "Kubernetes GPU Cost Defense",
        "rules_checked": len(GPU_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("soc2", "both"):
        reports.append(audit_soc2_compliance(cfg))
    if mode in ("gpu", "both"):
        reports.append(audit_k8s_gpu_cost(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "Soc2Gpu106",
        "cli_number": 76,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 822,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "continuous_evidence_collector_enabled": True,
        "immutable_audit_log_kms_enabled": True,
        "privileged_iam_review_days": 7,
        "opa_gatekeeper_admission_enforced": True,
        "change_management_pr_signed": True,
        "vuln_sla_critical_hours": 12,
        "vendor_subprocessor_drift_alerts": True,
        "gpu_idle_reclaim_minutes": 10,
        "namespace_vram_quota_enforced": True,
        "mig_fractional_slicing_enabled": True,
        "spot_checkpoint_fallback_enabled": True,
        "karpenter_node_ttl_empty_seconds": 60,
        "dcgm_sm_utilization_alerts": True,
        "per_job_gpu_cost_labels": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 822)
    checks.append(run_audit(clean_cfg, "soc2")["reports"][0]["rules_checked"] == 7)
    checks.append(run_audit(clean_cfg, "gpu")["reports"][0]["rules_checked"] == 7)

    mutations = [
        ("continuous_evidence_collector_enabled", False, 0, "SOC-001"),
        ("immutable_audit_log_kms_enabled", False, 0, "SOC-002"),
        ("privileged_iam_review_days", 45, 0, "SOC-003"),
        ("gpu_idle_reclaim_minutes", 120, 1, "GPU-001"),
        ("namespace_vram_quota_enforced", False, 1, "GPU-002"),
        ("mig_fractional_slicing_enabled", False, 1, "GPU-003"),
        ("karpenter_node_ttl_empty_seconds", 600, 1, "GPU-005"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | Soc2Gpu106 v{VERSION} (CLI #76 | 14 Core Rules: SOC-001..007 + GPU-001..007 -> 822 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Soc2Gpu106 CLI #76 (822 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["soc2", "gpu", "both"], default="both")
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
