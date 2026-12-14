#!/usr/bin/env python3
"""
s91_gpu_gdpr_guard91.py -- GpuGdprGuard91 v10.1.0
Zero-dependency pure-ASCII Python CLI (CLI #61 -- 612 Cumulative Core Rules!):
  1) Cloud GPU Inference FinOps Audit (7 rules: GPUF-001..GPUF-007)
  2) GDPR / CCPA Automated DSAR Privacy Audit (7 rules: GDPR-001..GDPR-007)
Total Core Rules: 14 (598 + 14 = 612 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 91, #343-#346, CLI #61)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.1.0"

GPUF_RULE_IDS = [
    "GPUF-001", "GPUF-002", "GPUF-003", "GPUF-004",
    "GPUF-005", "GPUF-006", "GPUF-007",
]

GDPR_RULE_IDS = [
    "GDPR-001", "GDPR-002", "GDPR-003", "GDPR-004",
    "GDPR-005", "GDPR-006", "GDPR-007",
]


def audit_gpu_inference_finops(cfg):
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

    if not cfg.get("idle_gpu_auto_reap_enabled", False) or cfg.get("idle_reap_minutes", 999) > 15:
        flag("GPUF-001", "CRITICAL", 22, "Idle GPU pods lack <= 15m auto-reap policy; runaway H100/A100 burn.")
    if not cfg.get("kv_cache_fp8_quantization", False):
        flag("GPUF-002", "HIGH", 16, "Inference replicas run unquantized FP16 KV-cache; enable FP8/INT8 quantization.")
    if not cfg.get("continuous_batching_enabled", False):
        flag("GPUF-003", "HIGH", 14, "Static request batching active; enable continuous iteration-level batching.")
    if not cfg.get("mig_or_mps_fractional_slicing", False):
        flag("GPUF-004", "HIGH", 14, "Small models occupy full 80GB GPUs; enable MIG or MPS fractional slicing.")
    if not cfg.get("spot_preemptible_fallback_pool", False):
        flag("GPUF-005", "MEDIUM", 12, "No Spot/preemptible spillover pool configured for stateless inference.")
    if not cfg.get("cost_center_tenant_tags_enforced", False):
        flag("GPUF-006", "MEDIUM", 12, "GPU workloads missing mandatory tenant/cost-center FinOps allocation tags.")
    if cfg.get("stale_checkpoint_gb", 9999) > 100:
        flag("GPUF-007", "MEDIUM", 10, "Stale unarchived model checkpoints > 100 GB pinned on NVMe tier.")

    return {
        "domain": "cloud_gpu_inference_finops",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(GPUF_RULE_IDS),
        "findings": findings,
    }


def audit_gdpr_dsar_pipeline(cfg):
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

    if not cfg.get("automated_dsar_pipeline_enabled", False):
        flag("GDPR-001", "CRITICAL", 22, "Manual DSAR fulfillment detected; enforce automated Art.17/CCPA erasure DAG.")
    if cfg.get("dsar_sla_hours", 9999) > 72:
        flag("GDPR-002", "HIGH", 16, "DSAR erasure SLA exceeds 72h automated target window.")
    if not cfg.get("eu_residency_kms_enforced", False):
        flag("GDPR-003", "HIGH", 14, "EU tenant prompts/vectors lack regional KMS residency pinning.")
    if not cfg.get("inline_pii_redaction_gateway", False):
        flag("GDPR-004", "HIGH", 14, "Telemetry gateway logs unredacted PII/IBAN/email payloads.")
    if not cfg.get("cryptographic_shred_proof_signed", False):
        flag("GDPR-005", "MEDIUM", 12, "Erasure workflow lacks signed cryptographic tombstones for audit proof.")
    if not cfg.get("training_opt_out_flag_enforced", False):
        flag("GDPR-006", "MEDIUM", 12, "Tenant training opt-out flag not enforced at ingestion boundary.")
    if cfg.get("raw_prompt_retention_days", 999) > 30:
        flag("GDPR-007", "MEDIUM", 10, "Raw inference prompt retention exceeds 30-day data minimization cap.")

    return {
        "domain": "gdpr_ccpa_automated_dsar",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(GDPR_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("gpu", "both"):
        reports.append(audit_gpu_inference_finops(cfg))
    if mode in ("gdpr", "both"):
        reports.append(audit_gdpr_dsar_pipeline(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "GpuGdprGuard91",
        "version": VERSION,
        "cli_index": 61,
        "core_rules_count": 14,
        "cumulative_vault_rules": 612,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "idle_gpu_auto_reap_enabled": True,
        "idle_reap_minutes": 10,
        "kv_cache_fp8_quantization": True,
        "continuous_batching_enabled": True,
        "mig_or_mps_fractional_slicing": True,
        "spot_preemptible_fallback_pool": True,
        "cost_center_tenant_tags_enforced": True,
        "stale_checkpoint_gb": 24,
        "automated_dsar_pipeline_enabled": True,
        "dsar_sla_hours": 48,
        "eu_residency_kms_enforced": True,
        "inline_pii_redaction_gateway": True,
        "cryptographic_shred_proof_signed": True,
        "training_opt_out_flag_enforced": True,
        "raw_prompt_retention_days": 14,
    }
    checks = []
    # 1-2: clean pass both & rules count
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_vault_rules"] == 612)
    checks.append(sum(r["rules_checked"] for r in res_clean["reports"]) == 14)

    # 3-6: individual GPU rule triggers
    for k, val, rid in [
        ("idle_gpu_auto_reap_enabled", False, "GPUF-001"),
        ("kv_cache_fp8_quantization", False, "GPUF-002"),
        ("mig_or_mps_fractional_slicing", False, "GPUF-004"),
        ("stale_checkpoint_gb", 250, "GPUF-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "gpu")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    # 7-10: individual GDPR rule triggers
    for k, val, rid in [
        ("automated_dsar_pipeline_enabled", False, "GDPR-001"),
        ("dsar_sla_hours", 120, "GDPR-002"),
        ("eu_residency_kms_enforced", False, "GDPR-003"),
        ("raw_prompt_retention_days", 90, "GDPR-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "gdpr")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | GpuGdprGuard91 v{VERSION} (CLI #61 | 14 Core Rules: GPUF-001..007 + GDPR-001..007 -> 612 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="GpuGdprGuard91 CLI #61 (612 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["gpu", "gdpr", "both"], default="both")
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
