#!/usr/bin/env python3
"""
s113_storage_llm113.py -- StorageLLM113 CLI #83
Zero-Dependency Python 3 Audit Engine for LLM Prompt-Cache Inference Margin
Routing and S3 Glacier Cold-Storage Cost-Defense Guardrails.
Adds 14 Core Rules (LLM-001..007 + STG-001..007) -> 920 Cumulative Vault Rules!
Publisher: Laabe Studio / QuanTong Master Inc
"""
import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 83
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 920


def audit_llm_prompt_cache_margin(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("prompt_prefix_affinity_routing_enabled", False):
        flag("LLM-001", "CRITICAL", 25, "Prompt-prefix hash affinity routing disabled, causing cold KV-cache misses.")
    if cfg.get("kv_cache_hit_rate_floor_pct", 0) < 70:
        flag("LLM-002", "CRITICAL", 25, "Production KV-cache hit-rate floor below 70% margin threshold.")
    if not cfg.get("confidence_gated_model_cascade_enabled", False):
        flag("LLM-003", "HIGH", 15, "Confidence-gated small-to-frontier model cascade router disabled.")
    if cfg.get("max_output_tokens_per_request", 999999) > 4096:
        flag("LLM-004", "HIGH", 15, "Hard per-request max output token ceiling exceeds 4096-token budget cap.")
    if not cfg.get("semantic_response_cache_enabled", False):
        flag("LLM-005", "MEDIUM", 10, "Exact/semantic deduplication cache for repetitive queries disabled.")
    if cfg.get("prompt_system_block_bytes", 999999) > 32768:
        flag("LLM-006", "MEDIUM", 5, "Uncompressed dynamic system prompt header exceeds 32 KiB cacheable block limit.")
    if not cfg.get("inference_gross_margin_alert_enabled", False):
        flag("LLM-007", "LOW", 5, "Real-time per-tenant LLM gross margin degradation alert disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "LLM Prompt-Cache Margin Routing",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_s3_glacier_storage_finops(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("s3_intelligent_glacier_lifecycle_enabled", False):
        flag("STG-001", "CRITICAL", 25, "Automated S3 Standard -> IA -> Glacier Instant lifecycle tiering disabled.")
    if cfg.get("glacier_bulk_restore_quota_gb_day", 999999) > 500:
        flag("STG-002", "CRITICAL", 25, "Unbounded S3 Glacier expedited/bulk retrieval quota exceeds 500 GB/day cap.")
    if cfg.get("incomplete_multipart_abort_days", 999) > 7:
        flag("STG-003", "HIGH", 15, "Orphan S3 multipart upload abort lifecycle exceeds 7-day cleanup SLA.")
    if not cfg.get("cold_log_parquet_zstd_compaction_enabled", False):
        flag("STG-004", "HIGH", 15, "Cold telemetry JSONL->Zstd Parquet compaction before Glacier archival disabled.")
    if cfg.get("glacier_min_object_size_kb", 0) < 128:
        flag("STG-005", "MEDIUM", 10, "Small objects (<128 KiB) transitioning to Glacier incur metadata overhead penalty.")
    if not cfg.get("s3_vpc_gateway_endpoint_enforced", False):
        flag("STG-006", "MEDIUM", 5, "S3 traffic bypassing free VPC Gateway Endpoint through paid NAT Gateway.")
    if not cfg.get("storage_egress_anomaly_circuit_breaker_enabled", False):
        flag("STG-007", "LOW", 5, "Cross-region S3 replication & egress spike circuit breaker disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "S3 Glacier Cold-Storage Cost Defense",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("llm", "both"):
        reports.append(audit_llm_prompt_cache_margin(cfg))
    if mode in ("stg", "both"):
        reports.append(audit_s3_glacier_storage_finops(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"StorageLLM113 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "prompt_prefix_affinity_routing_enabled": True,
        "kv_cache_hit_rate_floor_pct": 78,
        "confidence_gated_model_cascade_enabled": True,
        "max_output_tokens_per_request": 2048,
        "semantic_response_cache_enabled": True,
        "prompt_system_block_bytes": 16384,
        "inference_gross_margin_alert_enabled": True,
        "s3_intelligent_glacier_lifecycle_enabled": True,
        "glacier_bulk_restore_quota_gb_day": 200,
        "incomplete_multipart_abort_days": 3,
        "cold_log_parquet_zstd_compaction_enabled": True,
        "glacier_min_object_size_kb": 256,
        "s3_vpc_gateway_endpoint_enforced": True,
        "storage_egress_anomaly_circuit_breaker_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 920)

    mutations = [
        ("prompt_prefix_affinity_routing_enabled", False, 0, "LLM-001"),
        ("kv_cache_hit_rate_floor_pct", 35, 0, "LLM-002"),
        ("confidence_gated_model_cascade_enabled", False, 0, "LLM-003"),
        ("max_output_tokens_per_request", 16384, 0, "LLM-004"),
        ("semantic_response_cache_enabled", False, 0, "LLM-005"),
        ("s3_intelligent_glacier_lifecycle_enabled", False, 1, "STG-001"),
        ("glacier_bulk_restore_quota_gb_day", 5000, 1, "STG-002"),
        ("incomplete_multipart_abort_days", 45, 1, "STG-003"),
        ("cold_log_parquet_zstd_compaction_enabled", False, 1, "STG-004"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(
        f"SELF-TEST {passed}/10 PASS | StorageLLM113 v{VERSION} "
        f"(CLI #{CLI_NUMBER} | 14 Core Rules: LLM-001..007 + STG-001..007 -> {CUMULATIVE_RULES} Cumulative Rules!)"
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="StorageLLM113 CLI #83 (920 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["llm", "stg", "both"], default="both")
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
