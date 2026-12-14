#!/usr/bin/env python3
"""
s99_dlq_ragtco_guard99.py -- DLQRAGTCOGuard99 v10.9.0
Zero-dependency pure-ASCII Python CLI (CLI #69 -- 724 Cumulative Core Rules!):
  1) Kafka/SQS DLQ Resilience Audit (7 rules: DLQ-001..DLQ-007)
  2) Enterprise RAG vs Fine-Tuning TCO Audit (7 rules: RAGTCO-001..RAGTCO-007)
Total Core Rules: 14 (710 + 14 = 724 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 99, #375-#378, CLI #69)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.9.0"

DLQ_RULE_IDS = [
    "DLQ-001", "DLQ-002", "DLQ-003", "DLQ-004",
    "DLQ-005", "DLQ-006", "DLQ-007",
]

RAGTCO_RULE_IDS = [
    "RAGTCO-001", "RAGTCO-002", "RAGTCO-003", "RAGTCO-004",
    "RAGTCO-005", "RAGTCO-006", "RAGTCO-007",
]


def audit_dlq(cfg):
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

    if not cfg.get("dlq_topic_enabled", False):
        flag("DLQ-001", "CRITICAL", 25, "Dead-letter queue routing disabled; poison-pill payloads block partition consumers")
    if int(cfg.get("max_receive_count", 99)) > 5:
        flag("DLQ-002", "HIGH", 15, "Consumer maxReceiveCount exceeds 5 retries before DLQ quarantine")
    if not cfg.get("exponential_backoff_jitter", False):
        flag("DLQ-003", "HIGH", 15, "Retry policy lacks exponential backoff with jitter")
    if not cfg.get("idempotent_consumer_key_required", False):
        flag("DLQ-004", "HIGH", 15, "DLQ replay lacks deterministic idempotency_key deduplication")
    if int(cfg.get("dlq_replay_rate_limit_rps", 99999)) > 500:
        flag("DLQ-005", "MEDIUM", 10, "Unthrottled DLQ replay rate (>500 RPS) risks downstream stampede")
    if int(cfg.get("dlq_retention_days", 0)) < 14:
        flag("DLQ-006", "MEDIUM", 10, "DLQ retention below 14 days risks silent loss before incident triage")
    if not cfg.get("dlq_depth_alert_configured", False):
        flag("DLQ-007", "MEDIUM", 10, "Automated DLQ depth & poison-pill schema alert missing")

    return {
        "audit_domain": "KAFKA_SQS_DLQ_RESILIENCE",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(DLQ_RULE_IDS),
        "findings": findings,
    }


def audit_ragtco(cfg):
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

    if not cfg.get("rag_before_finetune_gate", False):
        flag("RAGTCO-001", "CRITICAL", 25, "Frequent knowledge-update workload lacks RAG-first architectural TCO gate")
    if not cfg.get("semantic_prompt_cache_enabled", False):
        flag("RAGTCO-002", "HIGH", 15, "Semantic prompt & embedding cache disabled; repeated queries inflate token cost")
    if int(cfg.get("rerank_top_k", 100)) > 8:
        flag("RAGTCO-003", "HIGH", 15, "Un-reranked context top_k exceeds 8 chunks; context stuffing wastes LLM tokens")
    if not cfg.get("tiered_model_router_enabled", False):
        flag("RAGTCO-004", "HIGH", 15, "All queries hit flagship frontier model without small-model complexity router")
    if not cfg.get("vector_int8_quantization_enabled", False):
        flag("RAGTCO-005", "MEDIUM", 10, "Vector index stores raw float32 without INT8/PQ quantization")
    if int(cfg.get("stale_doc_ttl_days", 999)) > 90:
        flag("RAGTCO-006", "MEDIUM", 10, "Vector index lacks <= 90-day stale document pruning TTL")
    if float(cfg.get("rag_cost_per_1k_queries_usd", 99.0)) > 2.5:
        flag("RAGTCO-007", "MEDIUM", 10, "Unit economics exceed $2.50 per 1k RAG queries FinOps guardrail")

    return {
        "audit_domain": "ENTERPRISE_RAG_VS_FINETUNING_TCO",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(RAGTCO_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("dlq", "both"):
        reports.append(audit_dlq(cfg))
    if mode in ("ragtco", "both"):
        reports.append(audit_ragtco(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "DLQRAGTCOGuard99",
        "version": VERSION,
        "cli_index": 69,
        "cumulative_vault_rules": 724,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "dlq_topic_enabled": True,
        "max_receive_count": 3,
        "exponential_backoff_jitter": True,
        "idempotent_consumer_key_required": True,
        "dlq_replay_rate_limit_rps": 200,
        "dlq_retention_days": 30,
        "dlq_depth_alert_configured": True,
        "rag_before_finetune_gate": True,
        "semantic_prompt_cache_enabled": True,
        "rerank_top_k": 5,
        "tiered_model_router_enabled": True,
        "vector_int8_quantization_enabled": True,
        "stale_doc_ttl_days": 30,
        "rag_cost_per_1k_queries_usd": 1.15,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("dlq_topic_enabled", False, "DLQ-001"),
        ("max_receive_count", 25, "DLQ-002"),
        ("exponential_backoff_jitter", False, "DLQ-003"),
        ("idempotent_consumer_key_required", False, "DLQ-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "dlq")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("rag_before_finetune_gate", False, "RAGTCO-001"),
        ("semantic_prompt_cache_enabled", False, "RAGTCO-002"),
        ("rerank_top_k", 32, "RAGTCO-003"),
        ("tiered_model_router_enabled", False, "RAGTCO-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "ragtco")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | DLQRAGTCOGuard99 v{VERSION} (CLI #69 | 14 Core Rules: DLQ-001..007 + RAGTCO-001..007 -> 724 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="DLQRAGTCOGuard99 CLI #69 (724 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["dlq", "ragtco", "both"], default="both")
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
