#!/usr/bin/env python3
"""
VpaDlp114 CLI #84 (Substack Season 114 · Wave-121)
Zero-Dependency Enterprise GenAI DLP Prompt Redaction & Webhook Idempotency Auditor.
Adds 14 new core rules (DLP-001..DLP-007 + WHK-001..WHK-007) -> 934 Cumulative Vault Rules!
"""

import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 84
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 934


def audit_genai_dlp_proxy(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, severity: str, penalty: int, detail: str):
        findings.append({"rule_id": rule_id, "severity": severity, "penalty": penalty, "detail": detail})

    if not cfg.get("inline_prompt_pii_redaction_enabled", False):
        flag("DLP-001", "CRITICAL", 25, "Inline GenAI proxy PII & SSN tokenization before upstream LLM call disabled.")
    if not cfg.get("secret_entropy_api_key_scrubber_enabled", False):
        flag("DLP-002", "CRITICAL", 25, "High-entropy API key, JWT & private-key prompt scrubber disabled.")
    if not cfg.get("zero_retention_vendor_bpa_enforced", False):
        flag("DLP-003", "HIGH", 15, "Upstream LLM endpoints lack zero-data-retention (ZDR) training opt-out header.")
    if cfg.get("max_prompt_context_kb", 0) > 256:
        flag("DLP-004", "HIGH", 15, "Unbounded prompt payload (>256 KiB) risks bulk source/database exfiltration.")
    if not cfg.get("rag_retrieved_chunk_acl_filter_enabled", False):
        flag("DLP-005", "HIGH", 10, "RAG vector retrieval bypasses per-tenant RBAC/ACL document filtering.")
    if not cfg.get("shadow_ai_egress_domain_allowlist_enabled", False):
        flag("DLP-006", "MEDIUM", 5, "Egress firewall allows unapproved Shadow-AI LLM SaaS domains.")
    if not cfg.get("dlp_audit_sha256_ledger_enabled", False):
        flag("DLP-007", "LOW", 5, "Tamper-evident SHA-256 prompt-redaction compliance ledger disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Enterprise GenAI DLP Prompt Redaction",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_webhook_idempotency_shield(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, severity: str, penalty: int, detail: str):
        findings.append({"rule_id": rule_id, "severity": severity, "penalty": penalty, "detail": detail})

    if not cfg.get("hmac_sha256_constant_time_verify_enabled", False):
        flag("WHK-001", "CRITICAL", 25, "Webhook signature check missing constant-time HMAC-SHA256 verification.")
    if cfg.get("idempotency_key_ttl_hours", 0) < 24:
        flag("WHK-002", "CRITICAL", 25, "Idempotency key TTL below 24h risks duplicate billing/fulfillment on retries.")
    if cfg.get("webhook_timestamp_skew_max_sec", 9999) > 300:
        flag("WHK-003", "HIGH", 15, "Webhook timestamp tolerance >300s exposes endpoint to replay attacks.")
    if not cfg.get("async_queue_ack_before_work_enabled", False):
        flag("WHK-004", "HIGH", 15, "Synchronous heavy processing before HTTP 202 ACK triggers retry storms.")
    if not cfg.get("exponential_backoff_jitter_enabled", False):
        flag("WHK-005", "MEDIUM", 10, "Outbound webhook dispatcher lacks exponential backoff with full jitter.")
    if not cfg.get("dlq_poison_event_quarantine_enabled", False):
        flag("WHK-006", "MEDIUM", 5, "Dead-letter queue quarantine for repeated malformed webhook payloads disabled.")
    if not cfg.get("webhook_circuit_breaker_enabled", False):
        flag("WHK-007", "LOW", 5, "Downstream subscriber failure circuit breaker & alert threshold disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Webhook Idempotency & Replay Defense",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("dlp", "both"):
        reports.append(audit_genai_dlp_proxy(cfg))
    if mode in ("whk", "both"):
        reports.append(audit_webhook_idempotency_shield(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"VpaDlp114 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "inline_prompt_pii_redaction_enabled": True,
        "secret_entropy_api_key_scrubber_enabled": True,
        "zero_retention_vendor_bpa_enforced": True,
        "max_prompt_context_kb": 128,
        "rag_retrieved_chunk_acl_filter_enabled": True,
        "shadow_ai_egress_domain_allowlist_enabled": True,
        "dlp_audit_sha256_ledger_enabled": True,
        "hmac_sha256_constant_time_verify_enabled": True,
        "idempotency_key_ttl_hours": 48,
        "webhook_timestamp_skew_max_sec": 180,
        "async_queue_ack_before_work_enabled": True,
        "exponential_backoff_jitter_enabled": True,
        "dlq_poison_event_quarantine_enabled": True,
        "webhook_circuit_breaker_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 934)

    mutations = [
        ("inline_prompt_pii_redaction_enabled", False, 0, "DLP-001"),
        ("secret_entropy_api_key_scrubber_enabled", False, 0, "DLP-002"),
        ("zero_retention_vendor_bpa_enforced", False, 0, "DLP-003"),
        ("max_prompt_context_kb", 1024, 0, "DLP-004"),
        ("rag_retrieved_chunk_acl_filter_enabled", False, 0, "DLP-005"),
        ("hmac_sha256_constant_time_verify_enabled", False, 1, "WHK-001"),
        ("idempotency_key_ttl_hours", 2, 1, "WHK-002"),
        ("webhook_timestamp_skew_max_sec", 3600, 1, "WHK-003"),
        ("async_queue_ack_before_work_enabled", False, 1, "WHK-004"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(
        f"SELF-TEST {passed}/10 PASS | VpaDlp114 v{VERSION} "
        f"(CLI #{CLI_NUMBER} | 14 Core Rules: DLP-001..007 + WHK-001..007 -> {CUMULATIVE_RULES} Cumulative Rules!)"
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="VpaDlp114 CLI #84 (934 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["dlp", "whk", "both"], default="both")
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
