#!/usr/bin/env python3
"""
s95_dbdr_llm_guard95.py -- DBDRLLMGuard95 v10.5.0
Zero-dependency pure-ASCII Python CLI (CLI #65 -- 668 Cumulative Core Rules!):
  1) Zero-Downtime DB Migration & DR Cutover Audit (7 rules: DBDR-001..DBDR-007)
  2) Production LLM Output Firewall & Guardrails Audit (7 rules: LLMFW-001..LLMFW-007)
Total Core Rules: 14 (654 + 14 = 668 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 95, #359-#362, CLI #65)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.5.0"

DBDR_RULE_IDS = [
    "DBDR-001", "DBDR-002", "DBDR-003", "DBDR-004",
    "DBDR-005", "DBDR-006", "DBDR-007",
]

LLMFW_RULE_IDS = [
    "LLMFW-001", "LLMFW-002", "LLMFW-003", "LLMFW-004",
    "LLMFW-005", "LLMFW-006", "LLMFW-007",
]


def audit_db_migration_dr(cfg):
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

    if not cfg.get("expand_contract_pattern_enforced", False):
        flag("DBDR-001", "CRITICAL", 22, "Schema changes must use Expand-and-Contract without table rewrites")
    if cfg.get("ddl_lock_timeout_ms", 10000) > 2000:
        flag("DBDR-002", "HIGH", 16, "DDL lock_timeout exceeds 2000 ms safe threshold")
    if not cfg.get("dual_write_backfill_throttled", False):
        flag("DBDR-003", "HIGH", 15, "Batch backfill must enforce adaptive replica-lag throttling")
    if cfg.get("shadow_read_parity_pct", 0.0) < 99.99:
        flag("DBDR-004", "HIGH", 16, "Shadow-read parity below 99.99% before read-cutover")
    if cfg.get("rollback_rto_seconds", 600) > 60:
        flag("DBDR-005", "CRITICAL", 20, "Instant rollback / DR cutover RTO exceeds 60 seconds")
    if cfg.get("dr_rpo_seconds", 120) > 5:
        flag("DBDR-006", "HIGH", 15, "Disaster Recovery RPO exceeds 5 seconds")
    if not cfg.get("automated_cutover_dry_run_verified", False):
        flag("DBDR-007", "MEDIUM", 10, "Pre-cutover dry-run and checksum verification not recorded")

    return {
        "module": "db_migration_dr",
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "rules_checked": len(DBDR_RULE_IDS),
        "findings": findings,
    }


def audit_llm_output_firewall(cfg):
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

    if not cfg.get("pii_secret_egress_redactor", False):
        flag("LLMFW-001", "CRITICAL", 24, "Deterministic PII/API-key egress redactor must be active")
    if not cfg.get("strict_json_schema_validation", False):
        flag("LLMFW-002", "HIGH", 16, "Structured tool/API outputs must pass strict JSON-Schema validation")
    if not cfg.get("prompt_injection_canary_filter", False):
        flag("LLMFW-003", "CRITICAL", 20, "Indirect prompt-injection & system-leak canary filter disabled")
    if not cfg.get("citation_grounding_allowlist", False):
        flag("LLMFW-004", "HIGH", 14, "Outbound URLs & citations must match grounded allowlist")
    if cfg.get("max_output_tokens_cap", 32768) > 4096:
        flag("LLMFW-005", "MEDIUM", 10, "Max output tokens per response exceeds 4096 guardrail cap")
    if not cfg.get("circuit_breaker_canary_drift", False):
        flag("LLMFW-006", "HIGH", 14, "Automated circuit breaker on canary schema drift is disabled")
    if not cfg.get("immutable_guardrail_audit_log", False):
        flag("LLMFW-007", "HIGH", 12, "Immutable guardrail block/redaction audit telemetry disabled")

    return {
        "module": "llm_output_firewall",
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "rules_checked": len(LLMFW_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("dbdr", "both"):
        reports.append(audit_db_migration_dr(cfg))
    if mode in ("llmfw", "both"):
        reports.append(audit_llm_output_firewall(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "DBDRLLMGuard95",
        "version": VERSION,
        "cli_index": 65,
        "core_rules_this_cli": 14,
        "cumulative_vault_core_rules": 668,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "expand_contract_pattern_enforced": True,
        "ddl_lock_timeout_ms": 1500,
        "dual_write_backfill_throttled": True,
        "shadow_read_parity_pct": 99.999,
        "rollback_rto_seconds": 30,
        "dr_rpo_seconds": 3,
        "automated_cutover_dry_run_verified": True,
        "pii_secret_egress_redactor": True,
        "strict_json_schema_validation": True,
        "prompt_injection_canary_filter": True,
        "citation_grounding_allowlist": True,
        "max_output_tokens_cap": 2048,
        "circuit_breaker_canary_drift": True,
        "immutable_guardrail_audit_log": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("expand_contract_pattern_enforced", False, "DBDR-001"),
        ("ddl_lock_timeout_ms", 8000, "DBDR-002"),
        ("shadow_read_parity_pct", 98.5, "DBDR-004"),
        ("rollback_rto_seconds", 300, "DBDR-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "dbdr")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("pii_secret_egress_redactor", False, "LLMFW-001"),
        ("strict_json_schema_validation", False, "LLMFW-002"),
        ("prompt_injection_canary_filter", False, "LLMFW-003"),
        ("max_output_tokens_cap", 16384, "LLMFW-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "llmfw")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | DBDRLLMGuard95 v{VERSION} (CLI #65 | 14 Core Rules: DBDR-001..007 + LLMFW-001..007 -> 668 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="DBDRLLMGuard95 CLI #65 (668 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["dbdr", "llmfw", "both"], default="both")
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
