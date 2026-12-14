#!/usr/bin/env python3
"""
s93_otel_agent_sla93.py -- OtelAgentSLA93 v10.3.0
Zero-dependency pure-ASCII Python CLI (CLI #63 -- 640 Cumulative Core Rules!):
  1) Observability FinOps & Telemetry Pipeline Audit (7 rules: OTEL-001..OTEL-007)
  2) Production AI Agent Cost & SLA Engineering Audit (7 rules: ASLA-001..ASLA-007)
Total Core Rules: 14 (626 + 14 = 640 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 93, #351-#354, CLI #63)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.3.0"

OTEL_RULE_IDS = [
    "OTEL-001", "OTEL-002", "OTEL-003", "OTEL-004",
    "OTEL-005", "OTEL-006", "OTEL-007",
]

ASLA_RULE_IDS = [
    "ASLA-001", "ASLA-002", "ASLA-003", "ASLA-004",
    "ASLA-005", "ASLA-006", "ASLA-007",
]


def audit_otel_finops(cfg):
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

    if not cfg.get("metric_cardinality_allowlist_enforced", False):
        flag("OTEL-001", "CRITICAL", 22, "Unbounded metric attributes (user_id/uuid) threaten TSDB cardinality explosion.")
    if not cfg.get("tail_based_trace_sampling_enabled", False):
        flag("OTEL-002", "HIGH", 16, "Head-based 100% trace retention active; switch to tail sampling (100% errors, <=5% ok).")
    if not cfg.get("edge_log_level_drop_filter_enabled", False):
        flag("OTEL-003", "HIGH", 14, "Verbose DEBUG/healthcheck logs ingested without OTel Collector edge drop filters.")
    if not cfg.get("pii_prompt_redaction_before_export", False):
        flag("OTEL-004", "HIGH", 14, "Telemetry spans/logs lack pre-export PII and prompt payload redaction.")
    if cfg.get("hot_log_retention_days", 999) > 30:
        flag("OTEL-005", "MEDIUM", 12, "Hot log retention exceeds 30 days; tier cold audit logs to R2/Glacier.")
    if not cfg.get("collector_memory_limiter_configured", False):
        flag("OTEL-006", "MEDIUM", 12, "OTel Collector pipeline missing memory_limiter and batch processor guardrails.")
    if cfg.get("telemetry_budget_alert_pct", 999) > 80:
        flag("OTEL-007", "MEDIUM", 10, "Observability spend anomaly alert threshold > 80% or unconfigured.")

    return {
        "domain": "observability_finops",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(OTEL_RULE_IDS),
        "findings": findings,
    }


def audit_agent_cost_sla(cfg):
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

    if not cfg.get("per_session_token_budget_cap", False):
        flag("ASLA-001", "CRITICAL", 22, "AI agent runtime lacks hard per-session token and dollar spend cap.")
    if cfg.get("max_agent_step_depth", 999) > 12:
        flag("ASLA-002", "HIGH", 16, "Autonomous agent max step depth exceeds 12; infinite tool-loop risk.")
    if not cfg.get("prompt_prefix_cache_enabled", False):
        flag("ASLA-003", "HIGH", 14, "System/tool prompt prefix caching disabled; paying full input token rate.")
    if not cfg.get("tiered_model_router_fallback", False):
        flag("ASLA-004", "HIGH", 14, "Missing complexity router + fast-model SLA fallback for P99 TTFT protection.")
    if cfg.get("ttft_sla_p99_ms", 99999) > 1500:
        flag("ASLA-005", "MEDIUM", 12, "P99 Time-To-First-Token SLA target exceeds 1500ms interactive threshold.")
    if not cfg.get("tool_timeout_circuit_breaker", False):
        flag("ASLA-006", "MEDIUM", 12, "External MCP/API tool calls lack bounded timeouts and circuit breakers.")
    if cfg.get("agent_cost_per_resolution_alert_usd", 999.0) > 0.25:
        flag("ASLA-007", "MEDIUM", 10, "Per-resolution cost alert threshold exceeds $0.25 unit-economics target.")

    return {
        "domain": "ai_agent_cost_sla",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(ASLA_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("otel", "both"):
        reports.append(audit_otel_finops(cfg))
    if mode in ("sla", "both"):
        reports.append(audit_agent_cost_sla(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "OtelAgentSLA93",
        "version": VERSION,
        "cli_index": 63,
        "core_rules_count": 14,
        "cumulative_vault_rules": 640,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "metric_cardinality_allowlist_enforced": True,
        "tail_based_trace_sampling_enabled": True,
        "edge_log_level_drop_filter_enabled": True,
        "pii_prompt_redaction_before_export": True,
        "hot_log_retention_days": 14,
        "collector_memory_limiter_configured": True,
        "telemetry_budget_alert_pct": 75,
        "per_session_token_budget_cap": True,
        "max_agent_step_depth": 10,
        "prompt_prefix_cache_enabled": True,
        "tiered_model_router_fallback": True,
        "ttft_sla_p99_ms": 900,
        "tool_timeout_circuit_breaker": True,
        "agent_cost_per_resolution_alert_usd": 0.15,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_vault_rules"] == 640)
    checks.append(sum(r["rules_checked"] for r in res_clean["reports"]) == 14)

    for k, val, rid in [
        ("metric_cardinality_allowlist_enforced", False, "OTEL-001"),
        ("tail_based_trace_sampling_enabled", False, "OTEL-002"),
        ("hot_log_retention_days", 90, "OTEL-005"),
        ("telemetry_budget_alert_pct", 110, "OTEL-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "otel")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("per_session_token_budget_cap", False, "ASLA-001"),
        ("max_agent_step_depth", 40, "ASLA-002"),
        ("prompt_prefix_cache_enabled", False, "ASLA-003"),
        ("agent_cost_per_resolution_alert_usd", 1.50, "ASLA-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "sla")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | OtelAgentSLA93 v{VERSION} (CLI #63 | 14 Core Rules: OTEL-001..007 + ASLA-001..007 -> 640 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="OtelAgentSLA93 CLI #63 (640 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["otel", "sla", "both"], default="both")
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
