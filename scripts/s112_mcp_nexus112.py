#!/usr/bin/env python3
"""
s112_mcp_nexus112.py -- MCPNexus112 CLI #82
Zero-Dependency Python 3 Audit Engine for Autonomous MCP Agent Prompt-Injection
Firewall and Cloud FinOps 300 Budget Guardrails.
Adds 14 Core Rules (MCP-001..007 + FIN-001..007) -> 906 Cumulative Vault Rules!
Publisher: Laabe Studio / QuanTong Master Inc
"""
import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 82
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 906


def audit_mcp_prompt_firewall(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("mcp_signed_tool_allowlist_enabled", False):
        flag("MCP-001", "CRITICAL", 25, "MCP server tools lack cryptographic manifest signature and explicit allowlist.")
    if not cfg.get("mcp_least_privilege_scopes_enforced", False):
        flag("MCP-002", "CRITICAL", 25, "Autonomous MCP agent granted wildcard filesystem or shell execution privileges.")
    if not cfg.get("indirect_prompt_injection_sanitizer_enabled", False):
        flag("MCP-003", "HIGH", 15, "Indirect prompt-injection isolation for untrusted web/PDF tool outputs disabled.")
    if not cfg.get("hitl_egress_approval_gate_enabled", False):
        flag("MCP-004", "HIGH", 15, "Human-in-the-loop (HITL) approval gate missing for destructive or external egress calls.")
    if not cfg.get("mcp_tool_schema_strict_validation", False):
        flag("MCP-005", "MEDIUM", 10, "Strict JSON Schema type/range validation on MCP tool arguments disabled.")
    if cfg.get("mcp_session_context_ttl_minutes", 999) > 60:
        flag("MCP-006", "MEDIUM", 5, "MCP ephemeral agent session context TTL exceeds 60-minute ceiling.")
    if not cfg.get("mcp_immutable_tool_audit_log_enabled", False):
        flag("MCP-007", "LOW", 5, "Immutable WORM audit trail for MCP tool invocations and prompt hashes disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "MCP Agent Prompt-Injection & Tool Firewall",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_cloud_finops_300(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if cfg.get("agent_daily_token_budget_usd", 0) <= 0 or not cfg.get("hard_token_budget_cap_enforced", False):
        flag("FIN-001", "CRITICAL", 25, "Hard per-agent daily LLM token spend ceiling not enforced.")
    if cfg.get("max_agent_recursive_step_depth", 999) > 12:
        flag("FIN-002", "CRITICAL", 25, "Autonomous agent recursive tool-call depth exceeds 12-step runaway ceiling.")
    if not cfg.get("prompt_prefix_caching_enabled", False):
        flag("FIN-003", "HIGH", 15, "LLM prompt-prefix caching disabled, multiplying redundant input token spend.")
    if not cfg.get("gpu_idle_scale_to_zero_enabled", False):
        flag("FIN-004", "HIGH", 15, "Idle GPU inference replica scale-to-zero policy disabled.")
    if cfg.get("spot_fallback_preemption_buffer_pct", 0) < 20:
        flag("FIN-005", "MEDIUM", 10, "Cloud Spot arbitrage preemption reserve buffer below 20% SLA floor.")
    if not cfg.get("cross_az_egress_anomaly_guard_enabled", False):
        flag("FIN-006", "MEDIUM", 5, "Real-time cross-AZ and NAT gateway egress anomaly circuit breaker disabled.")
    if not cfg.get("finops_realtime_killswitch_enabled", False):
        flag("FIN-007", "LOW", 5, "Automated FinOps 300 real-time billing spike kill-switch webhook disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "Cloud FinOps 300 Autonomous Spend Guardrails",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("mcp", "both"):
        reports.append(audit_mcp_prompt_firewall(cfg))
    if mode in ("fin", "both"):
        reports.append(audit_cloud_finops_300(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"MCPNexus112 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "mcp_signed_tool_allowlist_enabled": True,
        "mcp_least_privilege_scopes_enforced": True,
        "indirect_prompt_injection_sanitizer_enabled": True,
        "hitl_egress_approval_gate_enabled": True,
        "mcp_tool_schema_strict_validation": True,
        "mcp_session_context_ttl_minutes": 30,
        "mcp_immutable_tool_audit_log_enabled": True,
        "agent_daily_token_budget_usd": 50,
        "hard_token_budget_cap_enforced": True,
        "max_agent_recursive_step_depth": 8,
        "prompt_prefix_caching_enabled": True,
        "gpu_idle_scale_to_zero_enabled": True,
        "spot_fallback_preemption_buffer_pct": 25,
        "cross_az_egress_anomaly_guard_enabled": True,
        "finops_realtime_killswitch_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 906)

    mutations = [
        ("mcp_signed_tool_allowlist_enabled", False, 0, "MCP-001"),
        ("mcp_least_privilege_scopes_enforced", False, 0, "MCP-002"),
        ("indirect_prompt_injection_sanitizer_enabled", False, 0, "MCP-003"),
        ("hitl_egress_approval_gate_enabled", False, 0, "MCP-004"),
        ("mcp_session_context_ttl_minutes", 180, 0, "MCP-006"),
        ("hard_token_budget_cap_enforced", False, 1, "FIN-001"),
        ("max_agent_recursive_step_depth", 40, 1, "FIN-002"),
        ("prompt_prefix_caching_enabled", False, 1, "FIN-003"),
        ("gpu_idle_scale_to_zero_enabled", False, 1, "FIN-004"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(
        f"SELF-TEST {passed}/10 PASS | MCPNexus112 v{VERSION} "
        f"(CLI #{CLI_NUMBER} | 14 Core Rules: MCP-001..007 + FIN-001..007 -> {CUMULATIVE_RULES} Cumulative Rules!)"
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="MCPNexus112 CLI #82 (906 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["mcp", "fin", "both"], default="both")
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
