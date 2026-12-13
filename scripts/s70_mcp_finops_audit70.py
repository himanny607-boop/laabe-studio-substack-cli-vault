#!/usr/bin/env python3
"""
McpFinOpsAudit70 v8.0.0 -- Zero-Dependency Production Auditor for:
  1) Model Context Protocol (MCP) Server Hardening (Manifest Pinning, OAuth Scope, Egress DLP)
  2) AI Agent Token FinOps Watchdog (Loop Circuit Breakers, Prompt Cache Hit Rate, Budget Caps)

Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive, Pure ASCII)
Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s70_mcp_finops_audit70.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s70_mcp_finops_audit70.py --mcp-config mcp.json --finops-config finops.json --json
"""
import argparse
import json
import sys

VERSION = "8.0.0"


def audit_mcp_server(cfg):
    findings = []
    score = 100

    if not bool(cfg.get("manifest_sha256_pinned", False)):
        findings.append("CRITICAL: Pin MCP tool manifest SHA-256 hashes at startup to prevent rug-pull description poisoning.")
        score -= 20

    if not bool(cfg.get("tool_desc_ast_sanitized", False)):
        findings.append("HIGH: Enable AST/schema sanitization on MCP tool descriptions to strip hidden prompt-injection instructions.")
        score -= 15

    oauth_ttl = int(cfg.get("oauth_token_ttl_sec", 86400))
    if oauth_ttl > 900:
        findings.append("HIGH: oauth_token_ttl_sec exceeds 900s; enforce short-lived <= 15m least-privilege MCP tokens.")
        score -= 15

    if bool(cfg.get("allow_wildcard_scopes", True)):
        findings.append("CRITICAL: Disable wildcard OAuth scopes (*); bind each MCP server to explicit read/write tool scopes.")
        score -= 20

    if not bool(cfg.get("egress_secret_canary_enabled", False)):
        findings.append("HIGH: Enable egress DLP canary scanning on outbound MCP tool arguments to block credential exfiltration.")
        score -= 15

    if not bool(cfg.get("sandbox_network_allowlist", False)):
        findings.append("MEDIUM: Restrict MCP server container egress to an explicit DNS/CIDR allowlist.")
        score -= 10

    if int(cfg.get("max_tool_response_kb", 512)) > 128:
        findings.append("LOW: Cap max_tool_response_kb <= 128 KB to prevent context-window flooding attacks.")
        score -= 5

    score = max(0, score)
    status = "PASS_HARDENED" if score >= 90 else ("WARN_TUNE" if score >= 75 else "FAIL_MCP_RISK")
    return {"domain": "mcp_server_hardening", "score": score, "status": status, "findings": findings}


def audit_token_finops(cfg):
    findings = []
    score = 100

    max_loop = int(cfg.get("max_tool_calls_per_turn", 50))
    if max_loop > 12:
        findings.append("CRITICAL: Set max_tool_calls_per_turn <= 12 to break recursive agent tool-call storms.")
        score -= 20

    if not bool(cfg.get("hard_daily_budget_circuit_breaker", False)):
        findings.append("CRITICAL: Enforce a hard_daily_budget_circuit_breaker per tenant/agent to stop runaway API spend.")
        score -= 20

    cache_hit = float(cfg.get("prompt_cache_hit_ratio", 0.0))
    if cache_hit < 0.65:
        findings.append("HIGH: prompt_cache_hit_ratio is < 0.65; stabilize static system/tool prefixes to unlock 65-90% cache savings.")
        score -= 15

    if not bool(cfg.get("model_tier_routing_enabled", False)):
        findings.append("HIGH: Enable model_tier_routing_enabled to offload classification/extraction from frontier models to small models.")
        score -= 15

    max_ctx = int(cfg.get("max_context_tokens", 200000))
    if max_ctx > 64000:
        findings.append("MEDIUM: Trim max_context_tokens <= 64000 via rolling summary compaction to curb quadratic token drift.")
        score -= 10

    if not bool(cfg.get("duplicate_tool_call_dedup", False)):
        findings.append("HIGH: Enable duplicate_tool_call_dedup so identical failing tool calls halt after 2 retries.")
        score -= 15

    if not bool(cfg.get("per_tenant_cost_telemetry", False)):
        findings.append("LOW: Emit per_tenant_cost_telemetry metrics (USD/turn, cache_read_tokens) into OpenTelemetry.")
        score -= 5

    score = max(0, score)
    status = "PASS_OPTIMIZED" if score >= 90 else ("WARN_WATCH" if score >= 75 else "FAIL_BURN_RISK")
    return {"domain": "ai_token_finops", "score": score, "status": status, "findings": findings}


def run_self_test():
    mcp_hardened = audit_mcp_server({
        "manifest_sha256_pinned": True,
        "tool_desc_ast_sanitized": True,
        "oauth_token_ttl_sec": 600,
        "allow_wildcard_scopes": False,
        "egress_secret_canary_enabled": True,
        "sandbox_network_allowlist": True,
        "max_tool_response_kb": 64,
    })
    mcp_risk = audit_mcp_server({
        "manifest_sha256_pinned": False,
        "tool_desc_ast_sanitized": False,
        "oauth_token_ttl_sec": 86400,
        "allow_wildcard_scopes": True,
        "egress_secret_canary_enabled": False,
        "sandbox_network_allowlist": False,
        "max_tool_response_kb": 512,
    })
    mcp_warn = audit_mcp_server({
        "manifest_sha256_pinned": True,
        "tool_desc_ast_sanitized": True,
        "oauth_token_ttl_sec": 600,
        "allow_wildcard_scopes": False,
        "egress_secret_canary_enabled": True,
        "sandbox_network_allowlist": False,
        "max_tool_response_kb": 256,
    })

    fin_opt = audit_token_finops({
        "max_tool_calls_per_turn": 8,
        "hard_daily_budget_circuit_breaker": True,
        "prompt_cache_hit_ratio": 0.84,
        "model_tier_routing_enabled": True,
        "max_context_tokens": 32000,
        "duplicate_tool_call_dedup": True,
        "per_tenant_cost_telemetry": True,
    })
    fin_risk = audit_token_finops({
        "max_tool_calls_per_turn": 50,
        "hard_daily_budget_circuit_breaker": False,
        "prompt_cache_hit_ratio": 0.12,
        "model_tier_routing_enabled": False,
        "max_context_tokens": 200000,
        "duplicate_tool_call_dedup": False,
        "per_tenant_cost_telemetry": False,
    })
    fin_warn = audit_token_finops({
        "max_tool_calls_per_turn": 8,
        "hard_daily_budget_circuit_breaker": True,
        "prompt_cache_hit_ratio": 0.80,
        "model_tier_routing_enabled": True,
        "max_context_tokens": 128000,
        "duplicate_tool_call_dedup": True,
        "per_tenant_cost_telemetry": False,
    })

    assert mcp_hardened["score"] == 100 and mcp_hardened["status"] == "PASS_HARDENED"
    assert mcp_risk["status"] == "FAIL_MCP_RISK" and len(mcp_risk["findings"]) == 7
    assert mcp_warn["score"] == 85 and mcp_warn["status"] == "WARN_TUNE"
    assert fin_opt["score"] == 100 and fin_opt["status"] == "PASS_OPTIMIZED"
    assert fin_risk["status"] == "FAIL_BURN_RISK" and len(fin_risk["findings"]) == 7
    assert fin_warn["score"] == 85 and fin_warn["status"] == "WARN_WATCH"

    print(
        f"SELF-TEST PASS: McpFinOpsAudit70 v{VERSION} verified 6/6 scenarios | "
        f"MCP hardened={mcp_hardened['score']}/100, risk={mcp_risk['status']} ({len(mcp_risk['findings'])} findings), warn={mcp_warn['score']}/100 | "
        f"FinOps optimal={fin_opt['score']}/100, risk={fin_risk['status']} ({len(fin_risk['findings'])} findings), warn={fin_warn['score']}/100."
    )


def main():
    parser = argparse.ArgumentParser(description="McpFinOpsAudit70 v8.0.0 -- MCP Hardening & AI Token FinOps Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-scenario verification suite")
    parser.add_argument("--mcp-config", type=str, help="Path to MCP server JSON config")
    parser.add_argument("--finops-config", type=str, help="Path to AI Token FinOps JSON config")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    results = []
    if args.mcp_config:
        with open(args.mcp_config, "r", encoding="ascii") as f:
            results.append(audit_mcp_server(json.load(f)))
    if args.finops_config:
        with open(args.finops_config, "r", encoding="ascii") as f:
            results.append(audit_token_finops(json.load(f)))

    if not results:
        parser.print_help()
        sys.exit(1)

    if args.json:
        print(json.dumps({"version": VERSION, "audits": results}, indent=2))
    else:
        for r in results:
            print(f"[{r['domain']}] score={r['score']}/100 status={r['status']}")
            for item in r["findings"]:
                print(f"  - {item}")


if __name__ == "__main__":
    main()
