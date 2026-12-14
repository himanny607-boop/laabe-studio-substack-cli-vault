#!/usr/bin/env python3
"""
s86_mcloud_mcp_audit86.py -- McloudMcpAudit86 v9.6.0
Zero-dependency pure-ASCII Python CLI (CLI #56 -- 542 Cumulative Core Rules!):
  1) Multi-Cloud FinOps & AI GPU Cost Governance Audit (7 rules: MCFO-001..MCFO-007)
  2) MCP Agent Tool-Use & Prompt Firewall Security Audit (7 rules: MCPG-001..MCPG-007)
Total Core Rules: 14 (528 + 14 = 542 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 86, #323-#326, CLI #56)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.6.0"

MCFO_RULE_IDS = [
    "MCFO-001", "MCFO-002", "MCFO-003", "MCFO-004",
    "MCFO-005", "MCFO-006", "MCFO-007",
]

MCPG_RULE_IDS = [
    "MCPG-001", "MCPG-002", "MCPG-003", "MCPG-004",
    "MCPG-005", "MCPG-006", "MCPG-007",
]


def audit_multicloud_finops(cfg):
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

    if not cfg.get("cross_cloud_hard_budget_circuit_breaker", False):
        flag("MCFO-001", "CRITICAL", 25, "AWS/GCP/Azure accounts lack automated hard daily USD budget circuit breakers per tenant.")
    if int(cfg.get("max_idle_gpu_minutes", 120)) > 15:
        flag("MCFO-002", "CRITICAL", 20, "Idle AI/GPU node scale-to-zero threshold exceeds 15 minutes, wasting high-margin compute spend.")
    if not cfg.get("private_egress_region_affinity_enforced", False):
        flag("MCFO-003", "HIGH", 15, "Cross-cloud data pipelines lack private peering/region affinity, causing preventable NAT and egress fees.")
    if not cfg.get("focus_v1_1_cost_allocation_tags_enforced", False):
        flag("MCFO-004", "HIGH", 15, "Workloads and LLM calls omit mandatory FOCUS 1.1 attribution tags (owner, env, cost_center, tenant_id).")
    if int(cfg.get("min_commitment_coverage_pct", 0)) < 65:
        flag("MCFO-005", "MEDIUM", 10, "Baseline Reserved Instance / Savings Plan / CUD commitment coverage falls below 65 percent.")
    if int(cfg.get("max_query_scan_gb", 5000)) > 500:
        flag("MCFO-006", "MEDIUM", 10, "Analytical warehouse lacks dry-run byte guardrails (max_query_scan_gb exceeds 500 GB).")
    if not cfg.get("daily_finops_anomaly_showback_enabled", False):
        flag("MCFO-007", "LOW", 5, "Daily multi-cloud anomaly alerts and automated engineering showback exports are disabled.")

    if score >= 95:
        status = "PASS_MULTICLOUD_FINOPS_GOVERNED"
    elif score >= 80:
        status = "WARN_MULTICLOUD_FINOPS_OPTIMIZE"
    else:
        status = "FAIL_MULTICLOUD_SPEND_LEAKAGE"

    return {
        "domain": "MULTICLOUD_FINOPS_GOVERNANCE",
        "version": VERSION,
        "rules_evaluated": len(MCFO_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_mcp_agent_security(cfg):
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

    if not cfg.get("mcp_tool_manifest_sha256_pinned", False):
        flag("MCPG-001", "CRITICAL", 25, "MCP server tool manifests lack SHA-256 cryptographic pinning, exposing agents to rug-pull tool poisoning.")
    if not cfg.get("mcp_high_risk_tools_microvm_sandboxed", False):
        flag("MCPG-002", "CRITICAL", 20, "High-risk shell, filesystem, and write MCP tools execute without microVM/container least-privilege isolation.")
    if not cfg.get("ssrf_rfc1918_and_imds_egress_blocked", False):
        flag("MCPG-003", "HIGH", 15, "MCP HTTP/fetch tools allow egress to RFC1918 private networks or cloud IMDS 169.254.169.254.")
    if not cfg.get("indirect_prompt_injection_delimiters_enforced", False):
        flag("MCPG-004", "HIGH", 15, "Untrusted external documents and web tool outputs enter agent context without data/instruction isolation.")
    if not cfg.get("hitl_signed_approval_for_destructive_ops", False):
        flag("MCPG-005", "MEDIUM", 10, "Destructive IAM, billing, and production write MCP calls lack cryptographic human-in-the-loop approval tokens.")
    if int(cfg.get("max_mcp_tool_calls_per_turn", 50)) > 10:
        flag("MCPG-006", "MEDIUM", 10, "Per-turn MCP tool invocation cap exceeds 10 steps, exposing agents to infinite recursion and cost spikes.")
    if not cfg.get("immutable_mcp_dlp_audit_log_enabled", False):
        flag("MCPG-007", "LOW", 5, "MCP gateway lacks tamper-evident audit logging with pre-egress secret/PII DLP redaction records.")

    if score >= 95:
        status = "PASS_MCP_SECURITY_HARDENED"
    elif score >= 80:
        status = "WARN_MCP_SECURITY_TUNE"
    else:
        status = "FAIL_MCP_AGENT_EXPOSURE"

    return {
        "domain": "MCP_AGENT_SECURITY",
        "version": VERSION,
        "rules_evaluated": len(MCPG_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    mcfo_pass = {
        "cross_cloud_hard_budget_circuit_breaker": True,
        "max_idle_gpu_minutes": 10,
        "private_egress_region_affinity_enforced": True,
        "focus_v1_1_cost_allocation_tags_enforced": True,
        "min_commitment_coverage_pct": 72,
        "max_query_scan_gb": 250,
        "daily_finops_anomaly_showback_enabled": True,
    }
    mcfo_fail = {
        "cross_cloud_hard_budget_circuit_breaker": False,
        "max_idle_gpu_minutes": 90,
        "private_egress_region_affinity_enforced": False,
        "focus_v1_1_cost_allocation_tags_enforced": False,
        "min_commitment_coverage_pct": 20,
        "max_query_scan_gb": 4000,
        "daily_finops_anomaly_showback_enabled": False,
    }
    mcfo_warn = dict(mcfo_pass, max_query_scan_gb=1200, daily_finops_anomaly_showback_enabled=False)

    mcpg_pass = {
        "mcp_tool_manifest_sha256_pinned": True,
        "mcp_high_risk_tools_microvm_sandboxed": True,
        "ssrf_rfc1918_and_imds_egress_blocked": True,
        "indirect_prompt_injection_delimiters_enforced": True,
        "hitl_signed_approval_for_destructive_ops": True,
        "max_mcp_tool_calls_per_turn": 8,
        "immutable_mcp_dlp_audit_log_enabled": True,
    }
    mcpg_fail = {
        "mcp_tool_manifest_sha256_pinned": False,
        "mcp_high_risk_tools_microvm_sandboxed": False,
        "ssrf_rfc1918_and_imds_egress_blocked": False,
        "indirect_prompt_injection_delimiters_enforced": False,
        "hitl_signed_approval_for_destructive_ops": False,
        "max_mcp_tool_calls_per_turn": 40,
        "immutable_mcp_dlp_audit_log_enabled": False,
    }
    mcpg_warn = dict(mcpg_pass, max_mcp_tool_calls_per_turn=16, immutable_mcp_dlp_audit_log_enabled=False)

    r1 = audit_multicloud_finops(mcfo_pass)
    r2 = audit_multicloud_finops(mcfo_fail)
    r3 = audit_multicloud_finops(mcfo_warn)
    r4 = audit_mcp_agent_security(mcpg_pass)
    r5 = audit_mcp_agent_security(mcpg_fail)
    r6 = audit_mcp_agent_security(mcpg_warn)

    mcfo_fired = [f["rule_id"] for f in r2["findings"]]
    mcpg_fired = [f["rule_id"] for f in r5["findings"]]

    mcfo_bound = audit_multicloud_finops(dict(mcfo_pass, max_idle_gpu_minutes=15, min_commitment_coverage_pct=65, max_query_scan_gb=500))
    mcpg_bound = audit_mcp_agent_security(dict(mcpg_pass, max_mcp_tool_calls_per_turn=10))
    combined_json = json.dumps({"finops": r1, "mcp": r4}, ensure_ascii=True)

    checks = [
        ("T1_MCFO_PASS", r1["score"] == 100 and r1["status"] == "PASS_MULTICLOUD_FINOPS_GOVERNED" and r1["finding_count"] == 0),
        ("T2_MCFO_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_MULTICLOUD_SPEND_LEAKAGE" and r2["finding_count"] == 7),
        ("T3_MCFO_WARN", r3["score"] == 85 and r3["status"] == "WARN_MULTICLOUD_FINOPS_OPTIMIZE" and r3["finding_count"] == 2),
        ("T4_MCPG_PASS", r4["score"] == 100 and r4["status"] == "PASS_MCP_SECURITY_HARDENED" and r4["finding_count"] == 0),
        ("T5_MCPG_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_MCP_AGENT_EXPOSURE" and r5["finding_count"] == 7),
        ("T6_MCPG_WARN", r6["score"] == 85 and r6["status"] == "WARN_MCP_SECURITY_TUNE" and r6["finding_count"] == 2),
        ("T7_EXACT_14_RULES", mcfo_fired == MCFO_RULE_IDS and mcpg_fired == MCPG_RULE_IDS and (len(mcfo_fired) + len(mcpg_fired)) == 14),
        ("T8_MCFO_BOUNDARIES", mcfo_bound["score"] == 100 and mcfo_bound["finding_count"] == 0),
        ("T9_MCPG_BOUNDARIES", mcpg_bound["score"] == 100 and mcpg_bound["finding_count"] == 0),
        ("T10_PURE_ASCII_JSON", all(ord(ch) < 128 for ch in combined_json)),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | McloudMcpAudit86 v{VERSION} (CLI #56 | 14 Core Rules: MCFO-001..007 + MCPG-001..007 -> 542 Cumulative Rules!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="McloudMcpAudit86 v9.6.0 -- 14-Rule Multi-Cloud FinOps & MCP Agent Security CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 10-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["finops", "mcp", "both"], default="both", help="Audit domain (finops, mcp, or both)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    if args.mode == "finops":
        res = audit_multicloud_finops(cfg)
    elif args.mode == "mcp":
        res = audit_mcp_agent_security(cfg)
    else:
        res = {
            "finops": audit_multicloud_finops(cfg),
            "mcp": audit_mcp_agent_security(cfg),
        }
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
