#!/usr/bin/env python3
"""
s85_soc2_finops_audit85.py -- Soc2FinopsAudit85 v9.5.0
Zero-dependency pure-ASCII Python CLI (CLI #55 -- 528 Cumulative Core Rules!):
  1) AI Agent Token FinOps, Prompt-Cache & Model-Tier Cost Governance Audit (7 rules: FINO-001..FINO-007)
  2) SOC2 Type II & GDPR Compliance-as-Code for AI Agents Audit (7 rules: COMP-001..COMP-007)
Total Core Rules: 14 (514 + 14 = 528 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 85, #319-#322, CLI #55)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.5.0"

FINO_RULE_IDS = [
    "FINO-001", "FINO-002", "FINO-003", "FINO-004",
    "FINO-005", "FINO-006", "FINO-007",
]

COMP_RULE_IDS = [
    "COMP-001", "COMP-002", "COMP-003", "COMP-004",
    "COMP-005", "COMP-006", "COMP-007",
]


def audit_ai_token_finops(cfg):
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

    if not cfg.get("per_tenant_hard_usd_budget_cap_enforced", False):
        flag("FINO-001", "CRITICAL", 25, "AI gateway lacks per-tenant hard daily USD token spend caps, risking runaway cloud bill spikes.")
    if int(cfg.get("max_agent_loop_tool_steps", 99)) > 12:
        flag("FINO-002", "CRITICAL", 20, "Autonomous agent max_agent_loop_tool_steps exceeds 12, exposing workflows to infinite retry storms.")
    if not cfg.get("static_prefix_prompt_caching_enabled", False):
        flag("FINO-003", "HIGH", 15, "System prompts inject dynamic timestamps/UUIDs before static context, busting KV-prefix prompt caching.")
    if not cfg.get("complexity_based_model_tier_router_enabled", False):
        flag("FINO-004", "HIGH", 15, "All classification and extraction requests route to Frontier models instead of tiered Flash/Mini routing.")
    if int(cfg.get("max_output_tokens_ceiling", 16384)) > 4096:
        flag("FINO-005", "MEDIUM", 10, "Default max_output_tokens ceiling exceeds 4096 without explicit long-form task justification.")
    if not cfg.get("semantic_dedup_cache_ttl_configured", False):
        flag("FINO-006", "MEDIUM", 10, "Repeated high-frequency queries omit tenant-scoped semantic response caching and TTL policies.")
    if not cfg.get("cost_attribution_trace_tags_enabled", False):
        flag("FINO-007", "LOW", 5, "LLM calls omit tenant_id, feature_id, and workflow_id FinOps cost-attribution telemetry tags.")

    if score >= 95:
        status = "PASS_AI_FINOPS_GOVERNED"
    elif score >= 80:
        status = "WARN_AI_FINOPS_OPTIMIZE"
    else:
        status = "FAIL_TOKEN_COST_RUNAWAY_RISK"

    return {
        "domain": "AI_AGENT_TOKEN_FINOPS",
        "version": VERSION,
        "rules_evaluated": len(FINO_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_soc2_gdpr_compliance(cfg):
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

    if not cfg.get("pre_egress_pii_dlp_redaction_enforced", False):
        flag("COMP-001", "CRITICAL", 25, "External LLM prompts skip pre-egress PII/PAN/secret DLP redaction, risking GDPR & SOC2 CC6.1 breaches.")
    if not cfg.get("zero_data_retention_dpa_header_enforced", False):
        flag("COMP-002", "CRITICAL", 20, "Model provider calls omit contractual Zero-Data-Retention (ZDR) and no-training enforcement headers.")
    if not cfg.get("eu_data_residency_region_pinned", False):
        flag("COMP-003", "HIGH", 15, "EU customer inference traffic is not pinned to EU-resident model endpoints under GDPR Chapter V.")
    if not cfg.get("immutable_soc2_audit_trail_enabled", False):
        flag("COMP-004", "HIGH", 15, "Agent tool invocations and prompt hashes lack tamper-evident WORM audit logging for SOC2 Type II.")
    if int(cfg.get("gdpr_dsar_erasure_sla_days", 90)) > 30:
        flag("COMP-005", "MEDIUM", 10, "GDPR Art.17 DSAR erasure SLA across logs, vector stores, and caches exceeds the mandatory 30-day ceiling.")
    if not cfg.get("subprocessor_dpa_registry_verified", False):
        flag("COMP-006", "MEDIUM", 10, "Shadow AI endpoints are reachable without verified subprocessor DPA allowlisting in the gateway.")
    if not cfg.get("automated_compliance_evidence_export_enabled", False):
        flag("COMP-007", "LOW", 5, "CI/CD pipeline lacks automated weekly SOC2/GDPR compliance-as-code evidence bundle generation.")

    if score >= 95:
        status = "PASS_SOC2_GDPR_COMPLIANT"
    elif score >= 80:
        status = "WARN_COMPLIANCE_GAP_TUNE"
    else:
        status = "FAIL_SOC2_GDPR_NONCOMPLIANT"

    return {
        "domain": "SOC2_GDPR_COMPLIANCE_AS_CODE",
        "version": VERSION,
        "rules_evaluated": len(COMP_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    fino_pass = {
        "per_tenant_hard_usd_budget_cap_enforced": True,
        "max_agent_loop_tool_steps": 8,
        "static_prefix_prompt_caching_enabled": True,
        "complexity_based_model_tier_router_enabled": True,
        "max_output_tokens_ceiling": 2048,
        "semantic_dedup_cache_ttl_configured": True,
        "cost_attribution_trace_tags_enabled": True,
    }
    fino_fail = {
        "per_tenant_hard_usd_budget_cap_enforced": False,
        "max_agent_loop_tool_steps": 64,
        "static_prefix_prompt_caching_enabled": False,
        "complexity_based_model_tier_router_enabled": False,
        "max_output_tokens_ceiling": 16384,
        "semantic_dedup_cache_ttl_configured": False,
        "cost_attribution_trace_tags_enabled": False,
    }
    fino_warn = dict(fino_pass, semantic_dedup_cache_ttl_configured=False, cost_attribution_trace_tags_enabled=False)

    comp_pass = {
        "pre_egress_pii_dlp_redaction_enforced": True,
        "zero_data_retention_dpa_header_enforced": True,
        "eu_data_residency_region_pinned": True,
        "immutable_soc2_audit_trail_enabled": True,
        "gdpr_dsar_erasure_sla_days": 14,
        "subprocessor_dpa_registry_verified": True,
        "automated_compliance_evidence_export_enabled": True,
    }
    comp_fail = {
        "pre_egress_pii_dlp_redaction_enforced": False,
        "zero_data_retention_dpa_header_enforced": False,
        "eu_data_residency_region_pinned": False,
        "immutable_soc2_audit_trail_enabled": False,
        "gdpr_dsar_erasure_sla_days": 90,
        "subprocessor_dpa_registry_verified": False,
        "automated_compliance_evidence_export_enabled": False,
    }
    comp_warn = dict(comp_pass, subprocessor_dpa_registry_verified=False, automated_compliance_evidence_export_enabled=False)

    r1 = audit_ai_token_finops(fino_pass)
    r2 = audit_ai_token_finops(fino_fail)
    r3 = audit_ai_token_finops(fino_warn)
    r4 = audit_soc2_gdpr_compliance(comp_pass)
    r5 = audit_soc2_gdpr_compliance(comp_fail)
    r6 = audit_soc2_gdpr_compliance(comp_warn)

    fino_fired = [f["rule_id"] for f in r2["findings"]]
    comp_fired = [f["rule_id"] for f in r5["findings"]]

    checks = [
        ("T1_FINO_PASS", r1["score"] == 100 and r1["status"] == "PASS_AI_FINOPS_GOVERNED" and r1["finding_count"] == 0),
        ("T2_FINO_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_TOKEN_COST_RUNAWAY_RISK" and r2["finding_count"] == 7),
        ("T3_FINO_WARN", r3["score"] == 85 and r3["status"] == "WARN_AI_FINOPS_OPTIMIZE" and r3["finding_count"] == 2),
        ("T4_COMP_PASS", r4["score"] == 100 and r4["status"] == "PASS_SOC2_GDPR_COMPLIANT" and r4["finding_count"] == 0),
        ("T5_COMP_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_SOC2_GDPR_NONCOMPLIANT" and r5["finding_count"] == 7),
        ("T6_COMP_WARN", r6["score"] == 85 and r6["status"] == "WARN_COMPLIANCE_GAP_TUNE" and r6["finding_count"] == 2),
        ("T7_EXACT_14_RULES", fino_fired == FINO_RULE_IDS and comp_fired == COMP_RULE_IDS and (len(fino_fired) + len(comp_fired)) == 14),
        ("T8_LIMIT_BOUNDARIES", audit_ai_token_finops(dict(fino_pass, max_agent_loop_tool_steps=12, max_output_tokens_ceiling=4096))["score"] == 100 and audit_soc2_gdpr_compliance(dict(comp_pass, gdpr_dsar_erasure_sla_days=30))["score"] == 100),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | Soc2FinopsAudit85 v{VERSION} (CLI #55 | 14 Core Rules: FINO-001..007 + COMP-001..007 -> 528 Cumulative Rules!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Soc2FinopsAudit85 v9.5.0 -- 14-Rule AI Agent Token FinOps & SOC2/GDPR Compliance-as-Code CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 8-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["finops", "compliance"], default="finops", help="Audit domain (finops or compliance)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_ai_token_finops(cfg) if args.mode == "finops" else audit_soc2_gdpr_compliance(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
