#!/usr/bin/env python3
"""
s96_api_redteam_guard96.py -- APIRedTeamGuard96 v10.6.0
Zero-dependency pure-ASCII Python CLI (CLI #66 -- 682 Cumulative Core Rules!):
  1) API Gateway DDoS & GraphQL FinOps Audit (7 rules: APIDDOS-001..APIDDOS-007)
  2) Enterprise AI Prompt Exfiltration & Red-Team Audit (7 rules: AIPRT-001..AIPRT-007)
Total Core Rules: 14 (668 + 14 = 682 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 96, #363-#366, CLI #66)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.6.0"

APIDDOS_RULE_IDS = [
    "APIDDOS-001", "APIDDOS-002", "APIDDOS-003", "APIDDOS-004",
    "APIDDOS-005", "APIDDOS-006", "APIDDOS-007",
]

AIPRT_RULE_IDS = [
    "AIPRT-001", "AIPRT-002", "AIPRT-003", "AIPRT-004",
    "AIPRT-005", "AIPRT-006", "AIPRT-007",
]


def audit_api_ddos_finops(cfg):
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

    if int(cfg.get("graphql_max_depth", 99)) > 6:
        flag("APIDDOS-001", "CRITICAL", 25, "GraphQL max query depth exceeds 6; recursive fragment DoS exposed")
    if int(cfg.get("graphql_complexity_budget", 99999)) > 250:
        flag("APIDDOS-002", "HIGH", 15, "GraphQL query complexity cost budget exceeds 250 units")
    if cfg.get("graphql_introspection_enabled", True):
        flag("APIDDOS-003", "HIGH", 15, "Production GraphQL __schema introspection is enabled")
    if int(cfg.get("graphql_max_batch_ops", 100)) > 5:
        flag("APIDDOS-004", "HIGH", 15, "GraphQL batch array cap exceeds 5 operations per HTTP call")
    if not cfg.get("persisted_queries_enforced", False):
        flag("APIDDOS-005", "MEDIUM", 10, "Allowlisted persisted queries are not enforced on public edge")
    if not cfg.get("finops_tenant_tpm_cap", False):
        flag("APIDDOS-006", "HIGH", 10, "Per-tenant FinOps token/request budget cap missing")
    if int(cfg.get("idle_stream_timeout_sec", 300)) > 25:
        flag("APIDDOS-007", "MEDIUM", 10, "Idle streaming timeout exceeds 25s; slow-loris socket exhaustion risk")

    return {
        "audit_domain": "API_GATEWAY_DDOS_FINOPS",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(APIDDOS_RULE_IDS),
        "findings": findings,
    }


def audit_ai_prompt_redteam(cfg):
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

    if not cfg.get("markdown_image_exfil_stripped", False):
        flag("AIPRT-001", "CRITICAL", 25, "Untrusted markdown image URL sinks allow silent prompt exfiltration")
    if not cfg.get("egress_domain_allowlist_enforced", False):
        flag("AIPRT-002", "CRITICAL", 20, "LLM egress proxy lacks strict external domain allowlist")
    if not cfg.get("imds_cidr_blocked", False):
        flag("AIPRT-003", "CRITICAL", 20, "Tool-call HTTP client can reach 169.254.169.254 IMDS metadata")
    if not cfg.get("canary_token_tripwire_armed", False):
        flag("AIPRT-004", "HIGH", 10, "System prompt canary token leak tripwire not armed")
    if not cfg.get("rag_chunk_untrusted_delimiter", False):
        flag("AIPRT-005", "HIGH", 10, "RAG retrieved chunks lack cryptographic/XML untrusted isolation tags")
    if not cfg.get("tool_call_human_approval_gate", False):
        flag("AIPRT-006", "MEDIUM", 10, "High-impact write/delete tool calls lack explicit approval gate")
    if not cfg.get("sha256_siem_audit_stream", False):
        flag("AIPRT-007", "MEDIUM", 5, "Immutable SHA-256 SIEM audit stream disabled")

    return {
        "audit_domain": "ENTERPRISE_AI_PROMPT_REDTEAM",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(AIPRT_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("apiddos", "both"):
        reports.append(audit_api_ddos_finops(cfg))
    if mode in ("aiprt", "both"):
        reports.append(audit_ai_prompt_redteam(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "APIRedTeamGuard96",
        "version": VERSION,
        "cli_index": 66,
        "cumulative_vault_rules": 682,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "graphql_max_depth": 5,
        "graphql_complexity_budget": 180,
        "graphql_introspection_enabled": False,
        "graphql_max_batch_ops": 5,
        "persisted_queries_enforced": True,
        "finops_tenant_tpm_cap": True,
        "idle_stream_timeout_sec": 20,
        "markdown_image_exfil_stripped": True,
        "egress_domain_allowlist_enforced": True,
        "imds_cidr_blocked": True,
        "canary_token_tripwire_armed": True,
        "rag_chunk_untrusted_delimiter": True,
        "tool_call_human_approval_gate": True,
        "sha256_siem_audit_stream": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("graphql_max_depth", 12, "APIDDOS-001"),
        ("graphql_complexity_budget", 900, "APIDDOS-002"),
        ("graphql_introspection_enabled", True, "APIDDOS-003"),
        ("graphql_max_batch_ops", 50, "APIDDOS-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "apiddos")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("markdown_image_exfil_stripped", False, "AIPRT-001"),
        ("egress_domain_allowlist_enforced", False, "AIPRT-002"),
        ("imds_cidr_blocked", False, "AIPRT-003"),
        ("canary_token_tripwire_armed", False, "AIPRT-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "aiprt")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | APIRedTeamGuard96 v{VERSION} (CLI #66 | 14 Core Rules: APIDDOS-001..007 + AIPRT-001..007 -> 682 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="APIRedTeamGuard96 CLI #66 (682 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["apiddos", "aiprt", "both"], default="both")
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
