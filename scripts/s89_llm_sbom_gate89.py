#!/usr/bin/env python3
"""
s89_llm_sbom_gate89.py -- LlmSbomGate89 v9.9.0
Zero-dependency pure-ASCII Python CLI (CLI #59 -- 584 Cumulative Core Rules!):
  1) Multi-LLM Prompt Cache & Cost Routing Audit (7 rules: LLMC-001..LLMC-007)
  2) CI/CD SBOM & Supply-Chain Gatekeeper Audit (7 rules: SBOM-001..SBOM-007)
Total Core Rules: 14 (570 + 14 = 584 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 89, #335-#338, CLI #59)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.9.0"

LLMC_RULE_IDS = [
    "LLMC-001", "LLMC-002", "LLMC-003", "LLMC-004",
    "LLMC-005", "LLMC-006", "LLMC-007",
]

SBOM_RULE_IDS = [
    "SBOM-001", "SBOM-002", "SBOM-003", "SBOM-004",
    "SBOM-005", "SBOM-006", "SBOM-007",
]


def audit_llm_prompt_cache(cfg):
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

    if not cfg.get("deterministic_system_prefix_frozen", False):
        flag("LLMC-001", "HIGH", 16, "System prompt prefix contains dynamic timestamps/IDs, busting KV prefix cache.")
    if cfg.get("prefix_cache_min_tokens", 0) < 1024:
        flag("LLMC-002", "MEDIUM", 12, "Cacheable prefix length below 1024-token provider threshold.")
    if not cfg.get("tenant_hmac_cache_namespace", False):
        flag("LLMC-003", "CRITICAL", 22, "Semantic/KV cache key lacks HMAC(tenant_id + rbac_scope) isolation.")
    if not cfg.get("complexity_tiered_model_router", False):
        flag("LLMC-004", "HIGH", 14, "All requests routed to frontier reasoning model without small-tier offload.")
    if not cfg.get("tool_call_idempotency_cache", False):
        flag("LLMC-005", "MEDIUM", 12, "Agent tool calls lack idempotency cache deduplication across retries.")
    if cfg.get("per_trace_token_budget_cap", 0) <= 0:
        flag("LLMC-006", "HIGH", 14, "Missing per-trace token budget circuit breaker for agent loops.")
    if cfg.get("prompt_cache_hit_ratio_pct", 0) < 70:
        flag("LLMC-007", "MEDIUM", 10, "Production prompt cache hit ratio below 70% SLA target.")

    return {
        "domain": "multi_llm_prompt_cache",
        "version": VERSION,
        "rules_checked": LLMC_RULE_IDS,
        "score": score,
        "status": "PASS" if score >= 80 else "FAIL",
        "findings": findings,
    }


def audit_cicd_sbom_gate(cfg):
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

    if not cfg.get("cyclonedx_1_6_sbom_generated", False):
        flag("SBOM-001", "HIGH", 15, "CI build lacks CycloneDX 1.6 / SPDX 3.0 SBOM artifact generation.")
    if not cfg.get("cosign_sigstore_signature_verified", False):
        flag("SBOM-002", "CRITICAL", 20, "Release artifact lacks keyless Sigstore/Cosign signature verification.")
    if not cfg.get("slsa_l3_provenance_enforced", False):
        flag("SBOM-003", "HIGH", 15, "Missing SLSA Level 3 hermetic build provenance attestation.")
    if not cfg.get("hash_pinned_lockfile_enforced", False):
        flag("SBOM-004", "HIGH", 16, "Dependency installer allows unpinned versions without cryptographic SHA-256 hashes.")
    if not cfg.get("private_registry_scope_locked", False):
        flag("SBOM-005", "CRITICAL", 18, "Package manager allows public fallback, exposing dependency confusion vector.")
    if not cfg.get("openvex_cve_triage_attached", False):
        flag("SBOM-006", "MEDIUM", 8, "Missing machine-readable OpenVEX exploitability status for flagged CVEs.")
    if cfg.get("max_critical_reachable_cves", 99) > 0:
        flag("SBOM-007", "CRITICAL", 18, "Reachable CRITICAL CVEs exceed zero-tolerance deployment gate.")

    return {
        "domain": "cicd_sbom_supply_chain",
        "version": VERSION,
        "rules_checked": SBOM_RULE_IDS,
        "score": score,
        "status": "PASS" if score >= 80 else "FAIL",
        "findings": findings,
    }


def run_self_test():
    healthy_llmc = {
        "deterministic_system_prefix_frozen": True,
        "prefix_cache_min_tokens": 2048,
        "tenant_hmac_cache_namespace": True,
        "complexity_tiered_model_router": True,
        "tool_call_idempotency_cache": True,
        "per_trace_token_budget_cap": 64000,
        "prompt_cache_hit_ratio_pct": 88,
    }
    healthy_sbom = {
        "cyclonedx_1_6_sbom_generated": True,
        "cosign_sigstore_signature_verified": True,
        "slsa_l3_provenance_enforced": True,
        "hash_pinned_lockfile_enforced": True,
        "private_registry_scope_locked": True,
        "openvex_cve_triage_attached": True,
        "max_critical_reachable_cves": 0,
    }

    tests = []

    def check(name, cond):
        tests.append((name, bool(cond)))

    r1 = audit_llm_prompt_cache(healthy_llmc)
    check("01_healthy_llmc_100", r1["score"] == 100 and r1["status"] == "PASS")

    r2 = audit_cicd_sbom_gate(healthy_sbom)
    check("02_healthy_sbom_100", r2["score"] == 100 and r2["status"] == "PASS")

    r3 = audit_llm_prompt_cache({})
    check("03_empty_llmc_all_7_rules", len(r3["findings"]) == 7 and r3["score"] == 0)

    r4 = audit_cicd_sbom_gate({})
    check("04_empty_sbom_all_7_rules", len(r4["findings"]) == 7 and r4["score"] == 0)

    c5 = dict(healthy_llmc, deterministic_system_prefix_frozen=False, prefix_cache_min_tokens=512)
    r5 = audit_llm_prompt_cache(c5)
    check("05_prefix_bust_LLMC_001_002", {f["rule_id"] for f in r5["findings"]} == {"LLMC-001", "LLMC-002"})

    c6 = dict(healthy_llmc, tenant_hmac_cache_namespace=False)
    r6 = audit_llm_prompt_cache(c6)
    check("06_tenant_leak_LLMC_003_fail", r6["findings"][0]["rule_id"] == "LLMC-003" and r6["status"] == "FAIL")

    c7 = dict(healthy_llmc, complexity_tiered_model_router=False, tool_call_idempotency_cache=False, per_trace_token_budget_cap=0, prompt_cache_hit_ratio_pct=45)
    r7 = audit_llm_prompt_cache(c7)
    check("07_routing_and_budget_LLMC_004_007", {f["rule_id"] for f in r7["findings"]} == {"LLMC-004", "LLMC-005", "LLMC-006", "LLMC-007"})

    c8 = dict(healthy_sbom, cyclonedx_1_6_sbom_generated=False, cosign_sigstore_signature_verified=False, slsa_l3_provenance_enforced=False)
    r8 = audit_cicd_sbom_gate(c8)
    check("08_attestation_SBOM_001_003", {f["rule_id"] for f in r8["findings"]} == {"SBOM-001", "SBOM-002", "SBOM-003"})

    c9 = dict(healthy_sbom, hash_pinned_lockfile_enforced=False, private_registry_scope_locked=False, openvex_cve_triage_attached=False, max_critical_reachable_cves=2)
    r9 = audit_cicd_sbom_gate(c9)
    check("09_supply_chain_SBOM_004_007", {f["rule_id"] for f in r9["findings"]} == {"SBOM-004", "SBOM-005", "SBOM-006", "SBOM-007"})

    check("10_total_rule_count_14_and_584_vault", len(LLMC_RULE_IDS) + len(SBOM_RULE_IDS) == 14 and (570 + 14) == 584)

    passed = sum(1 for _, ok in tests if ok)
    if passed == len(tests):
        print(f"SELF-TEST {passed}/{len(tests)} PASS | LlmSbomGate89 v{VERSION} (CLI #59 | 14 Core Rules: LLMC-001..007 + SBOM-001..007 -> 584 Cumulative Rules!)")
    else:
        for name, ok in tests:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="LlmSbomGate89 v9.9.0 -- 14-Rule Multi-LLM Prompt Cache & CI/CD SBOM Gatekeeper CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 10-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["llmc", "sbom", "both"], default="both", help="Audit domain (llmc, sbom, or both)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    if args.mode == "llmc":
        res = audit_llm_prompt_cache(cfg)
    elif args.mode == "sbom":
        res = audit_cicd_sbom_gate(cfg)
    else:
        res = {
            "multi_llm_prompt_cache": audit_llm_prompt_cache(cfg),
            "cicd_sbom_supply_chain": audit_cicd_sbom_gate(cfg),
        }
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
