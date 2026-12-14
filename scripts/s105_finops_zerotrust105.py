#!/usr/bin/env python3
"""FinOpsZeroTrust105 (CLI #75): Zero-Trust API Gateway mTLS & AI-Token FinOps Auditor (808 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.5"
ZTR_RULE_IDS = [f"ZTR-{i:03d}" for i in range(1, 8)]
FIN_RULE_IDS = [f"FIN-{i:03d}" for i in range(1, 8)]


def audit_zerotrust_mtls(cfg):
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

    if not cfg.get("mtls_strict_gateway_enabled", False):
        flag("ZTR-001", "CRITICAL", 25, "Strict mTLS enforcement disabled on external/internal API gateway.")
    if int(cfg.get("mtls_leaf_cert_ttl_hours", 9999)) > 24:
        flag("ZTR-002", "CRITICAL", 25, "mTLS workload leaf certificate TTL exceeds 24h zero-trust ceiling.")
    if not cfg.get("dual_trust_bundle_overlap", False):
        flag("ZTR-003", "HIGH", 15, "Zero-downtime dual-trust CA bundle overlap disabled during cert rotation.")
    if not cfg.get("ocsp_stapling_crl_sync", False):
        flag("ZTR-004", "HIGH", 15, "Automated OCSP stapling / CRL revocation propagation missing.")
    if not cfg.get("spiffe_svid_workload_identity", False):
        flag("ZTR-005", "HIGH", 10, "Cryptographic SPIFFE/SPIRE SVID workload identity verification disabled.")
    if not cfg.get("oauth_mtls_token_binding", False):
        flag("ZTR-006", "MEDIUM", 5, "RFC 8705 mTLS certificate-bound access token check missing.")
    if int(cfg.get("rotation_canary_percent", 0)) < 5:
        flag("ZTR-007", "LOW", 5, "Canary rollout (<5%) missing before fleet-wide mTLS bundle rotation.")

    return {
        "audit": "Zero-Trust API Gateway & mTLS Rotation",
        "rules_checked": len(ZTR_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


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

    if not cfg.get("per_tenant_token_quota_enforced", False):
        flag("FIN-001", "CRITICAL", 25, "Hard per-tenant daily AI-token quota / spend circuit breaker disabled.")
    if int(cfg.get("max_output_tokens_cap", 999999)) > 8192:
        flag("FIN-002", "CRITICAL", 25, "Max output token ceiling > 8192 allows runaway generation bills.")
    if not cfg.get("prompt_prefix_caching_enabled", False):
        flag("FIN-003", "HIGH", 15, "System prompt & RAG prefix caching disabled; paying full input rate.")
    if not cfg.get("tiered_model_router_enabled", False):
        flag("FIN-004", "HIGH", 15, "Tiered model routing missing; trivial tasks hit expensive frontier models.")
    if int(cfg.get("agent_loop_max_turns", 999)) > 16:
        flag("FIN-005", "HIGH", 10, "Autonomous agent max turn limit > 16 risks infinite tool-call loops.")
    if not cfg.get("semantic_response_cache_enabled", False):
        flag("FIN-006", "MEDIUM", 5, "Semantic/exact response deduplication cache disabled for repeat queries.")
    if not cfg.get("realtime_cost_attribution_tags", False):
        flag("FIN-007", "LOW", 5, "Per-feature & per-tenant FinOps cost attribution headers missing.")

    return {
        "audit": "AI-Token FinOps Defense",
        "rules_checked": len(FIN_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("zerotrust", "both"):
        reports.append(audit_zerotrust_mtls(cfg))
    if mode in ("finops", "both"):
        reports.append(audit_ai_token_finops(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "FinOpsZeroTrust105",
        "cli_number": 75,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 808,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "mtls_strict_gateway_enabled": True,
        "mtls_leaf_cert_ttl_hours": 12,
        "dual_trust_bundle_overlap": True,
        "ocsp_stapling_crl_sync": True,
        "spiffe_svid_workload_identity": True,
        "oauth_mtls_token_binding": True,
        "rotation_canary_percent": 10,
        "per_tenant_token_quota_enforced": True,
        "max_output_tokens_cap": 4096,
        "prompt_prefix_caching_enabled": True,
        "tiered_model_router_enabled": True,
        "agent_loop_max_turns": 12,
        "semantic_response_cache_enabled": True,
        "realtime_cost_attribution_tags": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 808)
    checks.append(run_audit(clean_cfg, "zerotrust")["reports"][0]["rules_checked"] == 7)
    checks.append(run_audit(clean_cfg, "finops")["reports"][0]["rules_checked"] == 7)

    mutations = [
        ("mtls_strict_gateway_enabled", False, 0, "ZTR-001"),
        ("mtls_leaf_cert_ttl_hours", 72, 0, "ZTR-002"),
        ("dual_trust_bundle_overlap", False, 0, "ZTR-003"),
        ("per_tenant_token_quota_enforced", False, 1, "FIN-001"),
        ("max_output_tokens_cap", 32768, 1, "FIN-002"),
        ("prompt_prefix_caching_enabled", False, 1, "FIN-003"),
        ("agent_loop_max_turns", 50, 1, "FIN-005"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | FinOpsZeroTrust105 v{VERSION} (CLI #75 | 14 Core Rules: ZTR-001..007 + FIN-001..007 -> 808 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="FinOpsZeroTrust105 CLI #75 (808 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["zerotrust", "finops", "both"], default="both")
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
