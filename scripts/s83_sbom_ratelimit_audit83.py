#!/usr/bin/env python3
"""
s83_sbom_ratelimit_audit83.py -- SbomRateLimitAudit83 v9.3.0
Zero-dependency pure-ASCII Python CLI (CLI #53 -- 500 Core Rules Vault Milestone!):
  1) SBOM, OpenVEX Reachability & Immutable Dependency Pinning Audit (8 rules: SBOM-001..SBOM-008)
  2) Distributed API Rate-Limiting, Burst Isolation & Fallback Defense Audit (8 rules: RLIM-001..RLIM-008)
Total Core Rules: 16 (484 + 16 = 500 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 83, #311-#314, CLI #53)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.3.0"

SBOM_RULE_IDS = [
    "SBOM-001", "SBOM-002", "SBOM-003", "SBOM-004",
    "SBOM-005", "SBOM-006", "SBOM-007", "SBOM-008",
]

RLIM_RULE_IDS = [
    "RLIM-001", "RLIM-002", "RLIM-003", "RLIM-004",
    "RLIM-005", "RLIM-006", "RLIM-007", "RLIM-008",
]


def audit_sbom_vex_pinning(cfg):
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

    if not cfg.get("signed_cyclonedx_sbom_at_build", False):
        flag("SBOM-001", "CRITICAL", 20, "Release pipeline does not generate and cryptographically sign a CycloneDX/SPDX SBOM at build time.")
    if not cfg.get("openvex_reachability_attestation_attached", False):
        flag("SBOM-002", "CRITICAL", 15, "Vulnerability triage lacks signed OpenVEX reachability attestations to separate exploitable CVEs from dead code.")
    if not cfg.get("lockfile_sha256_digests_pinned", False):
        flag("SBOM-003", "HIGH", 15, "Direct and transitive dependencies are not pinned to immutable SHA-256/SHA-512 lockfile digests.")
    if not cfg.get("private_scope_confusion_guard_enabled", False):
        flag("SBOM-004", "HIGH", 15, "Internal package namespaces lack strict registry scoping, leaving CI exposed to public dependency confusion hijacks.")
    if not cfg.get("install_lifecycle_scripts_blocked", False):
        flag("SBOM-005", "MEDIUM", 10, "Package managers execute untrusted preinstall/postinstall lifecycle hooks instead of enforcing --ignore-scripts.")
    if not cfg.get("container_base_image_digest_pinned", False):
        flag("SBOM-006", "MEDIUM", 10, "Container builds reference mutable tags (:latest) instead of immutable @sha256 base-image digests.")
    if not cfg.get("sigstore_rekor_provenance_verified", False):
        flag("SBOM-007", "MEDIUM", 10, "Deployment admission does not verify SLSA/Sigstore Rekor transparency log provenance signatures.")
    if int(cfg.get("critical_cve_patch_sla_days", 90)) > 14:
        flag("SBOM-008", "LOW", 5, "Reachable critical CVE remediation SLA exceeds 14 days, allowing known exploited dependencies to linger.")

    if score >= 95:
        status = "PASS_SBOM_SUPPLY_CHAIN_HARDENED"
    elif score >= 80:
        status = "WARN_SBOM_SUPPLY_CHAIN_TUNE"
    else:
        status = "FAIL_SUPPLY_CHAIN_POISON_RISK"

    return {
        "domain": "SBOM_VEX_DEPENDENCY_PINNING",
        "version": VERSION,
        "rules_evaluated": len(SBOM_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_api_rate_limit_defense(cfg):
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

    if not cfg.get("distributed_atomic_rate_limiter_enabled", False):
        flag("RLIM-001", "CRITICAL", 20, "API gateway lacks an atomic distributed token-bucket or sliding-window rate limiter across edge replicas.")
    if not cfg.get("per_tenant_api_key_quota_isolated", False):
        flag("RLIM-002", "CRITICAL", 15, "Rate limits are only global or IP-based without per-tenant/API-key quota isolation against noisy neighbors.")
    if not cfg.get("sensitive_endpoint_burst_cap_enforced", False):
        flag("RLIM-003", "HIGH", 15, "Auth, password-reset, and bulk-export endpoints lack dedicated strict burst ceilings against credential stuffing.")
    if not cfg.get("rfc_429_retry_after_headers_enabled", False):
        flag("RLIM-004", "HIGH", 15, "Throttled responses omit HTTP 429 Too Many Requests with standard Retry-After and RateLimit-* headers.")
    if not cfg.get("client_jittered_backoff_circuit_breaker", False):
        flag("RLIM-005", "MEDIUM", 10, "Internal SDKs retry immediately on 429/503 without full-jitter exponential backoff and circuit breakers.")
    if not cfg.get("local_inmemory_fallback_cap_on_store_outage", False):
        flag("RLIM-006", "MEDIUM", 10, "Rate-limit middleware fails open on Redis/store outage instead of activating a bounded local fallback cap.")
    if int(cfg.get("max_graphql_batch_cost_cap", 5000)) > 100:
        flag("RLIM-007", "MEDIUM", 10, "Batch/GraphQL endpoints allow query complexity or alias-batching cost above 100 per HTTP request.")
    if not cfg.get("rate_limit_anomaly_telemetry_enabled", False):
        flag("RLIM-008", "LOW", 5, "Gateway does not emit real-time 429 burst anomaly telemetry or automated edge ASN tarpit alerts.")

    if score >= 95:
        status = "PASS_API_RATELIMIT_HARDENED"
    elif score >= 80:
        status = "WARN_API_RATELIMIT_TUNE"
    else:
        status = "FAIL_API_ABUSE_EXPOSED"

    return {
        "domain": "API_RATE_LIMIT_DEFENSE",
        "version": VERSION,
        "rules_evaluated": len(RLIM_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    sbom_pass = {
        "signed_cyclonedx_sbom_at_build": True,
        "openvex_reachability_attestation_attached": True,
        "lockfile_sha256_digests_pinned": True,
        "private_scope_confusion_guard_enabled": True,
        "install_lifecycle_scripts_blocked": True,
        "container_base_image_digest_pinned": True,
        "sigstore_rekor_provenance_verified": True,
        "critical_cve_patch_sla_days": 7,
    }
    sbom_fail = {
        "signed_cyclonedx_sbom_at_build": False,
        "openvex_reachability_attestation_attached": False,
        "lockfile_sha256_digests_pinned": False,
        "private_scope_confusion_guard_enabled": False,
        "install_lifecycle_scripts_blocked": False,
        "container_base_image_digest_pinned": False,
        "sigstore_rekor_provenance_verified": False,
        "critical_cve_patch_sla_days": 90,
    }
    sbom_warn = dict(sbom_pass, sigstore_rekor_provenance_verified=False, critical_cve_patch_sla_days=30)

    rlim_pass = {
        "distributed_atomic_rate_limiter_enabled": True,
        "per_tenant_api_key_quota_isolated": True,
        "sensitive_endpoint_burst_cap_enforced": True,
        "rfc_429_retry_after_headers_enabled": True,
        "client_jittered_backoff_circuit_breaker": True,
        "local_inmemory_fallback_cap_on_store_outage": True,
        "max_graphql_batch_cost_cap": 80,
        "rate_limit_anomaly_telemetry_enabled": True,
    }
    rlim_fail = {
        "distributed_atomic_rate_limiter_enabled": False,
        "per_tenant_api_key_quota_isolated": False,
        "sensitive_endpoint_burst_cap_enforced": False,
        "rfc_429_retry_after_headers_enabled": False,
        "client_jittered_backoff_circuit_breaker": False,
        "local_inmemory_fallback_cap_on_store_outage": False,
        "max_graphql_batch_cost_cap": 2000,
        "rate_limit_anomaly_telemetry_enabled": False,
    }
    rlim_warn = dict(rlim_pass, max_graphql_batch_cost_cap=250, rate_limit_anomaly_telemetry_enabled=False)

    r1 = audit_sbom_vex_pinning(sbom_pass)
    r2 = audit_sbom_vex_pinning(sbom_fail)
    r3 = audit_sbom_vex_pinning(sbom_warn)
    r4 = audit_api_rate_limit_defense(rlim_pass)
    r5 = audit_api_rate_limit_defense(rlim_fail)
    r6 = audit_api_rate_limit_defense(rlim_warn)

    sbom_fired = [f["rule_id"] for f in r2["findings"]]
    rlim_fired = [f["rule_id"] for f in r5["findings"]]

    checks = [
        ("T1_SBOM_PASS", r1["score"] == 100 and r1["status"] == "PASS_SBOM_SUPPLY_CHAIN_HARDENED" and r1["finding_count"] == 0),
        ("T2_SBOM_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_SUPPLY_CHAIN_POISON_RISK" and r2["finding_count"] == 8),
        ("T3_SBOM_WARN", r3["score"] == 85 and r3["status"] == "WARN_SBOM_SUPPLY_CHAIN_TUNE" and r3["finding_count"] == 2),
        ("T4_RLIM_PASS", r4["score"] == 100 and r4["status"] == "PASS_API_RATELIMIT_HARDENED" and r4["finding_count"] == 0),
        ("T5_RLIM_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_API_ABUSE_EXPOSED" and r5["finding_count"] == 8),
        ("T6_RLIM_WARN", r6["score"] == 85 and r6["status"] == "WARN_API_RATELIMIT_TUNE" and r6["finding_count"] == 2),
        ("T7_EXACT_16_RULES", sbom_fired == SBOM_RULE_IDS and rlim_fired == RLIM_RULE_IDS and (len(sbom_fired) + len(rlim_fired)) == 16),
        ("T8_SLA_AND_COST_BOUNDS", audit_sbom_vex_pinning(dict(sbom_pass, critical_cve_patch_sla_days=14))["score"] == 100 and audit_api_rate_limit_defense(dict(rlim_pass, max_graphql_batch_cost_cap=100))["score"] == 100),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | SbomRateLimitAudit83 v{VERSION} (CLI #53 | 16 Core Rules: SBOM-001..008 + RLIM-001..008 -> 500 Rules Vault Milestone!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="SbomRateLimitAudit83 v9.3.0 -- 16-Rule SBOM/VEX Pinning & API Rate-Limit Defense CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 8-case verification suite across all 16 core rules")
    parser.add_argument("--mode", choices=["sbom", "rlim"], default="sbom", help="Audit domain (sbom or rlim)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_sbom_vex_pinning(cfg) if args.mode == "sbom" else audit_api_rate_limit_defense(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
