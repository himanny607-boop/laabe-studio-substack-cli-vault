#!/usr/bin/env python3
"""
s101_serverless_slsa101.py -- ServerlessSLSA101 v11.1.0 (Season 101)
Zero-dependency pure-ASCII Python CLI (CLI #71 -- 752 Cumulative Core Rules!):
  1) Serverless Memory FinOps & Cold-Start Audit (7 rules: SVLS-001..SVLS-007)
  2) SLSA Level-3 Hermetic Build Audit (7 rules: SLSA-001..SLSA-007)
Total Core Rules: 14 (738 + 14 = 752 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 101, #383-#386, CLI #71)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "11.1.0"

SVLS_RULE_IDS = [
    "SVLS-001", "SVLS-002", "SVLS-003", "SVLS-004",
    "SVLS-005", "SVLS-006", "SVLS-007",
]

SLSA_RULE_IDS = [
    "SLSA-001", "SLSA-002", "SLSA-003", "SLSA-004",
    "SLSA-005", "SLSA-006", "SLSA-007",
]


def audit_serverless(cfg):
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

    if not cfg.get("memory_right_sized", False):
        flag("SVLS-001", "CRITICAL", 25, "Serverless memory allocation not tuned against actual P99 RSS/CPU sweet-spot")
    if not cfg.get("arm64_graviton_enabled", False):
        flag("SVLS-002", "HIGH", 15, "ARM64/Graviton execution disabled; missing ~20-34% price-performance gain")
    if int(cfg.get("cold_start_p99_ms", 9999)) > 500:
        flag("SVLS-003", "HIGH", 15, "Cold-start P99 latency exceeds 500ms budget without SnapStart/CRaC checkpointing")
    if int(cfg.get("bundle_size_mb", 999)) > 50:
        flag("SVLS-004", "HIGH", 15, "Unbundled function artifact exceeds 50MB init ceiling")
    if not cfg.get("recursion_circuit_breaker", False):
        flag("SVLS-005", "MEDIUM", 10, "Reserved concurrency circuit breaker and DLQ recursion guard missing")
    if int(cfg.get("provisioned_idle_pct", 100)) > 25:
        flag("SVLS-006", "MEDIUM", 10, "Provisioned concurrency idle ratio exceeds 25% FinOps threshold")
    if int(cfg.get("log_retention_days", 999)) > 30:
        flag("SVLS-007", "MEDIUM", 10, "High-volume serverless stdout log retention exceeds 30-day hot tier cap")

    return {
        "audit_domain": "SERVERLESS_MEMORY_FINOPS",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(SVLS_RULE_IDS),
        "findings": findings,
    }


def audit_slsa(cfg):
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

    if not cfg.get("hermetic_network_isolated", False):
        flag("SLSA-001", "CRITICAL", 25, "Build step permits outbound internet egress instead of air-gapped hermetic sandbox")
    if not cfg.get("deps_sha256_pinned", False):
        flag("SLSA-002", "HIGH", 15, "Build dependencies lack immutable SHA-256 digest pinning")
    if not cfg.get("oidc_ephemeral_provenance", False):
        flag("SLSA-003", "HIGH", 15, "Non-falsifiable ephemeral OIDC SLSA Level-3 provenance missing")
    if not cfg.get("signed_attestation_verified", False):
        flag("SLSA-004", "HIGH", 15, "Cosign / in-toto artifact signature gate not enforced before deploy")
    if not cfg.get("ephemeral_isolated_runner", False):
        flag("SLSA-005", "MEDIUM", 10, "Shared persistent CI runner risks cross-build cache poisoning")
    if not cfg.get("reproducible_source_epoch", False):
        flag("SLSA-006", "MEDIUM", 10, "SOURCE_DATE_EPOCH and deterministic bit-for-bit rebuild check disabled")
    if not cfg.get("sbom_worm_archived", False):
        flag("SLSA-007", "MEDIUM", 10, "SPDX/CycloneDX SBOM not archived in immutable WORM storage")

    return {
        "audit_domain": "SLSA_LEVEL3_HERMETIC_BUILDS",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(SLSA_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("serverless", "both"):
        reports.append(audit_serverless(cfg))
    if mode in ("slsa", "both"):
        reports.append(audit_slsa(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "ServerlessSLSA101",
        "version": VERSION,
        "cli_index": 71,
        "cumulative_vault_rules": 752,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "memory_right_sized": True,
        "arm64_graviton_enabled": True,
        "cold_start_p99_ms": 180,
        "bundle_size_mb": 14,
        "recursion_circuit_breaker": True,
        "provisioned_idle_pct": 12,
        "log_retention_days": 14,
        "hermetic_network_isolated": True,
        "deps_sha256_pinned": True,
        "oidc_ephemeral_provenance": True,
        "signed_attestation_verified": True,
        "ephemeral_isolated_runner": True,
        "reproducible_source_epoch": True,
        "sbom_worm_archived": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("memory_right_sized", False, "SVLS-001"),
        ("arm64_graviton_enabled", False, "SVLS-002"),
        ("cold_start_p99_ms", 2400, "SVLS-003"),
        ("bundle_size_mb", 210, "SVLS-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "serverless")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("hermetic_network_isolated", False, "SLSA-001"),
        ("deps_sha256_pinned", False, "SLSA-002"),
        ("oidc_ephemeral_provenance", False, "SLSA-003"),
        ("signed_attestation_verified", False, "SLSA-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "slsa")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | ServerlessSLSA101 v{VERSION} (CLI #71 | 14 Core Rules: SVLS-001..007 + SLSA-001..007 -> 752 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="ServerlessSLSA101 CLI #71 (752 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["serverless", "slsa", "both"], default="both")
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
