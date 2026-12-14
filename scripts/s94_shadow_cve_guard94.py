#!/usr/bin/env python3
"""
s94_shadow_cve_guard94.py -- ShadowCVEGuard94 v10.4.0
Zero-dependency pure-ASCII Python CLI (CLI #64 -- 654 Cumulative Core Rules!):
  1) Enterprise Shadow AI FinOps & SaaS Seat Recovery Audit (7 rules: SHAI-001..SHAI-007)
  2) Zero-Bloat Container & Automated CVE Remediation Audit (7 rules: ZCVE-001..ZCVE-007)
Total Core Rules: 14 (640 + 14 = 654 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 94, #355-#358, CLI #64)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.4.0"

SHAI_RULE_IDS = [
    "SHAI-001", "SHAI-002", "SHAI-003", "SHAI-004",
    "SHAI-005", "SHAI-006", "SHAI-007",
]

ZCVE_RULE_IDS = [
    "ZCVE-001", "ZCVE-002", "ZCVE-003", "ZCVE-004",
    "ZCVE-005", "ZCVE-006", "ZCVE-007",
]


def audit_shadow_ai_finops(cfg):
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

    if not cfg.get("sso_scim_auto_reclaim_enabled", False):
        flag("SHAI-001", "HIGH", 18, "SSO SCIM auto-reclamation must be enabled for idle SaaS & AI seats")
    if cfg.get("idle_seat_reclaim_days", 90) > 30:
        flag("SHAI-002", "HIGH", 16, "Idle AI/SaaS seat reclamation threshold exceeds 30 days")
    if not cfg.get("oauth_admin_consent_enforced", False):
        flag("SHAI-003", "CRITICAL", 22, "Unvetted third-party AI OAuth grants allowed without admin consent")
    if cfg.get("unapproved_ai_card_spend_usd", 1000) > 0:
        flag("SHAI-004", "HIGH", 15, "Unapproved Shadow AI corporate-card spend detected outside central procurement")
    if not cfg.get("central_ai_gateway_enforced", False):
        flag("SHAI-005", "HIGH", 16, "Developer API calls bypass centralized AI FinOps gateway & prefix cache")
    if cfg.get("duplicate_ai_tool_overlap_pct", 25) > 10:
        flag("SHAI-006", "MEDIUM", 10, "Duplicate overlapping AI SaaS vendor licenses exceed 10% threshold")
    if not cfg.get("monthly_seat_utilization_audit", False):
        flag("SHAI-007", "MEDIUM", 10, "Monthly SaaS seat utilization telemetry export is disabled")

    return {
        "module": "shadow_ai_finops",
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "rules_checked": len(SHAI_RULE_IDS),
        "findings": findings,
    }


def audit_zero_bloat_cve(cfg):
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

    if not cfg.get("distroless_or_scratch_base", False):
        flag("ZCVE-001", "HIGH", 18, "Runtime container uses bloated OS base instead of distroless/scratch")
    if cfg.get("image_size_mb", 500) > 50:
        flag("ZCVE-002", "MEDIUM", 12, "Runtime container image exceeds 50 MB zero-bloat target")
    if not cfg.get("non_root_uid_enforced", False):
        flag("ZCVE-003", "CRITICAL", 20, "Container runs as UID 0; enforce non-root user")
    if not cfg.get("digest_pinning_and_cosign", False):
        flag("ZCVE-004", "CRITICAL", 20, "Mutable image tag allowed without sha256 digest & Cosign attestation")
    if not cfg.get("sbom_cyclonedx_generated", False):
        flag("ZCVE-005", "HIGH", 14, "Missing CycloneDX/SPDX SBOM artifact in CI pipeline")
    if cfg.get("critical_cve_count", 1) > 0:
        flag("ZCVE-006", "CRITICAL", 25, "Critical CVEs present in release container image (> 0)")
    if not cfg.get("readonly_rootfs_drop_caps", False):
        flag("ZCVE-007", "HIGH", 15, "Pod must enforce readOnlyRootFilesystem and drop ALL Linux capabilities")

    return {
        "module": "zero_bloat_cve",
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "rules_checked": len(ZCVE_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("shai", "both"):
        reports.append(audit_shadow_ai_finops(cfg))
    if mode in ("zcve", "both"):
        reports.append(audit_zero_bloat_cve(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "ShadowCVEGuard94",
        "version": VERSION,
        "cli_index": 64,
        "core_rules_this_cli": 14,
        "cumulative_vault_core_rules": 654,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "sso_scim_auto_reclaim_enabled": True,
        "idle_seat_reclaim_days": 21,
        "oauth_admin_consent_enforced": True,
        "unapproved_ai_card_spend_usd": 0,
        "central_ai_gateway_enforced": True,
        "duplicate_ai_tool_overlap_pct": 4,
        "monthly_seat_utilization_audit": True,
        "distroless_or_scratch_base": True,
        "image_size_mb": 19,
        "non_root_uid_enforced": True,
        "digest_pinning_and_cosign": True,
        "sbom_cyclonedx_generated": True,
        "critical_cve_count": 0,
        "readonly_rootfs_drop_caps": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS")
    checks.append(sum(r["rules_checked"] for r in res_ok["reports"]) == 14)

    for k, val, rid in [
        ("sso_scim_auto_reclaim_enabled", False, "SHAI-001"),
        ("idle_seat_reclaim_days", 60, "SHAI-002"),
        ("oauth_admin_consent_enforced", False, "SHAI-003"),
        ("unapproved_ai_card_spend_usd", 4200, "SHAI-004"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "shai")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("distroless_or_scratch_base", False, "ZCVE-001"),
        ("image_size_mb", 420, "ZCVE-002"),
        ("critical_cve_count", 3, "ZCVE-006"),
        ("readonly_rootfs_drop_caps", False, "ZCVE-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "zcve")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | ShadowCVEGuard94 v{VERSION} (CLI #64 | 14 Core Rules: SHAI-001..007 + ZCVE-001..007 -> 654 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="ShadowCVEGuard94 CLI #64 (654 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["shai", "zcve", "both"], default="both")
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
