#!/usr/bin/env python3
"""
s102_snap_sandbox102.py -- SnapSandbox102 v11.2.0 (Season 102)
Zero-dependency pure-ASCII Python CLI (CLI #72 -- 766 Cumulative Core Rules!):
  1) Cloud Snapshot FinOps & KMS Governance Audit (7 rules: SNAP-001..SNAP-007)
  2) Zero-Trust AI Agent Sandbox & SSRF Audit (7 rules: SBOX-001..SBOX-007)
Total Core Rules: 14 (752 + 14 = 766 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 102, #387-#390, CLI #72)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "11.2.0"

SNAP_RULE_IDS = [
    "SNAP-001", "SNAP-002", "SNAP-003", "SNAP-004",
    "SNAP-005", "SNAP-006", "SNAP-007",
]

SBOX_RULE_IDS = [
    "SBOX-001", "SBOX-002", "SBOX-003", "SBOX-004",
    "SBOX-005", "SBOX-006", "SBOX-007",
]


def audit_snapshot_finops(cfg):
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

    if cfg.get("public_snapshots_count", 0) > 0:
        flag("SNAP-001", "CRITICAL", 30, "Publicly shared cloud snapshots detected.")
    if not cfg.get("kms_cmk_encryption_enforced", False):
        flag("SNAP-002", "HIGH", 20, "Snapshot KMS CMK encryption is not enforced.")
    if cfg.get("orphaned_snapshots_count", 0) > 10:
        flag("SNAP-003", "HIGH", 15, "Orphaned snapshots without attached volumes exceed threshold.")
    if cfg.get("max_snapshot_retention_days", 999) > 90:
        flag("SNAP-004", "MEDIUM", 10, "Snapshot retention exceeds 90-day FinOps policy without archive tier.")
    if not cfg.get("cold_archive_tier_enabled", False):
        flag("SNAP-005", "MEDIUM", 10, "Cold snapshot archive tiering is disabled.")
    if not cfg.get("dlm_lifecycle_policy_active", False):
        flag("SNAP-006", "HIGH", 15, "Automated DLM/backup lifecycle policy is inactive.")
    if not cfg.get("cost_allocation_tags_enforced", False):
        flag("SNAP-007", "LOW", 5, "Mandatory FinOps cost-allocation tags missing on snapshots.")

    return {
        "audit": "Cloud Snapshot FinOps & KMS Governance",
        "rules_checked": len(SNAP_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_agent_sandbox(cfg):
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

    if not cfg.get("imdsv2_required", False):
        flag("SBOX-001", "CRITICAL", 30, "IMDSv2 hop-limit=1 not enforced; SSRF credential theft risk.")
    if not cfg.get("egress_metadata_blocked", False):
        flag("SBOX-002", "CRITICAL", 25, "Egress to 169.254.169.254 / RFC1918 private ranges not blocked.")
    if not cfg.get("readonly_rootfs", False):
        flag("SBOX-003", "HIGH", 15, "Agent sandbox root filesystem is writable.")
    if not cfg.get("seccomp_profile_strict", False):
        flag("SBOX-004", "HIGH", 15, "Strict seccomp/AppArmor syscall profile missing.")
    if cfg.get("host_docker_socket_mounted", True):
        flag("SBOX-005", "CRITICAL", 30, "Host container runtime socket exposed to AI agent sandbox.")
    if not cfg.get("ephemeral_ttl_seconds", 0) or cfg.get("ephemeral_ttl_seconds", 0) > 900:
        flag("SBOX-006", "MEDIUM", 10, "Sandbox ephemeral TTL missing or exceeds 900 seconds.")
    if not cfg.get("audit_syscall_log_enabled", False):
        flag("SBOX-007", "LOW", 5, "Immutable syscall and egress audit logging is disabled.")

    return {
        "audit": "Zero-Trust AI Agent Sandbox & SSRF",
        "rules_checked": len(SBOX_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("snapshot", "both"):
        reports.append(audit_snapshot_finops(cfg))
    if mode in ("sandbox", "both"):
        reports.append(audit_agent_sandbox(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "SnapSandbox102",
        "cli_number": 72,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 766,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "public_snapshots_count": 0,
        "kms_cmk_encryption_enforced": True,
        "orphaned_snapshots_count": 2,
        "max_snapshot_retention_days": 30,
        "cold_archive_tier_enabled": True,
        "dlm_lifecycle_policy_active": True,
        "cost_allocation_tags_enforced": True,
        "imdsv2_required": True,
        "egress_metadata_blocked": True,
        "readonly_rootfs": True,
        "seccomp_profile_strict": True,
        "host_docker_socket_mounted": False,
        "ephemeral_ttl_seconds": 300,
        "audit_syscall_log_enabled": True,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS" and res_ok["cumulative_core_rules"] == 766)

    for k, val, rid in [
        ("public_snapshots_count", 3, "SNAP-001"),
        ("kms_cmk_encryption_enforced", False, "SNAP-002"),
        ("orphaned_snapshots_count", 150, "SNAP-003"),
        ("cold_archive_tier_enabled", False, "SNAP-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "snapshot")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("imdsv2_required", False, "SBOX-001"),
        ("egress_metadata_blocked", False, "SBOX-002"),
        ("readonly_rootfs", False, "SBOX-003"),
        ("host_docker_socket_mounted", True, "SBOX-005"),
        ("ephemeral_ttl_seconds", 3600, "SBOX-006"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "sandbox")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | SnapSandbox102 v{VERSION} (CLI #72 | 14 Core Rules: SNAP-001..007 + SBOX-001..007 -> 766 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="SnapSandbox102 CLI #72 (766 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["snapshot", "sandbox", "both"], default="both")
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
