#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 39): Multi-Region Disaster Recovery (RTO/RPO) & S3 Object Lock Immutable Backups
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
Multi-Region Disaster Recovery (RTO/RPO) & Object Lock Immutable Backup Auditor
Zero-Dependency Pure Python 3 Standard Library | SARIF 2.1.0 Output | Built-in --self-test
Published in Laabe Studio Engineering Dispatch -- Substack Issue #137 (2028-04-11)
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

TOOL_NAME = "LaabeMultiRegionDRGuard"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: Dict[str, Dict[str, str]] = {
    "DR001": {
        "name": "MissingComplianceObjectLock",
        "level": "error",
        "short": "Backup vault lacks Object Lock COMPLIANCE mode or minimum retention window",
        "help": "Enable WORM Object Lock in COMPLIANCE mode with retention_days >= min_retention_days (default 30) to block ransomware deletion.",
    },
    "DR002": {
        "name": "MissingCrossRegionReplication",
        "level": "error",
        "short": "Backup vault has no isolated cross-region disaster recovery replica",
        "help": "Configure asynchronous or continuous replication to a distinct geographic DR region (dr_region != primary_region).",
    },
    "DR003": {
        "name": "RpoSlaViolation",
        "level": "error",
        "short": "Measured RPO exceeds declared recovery point objective SLA",
        "help": "Tighten snapshot cadence or continuous journal replication until actual_rpo_minutes <= target_rpo_minutes.",
    },
    "DR004": {
        "name": "RtoSlaViolation",
        "level": "error",
        "short": "Measured RTO exceeds declared recovery time objective SLA",
        "help": "Pre-warm standby infrastructure and automate failover runbooks until measured_rto_minutes <= target_rto_minutes.",
    },
    "DR005": {
        "name": "MissingIndependentDrKmsKey",
        "level": "warning",
        "short": "DR replica lacks an independent region-local KMS CMK",
        "help": "Encrypt DR backups with a dedicated KMS Customer-Managed Key hosted inside dr_region to avoid cross-region blast radius.",
    },
    "DR006": {
        "name": "StaleOrUnverifiedRestoreDrill",
        "level": "warning",
        "short": "Restore drill is stale (> 90 days) or lacks cryptographic checksum verification",
        "help": "Execute automated restore drills at least every 90 days and verify SHA-256 restore checksums.",
    },
}


def audit_dr_manifest(manifest: Dict[str, Any], source_uri: str = "dr_manifest.json") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    policy = manifest.get("policy", {})
    min_retention_days = int(policy.get("min_retention_days", 30))
    max_drill_age_days = int(policy.get("max_restore_drill_age_days", 90))

    for idx, vault in enumerate(manifest.get("vaults", [])):
        vname = str(vault.get("name", f"vault-{idx}"))
        primary_region = str(vault.get("primary_region", ""))
        dr_region = str(vault.get("dr_region", ""))
        lock = vault.get("object_lock", {})

        # DR001: WORM Object Lock COMPLIANCE mode + retention days
        lock_enabled = bool(lock.get("enabled", False))
        lock_mode = str(lock.get("mode", "NONE")).upper()
        retention_days = int(lock.get("retention_days", 0))
        if (not lock_enabled) or (lock_mode != "COMPLIANCE") or (retention_days < min_retention_days):
            findings.append({
                "ruleId": "DR001",
                "level": RULES["DR001"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' Object Lock non-compliant: enabled={lock_enabled}, "
                    f"mode={lock_mode}, retention_days={retention_days} (required COMPLIANCE >= {min_retention_days}d)."
                ),
            })

        # DR002: Cross-region replication to distinct DR region
        crr = bool(vault.get("cross_region_replication", False))
        if (not crr) or (not dr_region) or (dr_region == primary_region):
            findings.append({
                "ruleId": "DR002",
                "level": RULES["DR002"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' lacks isolated cross-region replication "
                    f"(crr={crr}, primary='{primary_region}', dr='{dr_region}')."
                ),
            })

        # DR003: RPO SLA check
        target_rpo = float(vault.get("target_rpo_minutes", 15))
        actual_rpo = float(vault.get("actual_rpo_minutes", 9999))
        if actual_rpo > target_rpo:
            findings.append({
                "ruleId": "DR003",
                "level": RULES["DR003"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' violates RPO SLA: actual {actual_rpo:.1f} min > target {target_rpo:.1f} min."
                ),
            })

        # DR004: RTO SLA check
        target_rto = float(vault.get("target_rto_minutes", 60))
        measured_rto = float(vault.get("measured_rto_minutes", 9999))
        if measured_rto > target_rto:
            findings.append({
                "ruleId": "DR004",
                "level": RULES["DR004"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' violates RTO SLA: measured {measured_rto:.1f} min > target {target_rto:.1f} min."
                ),
            })

        # DR005: Independent DR KMS CMK
        primary_kms = str(vault.get("primary_kms_key_arn", ""))
        dr_kms = str(vault.get("dr_kms_key_arn", ""))
        if (not dr_kms) or (dr_kms == primary_kms) or (dr_region and f":{dr_region}:" not in dr_kms):
            findings.append({
                "ruleId": "DR005",
                "level": RULES["DR005"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' DR replica does not use an independent regional KMS CMK in '{dr_region}'."
                ),
            })

        # DR006: Restore drill freshness & checksum verification
        drill_age = int(vault.get("last_verified_restore_days_ago", 999))
        checksum_ok = bool(vault.get("restore_checksum_verified", False))
        if (drill_age > max_drill_age_days) or (not checksum_ok):
            findings.append({
                "ruleId": "DR006",
                "level": RULES["DR006"]["level"],
                "vault": vname,
                "uri": source_uri,
                "message": (
                    f"Vault '{vname}' restore drill stale or unverified: age={drill_age}d "
                    f"(max {max_drill_age_days}d), checksum_verified={checksum_ok}."
                ),
            })

    return findings


def to_sarif_210(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    rules_arr = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": meta["level"]},
        }
        for rid, meta in RULES.items()
    ]
    results_arr = [
        {
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["uri"]},
                    }
                }
            ],
            "properties": {"vault": f["vault"]},
        }
        for f in findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def run_self_test() -> int:
    vulnerable_manifest = {
        "policy": {"min_retention_days": 30, "max_restore_drill_age_days": 90},
        "vaults": [
            {
                "name": "prod-ledger-backup-vuln",
                "primary_region": "us-east-1",
                "dr_region": "us-east-1",
                "cross_region_replication": False,
                "object_lock": {"enabled": True, "mode": "GOVERNANCE", "retention_days": 7},
                "target_rpo_minutes": 15,
                "actual_rpo_minutes": 45,
                "target_rto_minutes": 60,
                "measured_rto_minutes": 140,
                "primary_kms_key_arn": "arn:aws:kms:us-east-1:111122223333:key/primary-1",
                "dr_kms_key_arn": "arn:aws:kms:us-east-1:111122223333:key/primary-1",
                "last_verified_restore_days_ago": 182,
                "restore_checksum_verified": False,
            }
        ],
    }
    hardened_manifest = {
        "policy": {"min_retention_days": 30, "max_restore_drill_age_days": 90},
        "vaults": [
            {
                "name": "prod-ledger-backup-hardened",
                "primary_region": "us-east-1",
                "dr_region": "us-west-2",
                "cross_region_replication": True,
                "object_lock": {"enabled": True, "mode": "COMPLIANCE", "retention_days": 90},
                "target_rpo_minutes": 15,
                "actual_rpo_minutes": 5,
                "target_rto_minutes": 60,
                "measured_rto_minutes": 28,
                "primary_kms_key_arn": "arn:aws:kms:us-east-1:111122223333:key/primary-1",
                "dr_kms_key_arn": "arn:aws:kms:us-west-2:111122223333:key/dr-west-2",
                "last_verified_restore_days_ago": 14,
                "restore_checksum_verified": True,
            }
        ],
    }

    vuln_findings = audit_dr_manifest(vulnerable_manifest, "vuln_dr_manifest.json")
    clean_findings = audit_dr_manifest(hardened_manifest, "hardened_dr_manifest.json")
    sarif = to_sarif_210(vuln_findings)

    rule_ids_hit = sorted({f["ruleId"] for f in vuln_findings})
    expected_rules = sorted(RULES.keys())
    assert rule_ids_hit == expected_rules, f"Expected {expected_rules}, got {rule_ids_hit}"
    assert len(vuln_findings) == 6, f"Expected 6 findings, got {len(vuln_findings)}"
    assert len(clean_findings) == 0, f"False positives on hardened baseline: {clean_findings}"
    assert sarif["version"] == "2.1.0", "Invalid SARIF version"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6, "Invalid SARIF rules count"
    assert len(sarif["runs"][0]["results"]) == 6, "Invalid SARIF results count"

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across {len(rule_ids_hit)}/{len(expected_rules)} core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid ({len(expected_rules)} rules)."
    )
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-Region DR RTO/RPO & Object Lock SARIF 2.1.0 Auditor")
    parser.add_argument("manifest", nargs="?", help="Path to DR JSON manifest")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 JSON report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in vulnerability & baseline verification")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.manifest:
        parser.error("Provide a DR manifest path or pass --self-test")

    with open(args.manifest, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    findings = audit_dr_manifest(data, args.manifest)
    sarif = to_sarif_210(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as out:
            json.dump(sarif, out, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    return 1 if any(f["level"] == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
