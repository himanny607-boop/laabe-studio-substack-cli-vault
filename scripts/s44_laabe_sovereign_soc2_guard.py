#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 44): EU Sovereign Cloud FIPS 140-3 HSM, HIPAA Technical Safeguards & SOC 2 Type II
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeSovereignSOC2Guard -- Zero-Dependency Pure Python 3 Auditor (v4.4.0)
Enforces 6 EU Sovereign Cloud HSM, HIPAA Technical Safeguard & SOC2 Type II rules.
Outputs native SARIF 2.1.0 and ships with executable --self-test verification.
"""
import argparse
import hashlib
import json
import sys

RULES = [
    {
        "id": "SOV-001",
        "name": "FIPSNonExtractableHSMLock",
        "severity": "error",
        "short": "FIPS 140-3 HSM master keys must enforce CKA_EXTRACTABLE=false and CKA_WRAP_WITH_TRUSTED=true.",
        "control_ref": "EU Sovereign Cloud / FIPS 140-3 L3"
    },
    {
        "id": "SOV-002",
        "name": "SovereignKMSGeoFenceBoundary",
        "severity": "error",
        "short": "KMS key policies must restrict principals to approved EEA/sovereign regions with explicit RequestedRegion conditions.",
        "control_ref": "GDPR Art. 44 / Sovereign Residency"
    },
    {
        "id": "SOC2-003",
        "name": "ImmutableWORMEvidenceComplianceMode",
        "severity": "error",
        "short": "SOC2 Type II evidence buckets must enforce S3 Object Lock COMPLIANCE mode (never GOVERNANCE override).",
        "control_ref": "AICPA SOC2 CC6.1 / CC7.2"
    },
    {
        "id": "SOC2-004",
        "name": "MerkleAuditChainContinuity",
        "severity": "error",
        "short": "Continuous SOC2 evidence blocks must preserve an unbroken SHA-256 parent-hash chain with zero collection gaps.",
        "control_ref": "AICPA SOC2 CC7.2 / CC7.3"
    },
    {
        "id": "HIPAA-005",
        "name": "HIPAAPHIEncryptionAndBAAEnforced",
        "severity": "error",
        "short": "Clinical PHI datastores must enforce AES-256 CMK encryption, active BAA flag, and 6-year audit log retention.",
        "control_ref": "HIPAA 45 CFR 164.312(a)(2)(iv) & (b)"
    },
    {
        "id": "SOV-006",
        "name": "StrictSovereignEgressResidency",
        "severity": "error",
        "short": "Sovereign cloud VPC route tables must forbid non-EEA egress relays and unapproved temporary route exemptions.",
        "control_ref": "EU Sovereign Cloud Network Isolation"
    },
]


def verify_merkle_chain(blocks):
    if not blocks:
        return False, "Empty SOC2 evidence chain."
    prev_hash = None
    for idx, blk in enumerate(blocks):
        if idx > 0 and blk.get("prev_hash") != prev_hash:
            return False, f"Block {blk.get('id')} prev_hash mismatch (broken Merkle continuity)."
        payload = f"{blk.get('id')}|{blk.get('prev_hash')}|{blk.get('payload')}"
        expected = hashlib.sha256(payload.encode("ascii")).hexdigest()
        if blk.get("hash") != expected:
            return False, f"Block {blk.get('id')} SHA-256 digest tampered."
        prev_hash = expected
    return True, "OK"


def audit_sovereign_snapshot(snapshot):
    findings = []

    # Rule 1: FIPS 140-3 HSM CKA_EXTRACTABLE & CKA_WRAP_WITH_TRUSTED
    hsm = snapshot.get("hsm", {})
    key_id = hsm.get("key_id", "unknown-hsm-key")
    if bool(hsm.get("cka_extractable", True)) or (not bool(hsm.get("cka_wrap_with_trusted", False))):
        findings.append({
            "ruleId": "SOV-001",
            "level": "error",
            "message": f"HSM key '{key_id}' violates FIPS non-extractable policy (CKA_EXTRACTABLE={hsm.get('cka_extractable')}, CKA_WRAP_WITH_TRUSTED={hsm.get('cka_wrap_with_trusted')}).",
            "location": f"hsm/{key_id}/pkcs11"
        })

    # Rule 2: KMS Sovereign Region Geo-Fence
    kms = snapshot.get("kms_policy", {})
    allowed_regions = set(kms.get("allowed_regions", []))
    req_region = kms.get("requested_region_condition", "")
    ext_principals = [
        p for p in kms.get("external_principals", [])
        if "shadow" in p.lower() or "us-east" in p.lower()
    ]
    if (not req_region) or (req_region not in allowed_regions) or ext_principals:
        findings.append({
            "ruleId": "SOV-002",
            "level": "error",
            "message": f"KMS policy lacks valid EEA sovereign geo-fence (condition='{req_region}', rogue_principals={ext_principals}).",
            "location": f"kms/{key_id}/policy"
        })

    # Rule 3: SOC2 WORM Object Lock COMPLIANCE Mode
    worm = snapshot.get("soc2_worm_bucket", {})
    lock_mode = str(worm.get("object_lock_mode", "")).upper()
    retention_days = int(worm.get("retention_days", 0))
    if lock_mode != "COMPLIANCE" or retention_days < 365:
        findings.append({
            "ruleId": "SOC2-003",
            "level": "error",
            "message": f"SOC2 evidence bucket '{worm.get('bucket', 'unknown')}' uses mode='{lock_mode}' (retention={retention_days}d); COMPLIANCE >= 365d required.",
            "location": f"soc2/{worm.get('bucket', 'unknown')}/object-lock"
        })

    # Rule 4: Continuous SOC2 Merkle Evidence Chain
    ok_chain, chain_msg = verify_merkle_chain(snapshot.get("soc2_evidence_chain", []))
    if not ok_chain:
        findings.append({
            "ruleId": "SOC2-004",
            "level": "error",
            "message": f"SOC2 Merkle audit chain integrity failure: {chain_msg}",
            "location": "soc2/merkle-chain"
        })

    # Rule 5: HIPAA PHI Encryption, BAA & 6-Year Log Retention
    hipaa = snapshot.get("hipaa_datastore", {})
    if (
        hipaa.get("encryption_algo") != "AES-256-GCM-CMK"
        or not bool(hipaa.get("baa_executed", False))
        or int(hipaa.get("audit_retention_years", 0)) < 6
    ):
        findings.append({
            "ruleId": "HIPAA-005",
            "level": "error",
            "message": f"HIPAA technical safeguard violation on '{hipaa.get('store_id', 'unknown')}' (algo={hipaa.get('encryption_algo')}, baa={hipaa.get('baa_executed')}, retention_yrs={hipaa.get('audit_retention_years')}).",
            "location": f"hipaa/{hipaa.get('store_id', 'unknown')}"
        })

    # Rule 6: Sovereign Egress Residency Lockdown
    egress = snapshot.get("network_egress", {})
    allowed_asns = set(egress.get("allowed_eea_asns", []))
    active_asns = set(egress.get("active_egress_asns", []))
    exemptions = egress.get("temporary_route_exemptions", [])
    rogue_asns = sorted(active_asns - allowed_asns)
    if rogue_asns or exemptions:
        findings.append({
            "ruleId": "SOV-006",
            "level": "error",
            "message": f"Sovereign egress residency breach (non_eea_asns={rogue_asns}, route_exemptions={exemptions}).",
            "location": "network/sovereign-egress"
        })

    return findings


def build_sarif(findings):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeSovereignSOC2Guard",
                        "version": "4.4.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "properties": {"controlRef": r["control_ref"]}
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["ruleId"],
                        "level": f["level"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["location"]}
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def make_valid_chain():
    b1_payload = "block-44091|GENESIS|CC6.1-HSM-LOCK-OK"
    h1 = hashlib.sha256(b1_payload.encode("ascii")).hexdigest()
    b2_payload = f"block-44092|{h1}|CC7.2-WORM-CHECK-OK"
    h2 = hashlib.sha256(b2_payload.encode("ascii")).hexdigest()
    return [
        {"id": "block-44091", "prev_hash": "GENESIS", "payload": "CC6.1-HSM-LOCK-OK", "hash": h1},
        {"id": "block-44092", "prev_hash": h1, "payload": "CC7.2-WORM-CHECK-OK", "hash": h2},
    ]


def run_self_test():
    vulnerable_snapshot = {
        "hsm": {
            "key_id": "cmk-eu-phi-master-09",
            "cka_extractable": True,
            "cka_wrap_with_trusted": False
        },
        "kms_policy": {
            "allowed_regions": ["eu-central-1", "eu-west-3"],
            "requested_region_condition": "",
            "external_principals": ["arn:aws:iam::992044118820:role/us-east-shadow-relay"]
        },
        "soc2_worm_bucket": {
            "bucket": "eu-soc2-worm-evidence",
            "object_lock_mode": "GOVERNANCE",
            "retention_days": 90
        },
        "soc2_evidence_chain": [
            {"id": "block-44091", "prev_hash": "GENESIS", "payload": "CC6.1-OK", "hash": "deadbeef"},
            {"id": "block-44092", "prev_hash": "forged-parent", "payload": "CC7.2-FAKE", "hash": "cafebabe"}
        ],
        "hipaa_datastore": {
            "store_id": "clinical-eu-mirror",
            "encryption_algo": "AES-128-CBC",
            "baa_executed": False,
            "audit_retention_years": 2
        },
        "network_egress": {
            "allowed_eea_asns": ["AS-DE-FRA-SOV01", "AS-FR-PAR-SOV02"],
            "active_egress_asns": ["AS-DE-FRA-SOV01", "AS-US-VA-ASHBURN"],
            "temporary_route_exemptions": ["RTB-EXEMPT-99"]
        }
    }

    hardened_snapshot = {
        "hsm": {
            "key_id": "cmk-eu-phi-master-09",
            "cka_extractable": False,
            "cka_wrap_with_trusted": True
        },
        "kms_policy": {
            "allowed_regions": ["eu-central-1", "eu-west-3"],
            "requested_region_condition": "eu-central-1",
            "external_principals": []
        },
        "soc2_worm_bucket": {
            "bucket": "eu-soc2-worm-evidence",
            "object_lock_mode": "COMPLIANCE",
            "retention_days": 2190
        },
        "soc2_evidence_chain": make_valid_chain(),
        "hipaa_datastore": {
            "store_id": "clinical-eu-mirror",
            "encryption_algo": "AES-256-GCM-CMK",
            "baa_executed": True,
            "audit_retention_years": 6
        },
        "network_egress": {
            "allowed_eea_asns": ["AS-DE-FRA-SOV01", "AS-FR-PAR-SOV02"],
            "active_egress_asns": ["AS-DE-FRA-SOV01"],
            "temporary_route_exemptions": []
        }
    }

    vuln_findings = audit_sovereign_snapshot(vulnerable_snapshot)
    hard_findings = audit_sovereign_snapshot(hardened_snapshot)
    sarif = build_sarif(vuln_findings)

    expected_ids = {r["id"] for r in RULES}
    found_ids = {f["ruleId"] for f in vuln_findings}
    assert found_ids == expected_ids, f"Rule coverage mismatch: {found_ids} vs {expected_ids}"
    assert len(hard_findings) == 0, f"Unexpected false positives on hardened baseline: {hard_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    print("SELF-TEST PASS: 6 findings across 6/6 core rules (0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules).")


def main():
    parser = argparse.ArgumentParser(description="LaabeSovereignSOC2Guard v4.4.0 -- Sovereign HSM, HIPAA & SOC2 Auditor")
    parser.add_argument("--input", help="Path to JSON sovereign cloud posture snapshot")
    parser.add_argument("--sarif-out", help="Write SARIF 2.1.0 output JSON to path")
    parser.add_argument("--self-test", action="store_true", help="Run built-in vulnerable + hardened verification suite")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.input:
        parser.error("Provide --input <snapshot.json> or --self-test")

    with open(args.input, "r", encoding="utf-8") as f:
        snapshot = json.load(f)
    findings = audit_sovereign_snapshot(snapshot)
    sarif = build_sarif(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
