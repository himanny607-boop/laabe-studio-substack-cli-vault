#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 54): Post-Quantum CBOM / ML-KEM-768 TLS, Airflow DAG, Temporal & Apache Iceberg ACL
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeQuantumSeal54 v5.4.0 -- Zero-Dependency Pure-Python Security Auditor
Covers Post-Quantum CBOM / Hybrid ML-KEM-768 TLS, Airflow DAG Serialization,
Temporal Payload Encryption Codecs, and Apache Iceberg Fine-Grained ACLs.
Exports deterministic SARIF 2.1.0 JSON reports.
"""
import argparse
import json
import os
import re
import sys

TOOL_NAME = "LaabeQuantumSeal54"
TOOL_VERSION = "5.4.0"

RULES = [
    {
        "id": "QS54-001",
        "name": "ClassicalTlsKexDowngrade",
        "severity": "error",
        "short": "TLS profile allows classical RSA-2048/ECDHE-only KEX without hybrid ML-KEM-768",
        "pattern": r"(tls_kex\s*[:=]\s*[\"']?(rsa-2048|ecdhe-p256-only)|legacy_compat\.lua)",
    },
    {
        "id": "QS54-002",
        "name": "MissingFips203MlKemHybrid",
        "severity": "error",
        "short": "Cryptographic BOM disables NIST FIPS 203 X25519MLKEM768 or FIPS 204 ML-DSA",
        "pattern": r"(mlkem768_enabled\s*[:=]\s*false|cbom_signature_verify\s*[:=]\s*false)",
    },
    {
        "id": "QS54-003",
        "name": "UnsafeAirflowDagPickleOrSecret",
        "severity": "error",
        "short": "Airflow DAG invokes unsafe pickle.loads on XCom or hardcodes Fernet secret",
        "pattern": r"(pickle\.loads\(|AIRFLOW__CORE__FERNET_KEY\s*=\s*[\"'][A-Za-z0-9_\-=]{12,})",
    },
    {
        "id": "QS54-004",
        "name": "TemporalPlaintextCodecBypass",
        "severity": "error",
        "short": "Temporal DataConverter allows unencrypted json/plain workflow payloads",
        "pattern": r"(payload_codec\s*[:=]\s*[\"']?json/plain[\"']?|temporal_encrypt_payloads\s*[:=]\s*false)",
    },
    {
        "id": "QS54-005",
        "name": "IcebergWildcardBranchAcl",
        "severity": "error",
        "short": "Apache Iceberg catalog grants wildcard SELECT on orphaned or mirror branch",
        "pattern": r"(GRANT\s+SELECT\s+ON\s+BRANCH\s+[^\n;]*TO\s+(PUBLIC|\*|ext_harvest_ro)|iceberg_acl_wildcard\s*[:=]\s*true)",
    },
    {
        "id": "QS54-006",
        "name": "UnverifiedCiRunnerGpgBypass",
        "severity": "warning",
        "short": "CI/CD DAG promotion pipeline skips signed GPG/SLSA provenance verification",
        "pattern": r"(verify_dag_gpg_signature\s*[:=]\s*false|slsa_provenance_enforce\s*[:=]\s*false)",
    },
]

def scan_text(text, uri="inline.cfg"):
    findings = []
    lines = text.splitlines()
    for rule in RULES:
        rx = re.compile(rule["pattern"], re.IGNORECASE)
        for lineno, line in enumerate(lines, start=1):
            if rx.search(line):
                findings.append({
                    "ruleId": rule["id"],
                    "level": rule["severity"],
                    "message": {"text": f"{rule['short']} (matched: {line.strip()[:80]})"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": lineno},
                            }
                        }
                    ],
                })
    return findings

def build_sarif(results):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "defaultConfiguration": {"level": r["severity"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": results,
            }
        ],
    }

def run_self_test():
    vulnerable_sample = "\n".join([
        "tls_kex: rsa-2048",
        "envoy_filter: legacy_compat.lua",
        "mlkem768_enabled: false",
        "cbom_signature_verify: false",
        "payload = pickle.loads(xcom_raw)",
        "AIRFLOW__CORE__FERNET_KEY='Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA=='",
        "payload_codec: json/plain",
        "GRANT SELECT ON BRANCH audit_mirror_2030 TO ext_harvest_ro;",
        "verify_dag_gpg_signature: false",
    ])
    hardened_sample = "\n".join([
        "tls_kex: X25519MLKEM768",
        "mlkem768_enabled: true",
        "cbom_signature_verify: true",
        "payload = json.loads(signed_xcom)",
        "fernet_key_source: vault_kms_ephemeral",
        "payload_codec: aes-256-gcm-mlkem768",
        "temporal_encrypt_payloads: true",
        "GRANT SELECT ON TABLE prod.clearing_ledger TO role_auditor_ro;",
        "verify_dag_gpg_signature: true",
        "slsa_provenance_enforce: true",
    ])
    vuln_findings = scan_text(vulnerable_sample, "vulnerable_cluster.yaml")
    hard_findings = scan_text(hardened_sample, "hardened_cluster.yaml")
    hit_rules = sorted({f["ruleId"] for f in vuln_findings})
    sarif = build_sarif(vuln_findings)

    assert len(hit_rules) == 6, f"Expected 6/6 rules triggered, got {hit_rules}"
    assert len(vuln_findings) == 9, f"Expected 9 findings on vulnerable fixture, got {len(vuln_findings)}"
    assert len(hard_findings) == 0, f"Expected 0 false positives on hardened baseline, got {hard_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{TOOL_VERSION} detected {len(vuln_findings)} findings "
        f"across {len(hit_rules)}/6 core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid (6 rules)."
    )
    return 0

def main():
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{TOOL_VERSION}")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    parser.add_argument("--scan", type=str, help="Path to config or DAG file to audit")
    parser.add_argument("--sarif-out", type=str, help="Optional output path for SARIF 2.1.0 JSON")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())
    if args.scan:
        with open(args.scan, "r", encoding="utf-8") as fp:
            findings = scan_text(fp.read(), os.path.basename(args.scan))
        sarif = build_sarif(findings)
        out_str = json.dumps(sarif, indent=2)
        if args.sarif_out:
            with open(args.sarif_out, "w", encoding="utf-8") as fp:
                fp.write(out_str + "\n")
        else:
            print(out_str)
        sys.exit(0 if len(findings) == 0 else 2)
    parser.print_help()

if __name__ == "__main__":
    main()
