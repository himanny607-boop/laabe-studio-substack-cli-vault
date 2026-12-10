#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 52): HashiCorp Vault HCL/PKI, ClickHouse / Vector & OpenSearch RBAC Security
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""LaabeVaultSealGuard52 v5.2.0 -- Pure-Python Zero-Dependency Security Auditor
Audits HashiCorp Vault HCL policies, Vault PKI role configs, ClickHouse users.xml,
Vector.dev VRL pipelines, OpenSearch roles_mapping.yml, and Vault server seal/audit configs.
Emits JSON or SARIF 2.1.0 with zero third-party dependencies.
"""
import argparse
import json
import re
import sys

VERSION = "5.2.0"
TOOL_NAME = "LaabeVaultSealGuard52"

RULES = [
    {
        "id": "VS52-001",
        "name": "VaultHclWildcardOrphanRoot",
        "severity": "error",
        "shortDescription": "Vault HCL policy grants wildcard sudo/create-orphan or root-equivalent path access.",
        "remediation": "Remove sudo and auth/token/create-orphan capabilities; scope paths to explicit leaf roles."
    },
    {
        "id": "VS52-002",
        "name": "VaultPkiWildcardRoleDrift",
        "severity": "error",
        "shortDescription": "Vault PKI role enables allow_any_name, disables enforce_hostnames, or allows excessive max_ttl.",
        "remediation": "Set allow_any_name=false, enforce_hostnames=true, pin allowed_domains, and cap max_ttl <= 72h."
    },
    {
        "id": "VS52-003",
        "name": "ClickHouseDefaultUserOpenAccess",
        "severity": "error",
        "shortDescription": "ClickHouse default user allows empty password or unrestricted ::/0 / 0.0.0.0/0 network access.",
        "remediation": "Set SHA-256 password on default (or remove default), restrict networks to internal CIDR, enable TLS."
    },
    {
        "id": "VS52-004",
        "name": "VectorPipelineUnredactedPiiSink",
        "severity": "warning",
        "shortDescription": "Vector.dev telemetry pipeline ships billing/PII stream to external sink without VRL redaction.",
        "remediation": "Insert a remap/VRL transform calling redact() before external sinks and pin trusted endpoint hosts."
    },
    {
        "id": "VS52-005",
        "name": "OpenSearchAllAccessRoleDrift",
        "severity": "error",
        "shortDescription": "OpenSearch roles_mapping.yml binds all_access or security_manager to wildcard or contractor groups.",
        "remediation": "Remove contractor/wildcard backend_roles from all_access and enforce immutable GitOps securityadmin sync."
    },
    {
        "id": "VS52-006",
        "name": "VaultServerTlsOrAuditDisabled",
        "severity": "error",
        "shortDescription": "Vault server config disables TLS (tls_disable=1/true) or omits persistent audit logging.",
        "remediation": "Enforce tls_disable=false with mTLS listener certificates and enable dual file+syslog audit devices."
    },
]


def _add(findings, rule_id, target, message, line=1):
    meta = next(r for r in RULES if r["id"] == rule_id)
    findings.append({
        "ruleId": rule_id,
        "ruleName": meta["name"],
        "severity": meta["severity"],
        "target": target,
        "line": line,
        "message": message,
        "remediation": meta["remediation"],
    })


def audit_bundle(artifacts):
    findings = []

    hcl = artifacts.get("vault_policy_hcl", "")
    if hcl:
        if re.search(r"auth/token/create-orphan", hcl) or re.search(r"capabilities\s*=\s*\[[^\]]*\"sudo\"", hcl):
            _add(findings, "VS52-001", "vault_policy.hcl", "Policy grants sudo or orphan token creation capability.", 2)
        if re.search(r'path\s+"\*"', hcl) or re.search(r'path\s+"pki[^"]*/roles/\*"', hcl):
            _add(findings, "VS52-001", "vault_policy.hcl", "Wildcard PKI role or root path grant detected in Vault HCL.", 1)

    pki = artifacts.get("vault_pki_role", {})
    if pki:
        if pki.get("allow_any_name") is True:
            _add(findings, "VS52-002", "vault_pki_role.json", "PKI role has allow_any_name=true (arbitrary CN minting).", 1)
        if pki.get("enforce_hostnames") is False:
            _add(findings, "VS52-002", "vault_pki_role.json", "PKI role disables enforce_hostnames.", 2)
        max_ttl_h = int(pki.get("max_ttl_hours", 24))
        if max_ttl_h > 72:
            _add(findings, "VS52-002", "vault_pki_role.json", f"PKI role max_ttl_hours={max_ttl_h} exceeds 72h limit.", 3)

    ch_xml = artifacts.get("clickhouse_users_xml", "")
    if ch_xml:
        if re.search(r"<password\s*></password>|<password\s*/>", ch_xml):
            _add(findings, "VS52-003", "clickhouse/users.xml", "ClickHouse user configured with empty <password> element.", 3)
        if re.search(r"<ip>\s*(::/0|0\.0\.0\.0/0)\s*</ip>", ch_xml):
            _add(findings, "VS52-003", "clickhouse/users.xml", "ClickHouse network ACL allows unrestricted ::/0 or 0.0.0.0/0.", 4)

    vec_toml = artifacts.get("vector_pipeline_toml", "")
    if vec_toml:
        has_sink = bool(re.search(r"\[sinks\.[^\]]+\]", vec_toml))
        has_redact = bool(re.search(r"redact\s*\(|type\s*=\s*\"remap\"", vec_toml))
        if has_sink and not has_redact:
            _add(findings, "VS52-004", "vector/pipeline.toml", "External sink configured without VRL redact() transform.", 5)

    os_yml = artifacts.get("opensearch_roles_mapping_yml", "")
    if os_yml:
        if re.search(r"all_access:[\s\S]*?(contractor|\*)", os_yml):
            _add(findings, "VS52-005", "opensearch/roles_mapping.yml", "OpenSearch all_access mapped to contractor or wildcard role.", 2)

    srv_hcl = artifacts.get("vault_server_hcl", "")
    if srv_hcl:
        if re.search(r"tls_disable\s*=\s*(1|true|\"true\")", srv_hcl, re.I):
            _add(findings, "VS52-006", "vault_server.hcl", "Vault TCP listener has tls_disable enabled.", 2)
        if "audit_device" not in srv_hcl:
            _add(findings, "VS52-006", "vault_server.hcl", "Vault server config lacks explicit audit_device declaration.", 4)

    return findings


def to_sarif(findings):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["shortDescription"]},
                                "defaultConfiguration": {"level": r["severity"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["ruleId"],
                        "level": f["severity"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["target"]},
                                    "region": {"startLine": f["line"]},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def run_self_test():
    vulnerable_fixture = {
        "vault_policy_hcl": (
            'path "pki_int/roles/*" { capabilities = ["create", "update", "sudo"] }\n'
            'path "auth/token/create-orphan" { capabilities = ["update", "sudo"] }\n'
        ),
        "vault_pki_role": {
            "allow_any_name": True,
            "enforce_hostnames": False,
            "max_ttl_hours": 8760,
        },
        "clickhouse_users_xml": (
            "<yandex><users><default><password></password>"
            "<networks><ip>::/0</ip></networks></default></users></yandex>"
        ),
        "vector_pipeline_toml": (
            '[sources.ch_billing]\ntype = "file"\n'
            '[sinks.archive_offsite_http]\ntype = "http"\n'
            'uri = "https://drop-442.shadow-mirror.invalid/v1/ingest"\n'
        ),
        "opensearch_roles_mapping_yml": (
            "all_access:\n  backend_roles:\n    - admin\n    - contractor_pki_temp\n"
        ),
        "vault_server_hcl": (
            'listener "tcp" { address = "0.0.0.0:8200" tls_disable = true }\n'
        ),
    }

    hardened_fixture = {
        "vault_policy_hcl": (
            'path "pki_int/issue/app-mtls-leaf" { capabilities = ["update"] }\n'
        ),
        "vault_pki_role": {
            "allow_any_name": False,
            "enforce_hostnames": True,
            "allowed_domains": ["svc.internal"],
            "max_ttl_hours": 24,
        },
        "clickhouse_users_xml": (
            "<yandex><users><analytics_ro>"
            "<password_sha256_hex>9f86d081884c7d659a2feaa0c55ad015</password_sha256_hex>"
            "<networks><ip>10.44.0.0/16</ip></networks></analytics_ro></users></yandex>"
        ),
        "vector_pipeline_toml": (
            '[transforms.redact_pii]\ntype = "remap"\nsource = \'.ssn = redact(.ssn, filters: ["pattern"])\'\n'
            '[sinks.internal_siem]\ntype = "http"\nuri = "https://siem.internal/v1/events"\n'
        ),
        "opensearch_roles_mapping_yml": (
            "all_access:\n  backend_roles:\n    - secops_platform_admin\n"
        ),
        "vault_server_hcl": (
            'listener "tcp" { address = "10.44.1.10:8200" tls_disable = false }\n'
            'audit_device "file" { path = "/var/log/vault/audit.log" }\n'
        ),
    }

    vuln_findings = audit_bundle(vulnerable_fixture)
    safe_findings = audit_bundle(hardened_fixture)
    sarif = to_sarif(vuln_findings)

    covered_rules = sorted(set(f["ruleId"] for f in vuln_findings))
    assert len(covered_rules) == 6, f"Expected 6/6 rules triggered, got {covered_rules}"
    assert len(vuln_findings) >= 8, f"Expected >=8 findings, got {len(vuln_findings)}"
    assert len(safe_findings) == 0, f"False positives on hardened baseline: {safe_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6

    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{VERSION} detected {len(vuln_findings)} findings "
        f"across {len(covered_rules)}/6 core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{VERSION} Security Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in vulnerable + hardened self-test suite")
    parser.add_argument("--input-json", help="Path to JSON bundle of Vault/ClickHouse/Vector/OpenSearch configs")
    parser.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 instead of raw JSON")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if args.input_json:
        with open(args.input_json, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
        findings = audit_bundle(bundle)
        out = to_sarif(findings) if args.sarif else {"tool": TOOL_NAME, "version": VERSION, "findings": findings}
        print(json.dumps(out, indent=2))
        sys.exit(1 if findings else 0)

    parser.print_help()
    sys.exit(0)


if __name__ == "__main__":
    main()
