#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 50): Enterprise DevSecOps, Databricks Unity Catalog, GitLab CI & ArgoCD GitOps
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeEmpireGuard50 v5.0.0 -- Zero-Dependency Enterprise DevSecOps, Unity Catalog & GitOps Auditor
Publisher: Laabe Studio / QuanTong Master Inc (Substack Season 50, Issue #181)
Outputs structured JSON or SARIF 2.1.0 for CI/CD security gates.
"""
import argparse
import hashlib
import json
import sys

TOOL_NAME = "LaabeEmpireGuard50"
TOOL_VERSION = "5.0.0"

RULES = {
    "UC-001": {
        "id": "UC-001",
        "name": "UnityCatalogWildcardGrant",
        "severity": "error",
        "short": "Unity Catalog grants ALL PRIVILEGES or wildcard access on catalog/schema to automation groups.",
    },
    "DLT-002": {
        "id": "DLT-002",
        "name": "DeltaSharingUnboundedToken",
        "severity": "error",
        "short": "Delta Sharing recipient uses excessive token TTL (>30 days) or lacks IP access list.",
    },
    "GLR-003": {
        "id": "GLR-003",
        "name": "GitLabRunnerPrivilegedOrUnprotected",
        "severity": "error",
        "short": "GitLab Runner enables privileged mode, mounts docker.sock, or runs untagged/unprotected jobs.",
    },
    "ARGO-004": {
        "id": "ARGO-004",
        "name": "ArgoCDUnsignedOrWildcardSync",
        "severity": "error",
        "short": "ArgoCD Application disables GPG verification, disables prune, or grants wildcard cluster resources.",
    },
    "SBOM-005": {
        "id": "SBOM-005",
        "name": "SbomDigestMismatchOrUnsigned",
        "severity": "error",
        "short": "Container image lacks Cosign attestation or runtime SHA-256 diverges from CycloneDX SBOM.",
    },
    "SOV-006": {
        "id": "SOV-006",
        "name": "SovereignAuditSealInvalid",
        "severity": "error",
        "short": "Sovereign ledger Merkle seal is missing KMS signature or fails deterministic digest verification.",
    },
}


def audit_bundle(cfg):
    findings = []

    def add(rule_id, resource, message):
        findings.append({
            "rule_id": rule_id,
            "severity": RULES[rule_id]["severity"],
            "resource": resource,
            "message": message,
        })

    # UC-001: Databricks Unity Catalog grant audit
    for g in cfg.get("unity_catalog_grants", []):
        privs = {p.upper() for p in g.get("privileges", [])}
        if "ALL PRIVILEGES" in privs or "*" in privs or g.get("principal", "").startswith("group:all"):
            add("UC-001", g.get("catalog", "unknown"), f"Broad privilege {sorted(privs)} granted to {g.get('principal')}")

    # DLT-002: Delta Sharing recipient ACL & TTL audit
    for r in cfg.get("delta_sharing_recipients", []):
        ttl = int(r.get("token_ttl_days", 9999))
        ips = r.get("ip_access_list", [])
        if ttl > 30 or not ips:
            add("DLT-002", r.get("name", "unknown"), f"Recipient ttl={ttl}d ip_acl_count={len(ips)}")

    # GLR-003: GitLab Runner isolation audit
    for runner in cfg.get("gitlab_runners", []):
        vols = runner.get("volumes", [])
        sock = any("docker.sock" in v for v in vols)
        if runner.get("privileged") or sock or (not runner.get("protected", False)) or runner.get("run_untagged", False):
            add("GLR-003", runner.get("name", "unknown"), "Privileged/unprotected runner or docker.sock exposure")

    # ARGO-004: ArgoCD GitOps sync & RBAC audit
    for app in cfg.get("argocd_applications", []):
        if (not app.get("gpg_verify", False)) or (not app.get("prune", False)) or app.get("cluster_wildcard", False):
            add("ARGO-004", app.get("name", "unknown"), "ArgoCD app disables GPG/prune or allows cluster wildcard")

    # SBOM-005: CycloneDX SBOM & Cosign digest verification
    for img in cfg.get("sbom_attestations", []):
        if (not img.get("cosign_verified", False)) or (img.get("expected_sha256") != img.get("runtime_sha256")):
            add("SBOM-005", img.get("image", "unknown"), "Unsigned image or SBOM SHA-256 digest mismatch")

    # SOV-006: Sovereign ledger KMS Merkle seal check
    for seal in cfg.get("sovereign_seals", []):
        payload = str(seal.get("merkle_root", "")).encode("ascii")
        expected = hashlib.sha256(payload).hexdigest()
        if (not seal.get("kms_signed", False)) or (seal.get("seal_digest") != expected):
            add("SOV-006", seal.get("ledger", "unknown"), "Missing KMS signature or invalid Merkle seal digest")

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
                        "version": TOOL_VERSION,
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                            }
                            for r in RULES.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": f["severity"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["resource"]}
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
    valid_root = "empire-900-block-50915-clean"
    valid_digest = hashlib.sha256(valid_root.encode("ascii")).hexdigest()

    vulnerable_sample = {
        "unity_catalog_grants": [
            {"catalog": "sovereign_ledger", "principal": "release_automation", "privileges": ["ALL PRIVILEGES"]},
            {"catalog": "treasury_gold", "principal": "group:all_contractors", "privileges": ["SELECT"]},
        ],
        "delta_sharing_recipients": [
            {"name": "ext_partner_50", "token_ttl_days": 3650, "ip_access_list": []},
        ],
        "gitlab_runners": [
            {"name": "runner-09-sovereign", "privileged": True, "protected": False, "run_untagged": True, "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
            {"name": "runner-12-staging", "privileged": False, "protected": False, "run_untagged": True, "volumes": []},
        ],
        "argocd_applications": [
            {"name": "ledger-gateway", "gpg_verify": False, "prune": False, "cluster_wildcard": True},
        ],
        "sbom_attestations": [
            {"image": "registry.empire/ledger-exporter:5.0.0", "cosign_verified": False, "expected_sha256": "9f44c0d1", "runtime_sha256": "4c19a7bb"},
        ],
        "sovereign_seals": [
            {"ledger": "vault-900", "kms_signed": False, "merkle_root": "tampered-50914", "seal_digest": "deadbeef"},
        ],
    }

    hardened_sample = {
        "unity_catalog_grants": [
            {"catalog": "sovereign_ledger", "principal": "svc_readonly_audit", "privileges": ["SELECT"]},
        ],
        "delta_sharing_recipients": [
            {"name": "verified_clearing_node", "token_ttl_days": 1, "ip_access_list": ["198.51.100.10/32"]},
        ],
        "gitlab_runners": [
            {"name": "runner-prod-rootless", "privileged": False, "protected": True, "run_untagged": False, "volumes": ["/cache"]},
        ],
        "argocd_applications": [
            {"name": "ledger-gateway", "gpg_verify": True, "prune": True, "cluster_wildcard": False},
        ],
        "sbom_attestations": [
            {"image": "registry.empire/ledger-exporter:5.0.1", "cosign_verified": True, "expected_sha256": "abc123", "runtime_sha256": "abc123"},
        ],
        "sovereign_seals": [
            {"ledger": "vault-900", "kms_signed": True, "merkle_root": valid_root, "seal_digest": valid_digest},
        ],
    }

    vuln_findings = audit_bundle(vulnerable_sample)
    clean_findings = audit_bundle(hardened_sample)
    triggered_rules = {f["rule_id"] for f in vuln_findings}
    sarif = to_sarif(vuln_findings)

    assert len(triggered_rules) == len(RULES), f"Missing rules: {set(RULES) - triggered_rules}"
    assert len(clean_findings) == 0, f"Unexpected false positives: {clean_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(vuln_findings)
    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{TOOL_VERSION} detected {len(vuln_findings)} findings across "
        f"{len(triggered_rules)}/{len(RULES)} core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid ({len(RULES)} rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{TOOL_VERSION}")
    parser.add_argument("--input", help="Path to JSON configuration bundle")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 output")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())
    if not args.input:
        parser.error("Provide --input <file.json> or --self-test")
    with open(args.input, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    findings = audit_bundle(cfg)
    out = to_sarif(findings) if args.sarif else {"tool": TOOL_NAME, "version": TOOL_VERSION, "findings": findings}
    print(json.dumps(out, indent=2))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
