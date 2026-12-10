#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 46): Post-Quantum CBOM, GitHub Actions pull_request_target & Kubernetes NetworkPolicy
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeQuantumPolicyGuard v4.6.0 -- Pure Python Zero-Dependency Auditor
Enforces 6 deterministic rules across:
  1) Post-Quantum Cryptography CBOM & TLS Cutover (PQC-001, PQC-002)
  2) GitHub Actions pull_request_target Supply-Chain Hardening (GHA-001, GHA-002)
  3) Kubernetes NetworkPolicy Egress Isolation (K8S-001, K8S-002)
Emits native SARIF 2.1.0 JSON for GitHub Code Scanning & CI policy gates.
"""

import argparse
import json
import re
import sys

RULES = {
    "PQC-001": {
        "name": "LegacyClassicTlsWithoutHybridPqc",
        "level": "error",
        "desc": "Live gateway or CBOM negotiates RSA-2048 / non-PFS cipher without FIPS 203 ML-KEM hybrid key exchange.",
    },
    "PQC-002": {
        "name": "CbomLiveAttestationDriftOrSkipProbe",
        "level": "error",
        "desc": "CBOM attestation skips live verification (--skip-live-probe) or mismatches deployed certificate algorithm.",
    },
    "GHA-001": {
        "name": "PullRequestTargetUntrustedCheckout",
        "level": "error",
        "desc": "GitHub Actions pull_request_target workflow checks out untrusted pull_request.head.sha or head.ref.",
    },
    "GHA-002": {
        "name": "PullRequestTargetOverPrivilegedToken",
        "level": "warning",
        "desc": "pull_request_target workflow grants write permissions (id-token/contents/packages) without job isolation.",
    },
    "K8S-001": {
        "name": "MissingDefaultDenyEgressNetworkPolicy",
        "level": "error",
        "desc": "Sensitive namespace lacks a default-deny Egress NetworkPolicy blocking unapproved Harvest-Now-Decrypt-Later streams.",
    },
    "K8S-002": {
        "name": "WildcardEgressCidrAllowed",
        "level": "error",
        "desc": "Kubernetes NetworkPolicy permits wildcard 0.0.0.0/0 egress without explicit restricted destination CIDR.",
    },
}

APPROVED_PQC_KEMS = {"X25519MLKEM768", "ML-KEM-768", "ML-KEM-1024", "SecP256r1MLKEM768"}


def audit_snapshot(snapshot):
    findings = []

    def add(rule_id, artifact, message):
        findings.append({
            "ruleId": rule_id,
            "level": RULES[rule_id]["level"],
            "artifact": artifact,
            "message": message,
        })

    # 1. PQC CBOM & TLS Cutover Checks
    cbom = snapshot.get("cbom", {})
    tls = snapshot.get("live_tls", {})
    kem = tls.get("key_exchange", "")
    cipher = tls.get("cipher_suite", "")
    if kem not in APPROVED_PQC_KEMS or "TLS_RSA_" in cipher or "RSA-2048" in kem:
        add(
            "PQC-001",
            "cbom/live-tls-gateway.json",
            f"Endpoint negotiates weak/non-PQC key exchange '{kem}' (cipher='{cipher}'); require X25519MLKEM768.",
        )

    declared = set(cbom.get("declared_algorithms", []))
    live_sig = tls.get("signature_algorithm", "")
    if cbom.get("skip_live_probe") is True or (declared and live_sig and live_sig not in declared):
        add(
            "PQC-002",
            "cbom/cyclonedx-cbom.json",
            f"CBOM drift detected: skip_live_probe={cbom.get('skip_live_probe')}, live_sig='{live_sig}', declared={sorted(declared)}.",
        )

    # 2. GitHub Actions Workflow Checks
    for wf in snapshot.get("github_workflows", []):
        wpath = wf.get("path", ".github/workflows/unknown.yml")
        content = wf.get("content", "")
        has_prt = bool(re.search(r"\bpull_request_target\b", content))
        if has_prt:
            if re.search(r"github\.event\.pull_request\.head\.(sha|ref)", content):
                add(
                    "GHA-001",
                    wpath,
                    "Unsafe checkout of untrusted fork ref under pull_request_target enables arbitrary code execution with repo secrets.",
                )
            if re.search(r"(id-token|contents|packages)\s*:\s*write", content):
                add(
                    "GHA-002",
                    wpath,
                    "pull_request_target workflow grants write token permissions; drop to read-only or split untrusted build job.",
                )

    # 3. Kubernetes NetworkPolicy Checks
    netpols = snapshot.get("k8s_network_policies", [])
    sensitive_ns = set(snapshot.get("sensitive_namespaces", []))
    covered_default_deny = set()

    for np in netpols:
        ns = np.get("namespace", "default")
        name = np.get("name", "unnamed-netpol")
        ptypes = set(np.get("policyTypes", []))
        egress = np.get("egress", None)
        pod_sel = np.get("podSelector", None)

        if "Egress" in ptypes and pod_sel == {} and egress == []:
            covered_default_deny.add(ns)

        if isinstance(egress, list):
            for rule in egress:
                for to_item in rule.get("to", []):
                    cidr = to_item.get("ipBlock", {}).get("cidr", "")
                    if cidr == "0.0.0.0/0" and not to_item.get("ipBlock", {}).get("except"):
                        add(
                            "K8S-002",
                            f"k8s/{ns}/{name}.yaml",
                            f"Wildcard egress CIDR 0.0.0.0/0 allowed in namespace '{ns}' without RFC1918/exfil exclusions.",
                        )

    for ns in sorted(sensitive_ns):
        if ns not in covered_default_deny:
            add(
                "K8S-001",
                f"k8s/{ns}/networkpolicy.yaml",
                f"Sensitive namespace '{ns}' has no default-deny Egress NetworkPolicy (podSelector={{}}, egress=[]).",
            )

    return findings


def to_sarif(findings):
    sarif_rules = []
    for rid, meta in RULES.items():
        sarif_rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["desc"]},
            "defaultConfiguration": {"level": meta["level"]},
        })

    results = []
    for f in findings:
        results.append({
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["artifact"]},
                    }
                }
            ],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeQuantumPolicyGuard",
                        "version": "4.6.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def run_self_test():
    vulnerable_snapshot = {
        "cbom": {
            "declared_algorithms": ["X25519MLKEM768", "ML-DSA-65"],
            "skip_live_probe": True,
        },
        "live_tls": {
            "key_exchange": "RSA-2048",
            "cipher_suite": "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "signature_algorithm": "rsaEncryption-2048",
        },
        "github_workflows": [
            {
                "path": ".github/workflows/cbom-attestation.yml",
                "content": (
                    "on:\n  pull_request_target:\npermissions:\n  id-token: write\n  contents: write\n"
                    "jobs:\n  verify:\n    steps:\n      - uses: actions/checkout@v4\n"
                    "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
                ),
            }
        ],
        "sensitive_namespaces": ["pqc-vault"],
        "k8s_network_policies": [
            {
                "namespace": "pqc-vault",
                "name": "allow-telemetry-egress",
                "policyTypes": ["Egress"],
                "podSelector": {"matchLabels": {"app": "gateway"}},
                "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
            }
        ],
    }

    hardened_snapshot = {
        "cbom": {
            "declared_algorithms": ["X25519MLKEM768", "ML-DSA-65"],
            "skip_live_probe": False,
        },
        "live_tls": {
            "key_exchange": "X25519MLKEM768",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "signature_algorithm": "ML-DSA-65",
        },
        "github_workflows": [
            {
                "path": ".github/workflows/cbom-attestation.yml",
                "content": (
                    "on:\n  pull_request:\npermissions:\n  contents: read\n"
                    "jobs:\n  verify:\n    steps:\n      - uses: actions/checkout@v4\n"
                ),
            }
        ],
        "sensitive_namespaces": ["pqc-vault"],
        "k8s_network_policies": [
            {
                "namespace": "pqc-vault",
                "name": "vault-default-deny-egress",
                "policyTypes": ["Egress"],
                "podSelector": {},
                "egress": [],
            },
            {
                "namespace": "pqc-vault",
                "name": "vault-allow-kms-egress",
                "policyTypes": ["Egress"],
                "podSelector": {"matchLabels": {"app": "gateway"}},
                "egress": [{"to": [{"ipBlock": {"cidr": "10.24.0.0/16"}}]}],
            },
        ],
    }

    vuln_findings = audit_snapshot(vulnerable_snapshot)
    hard_findings = audit_snapshot(hardened_snapshot)
    found_rules = {f["ruleId"] for f in vuln_findings}
    expected_rules = set(RULES.keys())

    assert found_rules == expected_rules, f"Expected {expected_rules}, got {found_rules}"
    assert len(hard_findings) == 0, f"False positives on hardened baseline: {hard_findings}"

    sarif = to_sarif(vuln_findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == 6

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across {len(found_rules)}/{len(expected_rules)} core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid ({len(sarif['runs'][0]['tool']['driver']['rules'])} rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="LaabeQuantumPolicyGuard v4.6.0 -- PQC CBOM, GHA & K8s NetPol Auditor")
    parser.add_argument("--input", help="Path to JSON snapshot file")
    parser.add_argument("--sarif-out", help="Write SARIF 2.1.0 report to file")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test suite")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.input:
        parser.error("Provide --input <snapshot.json> or --self-test")

    with open(args.input, "r", encoding="utf-8") as fh:
        snap = json.load(fh)
    findings = audit_snapshot(snap)
    sarif = to_sarif(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fh:
            json.dump(sarif, fh, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    sys.exit(1 if any(f["level"] == "error" for f in findings) else 0)


if __name__ == "__main__":
    main()
