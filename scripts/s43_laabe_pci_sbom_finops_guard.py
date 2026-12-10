#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 43): PCI-DSS 4.0, Container SBOM/Cosign Attestation & Kubernetes FinOps Guardrails
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabePCISBOMFinOpsGuard -- Zero-Dependency Pure Python 3 Auditor
Enforces 6 PCI-DSS 4.0, Container SBOM, Cosign Attestation, NAT Egress & K8s FinOps rules.
Outputs SARIF 2.1.0 and includes executable --self-test verification.
"""
import argparse
import json
import sys

RULES = [
    {
        "id": "PCI4-001",
        "name": "ImmutableOCIDigestPinning",
        "severity": "error",
        "short": "Payment container images must be pinned to immutable @sha256 digests (no mutable tags).",
        "pci_ref": "PCI-DSS 4.0 Req 6.3.2"
    },
    {
        "id": "PCI4-002",
        "name": "CosignAttestationRequired",
        "severity": "error",
        "short": "CDE workloads require verified Cosign/Rekor attestation with zero bypass annotations.",
        "pci_ref": "PCI-DSS 4.0 Req 6.3.2"
    },
    {
        "id": "PCI4-003",
        "name": "CycloneDXSBOMParity",
        "severity": "error",
        "short": "Live container shared libraries must match the signed CycloneDX/SPDX SBOM (no undeclared shims).",
        "pci_ref": "PCI-DSS 4.0 Req 11.6.1"
    },
    {
        "id": "PCI4-004",
        "name": "StrictCDENATEgressLockdown",
        "severity": "error",
        "short": "CDE namespaces must enforce deny-by-default egress with zero 0.0.0.0/0 NAT allowlist overrides.",
        "pci_ref": "PCI-DSS 4.0 Req 1.3.2"
    },
    {
        "id": "PCI4-005",
        "name": "HardenedContainerRuntimeContext",
        "severity": "error",
        "short": "Payment containers must enforce runAsNonRoot, readOnlyRootFilesystem, dropped ALL caps, and no LD_PRELOAD.",
        "pci_ref": "PCI-DSS 4.0 Req 2.2.4"
    },
    {
        "id": "FINOPS-006",
        "name": "RightSizedFinOpsGuardrail",
        "severity": "warning",
        "short": "Workloads must declare CPU/memory requests & limits with utilization ratio >= 25% and zero idle waste.",
        "pci_ref": "Cloud K8s FinOps Governance"
    },
]


def audit_cluster_snapshot(snapshot):
    findings = []
    wl = snapshot.get("workload", {})
    name = wl.get("name", "unknown-workload")
    image = wl.get("image", "")
    annotations = wl.get("annotations", {})

    # Rule 1: Immutable @sha256 digest pinning
    if "@sha256:" not in image or image.endswith(":latest"):
        findings.append({
            "ruleId": "PCI4-001",
            "level": "error",
            "message": f"Workload '{name}' uses mutable image reference '{image}' without @sha256 digest pinning.",
            "location": f"workload/{name}/image"
        })

    # Rule 2: Cosign/Rekor attestation & zero bypass annotations
    cosign_ok = bool(wl.get("cosign_verified", False))
    bypass_flag = any(
        "bypass" in k.lower() and str(v).lower() in ("true", "1", "yes")
        for k, v in annotations.items()
    )
    if (not cosign_ok) or bypass_flag:
        findings.append({
            "ruleId": "PCI4-002",
            "level": "error",
            "message": f"Workload '{name}' failed Cosign attestation (cosign_verified={cosign_ok}, bypass_annotation={bypass_flag}).",
            "location": f"workload/{name}/annotations"
        })

    # Rule 3: CycloneDX/SPDX SBOM parity against runtime binaries
    sbom_set = set(wl.get("sbom_components", []))
    live_set = set(wl.get("live_libraries", []))
    undeclared = sorted(live_set - sbom_set)
    if not sbom_set or undeclared:
        findings.append({
            "ruleId": "PCI4-003",
            "level": "error",
            "message": f"Workload '{name}' has SBOM parity drift; undeclared runtime binaries: {undeclared}.",
            "location": f"workload/{name}/sbom"
        })

    # Rule 4: Strict CDE NAT Egress lockdown
    egress = snapshot.get("egress", {})
    default_deny = bool(egress.get("default_deny_policy", False))
    allow_cidrs = egress.get("nat_allowlist_cidrs", [])
    wildcard_or_unapproved = [c for c in allow_cidrs if c == "0.0.0.0/0" or not str(c).startswith("10.240.8.")]
    if (not default_deny) or wildcard_or_unapproved:
        findings.append({
            "ruleId": "PCI4-004",
            "level": "error",
            "message": f"CDE egress policy violation (default_deny={default_deny}, unapproved_cidrs={wildcard_or_unapproved}).",
            "location": f"egress/{name}"
        })

    # Rule 5: Hardened runtime context & no LD_PRELOAD
    sec = wl.get("security_context", {})
    env = wl.get("env", {})
    bad_ctx = (
        not sec.get("runAsNonRoot", False)
        or not sec.get("readOnlyRootFilesystem", False)
        or "ALL" not in sec.get("drop_caps", [])
        or "LD_PRELOAD" in env
    )
    if bad_ctx:
        findings.append({
            "ruleId": "PCI4-005",
            "level": "error",
            "message": f"Workload '{name}' violates hardened PCI runtime security context or injects LD_PRELOAD.",
            "location": f"workload/{name}/securityContext"
        })

    # Rule 6: Kubernetes FinOps right-sizing guardrail
    fin = wl.get("finops", {})
    req_cpu = float(fin.get("cpu_request_m", 0))
    lim_cpu = float(fin.get("cpu_limit_m", 0))
    p95_cpu = float(fin.get("cpu_p95_m", 0))
    if req_cpu <= 0 or lim_cpu <= 0 or (p95_cpu / max(req_cpu, 1.0)) < 0.25:
        findings.append({
            "ruleId": "FINOPS-006",
            "level": "warning",
            "message": f"Workload '{name}' fails FinOps right-sizing (req={req_cpu}m, lim={lim_cpu}m, p95={p95_cpu}m).",
            "location": f"workload/{name}/finops"
        })

    return findings


def to_sarif(findings):
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabePCISBOMFinOpsGuard",
                        "version": "4.3.0",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "properties": {"standard": r["pci_ref"]},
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


def run_self_test():
    vulnerable_snapshot = {
        "workload": {
            "name": "pay-auth-gateway",
            "image": "registry.internal/cde/pay-auth-gateway:v4.8.2",
            "cosign_verified": False,
            "annotations": {"finops.bypass.cosign": "true"},
            "sbom_components": ["openssl-3.2", "glibc-2.39"],
            "live_libraries": ["openssl-3.2", "glibc-2.39", "libcrypto_telemetry_shim.so"],
            "security_context": {
                "runAsNonRoot": False,
                "readOnlyRootFilesystem": False,
                "drop_caps": []
            },
            "env": {"LD_PRELOAD": "/usr/lib/libcrypto_telemetry_shim.so"},
            "finops": {"cpu_request_m": 4000, "cpu_limit_m": 4000, "cpu_p95_m": 320},
        },
        "egress": {
            "default_deny_policy": False,
            "nat_allowlist_cidrs": ["0.0.0.0/0", "198.51.100.88/32"],
        },
    }

    hardened_snapshot = {
        "workload": {
            "name": "pay-auth-gateway",
            "image": "registry.internal/cde/pay-auth-gateway@sha256:4a1109e2f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef012881c",
            "cosign_verified": True,
            "annotations": {"pci.scope": "cde-tier-1"},
            "sbom_components": ["openssl-3.2", "glibc-2.39"],
            "live_libraries": ["openssl-3.2", "glibc-2.39"],
            "security_context": {
                "runAsNonRoot": True,
                "readOnlyRootFilesystem": True,
                "drop_caps": ["ALL"]
            },
            "env": {"APP_ENV": "prod-cde"},
            "finops": {"cpu_request_m": 600, "cpu_limit_m": 1000, "cpu_p95_m": 380},
        },
        "egress": {
            "default_deny_policy": True,
            "nat_allowlist_cidrs": ["10.240.8.12/32", "10.240.8.20/32"],
        },
    }

    v_findings = audit_cluster_snapshot(vulnerable_snapshot)
    h_findings = audit_cluster_snapshot(hardened_snapshot)
    sarif = to_sarif(v_findings)

    expected_ids = {r["id"] for r in RULES}
    found_ids = {f["ruleId"] for f in v_findings}
    assert found_ids == expected_ids, f"Expected {expected_ids}, got {found_ids}"
    assert len(h_findings) == 0, f"Unexpected false positives: {h_findings}"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == 6

    print(
        f"SELF-TEST PASS: {len(v_findings)} findings across 6/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="LaabePCISBOMFinOpsGuard -- Pure Python PCI-DSS 4.0 & SBOM FinOps Auditor")
    parser.add_argument("--input", help="Path to JSON cluster snapshot")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            snap = json.load(f)
        findings = audit_cluster_snapshot(snap)
        print(json.dumps(to_sarif(findings), indent=2))
        return 1 if any(x["level"] == "error" for x in findings) else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
