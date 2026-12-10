#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 37): SPIFFE Identity & Cilium Service Mesh Egress Zero-Trust Auditing
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""Zero-Dependency Pure Python SPIFFE & Cilium Service Mesh Egress Audit Engine.
Emits SARIF 2.1.0 JSON for defensive CI/CD policy gating (Laabe Studio / QuanTong Master Inc).
Standard library only. Pure ASCII.
"""
import argparse
import json
import re
import sys

RULES = {
    "MESH-001": {
        "name": "CiliumWorldWildcardEgress",
        "level": "error",
        "short": "CiliumNetworkPolicy permits unrestricted egress to world or 0.0.0.0/0.",
        "help": "Replace toEntities: [world] and 0.0.0.0/0 CIDR egress with explicit toFQDNs allowlists and L4 port bindings."
    },
    "MESH-002": {
        "name": "CiliumWildcardFQDNPattern",
        "level": "error",
        "short": "Cilium DNS egress uses overly broad wildcard matchPattern (* or **).",
        "help": "Restrict matchPattern to vetted internal or partner domain suffixes (e.g., api.payments.example.com)."
    },
    "MESH-003": {
        "name": "CiliumMissingL4PortConstraint",
        "level": "warning",
        "short": "Egress rule lacks explicit toPorts protocol/port confinement.",
        "help": "Bind every egress rule to explicit TCP/UDP ports (e.g., TCP 443 for HTTPS APIs or UDP 53 for kube-dns)."
    },
    "MESH-004": {
        "name": "SpiffeWildcardTrustDomain",
        "level": "error",
        "short": "SPIFFE workload authorization allows wildcard trust domain or principal (*).",
        "help": "Pin exact spiffe://<trust-domain>/ns/<namespace>/sa/<service-account> identities."
    },
    "MESH-005": {
        "name": "MeshPermissiveMtlsDowngrade",
        "level": "error",
        "short": "Service mesh peer authentication allows PERMISSIVE or DISABLED mTLS.",
        "help": "Enforce STRICT mTLS mode and require valid SPIFFE SVID client certificates."
    },
    "MESH-006": {
        "name": "MetadataEndpointEgressExposed",
        "level": "error",
        "short": "Cloud instance metadata CIDR 169.254.169.254/32 is not blocked or is explicitly allowed.",
        "help": "Explicitly deny egress to 169.254.169.254/32 and enforce IMDSv2 hop-limit=1."
    }
}


def audit_mesh_policy(policy_doc: dict, source_uri: str = "mesh-policy.json") -> list:
    findings = []

    def add(rule_id: str, detail: str, line: int = 1):
        findings.append({
            "ruleId": rule_id,
            "level": RULES[rule_id]["level"],
            "message": detail,
            "uri": source_uri,
            "line": line
        })

    # 1. Inspect CiliumNetworkPolicy egress stanzas
    spec = policy_doc.get("spec", {})
    egress_list = spec.get("egress", [])
    for idx, rule in enumerate(egress_list, start=1):
        entities = rule.get("toEntities", [])
        if "world" in entities or "all" in entities:
            add("MESH-001", f"Egress stanza #{idx} permits broad entity egress: {entities}.", idx)

        cidrs = []
        for cset in rule.get("toCIDRSet", []):
            if isinstance(cset, dict) and cset.get("cidr"):
                cidrs.append(str(cset["cidr"]))
        for c in rule.get("toCIDR", []):
            cidrs.append(str(c))

        for cidr in cidrs:
            if cidr in ("0.0.0.0/0", "::/0"):
                add("MESH-001", f"Egress stanza #{idx} allows unrestricted CIDR {cidr}.", idx)
            if cidr.startswith("169.254.169.254"):
                add("MESH-006", f"Egress stanza #{idx} permits cloud metadata endpoint {cidr}.", idx)

        for fqdn in rule.get("toFQDNs", []):
            pat = str(fqdn.get("matchPattern", ""))
            if pat in ("*", "*.*", "**") or pat.startswith("*.") and pat.count(".") <= 1:
                add("MESH-002", f"Egress stanza #{idx} contains unsafe wildcard FQDN pattern '{pat}'.", idx)

        if not rule.get("toPorts"):
            add("MESH-003", f"Egress stanza #{idx} omits explicit toPorts confinement.", idx)

    # 2. Inspect SPIFFE identity allowlist & mTLS mode
    spiffe = policy_doc.get("spiffe", {})
    mtls_mode = str(spiffe.get("mtlsMode", "STRICT")).upper()
    if mtls_mode in ("PERMISSIVE", "DISABLED", "OFF", "NONE"):
        add("MESH-005", f"SPIFFE mTLS mode is '{mtls_mode}'; STRICT mTLS is mandatory.", 1)

    for pid in spiffe.get("allowedPrincipals", []):
        s = str(pid)
        if "*" in s or not s.startswith("spiffe://") or re.match(r"^spiffe://[^/]+/?$", s):
            add("MESH-004", f"Overly broad SPIFFE principal '{s}' permits lateral trust-domain drift.", 1)

    if spiffe.get("blockMetadataIMDS") is False:
        add("MESH-006", "Policy explicitly disables IMDS metadata egress protection (blockMetadataIMDS=false).", 1)

    return findings


def to_sarif_210(findings: list) -> dict:
    sarif_rules = []
    for rid, meta in sorted(RULES.items()):
        sarif_rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": meta["level"]}
        })

    sarif_results = []
    for f in findings:
        sarif_results.append({
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["uri"]},
                    "region": {"startLine": f["line"]}
                }
            }]
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeSpiffeCiliumEgressAuditor",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/pro/",
                    "rules": sarif_rules
                }
            },
            "results": sarif_results
        }]
    }


def run_self_test() -> int:
    bad_policy = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "spec": {
            "egress": [
                {
                    "toEntities": ["world"],
                    "toCIDR": ["0.0.0.0/0", "169.254.169.254/32"],
                    "toFQDNs": [{"matchPattern": "*"}]
                }
            ]
        },
        "spiffe": {
            "mtlsMode": "PERMISSIVE",
            "allowedPrincipals": ["spiffe://prod.mesh/*", "spiffe://*.external.local"],
            "blockMetadataIMDS": False
        }
    }
    good_policy = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "spec": {
            "egress": [
                {
                    "toFQDNs": [{"matchName": "api.stripe.com"}],
                    "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]
                }
            ]
        },
        "spiffe": {
            "mtlsMode": "STRICT",
            "allowedPrincipals": ["spiffe://prod.quantong.internal/ns/payments/sa/checkout-api"],
            "blockMetadataIMDS": True
        }
    }

    bad_findings = audit_mesh_policy(bad_policy, "samples/leaky-mesh.json")
    good_findings = audit_mesh_policy(good_policy, "samples/hardened-mesh.json")
    triggered = sorted(set(f["ruleId"] for f in bad_findings))
    sarif = to_sarif_210(bad_findings)

    assert len(triggered) == 6, f"Expected all 6 rules triggered, got {triggered}"
    assert len(good_findings) == 0, f"Expected 0 findings on hardened policy, got {good_findings}"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(bad_findings)

    print(
        f"SELF-TEST PASS: {len(bad_findings)} findings across {len(triggered)}/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="SPIFFE & Cilium Service Mesh Egress Auditor (SARIF 2.1.0)")
    parser.add_argument("--input", help="Path to JSON policy manifest")
    parser.add_argument("--sarif-out", help="Write SARIF 2.1.0 report to path")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())
    if not args.input:
        parser.print_help()
        sys.exit(2)

    with open(args.input, "r", encoding="utf-8") as fp:
        doc = json.load(fp)
    findings = audit_mesh_policy(doc, args.input)
    sarif = to_sarif_210(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fp:
            json.dump(sarif, fp, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
