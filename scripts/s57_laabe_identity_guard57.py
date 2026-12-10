#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 57 (Issue #209)): SPIFFE/SPIRE SVID, GraphQL Federation & FluxCD GitOps
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   300+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeIdentityGuard57 v6.4.0 -- Pure-Python SARIF 2.1.0 Security Auditor
Zero external dependencies. Audits SPIFFE/SPIRE workload identity configs,
Apollo GraphQL Federation router specs, and FluxCD GitOps OCI/Kustomize manifests.
"""
import argparse
import json
import re
import sys
from pathlib import Path

TOOL_NAME = "LaabeIdentityGuard57"
TOOL_VERSION = "6.4.0"

RULES = [
    {
        "id": "IG57-001",
        "name": "SpiffeWildcardTrustDomain",
        "severity": "error",
        "shortDescription": "Wildcard SPIFFE trust domain permits cross-domain SVID forgery.",
        "pattern": re.compile(r"spiffe://[^/\s\"']*\*[^/\s\"']*", re.IGNORECASE),
    },
    {
        "id": "IG57-002",
        "name": "SpireExcessiveSvidTtl",
        "severity": "error",
        "shortDescription": "SPIRE X.509-SVID TTL exceeds 3600s (1h) zero-trust ceiling.",
        "pattern": re.compile(r"(?:default_x509_svid_ttl|svid_ttl)\s*[:=]\s*[\"']?(?:(?:[2-9]\d|\d{3,})h|(?:[4-9]\d{3}|\d{5,})s?)", re.IGNORECASE),
    },
    {
        "id": "IG57-003",
        "name": "SpireWeakNodeSelector",
        "severity": "warning",
        "shortDescription": "SPIRE registration relies on bare namespace selector without pod-image-digest.",
        "pattern": re.compile(r"selectors\s*:\s*\[\s*[\"']k8s:ns:[a-z0-9_-]+[\"']\s*\]", re.IGNORECASE),
    },
    {
        "id": "IG57-004",
        "name": "GraphQLIntrospectionOrUnboundedDepth",
        "severity": "error",
        "shortDescription": "Apollo Router enables production introspection or disables max_depth ceiling.",
        "pattern": re.compile(r"(?:introspection\s*:\s*true|max_depth\s*:\s*0\b|persisted_queries\s*:\s*allow_arbitrary)", re.IGNORECASE),
    },
    {
        "id": "IG57-005",
        "name": "FluxUnsignedOciRepository",
        "severity": "error",
        "shortDescription": "FluxCD OCIRepository disables Cosign verification (verify: null or insecure: true).",
        "pattern": re.compile(r"(?:verify\s*:\s*null|insecure\s*:\s*true|cosign_verify\s*:\s*false)", re.IGNORECASE),
    },
    {
        "id": "IG57-006",
        "name": "FluxKustomizePruneDisabledOrAdminDrift",
        "severity": "warning",
        "shortDescription": "FluxCD Kustomization disables prune or grants cluster-admin privilege drift.",
        "pattern": re.compile(r"(?:prune\s*:\s*false|roleRef\s*:\s*cluster-admin)", re.IGNORECASE),
    },
]


def scan_text(text: str, uri: str) -> list:
    findings = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for rule in RULES:
            for m in rule["pattern"].finditer(line):
                findings.append({
                    "ruleId": rule["id"],
                    "level": rule["severity"],
                    "message": {
                        "text": f"{rule['shortDescription']} Matched: {m.group(0)}"
                    },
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


def build_sarif(findings: list) -> dict:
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
                                "shortDescription": {"text": r["shortDescription"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": findings,
            }
        ],
    }


def run_self_test() -> int:
    vulnerable_fixture = "\n".join([
        "trust_domain: spiffe://*.laabe.internal/ns/gateway",
        "default_x509_svid_ttl = \"72h\"",
        "selectors: [\"k8s:ns:gateway\"]",
        "introspection: true",
        "max_depth: 0",
        "persisted_queries: allow_arbitrary",
        "verify: null",
        "insecure: true",
        "prune: false",
        "roleRef: cluster-admin",
    ])
    hardened_fixture = "\n".join([
        "trust_domain: spiffe://prod.laabe.internal/ns/gateway/sa/router",
        "default_x509_svid_ttl = \"1h\"",
        "selectors: [\"k8s:ns:gateway\", \"k8s:pod-image-digest:sha256:9f86d08\"]",
        "introspection: false",
        "max_depth: 6",
        "persisted_queries: enforce",
        "verify: cosign",
        "insecure: false",
        "prune: true",
        "roleRef: router-readonly",
    ])

    vuln_findings = scan_text(vulnerable_fixture, "fixtures/vulnerable_cluster.yaml")
    hard_findings = scan_text(hardened_fixture, "fixtures/hardened_cluster.yaml")
    sarif = build_sarif(vuln_findings)

    triggered_rules = sorted({f["ruleId"] for f in vuln_findings})
    expected_rules = sorted(r["id"] for r in RULES)

    assert triggered_rules == expected_rules, f"Missing rules: {set(expected_rules) - set(triggered_rules)}"
    assert len(vuln_findings) == 10, f"Expected 10 findings, got {len(vuln_findings)}"
    assert len(hard_findings) == 0, f"False positives on hardened baseline: {hard_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6

    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{TOOL_VERSION} detected {len(vuln_findings)} findings "
        f"across {len(triggered_rules)}/{len(RULES)} core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid ({len(RULES)} rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{TOOL_VERSION} SARIF 2.1.0 Security Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic verification suite")
    parser.add_argument("--target", type=str, help="File or directory to audit")
    parser.add_argument("--sarif-out", type=str, help="Optional SARIF output file path")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.target:
        parser.print_help()
        return 1

    target = Path(args.target)
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(scan_text(text, str(p)))

    sarif = build_sarif(all_findings)
    out = json.dumps(sarif, indent=2)
    if args.sarif_out:
        Path(args.sarif_out).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
