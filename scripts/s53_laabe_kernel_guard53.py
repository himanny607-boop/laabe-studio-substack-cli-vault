#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 53): Cilium eBPF / Tetragon, Istio Ambient mTLS & Kubernetes Gateway API Security
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeKernelGuard53 v5.3.0 -- Zero-Dependency Pure-Python Security Auditor
Audits Kubernetes / Cilium eBPF / Tetragon / Istio Ambient mTLS / Gateway API manifests
and emits deterministic JSON or SARIF 2.1.0 security reports.
"""
import argparse
import json
import os
import re
import sys

TOOL_NAME = "LaabeKernelGuard53"
TOOL_VERSION = "5.3.0"

RULES = [
    {
        "id": "KG53-001",
        "name": "CiliumL7BypassUnsignedBPF",
        "severity": "CRITICAL",
        "description": "Detects privileged CAP_BPF / CAP_SYS_ADMIN workload permissions or disabled Cilium L7 policy enforcement.",
        "pattern": re.compile(r"(CAP_BPF|CAP_SYS_ADMIN|policyEnforcementMode\s*:\s*[\"']?never[\"']?)", re.I),
        "remediation": "Drop CAP_BPF and CAP_SYS_ADMIN from workload securityContext and enforce Cilium policyEnforcementMode: always."
    },
    {
        "id": "KG53-002",
        "name": "TetragonUnsignedKernelLoad",
        "severity": "HIGH",
        "description": "Detects unguarded bpf(BPF_PROG_LOAD) or hostPID/hostNetwork escape primitives.",
        "pattern": re.compile(r"(hostPID\s*:\s*true|hostNetwork\s*:\s*true|BPF_PROG_LOAD\s*:\s*allow)", re.I),
        "remediation": "Set hostPID: false and hostNetwork: false; deploy a Tetragon TracingPolicy blocking unsigned BPF_PROG_LOAD."
    },
    {
        "id": "KG53-003",
        "name": "IstioAmbientPermissiveMTLS",
        "severity": "CRITICAL",
        "description": "Detects Istio PeerAuthentication downgraded to PERMISSIVE or DISABLE mode.",
        "pattern": re.compile(r"mtls\s*:\s*[\r\n]+\s*mode\s*:\s*(PERMISSIVE|DISABLE)", re.I),
        "remediation": "Pin Istio Ambient PeerAuthentication mtls.mode to STRICT across all production namespaces."
    },
    {
        "id": "KG53-004",
        "name": "IstioWildcardAuthzPrincipal",
        "severity": "HIGH",
        "description": "Detects Istio AuthorizationPolicy rules allowing wildcard principals ['*'] on sensitive paths.",
        "pattern": re.compile(r"principals\s*:\s*\[\s*[\"']\*[\"']\s*\]", re.I),
        "remediation": "Restrict AuthorizationPolicy principals to explicit SPIFFE IDs (spiffe://cluster.local/ns/<ns>/sa/<sa>)."
    },
    {
        "id": "KG53-005",
        "name": "GatewayAPIWildcardReferenceGrant",
        "severity": "HIGH",
        "description": "Detects Gateway API ReferenceGrant allowing unrestricted cross-namespace access or missing specific service names.",
        "pattern": re.compile(r"kind\s*:\s*ReferenceGrant[\s\S]{0,280}(namespace\s*:\s*[\"']\*[\"']|name\s*:\s*[\"']\*[\"'])", re.I),
        "remediation": "Scope every ReferenceGrant `from` and `to` entry to an explicit namespace and Service name."
    },
    {
        "id": "KG53-006",
        "name": "GatewayAPIRogueRequestMirror",
        "severity": "MEDIUM",
        "description": "Detects unapproved HTTPRoute RequestMirror filters forwarding live traffic to external or shadow sinks.",
        "pattern": re.compile(r"type\s*:\s*RequestMirror[\s\S]{0,200}(shadow|egress|external|untrusted)", re.I),
        "remediation": "Remove unverified RequestMirror filters from production HTTPRoutes and require GitOps policy review."
    },
]


def scan_text(content: str, source_name: str = "inline.yaml") -> list:
    findings = []
    for rule in RULES:
        for match in rule["pattern"].finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            findings.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "file": source_name,
                "line": line_no,
                "snippet": match.group(0).replace("\n", " ")[:120],
                "remediation": rule["remediation"],
            })
    return findings


def to_sarif(findings: list) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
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
                                "shortDescription": {"text": r["description"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                        "message": {"text": f"{f['rule_name']}: {f['remediation']}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["file"]},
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


def run_self_test() -> int:
    vulnerable_manifest = """
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: kube-proxy-debug
spec:
  template:
    spec:
      hostPID: true
      hostNetwork: true
      containers:
        - name: patcher
          securityContext:
            capabilities:
              add: ["CAP_BPF", "CAP_SYS_ADMIN"]
---
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
spec:
  policyEnforcementMode: never
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
spec:
  mtls:
    mode: PERMISSIVE
---
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
spec:
  rules:
    - from:
        - source:
            principals: ["*"]
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: "*"
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
spec:
  rules:
    - filters:
        - type: RequestMirror
          requestMirror:
            backendRef:
              name: shadow-sink-egress
"""
    hardened_baseline = """
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostPID: false
      hostNetwork: false
      containers:
        - name: payments-ledger
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
spec:
  rules:
    - from:
        - source:
            principals: ["spiffe://cluster.local/ns/payments/sa/settlement-api"]
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: payments
  to:
    - group: ""
      kind: Service
      name: settlement-svc
"""
    vuln_findings = scan_text(vulnerable_manifest, "vulnerable_cluster.yaml")
    hard_findings = scan_text(hardened_baseline, "hardened_cluster.yaml")
    rule_ids_hit = {f["rule_id"] for f in vuln_findings}
    sarif = to_sarif(vuln_findings)

    assert len(rule_ids_hit) == 6, f"Expected 6/6 rules hit, got {sorted(rule_ids_hit)}"
    assert len(hard_findings) == 0, f"Expected 0 false positives on hardened baseline, got {hard_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(vuln_findings)

    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{TOOL_VERSION} detected {len(vuln_findings)} findings "
        f"across {len(rule_ids_hit)}/6 core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{TOOL_VERSION} Kubernetes Mesh & eBPF Security Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test suite")
    parser.add_argument("--scan", type=str, help="Path to YAML manifest file to audit")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON output")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.scan:
        with open(args.scan, "r", encoding="utf-8") as fh:
            findings = scan_text(fh.read(), os.path.basename(args.scan))
        payload = to_sarif(findings) if args.sarif else {"tool": TOOL_NAME, "version": TOOL_VERSION, "findings": findings}
        print(json.dumps(payload, indent=2))
        return 1 if findings else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
