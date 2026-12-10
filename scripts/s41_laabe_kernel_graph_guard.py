#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 41): eBPF Tetragon Kernel Runtime, K8s Runtime & GraphQL Zero-Trust Auditing
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeKernelGraphGuard v1.0 -- Zero-Dependency Pure Python eBPF Tetragon,
Kubernetes Runtime & GraphQL Security Auditor with SARIF 2.1.0 Export.
Copyright (c) 2028 Laabe Studio / QuanTong Master Inc.
"""

import argparse
import json
import sys
from pathlib import Path

RULES = {
    "KGG-EBPF-001": {
        "name": "TetragonPolicyAuditOnly",
        "severity": "error",
        "summary": "Tetragon TracingPolicy monitors privileged escape syscalls in Audit/Post mode instead of Sigkill.",
        "remediation": "Set kprobe matchActions to Sigkill for setns/ptrace/raw_sock and lock TracingPolicy CRD RBAC."
    },
    "KGG-K8S-002": {
        "name": "UnconfinedSeccompOrPrivilegedCap",
        "severity": "error",
        "summary": "Container workload retains CAP_SYS_ADMIN/CAP_SYS_PTRACE, allowPrivilegeEscalation, or Unconfined seccomp.",
        "remediation": "Set seccompProfile=RuntimeDefault, allowPrivilegeEscalation=false, and drop ALL capabilities."
    },
    "KGG-K8S-003": {
        "name": "DangerousHostPathSocketMount",
        "severity": "error",
        "summary": "Pod mounts sensitive hostPath (/var/run/docker.sock, /sys/kernel/debug, or /etc/kubernetes/pki).",
        "remediation": "Remove hostPath mounts for container runtimes and PKI directories from application workloads."
    },
    "KGG-GQL-004": {
        "name": "ProductionGraphQLIntrospectionEnabled",
        "severity": "warning",
        "summary": "Production GraphQL gateway exposes __schema introspection to untrusted clients.",
        "remediation": "Disable introspection in production and enforce persisted query allowlists."
    },
    "KGG-GQL-005": {
        "name": "GraphQLBatchingOrDepthUnbounded",
        "severity": "error",
        "summary": "GraphQL gateway lacks strict max_depth (<=6) or max_aliases (<=12) query cost ceilings.",
        "remediation": "Enforce max_depth <= 6, max_aliases <= 12, and query complexity budgets at the edge gateway."
    },
    "KGG-GQL-006": {
        "name": "GraphQLPolymorphicResolverIDOR",
        "severity": "error",
        "summary": "GraphQL node/interface resolver omits mandatory tenant ownership authorization check.",
        "remediation": "Require per-field tenant ownership verification inside every polymorphic node(id) resolver."
    },
}

SENSITIVE_HOST_PATHS = (
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/sys/kernel/debug",
    "/etc/kubernetes/pki",
)


def audit_bundle(doc: dict, source_uri: str = "bundle.json") -> list:
    findings = []

    def add(rule_id: str, target: str, detail: str):
        r = RULES[rule_id]
        findings.append({
            "rule_id": rule_id,
            "severity": r["severity"],
            "target": target,
            "message": f"{r['summary']} Detail: {detail}",
            "remediation": r["remediation"],
            "uri": source_uri,
        })

    # 1. Tetragon TracingPolicies
    for pol in doc.get("tetragon_policies", []):
        name = pol.get("name", "unnamed-policy")
        syscalls = set(pol.get("syscalls", []))
        action = str(pol.get("action", "Post")).lower()
        if syscalls.intersection({"setns", "ptrace", "bpf", "unshare"}) and action != "sigkill":
            add("KGG-EBPF-001", f"tetragon/{name}", f"action={pol.get('action')} on {sorted(syscalls)}")

    # 2 & 3. Kubernetes Pods / Workloads
    for pod in doc.get("workloads", []):
        pname = pod.get("name", "unnamed-pod")
        sec = pod.get("security_context", {})
        caps_add = set(sec.get("capabilities_add", []))
        caps_drop = set(sec.get("capabilities_drop", []))
        seccomp = str(sec.get("seccomp_profile", "Unconfined"))
        priv_esc = bool(sec.get("allow_privilege_escalation", True))

        if (
            seccomp != "RuntimeDefault"
            or priv_esc
            or "ALL" not in caps_drop
            or bool(caps_add.intersection({"SYS_ADMIN", "SYS_PTRACE", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE"}))
        ):
            add(
                "KGG-K8S-002",
                f"workload/{pname}",
                f"seccomp={seccomp}, privEsc={priv_esc}, add={sorted(caps_add)}, drop={sorted(caps_drop)}",
            )

        for hp in pod.get("host_paths", []):
            if any(hp.startswith(bad) for bad in SENSITIVE_HOST_PATHS):
                add("KGG-K8S-003", f"workload/{pname}", f"hostPath={hp}")

    # 4, 5, 6. GraphQL Gateway Config
    gql = doc.get("graphql_gateway", {})
    if gql:
        gw = gql.get("name", "graphql-edge")
        env = str(gql.get("environment", "production")).lower()
        if env in ("prod", "production") and bool(gql.get("introspection_enabled", False)):
            add("KGG-GQL-004", f"graphql/{gw}", "introspection_enabled=true in production")

        max_depth = int(gql.get("max_depth", 999))
        max_aliases = int(gql.get("max_aliases", 999))
        if max_depth > 6 or max_aliases > 12:
            add("KGG-GQL-005", f"graphql/{gw}", f"max_depth={max_depth}, max_aliases={max_aliases}")

        for res in gql.get("resolvers", []):
            rname = res.get("name", "node")
            if res.get("polymorphic", False) and not bool(res.get("enforces_tenant_authz", False)):
                add("KGG-GQL-006", f"graphql/{gw}/{rname}", "polymorphic resolver missing tenant authz")

    return findings


def to_sarif(findings: list) -> dict:
    sarif_rules = []
    for rid, meta in RULES.items():
        sarif_rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
        })

    results = []
    for f in findings:
        results.append({
            "ruleId": f["rule_id"],
            "level": f["severity"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["uri"]},
                    },
                    "logicalLocations": [{"fullyQualifiedName": f["target"]}],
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
                        "name": "LaabeKernelGraphGuard",
                        "version": "1.0.0",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def run_self_test() -> int:
    vulnerable_fixture = {
        "tetragon_policies": [
            {"name": "block-ns-escape", "syscalls": ["setns", "ptrace"], "action": "Post"}
        ],
        "workloads": [
            {
                "name": "gql-edge-7f9b",
                "security_context": {
                    "seccomp_profile": "Unconfined",
                    "allow_privilege_escalation": True,
                    "capabilities_add": ["CAP_SYS_ADMIN"],
                    "capabilities_drop": [],
                },
                "host_paths": ["/var/run/docker.sock"],
            }
        ],
        "graphql_gateway": {
            "name": "api-edge-prod",
            "environment": "production",
            "introspection_enabled": True,
            "max_depth": 14,
            "max_aliases": 420,
            "resolvers": [{"name": "node", "polymorphic": True, "enforces_tenant_authz": False}],
        },
    }

    hardened_fixture = {
        "tetragon_policies": [
            {"name": "block-ns-escape", "syscalls": ["setns", "ptrace"], "action": "Sigkill"}
        ],
        "workloads": [
            {
                "name": "gql-edge-hardened",
                "security_context": {
                    "seccomp_profile": "RuntimeDefault",
                    "allow_privilege_escalation": False,
                    "capabilities_add": [],
                    "capabilities_drop": ["ALL"],
                },
                "host_paths": [],
            }
        ],
        "graphql_gateway": {
            "name": "api-edge-prod",
            "environment": "production",
            "introspection_enabled": False,
            "max_depth": 5,
            "max_aliases": 10,
            "resolvers": [{"name": "node", "polymorphic": True, "enforces_tenant_authz": True}],
        },
    }

    vuln_findings = audit_bundle(vulnerable_fixture, "fixtures/vulnerable.json")
    hard_findings = audit_bundle(hardened_fixture, "fixtures/hardened.json")
    found_rules = {f["rule_id"] for f in vuln_findings}
    expected_rules = set(RULES.keys())

    assert found_rules == expected_rules, f"Missing rules: {expected_rules - found_rules}"
    assert len(hard_findings) == 0, f"Unexpected false positives: {hard_findings}"

    sarif = to_sarif(vuln_findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == 6

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across {len(found_rules)}/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="LaabeKernelGraphGuard eBPF + GraphQL Auditor")
    parser.add_argument("--input", help="Path to JSON runtime & GraphQL config bundle")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.input:
        parser.error("Provide --input <file.json> or --self-test")

    src = Path(args.input)
    doc = json.loads(src.read_text(encoding="utf-8"))
    findings = audit_bundle(doc, str(src))
    sarif = to_sarif(findings)
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    else:
        print(json.dumps(sarif, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
