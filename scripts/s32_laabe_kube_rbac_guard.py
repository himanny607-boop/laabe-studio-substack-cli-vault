#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 32): Kubernetes RBAC Privilege Escalation Chains & Secret Exfiltration Detection
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
Zero-Dependency Kubernetes RBAC Privilege Escalation & SARIF 2.1.0 Detector
Laabe Studio Engineering Dispatch -- Substack Issue #109 (Pure Python 3 Stdlib)
"""
import json
import sys

DANGEROUS_RULES = [
    ("K8S-RBAC-001", "CRITICAL", "Cluster-Wide Wildcard Admin",
     lambda v, r: "*" in v and "*" in r,
     "Granting wildcard verbs on wildcard resources equals full cluster-admin compromise."),
    ("K8S-RBAC-002", "CRITICAL", "Secret Exfiltration Across Namespaces",
     lambda v, r: any(x in v for x in ("get", "list", "watch", "*")) and ("secrets" in r or "*" in r),
     "Reading Kubernetes Secrets exposes service account tokens, TLS private keys, and DB credentials."),
    ("K8S-RBAC-003", "CRITICAL", "RBAC Bind/Escalate Privilege Elevation",
     lambda v, r: any(x in v for x in ("bind", "escalate", "patch", "update", "*")) and any(x in r for x in ("clusterroles", "clusterrolebindings", "roles", "rolebindings")),
     "Mutating RBAC objects or exercising bind/escalate lets a principal grant itself cluster-admin."),
    ("K8S-RBAC-004", "HIGH", "Pod Exec / Attach Lateral Movement",
     lambda v, r: any(x in v for x in ("create", "get", "*")) and any(x in r for x in ("pods/exec", "pods/attach", "pods")),
     "Executing commands inside privileged workloads or creating hostPath pods breaks node isolation."),
    ("K8S-RBAC-005", "HIGH", "Principal Impersonation & TokenRequest",
     lambda v, r: ("impersonate" in v) or ("serviceaccounts/token" in r and any(x in v for x in ("create", "*"))),
     "Impersonation or TokenRequest creation allows minting arbitrary short-lived cluster credentials."),
]

CLUSTER_ADMIN_SUBJECTS = {"system:masters", "cluster-admin"}


def audit_rbac_bundle(manifests):
    """Audit a list of Kubernetes RBAC dicts (Role, ClusterRole, RoleBinding, ClusterRoleBinding)."""
    findings = []
    role_index = {}

    for doc in manifests:
        kind = doc.get("kind", "")
        meta = doc.get("metadata", {})
        name = meta.get("name", "unnamed")
        ns = meta.get("namespace", "cluster-scope")

        if kind in ("Role", "ClusterRole"):
            role_index[(kind, name)] = doc
            for idx, rule in enumerate(doc.get("rules", [])):
                verbs = set(rule.get("verbs", []))
                resources = set(rule.get("resources", []))
                for rule_id, severity, title, pred, detail in DANGEROUS_RULES:
                    if pred(verbs, resources):
                        findings.append({
                            "rule_id": rule_id,
                            "severity": severity,
                            "title": title,
                            "object_kind": kind,
                            "object_name": name,
                            "namespace": ns,
                            "rule_index": idx,
                            "detail": detail,
                        })

    for doc in manifests:
        kind = doc.get("kind", "")
        if kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        meta = doc.get("metadata", {})
        b_name = meta.get("name", "unnamed")
        ns = meta.get("namespace", "cluster-scope")
        role_ref = doc.get("roleRef", {})
        ref_name = role_ref.get("name", "")
        subjects = doc.get("subjects", [])

        for subj in subjects:
            s_name = subj.get("name", "")
            s_kind = subj.get("kind", "Unknown")
            if ref_name in CLUSTER_ADMIN_SUBJECTS or s_name in ("system:authenticated", "system:unauthenticated"):
                findings.append({
                    "rule_id": "K8S-RBAC-006",
                    "severity": "CRITICAL",
                    "title": "Overbroad Cluster-Admin or Anonymous Subject Binding",
                    "object_kind": kind,
                    "object_name": b_name,
                    "namespace": ns,
                    "rule_index": 0,
                    "detail": f"Binding '{b_name}' attaches {s_kind} '{s_name}' to high-risk role '{ref_name}'.",
                })
    return findings


def to_sarif(findings, source_uri="k8s-rbac-bundle.json"):
    """Export findings as a valid SARIF 2.1.0 report."""
    rules_map = {}
    results = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"].replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "defaultConfiguration": {"level": "error" if f["severity"] == "CRITICAL" else "warning"},
            }
        results.append({
            "ruleId": rid,
            "level": "error" if f["severity"] == "CRITICAL" else "warning",
            "message": {"text": f"[{f['object_kind']}/{f['object_name']} @ {f['namespace']}] {f['detail']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": source_uri},
                    "region": {"startLine": f["rule_index"] + 1},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeKubeRBACGuard",
                    "version": "1.0.0",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def self_test():
    sample_manifests = [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "ci-deployer-escalator"},
            "rules": [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]},
                {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"], "verbs": ["patch", "bind"]},
                {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]},
                {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "bind-all-auth-admin"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "safe-metrics-reader", "namespace": "monitoring"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
        },
    ]
    findings = audit_rbac_bundle(sample_manifests)
    rule_ids = {f["rule_id"] for f in findings}
    expected = {"K8S-RBAC-002", "K8S-RBAC-003", "K8S-RBAC-004", "K8S-RBAC-005", "K8S-RBAC-006"}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    sarif = to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)
    print(f"SELF-TEST PASS: {len(findings)} escalation chains detected, SARIF 2.1.0 valid ({len(sarif['runs'][0]['tool']['driver']['rules'])} rules).")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    if len(sys.argv) < 2:
        print("Usage: python3 kube_rbac_detector.py <rbac_bundle.json | --self-test>")
        sys.exit(2)
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
    manifests = data if isinstance(data, list) else data.get("items", [data])
    findings = audit_rbac_bundle(manifests)
    print(json.dumps(to_sarif(findings, sys.argv[1]), indent=2))


if __name__ == "__main__":
    main()
