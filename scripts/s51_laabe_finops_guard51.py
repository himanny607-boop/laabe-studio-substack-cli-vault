#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 51): Multi-Cloud FinOps, GCP VPC-SC / BigQuery ACL & Azure Entra CA / AKS RBAC
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeFinOpsGuard51 v5.1.0 -- Pure Python Zero-Dependency Multi-Cloud FinOps,
GCP VPC-SC, BigQuery ACL, Azure Entra CA & AKS RBAC SARIF 2.1.0 Auditor.
Author: Laabe Studio Engineering Dispatch / QuanTong Master Inc
License: MIT Open-Source CLI Companion Sample (Substack Season 51, Issue #185)
"""
import argparse
import json
import sys
from dataclasses import dataclass
from typing import Dict, List, Any

VERSION = "5.1.0"
TOOL_NAME = "LaabeFinOpsGuard51"

RULES: Dict[str, Dict[str, str]] = {
    "VPCSC-001": {
        "name": "GcpVpcScDryRunOrOpenEgress",
        "level": "error",
        "short": "GCP VPC Service Controls perimeter in dry-run mode or wildcard GCS egress.",
        "help": "Enforce prod VPC-SC perimeters (dry_run=false) and replace wildcard bucket egress with explicit project/bucket allowlists.",
    },
    "BQACL-002": {
        "name": "BigQueryPublicOrShadowExportAcl",
        "level": "error",
        "short": "BigQuery dataset exposes allAuthenticatedUsers or unapproved shadow bucket export.",
        "help": "Revoke allAuthenticatedUsers/allUsers roles and bind scheduled BigQuery exports exclusively to org-owned KMS-encrypted buckets.",
    },
    "ENTRA-003": {
        "name": "AzureEntraCaExclusionBypass",
        "level": "error",
        "short": "Azure Entra Conditional Access policy contains active non-breakglass exclusion group.",
        "help": "Remove stale migration or workload-federation groups from Entra CA exclusions and alert on every PIM group mutation.",
    },
    "AKSRB-004": {
        "name": "AksWildcardClusterAdminDrift",
        "level": "error",
        "short": "Out-of-band AKS ClusterRoleBinding grants cluster-admin or wildcard verb access.",
        "help": "Block out-of-band kubectl ClusterRoleBindings via Gatekeeper/OPA and scope workload identity pods to namespace-level roles.",
    },
    "FINOP-005": {
        "name": "MultiCloudIdleGpuOrUnattachedDiskWaste",
        "level": "warning",
        "short": "Idle GPU reservation or unattached high-tier SSD pool exceeds FinOps monthly threshold.",
        "help": "Enforce automated 48-hour idle reclamation policies on GPU node pools and unattached persistent disks across GCP and Azure.",
    },
    "EGRES-006": {
        "name": "ShadowBucketCrossRegionEgressAnomaly",
        "level": "error",
        "short": "Cross-region egress billing spike misattributed or routed to untrusted external bucket.",
        "help": "Correlate VPC-SC egress telemetry against billing cost_center tags and quarantine unverified destination buckets automatically.",
    },
}


@dataclass
class Finding:
    rule_id: str
    resource: str
    severity: str
    message: str
    remediation: str


def evaluate_snapshot(snapshot: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []

    # Rule 1: GCP VPC-SC
    for perim in snapshot.get("gcp_vpc_sc_perimeters", []):
        name = str(perim.get("name", "unknown-perimeter"))
        if perim.get("dry_run", False) or not perim.get("enforced", True):
            findings.append(Finding(
                rule_id="VPCSC-001",
                resource=f"gcp://vpc-sc/{name}",
                severity="error",
                message=f"Perimeter '{name}' is operating in dry-run or unenforced state.",
                remediation=RULES["VPCSC-001"]["help"],
            ))
        if perim.get("allow_all_gcs_buckets", False):
            findings.append(Finding(
                rule_id="VPCSC-001",
                resource=f"gcp://vpc-sc/{name}/egress",
                severity="error",
                message=f"Perimeter '{name}' permits wildcard GCS bucket egress.",
                remediation=RULES["VPCSC-001"]["help"],
            ))

    # Rule 2: BigQuery ACL & Shadow Export
    for ds in snapshot.get("bigquery_datasets", []):
        ds_id = str(ds.get("dataset_id", "unknown-dataset"))
        principals = [str(p) for p in ds.get("principals", [])]
        if "allAuthenticatedUsers" in principals or "allUsers" in principals:
            findings.append(Finding(
                rule_id="BQACL-002",
                resource=f"gcp://bigquery/{ds_id}",
                severity="error",
                message=f"Dataset '{ds_id}' grants viewer access to public or allAuthenticatedUsers.",
                remediation=RULES["BQACL-002"]["help"],
            ))
        for dest in ds.get("export_destinations", []):
            if not str(dest).startswith("gs://qt-approved-"):
                findings.append(Finding(
                    rule_id="BQACL-002",
                    resource=f"gcp://bigquery/{ds_id}/export",
                    severity="error",
                    message=f"Dataset '{ds_id}' exports to unapproved external bucket '{dest}'.",
                    remediation=RULES["BQACL-002"]["help"],
                ))

    # Rule 3: Azure Entra Conditional Access Exclusions
    for pol in snapshot.get("azure_entra_ca_policies", []):
        pname = str(pol.get("policy_name", "unknown-ca-policy"))
        excluded = [str(g) for g in pol.get("excluded_groups", []) if str(g) != "grp-breakglass-hardware-key"]
        if excluded:
            findings.append(Finding(
                rule_id="ENTRA-003",
                resource=f"azure://entra-ca/{pname}",
                severity="error",
                message=f"Policy '{pname}' excludes non-breakglass groups: {', '.join(excluded)}.",
                remediation=RULES["ENTRA-003"]["help"],
            ))

    # Rule 4: AKS RBAC Drift
    for crb in snapshot.get("aks_cluster_role_bindings", []):
        bname = str(crb.get("binding_name", "unknown-crb"))
        role = str(crb.get("role_ref", ""))
        managed_by = str(crb.get("managed_by", ""))
        if role == "cluster-admin" and managed_by != "gitops-signed":
            findings.append(Finding(
                rule_id="AKSRB-004",
                resource=f"azure://aks/crb/{bname}",
                severity="error",
                message=f"Out-of-band AKS binding '{bname}' assigns cluster-admin outside signed GitOps.",
                remediation=RULES["AKSRB-004"]["help"],
            ))

    # Rule 5: FinOps Idle GPU / Unattached Disk Waste
    for item in snapshot.get("finops_waste_items", []):
        rid = str(item.get("resource_id", "unknown-resource"))
        monthly_usd = float(item.get("monthly_cost_usd", 0.0))
        util_pct = float(item.get("utilization_pct", 100.0))
        if monthly_usd >= 5000.0 and util_pct < 5.0:
            findings.append(Finding(
                rule_id="FINOP-005",
                resource=f"finops://{rid}",
                severity="warning",
                message=f"Resource '{rid}' costs ${monthly_usd:.0f}/mo at {util_pct:.1f}% utilization.",
                remediation=RULES["FINOP-005"]["help"],
            ))

    # Rule 6: Shadow Bucket Cross-Region Egress Anomaly
    for eg in snapshot.get("egress_billing_records", []):
        bucket = str(eg.get("destination_bucket", "unknown-bucket"))
        cost_usd = float(eg.get("egress_cost_usd", 0.0))
        verified = bool(eg.get("org_verified_bucket", False))
        if (not verified) and cost_usd >= 1000.0:
            findings.append(Finding(
                rule_id="EGRES-006",
                resource=f"egress://{bucket}",
                severity="error",
                message=f"Unverified bucket '{bucket}' incurred ${cost_usd:.0f} cross-region egress.",
                remediation=RULES["EGRES-006"]["help"],
            ))

    return findings


def to_sarif(findings: List[Finding]) -> Dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/tool_255/",
                        "rules": [
                            {
                                "id": rid,
                                "name": meta["name"],
                                "shortDescription": {"text": meta["short"]},
                                "help": {"text": meta["help"]},
                                "defaultConfiguration": {"level": meta["level"]},
                            }
                            for rid, meta in RULES.items()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": f.severity,
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.resource}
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
    vulnerable_snapshot = {
        "gcp_vpc_sc_perimeters": [
            {"name": "prod-ledger-sc", "dry_run": True, "enforced": False, "allow_all_gcs_buckets": True}
        ],
        "bigquery_datasets": [
            {
                "dataset_id": "finops_prod.settlement_lake",
                "principals": ["group:analytics-ro@qt.internal", "allAuthenticatedUsers"],
                "export_destinations": ["gs://qt-shadow-mirror-99/parquet/"],
            }
        ],
        "azure_entra_ca_policies": [
            {"policy_name": "CA001-Require-MFA-WorkloadFed", "excluded_groups": ["grp-temp-migration-bypass"]}
        ],
        "aks_cluster_role_bindings": [
            {"binding_name": "crb-debug-workload-fed", "role_ref": "cluster-admin", "managed_by": "kubectl-manual"}
        ],
        "finops_waste_items": [
            {"resource_id": "gcp-us-west4-a100-idle-pool", "monthly_cost_usd": 31400.0, "utilization_pct": 0.8}
        ],
        "egress_billing_records": [
            {"destination_bucket": "gs://qt-shadow-mirror-99", "egress_cost_usd": 47820.0, "org_verified_bucket": False}
        ],
    }

    hardened_snapshot = {
        "gcp_vpc_sc_perimeters": [
            {"name": "prod-ledger-sc", "dry_run": False, "enforced": True, "allow_all_gcs_buckets": False}
        ],
        "bigquery_datasets": [
            {
                "dataset_id": "finops_prod.settlement_lake",
                "principals": ["group:analytics-ro@qt.internal"],
                "export_destinations": ["gs://qt-approved-archive-01/parquet/"],
            }
        ],
        "azure_entra_ca_policies": [
            {"policy_name": "CA001-Require-MFA-WorkloadFed", "excluded_groups": ["grp-breakglass-hardware-key"]}
        ],
        "aks_cluster_role_bindings": [
            {"binding_name": "crb-platform-ops", "role_ref": "view", "managed_by": "gitops-signed"}
        ],
        "finops_waste_items": [
            {"resource_id": "gcp-us-west4-a100-prod", "monthly_cost_usd": 31400.0, "utilization_pct": 84.5}
        ],
        "egress_billing_records": [
            {"destination_bucket": "gs://qt-approved-archive-01", "egress_cost_usd": 420.0, "org_verified_bucket": True}
        ],
    }

    vuln_findings = evaluate_snapshot(vulnerable_snapshot)
    hard_findings = evaluate_snapshot(hardened_snapshot)
    hit_rules = {f.rule_id for f in vuln_findings}
    sarif = to_sarif(vuln_findings)

    assert hit_rules == set(RULES.keys()), f"Missing rule hits: {set(RULES.keys()) - hit_rules}"
    assert len(vuln_findings) == 8, f"Expected 8 findings, got {len(vuln_findings)}"
    assert len(hard_findings) == 0, f"False positives on hardened baseline: {hard_findings}"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == 8

    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{VERSION} detected {len(vuln_findings)} findings "
        f"across {len(hit_rules)}/{len(RULES)} core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid ({len(RULES)} rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{VERSION} Multi-Cloud SARIF Auditor")
    parser.add_argument("--input", help="Path to multi-cloud posture JSON snapshot")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.input:
        parser.print_help()
        return 1

    with open(args.input, "r", encoding="utf-8") as fh:
        snapshot = json.load(fh)
    findings = evaluate_snapshot(snapshot)
    sarif = to_sarif(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as out:
            json.dump(sarif, out, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
