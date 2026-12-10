#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 35): Multi-Cloud IAM Policy Differential Drift Detection (GitOps vs Live)
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
Laabe Studio Multi-Cloud IAM Policy Differential Drift Scanner (Pure Python 3, Zero Dependencies)
Audits GitOps baseline vs live cloud IAM snapshots across AWS, GCP, and Azure and emits SARIF 2.1.0.
Usage:
  python3 -B cloud_iam_drift_scanner.py --baseline baseline.json --live live.json --sarif report.sarif
  python3 -B cloud_iam_drift_scanner.py --self-test
"""
import argparse
import json
import sys
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Set

RULES: Dict[str, Dict[str, str]] = {
    "IAM001": {
        "name": "AwsCrossAccountTrustDrift",
        "severity": "error",
        "short": "AWS cross-account trust policy widened to :root/* or stripped sts:ExternalId",
        "help": "Pin exact IAM role ARN in Principal.AWS and require Condition.StringEquals['sts:ExternalId'].",
    },
    "IAM002": {
        "name": "AwsShadowInlinePolicyEscalation",
        "severity": "error",
        "short": "Unmanaged AWS shadow inline policy or transitive sts:AssumeRole escalation drift",
        "help": "Remove out-of-band console inline policies and block transitive sts:AssumeRole via permission boundaries.",
    },
    "IAM003": {
        "name": "AwsExcessiveSessionDurationDrift",
        "severity": "warning",
        "short": "AWS IAM role MaxSessionDuration drifted above 3600s security cap",
        "help": "Keep cross-account role MaxSessionDuration <= 3600s (900s recommended for privileged roles).",
    },
    "IAM004": {
        "name": "GcpWifConditionStrippedDrift",
        "severity": "error",
        "short": "GCP Workload Identity Federation pool stripped attribute condition or exposed public principal",
        "help": "Require strict attribute.repository / attribute.aws_role CEL conditions on every WIF provider.",
    },
    "IAM005": {
        "name": "GcpPrivilegeImpersonationDrift",
        "severity": "error",
        "short": "Unauthorized GCP serviceAccountTokenCreator or Owner/Editor binding drift",
        "help": "Revoke unmanaged roles/iam.serviceAccountTokenCreator and enforce Org Policy constraints.",
    },
    "IAM006": {
        "name": "AzureRbacHighPrivilegeDrift",
        "severity": "error",
        "short": "Out-of-band Azure RBAC Owner / User Access Administrator / Contributor escalation drift",
        "help": "Enforce Azure PIM + Deny Assignments so manual roleAssignments/write calls are blocked.",
    },
}

GCP_HIGH_RISK_ROLES: Set[str] = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/owner",
    "roles/editor",
}

AZURE_HIGH_RISK_ROLES: Set[str] = {
    "Owner",
    "User Access Administrator",
    "Contributor",
    "Role Based Access Control Administrator",
}


@dataclass
class Finding:
    rule_id: str
    cloud: str
    resource: str
    severity: str
    message: str
    baseline_value: str
    live_value: str


def _extract_principals(stmt: Dict[str, Any]) -> List[str]:
    p = stmt.get("Principal", {})
    if isinstance(p, str):
        return [p]
    out: List[str] = []
    if isinstance(p, dict):
        for val in p.values():
            if isinstance(val, str):
                out.append(val)
            elif isinstance(val, list):
                out.extend(str(x) for x in val)
    return out


def _has_external_id(stmt: Dict[str, Any]) -> bool:
    cond = stmt.get("Condition", {})
    if not isinstance(cond, dict):
        return False
    for op_map in cond.values():
        if isinstance(op_map, dict) and "sts:ExternalId" in op_map:
            return True
    return False


def audit_aws(base_aws: Dict[str, Any], live_aws: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    base_roles = {r["role_name"]: r for r in base_aws.get("roles", [])}
    for lr in live_aws.get("roles", []):
        rname = lr["role_name"]
        br = base_roles.get(rname, {})
        base_trust = br.get("trust_policy", {}).get("Statement", [])
        live_trust = lr.get("trust_policy", {}).get("Statement", [])

        base_ext = any(_has_external_id(s) for s in base_trust)
        live_ext = any(_has_external_id(s) for s in live_trust)
        base_prins = {p for s in base_trust for p in _extract_principals(s)}
        live_prins = {p for s in live_trust for p in _extract_principals(s)}

        widened = [p for p in live_prins if (p == "*" or p.endswith(":root")) and p not in base_prins]
        if widened or (base_ext and not live_ext):
            findings.append(Finding(
                rule_id="IAM001",
                cloud="aws",
                resource=f"aws:iam:role/{rname}",
                severity="error",
                message=f"Cross-account trust drift on {rname}: widened={widened}, externalId_preserved={live_ext}",
                baseline_value=f"principals={sorted(base_prins)}, externalId={base_ext}",
                live_value=f"principals={sorted(live_prins)}, externalId={live_ext}",
            ))

        # Unmanaged inline policies or transitive sts:AssumeRole drift
        base_inline = set(br.get("inline_policies", {}).keys())
        live_inline = lr.get("inline_policies", {})
        for pname, pdoc in live_inline.items():
            actions: List[str] = []
            for st in pdoc.get("Statement", []):
                act = st.get("Action", [])
                actions.extend([act] if isinstance(act, str) else list(act))
            risky = [a for a in actions if a in ("*", "iam:*", "sts:AssumeRole", "kms:*", "kms:Decrypt")]
            if pname not in base_inline or risky:
                findings.append(Finding(
                    rule_id="IAM002",
                    cloud="aws",
                    resource=f"aws:iam:role/{rname}/inline/{pname}",
                    severity="error",
                    message=f"Shadow or escalating inline policy '{pname}' detected with actions {risky}",
                    baseline_value="in_baseline=" + str(pname in base_inline),
                    live_value="actions=" + ",".join(sorted(set(actions))),
                ))

        base_dur = int(br.get("max_session_duration", 3600))
        live_dur = int(lr.get("max_session_duration", 3600))
        if live_dur > 3600 and live_dur > base_dur:
            findings.append(Finding(
                rule_id="IAM003",
                cloud="aws",
                resource=f"aws:iam:role/{rname}",
                severity="warning",
                message=f"MaxSessionDuration drifted from {base_dur}s to {live_dur}s (>3600s cap)",
                baseline_value=str(base_dur),
                live_value=str(live_dur),
            ))
    return findings


def audit_gcp(base_gcp: Dict[str, Any], live_gcp: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    base_pools = {p["pool_id"]: p for p in base_gcp.get("wif_pools", [])}
    for lp in live_gcp.get("wif_pools", []):
        pid = lp["pool_id"]
        bp = base_pools.get(pid, {})
        b_cond = str(bp.get("attribute_condition", "")).strip()
        l_cond = str(lp.get("attribute_condition", "")).strip()
        if (b_cond and not l_cond) or lp.get("allow_wildcard_principal", False):
            findings.append(Finding(
                rule_id="IAM004",
                cloud="gcp",
                resource=f"gcp:wif:pool/{pid}",
                severity="error",
                message=f"GCP WIF pool '{pid}' drifted: attribute_condition stripped or wildcard principal enabled",
                baseline_value=b_cond or "restricted",
                live_value=l_cond or "EMPTY_CONDITION",
            ))

    base_bindings = {
        (b["role"], m)
        for b in base_gcp.get("iam_bindings", [])
        for m in b.get("members", [])
    }
    for b in live_gcp.get("iam_bindings", []):
        role = b["role"]
        for member in b.get("members", []):
            if (role, member) not in base_bindings:
                if member in ("allUsers", "allAuthenticatedUsers"):
                    findings.append(Finding(
                        rule_id="IAM004",
                        cloud="gcp",
                        resource=f"gcp:iam:binding/{role}",
                        severity="error",
                        message=f"Public principal '{member}' added out-of-band to role '{role}'",
                        baseline_value="absent",
                        live_value=member,
                    ))
                elif role in GCP_HIGH_RISK_ROLES:
                    findings.append(Finding(
                        rule_id="IAM005",
                        cloud="gcp",
                        resource=f"gcp:iam:binding/{role}",
                        severity="error",
                        message=f"Unauthorized GCP privilege/impersonation drift: {member} granted {role}",
                        baseline_value="absent",
                        live_value=f"{member} -> {role}",
                    ))
    return findings


def audit_azure(base_az: Dict[str, Any], live_az: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    base_map = {
        (a["principal_id"], a["scope"], a["role"])
        for a in base_az.get("role_assignments", [])
    }
    for la in live_az.get("role_assignments", []):
        key = (la["principal_id"], la["scope"], la["role"])
        if key not in base_map and la["role"] in AZURE_HIGH_RISK_ROLES:
            findings.append(Finding(
                rule_id="IAM006",
                cloud="azure",
                resource=f"azure:rbac:{la['scope']}:{la['principal_id']}",
                severity="error",
                message=f"Out-of-band Azure RBAC elevation: {la['principal_id']} gained '{la['role']}' at {la['scope']}",
                baseline_value="not_assigned",
                live_value=la["role"],
            ))
    return findings


def scan_snapshots(baseline: Dict[str, Any], live: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    out.extend(audit_aws(baseline.get("aws", {}), live.get("aws", {})))
    out.extend(audit_gcp(baseline.get("gcp", {}), live.get("gcp", {})))
    out.extend(audit_azure(baseline.get("azure", {}), live.get("azure", {})))
    return out


def to_sarif(findings: List[Finding]) -> Dict[str, Any]:
    rules_list = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": meta["severity"]},
        }
        for rid, meta in sorted(RULES.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.resource},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {
                "cloud": f.cloud,
                "baseline": f.baseline_value,
                "live": f.live_value,
            },
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeCloudIAMDriftScanner",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def run_self_test() -> int:
    baseline = {
        "aws": {
            "roles": [
                {
                    "role_name": "FinOps-Prod-Billing-Bridge",
                    "max_session_duration": 900,
                    "trust_policy": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::891377041920:role/ApprovedCollector"},
                                "Action": "sts:AssumeRole",
                                "Condition": {"StringEquals": {"sts:ExternalId": "qt-finops-9921-prod"}},
                            }
                        ]
                    },
                    "inline_policies": {},
                }
            ]
        },
        "gcp": {
            "wif_pools": [
                {
                    "pool_id": "siem-bridge",
                    "attribute_condition": "assertion.repository == 'quantong/finops-collector'",
                    "allow_wildcard_principal": False,
                }
            ],
            "iam_bindings": [
                {"role": "roles/billing.viewer", "members": ["serviceAccount:finops-collector@qt-prod.iam.gserviceaccount.com"]}
            ],
        },
        "azure": {
            "role_assignments": [
                {"principal_id": "uami-finops-exporter-prod", "scope": "/subscriptions/sub-qt-prod-01", "role": "Billing Reader"}
            ]
        },
    }
    live = {
        "aws": {
            "roles": [
                {
                    "role_name": "FinOps-Prod-Billing-Bridge",
                    "max_session_duration": 43200,
                    "trust_policy": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::891377041920:root"},
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                    "inline_policies": {
                        "EmergencyKmsAudit": {
                            "Statement": [
                                {"Effect": "Allow", "Action": ["sts:AssumeRole", "kms:Decrypt"], "Resource": "*"}
                            ]
                        }
                    },
                }
            ]
        },
        "gcp": {
            "wif_pools": [
                {
                    "pool_id": "siem-bridge",
                    "attribute_condition": "",
                    "allow_wildcard_principal": True,
                }
            ],
            "iam_bindings": [
                {"role": "roles/billing.viewer", "members": ["serviceAccount:finops-collector@qt-prod.iam.gserviceaccount.com"]},
                {"role": "roles/iam.serviceAccountTokenCreator", "members": ["serviceAccount:finops-collector@qt-prod.iam.gserviceaccount.com"]},
                {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
            ],
        },
        "azure": {
            "role_assignments": [
                {"principal_id": "uami-finops-exporter-prod", "scope": "/subscriptions/sub-qt-prod-01", "role": "Billing Reader"},
                {"principal_id": "uami-finops-exporter-prod", "scope": "/subscriptions/sub-qt-prod-01", "role": "User Access Administrator"},
            ]
        },
    }

    findings = scan_snapshots(baseline, live)
    sarif = to_sarif(findings)
    fired_rules = sorted({f.rule_id for f in findings})
    expected = ["IAM001", "IAM002", "IAM003", "IAM004", "IAM005", "IAM006"]
    assert fired_rules == expected, f"Rule mismatch: {fired_rules} vs {expected}"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(findings)
    print(
        f"SELF-TEST PASS: {len(findings)} multi-cloud IAM drift findings across {len(fired_rules)} rules "
        f"({','.join(fired_rules)}), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-Cloud IAM Policy Differential Drift Scanner (SARIF 2.1.0)")
    parser.add_argument("--baseline", help="Path to GitOps baseline IAM JSON snapshot")
    parser.add_argument("--live", help="Path to live cloud IAM JSON snapshot")
    parser.add_argument("--sarif", help="Optional output path for SARIF 2.1.0 report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in multi-cloud drift verification suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.baseline or not args.live:
        parser.error("Provide --baseline and --live, or run --self-test")

    with open(args.baseline, encoding="utf-8") as fb:
        base_doc = json.load(fb)
    with open(args.live, encoding="utf-8") as fl:
        live_doc = json.load(fl)

    findings = scan_snapshots(base_doc, live_doc)
    sarif = to_sarif(findings)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fs:
            json.dump(sarif, fs, indent=2)
    else:
        print(json.dumps({"findings": [asdict(f) for f in findings], "sarif_results": len(findings)}, indent=2))
    return 1 if any(f.severity == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
