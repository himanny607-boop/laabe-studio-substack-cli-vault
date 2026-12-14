#!/usr/bin/env python3
"""
s80_iam_graphql_audit80.py -- IamGraphqlAudit80 v9.0.0 (50th CLI Milestone!)
Zero-dependency pure-ASCII Python CLI for:
  1) AWS IAM Permission Boundaries, Org SCPs, OIDC & STS Confused-Deputy Audit
  2) GraphQL Zero-Trust Persisted Queries, Field-Level ABAC & Complexity Caps Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 80, #299-#302)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.0.0"


def audit_aws_iam_boundaries(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("permission_boundary_required_on_role_creation", False):
        flag("IAMB-001", "CRITICAL", 25, "Delegated builders can invoke iam:CreateRole without mandatory iam:PermissionsBoundary condition.")
    if not cfg.get("org_scp_denies_boundary_detachment", False):
        flag("IAMB-002", "CRITICAL", 20, "Organization SCP does not explicitly deny iam:DeleteRolePermissionsBoundary or PutRolePermissionsBoundary tampering.")
    if not cfg.get("passrole_restricted_to_explicit_arns", False):
        flag("IAMB-003", "HIGH", 15, "Wildcard iam:PassRole allows lateral privilege escalation into privileged Lambda/ECS/Glue execution roles.")
    if not cfg.get("imdsv2_required_and_hop_limit_one", False):
        flag("IAMB-004", "HIGH", 15, "EC2 metadata service still permits IMDSv1 or hop-limit > 1, exposing role tokens to SSRF.")
    if not cfg.get("external_id_and_source_account_enforced", False):
        flag("IAMB-005", "MEDIUM", 10, "Cross-account trust policies omit sts:ExternalId or aws:SourceAccount confused-deputy guardrails.")
    if int(cfg.get("max_sts_session_duration_minutes", 720)) > 60:
        flag("IAMB-006", "MEDIUM", 10, "Default STS AssumeRole session duration exceeds 60-minute short-lived Zero-Trust ceiling.")
    if not cfg.get("iam_access_analyzer_unused_findings_alerted", False):
        flag("IAMB-007", "LOW", 5, "IAM Access Analyzer external/unused access findings are not continuously routed to SecOps alerts.")

    if score >= 95:
        status = "PASS_IAM_BOUNDARY_FORTRESS"
    elif score >= 80:
        status = "WARN_IAM_BOUNDARY_TUNE"
    else:
        status = "FAIL_IAM_ESCALATION_EXPOSED"

    return {
        "domain": "AWS_IAM_PERMISSION_BOUNDARIES",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_graphql_zerotrust(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("persisted_queries_allowlist_enforced", False):
        flag("GQLZ-001", "CRITICAL", 25, "Production GraphQL gateway accepts arbitrary ad-hoc query strings instead of SHA-256 persisted query allowlists.")
    if not cfg.get("field_level_abac_authorization_enforced", False):
        flag("GQLZ-002", "CRITICAL", 20, "GraphQL resolvers rely only on coarse route-level auth instead of field-level ABAC/tenant ownership checks (BOLA risk).")
    if not cfg.get("introspection_disabled_in_prod", False):
        flag("GQLZ-003", "HIGH", 15, "Production GraphQL endpoint exposes __schema / __type introspection to unauthenticated or standard callers.")
    if int(cfg.get("max_query_depth", 99)) > 6 or int(cfg.get("max_alias_count", 999)) > 15:
        flag("GQLZ-004", "HIGH", 15, "GraphQL parser lacks strict depth (<= 6) and alias count (<= 15) caps against nested/batched DoS.")
    if not cfg.get("cost_analysis_and_batch_limit_enabled", False):
        flag("GQLZ-005", "MEDIUM", 10, "Gateway omits static query cost analysis and HTTP array batching limits.")
    if not cfg.get("error_masking_and_stacktrace_redaction", False):
        flag("GQLZ-006", "MEDIUM", 10, "Resolver exceptions leak internal SQL/schema hints or stack traces in GraphQL errors payload.")
    if not cfg.get("subgraph_mtls_and_jwt_audience_pinned", False):
        flag("GQLZ-007", "LOW", 5, "Federated GraphQL router-to-subgraph hops lack mTLS client certificates or strict JWT aud/iss pinning.")

    if score >= 95:
        status = "PASS_GRAPHQL_ZEROTRUST_HARDENED"
    elif score >= 80:
        status = "WARN_GRAPHQL_ZEROTRUST_TUNE"
    else:
        status = "FAIL_GRAPHQL_BOLA_EXPOSED"

    return {
        "domain": "GRAPHQL_ZERO_TRUST_GATEWAY",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    iam_pass = {
        "permission_boundary_required_on_role_creation": True,
        "org_scp_denies_boundary_detachment": True,
        "passrole_restricted_to_explicit_arns": True,
        "imdsv2_required_and_hop_limit_one": True,
        "external_id_and_source_account_enforced": True,
        "max_sts_session_duration_minutes": 30,
        "iam_access_analyzer_unused_findings_alerted": True,
    }
    iam_fail = {
        "permission_boundary_required_on_role_creation": False,
        "org_scp_denies_boundary_detachment": False,
        "passrole_restricted_to_explicit_arns": False,
        "imdsv2_required_and_hop_limit_one": False,
        "external_id_and_source_account_enforced": False,
        "max_sts_session_duration_minutes": 720,
        "iam_access_analyzer_unused_findings_alerted": False,
    }
    iam_warn = dict(iam_pass, max_sts_session_duration_minutes=120, iam_access_analyzer_unused_findings_alerted=False)

    gql_pass = {
        "persisted_queries_allowlist_enforced": True,
        "field_level_abac_authorization_enforced": True,
        "introspection_disabled_in_prod": True,
        "max_query_depth": 5,
        "max_alias_count": 10,
        "cost_analysis_and_batch_limit_enabled": True,
        "error_masking_and_stacktrace_redaction": True,
        "subgraph_mtls_and_jwt_audience_pinned": True,
    }
    gql_fail = {
        "persisted_queries_allowlist_enforced": False,
        "field_level_abac_authorization_enforced": False,
        "introspection_disabled_in_prod": False,
        "max_query_depth": 20,
        "max_alias_count": 120,
        "cost_analysis_and_batch_limit_enabled": False,
        "error_masking_and_stacktrace_redaction": False,
        "subgraph_mtls_and_jwt_audience_pinned": False,
    }
    gql_warn = dict(gql_pass, error_masking_and_stacktrace_redaction=False, subgraph_mtls_and_jwt_audience_pinned=False)

    r1 = audit_aws_iam_boundaries(iam_pass)
    r2 = audit_aws_iam_boundaries(iam_fail)
    r3 = audit_aws_iam_boundaries(iam_warn)
    r4 = audit_graphql_zerotrust(gql_pass)
    r5 = audit_graphql_zerotrust(gql_fail)
    r6 = audit_graphql_zerotrust(gql_warn)

    checks = [
        ("T1_IAM_BOUNDARY_PASS", r1["score"] == 100 and r1["status"] == "PASS_IAM_BOUNDARY_FORTRESS"),
        ("T2_IAM_BOUNDARY_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_IAM_ESCALATION_EXPOSED"),
        ("T3_IAM_BOUNDARY_WARN", r3["score"] == 85 and r3["status"] == "WARN_IAM_BOUNDARY_TUNE"),
        ("T4_GRAPHQL_ZT_PASS", r4["score"] == 100 and r4["status"] == "PASS_GRAPHQL_ZEROTRUST_HARDENED"),
        ("T5_GRAPHQL_ZT_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_GRAPHQL_BOLA_EXPOSED"),
        ("T6_GRAPHQL_ZT_WARN", r6["score"] == 85 and r6["status"] == "WARN_GRAPHQL_ZEROTRUST_TUNE"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | IamGraphqlAudit80 v{VERSION} (50th CLI Milestone)")
    if passed != len(checks):
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="IamGraphqlAudit80 v9.0.0 -- AWS IAM Boundary & GraphQL Zero-Trust CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case verification suite")
    parser.add_argument("--mode", choices=["iam", "graphql"], default="iam", help="Audit domain")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_aws_iam_boundaries(cfg) if args.mode == "iam" else audit_graphql_zerotrust(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
