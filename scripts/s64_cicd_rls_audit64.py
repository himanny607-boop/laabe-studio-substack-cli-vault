#!/usr/bin/env python3
"""
s64_cicd_rls_audit64.py -- CICDRLSAudit64 v7.4.0
Zero-dependency Python 3 standard-library CLI for auditing:
  1. CI/CD Supply Chain Zero-Leak Guardrails (GitHub Actions SHA pinning,
     OIDC federation scoping, secret-exfil hygiene, SLSA provenance, runner isolation)
  2. Supabase / PostgreSQL Multi-Tenant Row-Level Security (RLS) Policy Hardening
     (RLS enabled + forced, auth.uid()/tenant_id isolation, no permissive USING(true)
     on writes, service_role leakage checks, and index coverage for RLS predicates)

Publisher : Laabe Studio / QuanTong Master Inc (Substack Season 64, Issues #235-#238)
License   : 100% Non-Exclusive
"""
import argparse
import json
import re
import sys

VERSION = "7.4.0"

SHA40_RE = re.compile(r"@[0-9a-f]{40}\b")
SECRET_PATTERNS = [
    ("GITHUB_CLASSIC_PAT", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("SUPABASE_SERVICE_ROLE_JWT", re.compile(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("STRIPE_LIVE_SECRET", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
]


def audit_cicd_manifest(cfg):
    """Audit a CI/CD workflow configuration dictionary and return score + findings."""
    findings = []
    score = 100

    actions = cfg.get("uses_actions", [])
    for act in actions:
        if not SHA40_RE.search(act):
            findings.append({
                "code": "CICD_UNPINNED_ACTION",
                "severity": "CRITICAL",
                "detail": f"Action '{act}' uses a mutable tag/branch instead of a 40-char commit SHA."
            })
            score -= 20

    if not cfg.get("permissions_least_privilege", False):
        findings.append({
            "code": "CICD_BROAD_TOKEN_PERMISSIONS",
            "severity": "HIGH",
            "detail": "Workflow lacks explicit minimal 'permissions:' block (default write-all risk)."
        })
        score -= 15

    if cfg.get("uses_oidc_federation", False):
        sub_claim = cfg.get("oidc_sub_claim", "")
        if "*" in sub_claim or not sub_claim:
            findings.append({
                "code": "CICD_WILDCARD_OIDC_SUB",
                "severity": "CRITICAL",
                "detail": f"OIDC sub claim '{sub_claim}' contains wildcard or is empty."
            })
            score -= 25
    else:
        findings.append({
            "code": "CICD_STATIC_CLOUD_KEYS",
            "severity": "HIGH",
            "detail": "Static cloud credentials used instead of short-lived OIDC federation."
        })
        score -= 15

    if cfg.get("self_hosted_persistent_runner", False):
        findings.append({
            "code": "CICD_PERSISTENT_RUNNER",
            "severity": "HIGH",
            "detail": "Self-hosted runner is non-ephemeral; cross-job state & credential theft risk."
        })
        score -= 15

    if not cfg.get("slsa_provenance_signed", False):
        findings.append({
            "code": "CICD_NO_SLSA_ATTESTATION",
            "severity": "MEDIUM",
            "detail": "Release artifacts are not signed with Cosign / SLSA Level-3 provenance."
        })
        score -= 10

    raw_text = cfg.get("workflow_snippet", "")
    for label, pat in SECRET_PATTERNS:
        if pat.search(raw_text):
            findings.append({
                "code": f"CICD_SECRET_LEAK_{label}",
                "severity": "CRITICAL",
                "detail": f"Hardcoded credential pattern ({label}) detected in workflow source."
            })
            score -= 30

    if cfg.get("pull_request_target_checkout_head", False):
        findings.append({
            "code": "CICD_PWN_REQUEST_VECTOR",
            "severity": "CRITICAL",
            "detail": "pull_request_target checks out untrusted PR head ref with write secrets."
        })
        score -= 25

    score = max(0, score)
    crit_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    if crit_count > 0 or score < 60:
        status = "FAIL_SUPPLY_CHAIN_RISK"
    elif score < 90:
        status = "WARN_HARDEN_RECOMMENDED"
    else:
        status = "PASS_ZERO_LEAK"

    return {
        "domain": "cicd_supply_chain",
        "score": score,
        "status": status,
        "critical_findings": crit_count,
        "findings_count": len(findings),
        "findings": findings,
    }


def audit_supabase_rls(schema):
    """Audit Supabase / Postgres tables and RLS policies for multi-tenant isolation."""
    findings = []
    score = 100
    tables = schema.get("tables", [])

    if schema.get("client_exposes_service_role_key", False):
        findings.append({
            "code": "RLS_SERVICE_ROLE_EXPOSED",
            "severity": "CRITICAL",
            "detail": "SUPABASE_SERVICE_ROLE_KEY referenced in browser/client bundle; bypasses all RLS."
        })
        score -= 40

    for tbl in tables:
        tname = tbl.get("name", "unknown")
        if not tbl.get("rls_enabled", False):
            findings.append({
                "code": "RLS_DISABLED",
                "severity": "CRITICAL",
                "detail": f"Table '{tname}' in exposed schema does not have ENABLE ROW LEVEL SECURITY."
            })
            score -= 30
            continue

        if not tbl.get("rls_forced", False):
            findings.append({
                "code": "RLS_NOT_FORCED",
                "severity": "MEDIUM",
                "detail": f"Table '{tname}' missing FORCE ROW LEVEL SECURITY for table owner roles."
            })
            score -= 5

        policies = tbl.get("policies", [])
        if not policies:
            findings.append({
                "code": "RLS_NO_POLICIES",
                "severity": "HIGH",
                "detail": f"Table '{tname}' has RLS enabled but zero explicit policies defined."
            })
            score -= 15

        for pol in policies:
            pname = pol.get("name", "unnamed")
            cmd = pol.get("cmd", "ALL").upper()
            using_expr = (pol.get("using") or "").strip().lower()
            check_expr = (pol.get("with_check") or "").strip().lower()
            roles = [r.lower() for r in pol.get("roles", ["public"])]

            if ("public" in roles or "anon" in roles) and using_expr == "true" and cmd in ("ALL", "INSERT", "UPDATE", "DELETE"):
                findings.append({
                    "code": "RLS_PERMISSIVE_WRITE_TRUE",
                    "severity": "CRITICAL",
                    "detail": f"Policy '{pname}' on '{tname}' grants {cmd} with USING(true) to {roles}."
                })
                score -= 30

            if cmd in ("INSERT", "UPDATE", "ALL") and not check_expr:
                findings.append({
                    "code": "RLS_MISSING_WITH_CHECK",
                    "severity": "HIGH",
                    "detail": f"Write policy '{pname}' on '{tname}' lacks WITH CHECK tenant predicate."
                })
                score -= 15

            combined = using_expr + " " + check_expr
            if "auth.uid()" not in combined and "auth.jwt()" not in combined and "current_setting(" not in combined:
                findings.append({
                    "code": "RLS_NO_IDENTITY_BINDING",
                    "severity": "HIGH",
                    "detail": f"Policy '{pname}' on '{tname}' does not bind to auth.uid(), auth.jwt(), or session tenant."
                })
                score -= 20

        if tbl.get("tenant_column") and not tbl.get("tenant_index_present", False):
            findings.append({
                "code": "RLS_UNINDEXED_TENANT_COLUMN",
                "severity": "MEDIUM",
                "detail": f"Table '{tname}' lacks B-tree index on '{tbl['tenant_column']}' (sequential scan DoS risk)."
            })
            score -= 10

    score = max(0, score)
    crit_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    if crit_count > 0 or score < 60:
        status = "FAIL_RLS_LEAKAGE"
    elif score < 90:
        status = "WARN_RLS_TUNE"
    else:
        status = "PASS_RLS_HARDENED"

    return {
        "domain": "supabase_rls",
        "score": score,
        "status": status,
        "critical_findings": crit_count,
        "findings_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    """Run 6 deterministic self-test scenarios covering both CI/CD and Supabase RLS."""
    # Scenario 1: Hardened Zero-Leak CI/CD
    s1 = audit_cicd_manifest({
        "uses_actions": [
            "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11",
            "sigstore/cosign-installer@59acb6260d9c0ba8f4a2f9d9b48431a222b68e20",
        ],
        "permissions_least_privilege": True,
        "uses_oidc_federation": True,
        "oidc_sub_claim": "repo:quantong-master/prod-api:environment:production",
        "self_hosted_persistent_runner": False,
        "slsa_provenance_signed": True,
        "pull_request_target_checkout_head": False,
        "workflow_snippet": "run: python3 -m unittest discover",
    })
    assert s1["status"] == "PASS_ZERO_LEAK" and s1["score"] == 100, f"S1 failed: {s1}"

    # Scenario 2: Compromised CI/CD Supply Chain (unpinned + wildcard OIDC + leaked PAT + pwn-request)
    s2 = audit_cicd_manifest({
        "uses_actions": ["actions/checkout@v4", "third-party/cache-helper@main"],
        "permissions_least_privilege": False,
        "uses_oidc_federation": True,
        "oidc_sub_claim": "repo:quantong-master/*:ref:refs/pull/*",
        "self_hosted_persistent_runner": True,
        "slsa_provenance_signed": False,
        "pull_request_target_checkout_head": True,
        "workflow_snippet": "TOKEN=ghp_1234567890abcdefghij1234567890abcd",
    })
    assert s2["status"] == "FAIL_SUPPLY_CHAIN_RISK" and s2["findings_count"] >= 7, f"S2 failed: {s2}"

    # Scenario 3: Warning CI/CD (missing SLSA attestation & persistent runner)
    s3 = audit_cicd_manifest({
        "uses_actions": ["actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11"],
        "permissions_least_privilege": True,
        "uses_oidc_federation": True,
        "oidc_sub_claim": "repo:quantong-master/api:ref:refs/heads/main",
        "self_hosted_persistent_runner": True,
        "slsa_provenance_signed": False,
        "pull_request_target_checkout_head": False,
        "workflow_snippet": "run: echo ok",
    })
    assert s3["status"] == "WARN_HARDEN_RECOMMENDED" and s3["score"] == 75, f"S3 failed: {s3}"

    # Scenario 4: Hardened Supabase Multi-Tenant RLS
    s4 = audit_supabase_rls({
        "client_exposes_service_role_key": False,
        "tables": [
            {
                "name": "tenant_invoices",
                "rls_enabled": True,
                "rls_forced": True,
                "tenant_column": "org_id",
                "tenant_index_present": True,
                "policies": [
                    {
                        "name": "tenant_isolation_rw",
                        "cmd": "ALL",
                        "roles": ["authenticated"],
                        "using": "(select auth.jwt() ->> 'org_id')::uuid = org_id",
                        "with_check": "(select auth.jwt() ->> 'org_id')::uuid = org_id",
                    }
                ],
            }
        ],
    })
    assert s4["status"] == "PASS_RLS_HARDENED" and s4["score"] == 100, f"S4 failed: {s4}"

    # Scenario 5: Critical Supabase RLS Leakage (service_role in client + RLS disabled + USING true)
    s5 = audit_supabase_rls({
        "client_exposes_service_role_key": True,
        "tables": [
            {"name": "user_secrets", "rls_enabled": False},
            {
                "name": "org_webhooks",
                "rls_enabled": True,
                "rls_forced": False,
                "tenant_column": "org_id",
                "tenant_index_present": False,
                "policies": [
                    {"name": "open_all", "cmd": "ALL", "roles": ["anon"], "using": "true", "with_check": ""}
                ],
            },
        ],
    })
    assert s5["status"] == "FAIL_RLS_LEAKAGE" and s5["critical_findings"] >= 3, f"S5 failed: {s5}"

    # Scenario 6: RLS Performance & Force Tuning Warning
    s6 = audit_supabase_rls({
        "client_exposes_service_role_key": False,
        "tables": [
            {
                "name": "audit_events",
                "rls_enabled": True,
                "rls_forced": False,
                "tenant_column": "user_id",
                "tenant_index_present": False,
                "policies": [
                    {
                        "name": "own_events",
                        "cmd": "SELECT",
                        "roles": ["authenticated"],
                        "using": "(select auth.uid()) = user_id",
                        "with_check": "",
                    }
                ],
            }
        ],
    })
    assert s6["status"] == "WARN_RLS_TUNE" and s6["score"] == 85, f"S6 failed: {s6}"

    msg = (
        f"SELF-TEST PASS: CICDRLSAudit64 v{VERSION} verified 6/6 scenarios | "
        f"CI/CD zero-leak={s1['score']}/100, breach={s2['status']} ({s2['findings_count']} findings), warn={s3['score']}/100 | "
        f"Supabase RLS hardened={s4['score']}/100, leak={s5['status']} ({s5['findings_count']} findings), tune={s6['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(
        description=f"CICDRLSAudit64 v{VERSION} -- Zero-Dependency CI/CD Supply Chain & Supabase RLS Auditor"
    )
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in deterministic verification scenarios")
    parser.add_argument("--audit-json", type=str, help="Path to JSON input containing 'cicd' and/or 'supabase_rls' objects")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.audit_json:
        with open(args.audit_json, "r", encoding="utf-8") as f:
            payload = json.load(f)
        out = {}
        if "cicd" in payload:
            out["cicd"] = audit_cicd_manifest(payload["cicd"])
        if "supabase_rls" in payload:
            out["supabase_rls"] = audit_supabase_rls(payload["supabase_rls"])
        print(json.dumps(out, indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
