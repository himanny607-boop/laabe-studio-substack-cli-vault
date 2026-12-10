#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 48): PostgreSQL Multi-Tenant RLS, AWS Organizations SCP & OpenTelemetry PII Redaction
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeTenantGuard v4.8.0 -- Pure Python Zero-Dependency Auditor
Audits PostgreSQL Row-Level Security (RLS), AWS Organizations SCP / IAM trust policies,
and OpenTelemetry Collector PII redaction pipelines with native SARIF 2.1.0 output.
"""
import argparse
import json
import re
import sys

RULES = [
    {
        "id": "LTG-001",
        "name": "PostgresBypassRlsOrMissingForceRls",
        "level": "error",
        "short": "PostgreSQL role grants BYPASSRLS or multi-tenant table omits FORCE ROW LEVEL SECURITY.",
        "ref": "CWE-863 / SOC2 CC6.1",
    },
    {
        "id": "LTG-002",
        "name": "PostgresViewSecurityDefinerEscalation",
        "level": "error",
        "short": "PostgreSQL reporting view omits security_invoker=true and inherits view-owner privileges.",
        "ref": "CWE-269 / PostgreSQL 15+ RLS Hardening",
    },
    {
        "id": "LTG-003",
        "name": "PostgresRlsNullableTenantSetting",
        "level": "warning",
        "short": "RLS policy calls current_setting('app.tenant_id', true) without NULLIF fail-closed guard.",
        "ref": "CWE-636 / Fail-Closed Multi-Tenancy",
    },
    {
        "id": "LTG-004",
        "name": "AwsIamCrossAccountMissingPrincipalOrgId",
        "level": "error",
        "short": "IAM AssumeRole trust policy allows broad principal without aws:PrincipalOrgID condition.",
        "ref": "CWE-441 / AWS Confused Deputy Mitigation",
    },
    {
        "id": "LTG-005",
        "name": "AwsOrgScpExemptOuOrManagementAccountReliance",
        "level": "error",
        "short": "AWS Organizations SCP skips member OU or assumes SCP restricts management account principals.",
        "ref": "CWE-284 / AWS Organizations Guardrails",
    },
    {
        "id": "LTG-006",
        "name": "OpenTelemetryMissingPiiRedactionProcessor",
        "level": "error",
        "short": "OpenTelemetry Collector trace pipeline exports db.statement/auth headers without redaction processor.",
        "ref": "CWE-359 / GDPR Art. 32 PII Redaction",
    },
]


def audit_text(content: str, filename: str = "input.cfg"):
    findings = []
    lines = content.splitlines()

    def add(rule_id: str, line_no: int, detail: str):
        rule = next(r for r in RULES if r["id"] == rule_id)
        findings.append({
            "ruleId": rule_id,
            "level": rule["level"],
            "file": filename,
            "line": line_no,
            "message": f"{rule['short']} ({detail})",
        })

    # LTG-001: BYPASSRLS or ENABLE RLS without FORCE RLS
    has_enable_rls = False
    has_force_rls = bool(re.search(r"FORCE\s+ROW\s+LEVEL\s+SECURITY", content, re.IGNORECASE))
    enable_line = 1
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\bBYPASSRLS\b", line, re.IGNORECASE) and not re.search(r"\bNOBYPASSRLS\b", line, re.IGNORECASE):
            add("LTG-001", idx, "BYPASSRLS granted to role")
        if re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", line, re.IGNORECASE):
            has_enable_rls = True
            enable_line = idx
    if has_enable_rls and not has_force_rls:
        add("LTG-001", enable_line, "ENABLE ROW LEVEL SECURITY without FORCE ROW LEVEL SECURITY")

    # LTG-002: CREATE VIEW without security_invoker = true
    for idx, line in enumerate(lines, start=1):
        if re.search(r"CREATE\s+(OR\s+REPLACE\s+)?VIEW\b", line, re.IGNORECASE):
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 4)])
            if not re.search(r"security_invoker\s*=\s*true", window, re.IGNORECASE):
                add("LTG-002", idx, "CREATE VIEW missing WITH (security_invoker = true)")

    # LTG-003: current_setting('app.tenant_id', true) without NULLIF
    for idx, line in enumerate(lines, start=1):
        if re.search(r"current_setting\s*\(\s*'app\.tenant_id'\s*,\s*true\s*\)", line, re.IGNORECASE):
            if "NULLIF" not in line.upper():
                add("LTG-003", idx, "current_setting missing NULLIF(..., '') fail-closed cast")

    # LTG-004: IAM AssumeRole trust policy with wildcard/external principal lacking aws:PrincipalOrgID
    if re.search(r"sts:AssumeRole", content, re.IGNORECASE):
        if not re.search(r"aws:PrincipalOrgID", content):
            ln = next(
                (i for i, l in enumerate(lines, start=1) if "sts:AssumeRole" in l or "AssumeRole" in l),
                1,
            )
            add("LTG-004", ln, "sts:AssumeRole trust policy omits aws:PrincipalOrgID condition")

    # LTG-005: AWS SCP exemption / management account anti-pattern
    for idx, line in enumerate(lines, start=1):
        if re.search(r"scp_exempt_ous\s*[:=]\s*\[?\s*['\"]?ou-", line, re.IGNORECASE) or re.search(
            r"management_account_scp_enforced\s*[:=]\s*true", line, re.IGNORECASE
        ):
            add("LTG-005", idx, "Member OU exempted from SCP or invalid management-account SCP assumption")

    # LTG-006: OpenTelemetry pipeline without redaction / transform processor
    if re.search(r"receivers\s*:\s*\[?\s*otlp", content, re.IGNORECASE) and re.search(
        r"exporters\s*:", content, re.IGNORECASE
    ):
        has_redact = bool(re.search(r"\b(redaction|transform/pii)\b", content, re.IGNORECASE))
        if not has_redact:
            ln = next((i for i, l in enumerate(lines, start=1) if "exporters" in l.lower()), 1)
            add("LTG-006", ln, "OTel traces pipeline lacks redaction/transform PII processor")

    return findings


def to_sarif(findings):
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeTenantGuard",
                        "version": "4.8.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/ls-110/",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "properties": {"reference": r["ref"]},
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


def run_self_test():
    vulnerable_bundle = """
-- Vulnerable multi-tenant config bundle
ALTER ROLE rpt_owner WITH BYPASSRLS;
ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY;
CREATE VIEW billing.v_invoice_rollup AS SELECT * FROM billing.invoices;
CREATE POLICY tenant_iso ON billing.invoices USING (tenant_id = current_setting('app.tenant_id', true));

{
  "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
}

scp_exempt_ous: ["ou-analytics-sandbox"]

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlp/external]
"""
    hardened_bundle = """
-- Hardened multi-tenant baseline
ALTER ROLE rpt_owner WITH NOBYPASSRLS;
ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.invoices FORCE ROW LEVEL SECURITY;
CREATE VIEW billing.v_invoice_rollup WITH (security_invoker = true) AS SELECT * FROM billing.invoices;
CREATE POLICY tenant_iso ON billing.invoices USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

{
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
    "Action": "sts:AssumeRole",
    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-exampleorgid"}}
  }]
}

scp_exempt_ous: []
management_account_scp_enforced: false

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [redaction, batch]
      exporters: [otlp/external]
"""
    vuln_findings = audit_text(vulnerable_bundle, "vulnerable_bundle.cfg")
    hard_findings = audit_text(hardened_bundle, "hardened_bundle.cfg")
    hit_ids = sorted(set(f["ruleId"] for f in vuln_findings))
    expected_ids = sorted(r["id"] for r in RULES)

    assert hit_ids == expected_ids, f"Expected {expected_ids}, got {hit_ids}"
    assert len(hard_findings) == 0, f"False positives on hardened baseline: {hard_findings}"

    sarif = to_sarif(vuln_findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(vuln_findings)

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across 6/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )


def main():
    parser = argparse.ArgumentParser(description="LaabeTenantGuard v4.8.0 Auditor")
    parser.add_argument("files", nargs="*", help="Config/SQL/YAML/JSON files to audit")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    all_findings = []
    for path in args.files:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            all_findings.extend(audit_text(fh.read(), path))

    if args.sarif:
        print(json.dumps(to_sarif(all_findings), indent=2))
    else:
        for f in all_findings:
            print(f"[{f['level'].upper()}] {f['ruleId']} {f['file']}:{f['line']} -- {f['message']}")
    sys.exit(1 if any(f["level"] == "error" for f in all_findings) else 0)


if __name__ == "__main__":
    main()
