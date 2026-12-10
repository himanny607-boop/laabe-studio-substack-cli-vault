#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 49): Cloudflare Zero Trust Tunnel/WAF, Snowflake RBAC Masking & Kafka/Redis ACL
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeEdgeVaultGuard v4.9.0 -- Pure Python Zero-Dependency Auditor
Audits Cloudflare Zero Trust Tunnel/WAF configs, Snowflake RBAC & Dynamic Data Masking DDL,
and Redis/Kafka broker ACL manifests with native SARIF 2.1.0 output.
"""
import argparse
import json
import re
import sys

RULES = [
    {
        "id": "LEV-001",
        "name": "CloudflareTunnelWildcardCatchAllOrNoTlsVerify",
        "level": "error",
        "short": "Cloudflare Tunnel ingress uses non-404 catch-all service or disables origin TLS verification / Access JWT.",
        "ref": "CWE-284 / Cloudflare Zero Trust Hardening",
    },
    {
        "id": "LEV-002",
        "name": "CloudflareWafHeaderBypassSkipRule",
        "level": "error",
        "short": "Cloudflare WAF rule skips managed rulesets or Access enforcement based on client-controlled HTTP header.",
        "ref": "CWE-290 / Edge WAF Bypass Prevention",
    },
    {
        "id": "LEV-003",
        "name": "SnowflakeAccountAdminOrCyclicRoleEscalation",
        "level": "error",
        "short": "Snowflake RBAC grants ACCOUNTADMIN/SECURITYADMIN to service/BI roles or creates privilege escalation chain.",
        "ref": "CWE-269 / Snowflake Least Privilege RBAC",
    },
    {
        "id": "LEV-004",
        "name": "SnowflakePiiColumnMissingDynamicMasking",
        "level": "error",
        "short": "Snowflake sensitive PII/financial column omits Dynamic Data Masking policy or detaches masking protection.",
        "ref": "CWE-359 / Snowflake Data Governance",
    },
    {
        "id": "LEV-005",
        "name": "RedisDefaultUserNopassOrAllCommands",
        "level": "error",
        "short": "Redis ACL retains active default user with nopass or +@all wildcard command access.",
        "ref": "CWE-306 / Redis 7+ ACL Isolation",
    },
    {
        "id": "LEV-006",
        "name": "KafkaPlaintextListenerOrFailOpenAcl",
        "level": "error",
        "short": "Kafka broker exposes PLAINTEXT listener or sets allow.everyone.if.no.acl.found=true.",
        "ref": "CWE-319 / Apache Kafka SASL_SSL Zero Trust",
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

    # LEV-001: Cloudflare Tunnel catch-all not http_status:404 or noTLSVerify: true or access.required: false
    for idx, line in enumerate(lines, start=1):
        if re.search(r"noTLSVerify\s*:\s*true", line, re.IGNORECASE):
            add("LEV-001", idx, "noTLSVerify: true disables origin TLS certificate validation")
        if re.search(r"required\s*:\s*false", line, re.IGNORECASE) and "access" in content.lower():
            add("LEV-001", idx, "Cloudflare Access JWT requirement explicitly disabled")
        if re.match(r"^\s*-\s*service\s*:\s*https?://", line, re.IGNORECASE):
            # Catch-all rule without preceding hostname on previous line
            prev = lines[idx - 2] if idx >= 2 else ""
            if "hostname" not in prev.lower():
                add("LEV-001", idx, "Wildcard cloudflared catch-all routes directly to internal service instead of http_status:404")

    # LEV-002: WAF skip rule triggered by header
    for idx, line in enumerate(lines, start=1):
        if re.search(r"action\s*[:=]\s*['\"]?skip['\"]?", line, re.IGNORECASE):
            window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 3)])
            if re.search(r"http\.request\.headers", window, re.IGNORECASE):
                add("LEV-002", idx, "WAF skip rule keyed on spoofable http.request.headers")

    # LEV-003: Snowflake GRANT ROLE ACCOUNTADMIN / SECURITYADMIN to service or BI role
    for idx, line in enumerate(lines, start=1):
        if re.search(r"GRANT\s+ROLE\s+(ACCOUNTADMIN|SECURITYADMIN)\s+TO\s+ROLE\s+\w*(SVC|BI|APP|EDGE)\w*", line, re.IGNORECASE):
            add("LEV-003", idx, "High-privilege admin role granted to non-human/BI role")

    # LEV-004: Snowflake UNSET MASKING POLICY or sensitive column without MASKING POLICY
    for idx, line in enumerate(lines, start=1):
        if re.search(r"UNSET\s+MASKING\s+POLICY", line, re.IGNORECASE):
            add("LEV-004", idx, "Dynamic Data Masking policy detached from table column")
        if re.search(r"\b(IBAN_NUMBER|TAX_IDENTIFIER|SSN)\b", line, re.IGNORECASE):
            if re.search(r"MASKING\s+POLICY\s*=\s*NONE", line, re.IGNORECASE):
                add("LEV-004", idx, "Sensitive PII column explicitly missing masking policy")

    # LEV-005: Redis default user nopass or +@all
    for idx, line in enumerate(lines, start=1):
        if re.search(r"^\s*user\s+default\s+on\b", line, re.IGNORECASE):
            if re.search(r"\bnopass\b|\+@all\b", line, re.IGNORECASE):
                add("LEV-005", idx, "Redis default user enabled with nopass or +@all")

    # LEV-006: Kafka PLAINTEXT listener or allow.everyone.if.no.acl.found=true
    for idx, line in enumerate(lines, start=1):
        if re.search(r"listeners\s*=.*PLAINTEXT://", line, re.IGNORECASE):
            add("LEV-006", idx, "Kafka broker exposes unencrypted PLAINTEXT listener")
        if re.search(r"allow\.everyone\.if\.no\.acl\.found\s*=\s*true", line, re.IGNORECASE):
            add("LEV-006", idx, "Kafka authorizer configured fail-open (allow.everyone.if.no.acl.found=true)")

    return findings


def to_sarif(findings):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeEdgeVaultGuard",
                        "version": "4.9.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/tool_237/",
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


def run_self_test() -> int:
    vulnerable_sample = """# Cloudflare Zero Trust Tunnel + WAF
ingress:
  - hostname: api.meridian-edge.net
    service: https://internal-gw:8443
    originRequest:
      noTLSVerify: true
      access:
        required: false
  - service: http://10.44.8.19:8443
# WAF custom rule
action: skip
expression: http.request.headers["x-edge-debug"][0] eq "mh-tunnel-49"
# Snowflake DDL
GRANT ROLE ACCOUNTADMIN TO ROLE BI_EXEC_ROLE;
ALTER TABLE LEDGER.INSTITUTIONAL_SETTLEMENTS MODIFY COLUMN IBAN_NUMBER UNSET MASKING POLICY;
# Redis ACL
user default on nopass ~* &* +@all
# Kafka broker server.properties
listeners=PLAINTEXT://0.0.0.0:9092,SASL_SSL://0.0.0.0:9093
allow.everyone.if.no.acl.found=true
"""
    hardened_baseline = """# Hardened Zero Trust Baseline
ingress:
  - hostname: api.meridian-edge.net
    service: https://internal-gw:8443
    originRequest:
      noTLSVerify: false
      access:
        required: true
  - service: http_status:404
# WAF custom rule
action: block
expression: not cf.verified_bot
# Snowflake DDL
GRANT ROLE LEDGER_READONLY TO ROLE SVC_EDGE_SYNC;
ALTER TABLE LEDGER.INSTITUTIONAL_SETTLEMENTS MODIFY COLUMN IBAN_NUMBER SET MASKING POLICY P_MASK_IBAN;
# Redis ACL
user default off
user edge-sync on #a1b2c3 ~cache:edge:* +GET +SET
# Kafka broker server.properties
listeners=SASL_SSL://0.0.0.0:9093
allow.everyone.if.no.acl.found=false
"""
    vuln_findings = audit_text(vulnerable_sample, "vulnerable_edge_mesh.cfg")
    clean_findings = audit_text(hardened_baseline, "hardened_edge_mesh.cfg")
    rule_ids = {f["ruleId"] for f in vuln_findings}
    expected_ids = {r["id"] for r in RULES}
    sarif = to_sarif(vuln_findings)

    if rule_ids != expected_ids:
        print(f"SELF-TEST FAIL: missing rules {sorted(expected_ids - rule_ids)}", file=sys.stderr)
        return 1
    if len(clean_findings) != 0:
        print(f"SELF-TEST FAIL: false positives on hardened baseline: {clean_findings}", file=sys.stderr)
        return 1
    if sarif.get("version") != "2.1.0" or len(sarif["runs"][0]["tool"]["driver"]["rules"]) != 6:
        print("SELF-TEST FAIL: invalid SARIF 2.1.0 payload", file=sys.stderr)
        return 1

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across 6/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="LaabeEdgeVaultGuard v4.9.0 Zero-Dependency Auditor")
    parser.add_argument("files", nargs="*", help="Config/DDL files to audit")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-test suite")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    all_findings = []
    for fpath in args.files:
        with open(fpath, "r", encoding="utf-8") as fh:
            all_findings.extend(audit_text(fh.read(), fpath))

    if args.sarif:
        print(json.dumps(to_sarif(all_findings), indent=2))
    else:
        for f in all_findings:
            print(f"[{f['level'].upper()}] {f['ruleId']} {f['file']}:{f['line']} -- {f['message']}")
    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()
