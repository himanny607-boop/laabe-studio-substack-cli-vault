#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 47): Apache Kafka ACL, Redis/Valkey Lua RCE & ISO 27001:2022 Streaming Controls
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeStreamCacheGuard v4.7.0 -- Pure Python Zero-Dependency Auditor
Audits Apache Kafka broker configs, Redis server/ACL configs, and ISO 27001:2022 Annex A
streaming controls with native SARIF 2.1.0 output.
"""
import argparse
import json
import re
import sys

RULES = [
    {
        "id": "LSCG-001",
        "name": "KafkaAllowEveryoneNoAclFallback",
        "level": "error",
        "short": "Kafka allow.everyone.if.no.acl.found=true grants wildcard fallback access.",
        "iso": "ISO27001:2022 A.8.3 / A.8.5",
    },
    {
        "id": "LSCG-002",
        "name": "KafkaPlaintextListenerExposed",
        "level": "error",
        "short": "Kafka broker exposes unencrypted PLAINTEXT listener without SASL_SSL.",
        "iso": "ISO27001:2022 A.8.24",
    },
    {
        "id": "LSCG-003",
        "name": "KafkaAutoCreateTopicsEnabled",
        "level": "warning",
        "short": "Kafka auto.create.topics.enable=true permits shadow topic injection.",
        "iso": "ISO27001:2022 A.8.9",
    },
    {
        "id": "LSCG-004",
        "name": "RedisProtectedModeDisabledOrNoAuth",
        "level": "error",
        "short": "Redis protected-mode is disabled or bound to 0.0.0.0 without requirepass/ACL.",
        "iso": "ISO27001:2022 A.8.20 / A.8.5",
    },
    {
        "id": "LSCG-005",
        "name": "RedisDangerousAclOrLuaEscapeSurface",
        "level": "error",
        "short": "Redis ACL grants +@all/+@dangerous or leaves CONFIG/MODULE/EVAL unrestricted.",
        "iso": "ISO27001:2022 A.8.2 / A.8.19",
    },
    {
        "id": "LSCG-006",
        "name": "Iso27001AuditLoggingOrTlsMissing",
        "level": "warning",
        "short": "Streaming/cache config lacks TLS 1.3 cipher enforcement or immutable audit sink.",
        "iso": "ISO27001:2022 A.8.15 / A.8.24",
    },
]


def audit_config_text(text, artifact_uri="config.conf"):
    findings = []

    def add(rule_id, line_no, msg):
        findings.append({
            "ruleId": rule_id,
            "artifact": artifact_uri,
            "line": line_no,
            "message": msg,
        })

    lines = text.splitlines()
    has_tls_audit_marker = False
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()

        if re.search(r"allow\.everyone\.if\.no\.acl\.found\s*=\s*true\b", low):
            add("LSCG-001", idx, "Kafka allow.everyone.if.no.acl.found=true allows unauthenticated fallback.")
        if re.search(r"listeners\s*=.*plaintext://", low):
            add("LSCG-002", idx, "Kafka PLAINTEXT listener detected; enforce SASL_SSL only.")
        if re.search(r"auto\.create\.topics\.enable\s*=\s*true\b", low):
            add("LSCG-003", idx, "Kafka auto.create.topics.enable=true allows rogue topic creation.")
        if re.search(r"^protected-mode\s+no\b", low) or re.search(r"^bind\s+0\.0\.0\.0\b", low):
            add("LSCG-004", idx, "Redis network exposure detected (protected-mode no or bind 0.0.0.0).")
        if re.search(r"user\s+default\s+on\b.*(\+@all|\+@dangerous|\+module|\+config|\+eval)", low):
            add("LSCG-005", idx, "Redis default ACL user retains dangerous command categories (EVAL/CONFIG/MODULE).")
        if "ssl.protocol=tlsv1.3" in low or "tls-protocols \"tlsv1.3\"" in low or "audit.log.sink=" in low:
            has_tls_audit_marker = True

    if not has_tls_audit_marker:
        add("LSCG-006", 1, "Missing explicit TLSv1.3 protocol enforcement or immutable ISO 27001 A.8.15 audit.log.sink.")

    return findings


def to_sarif(findings):
    rule_map = {r["id"]: r for r in RULES}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStreamCacheGuard",
                        "version": "4.7.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/ls-108/",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "properties": {"compliance": r["iso"]},
                                "defaultConfiguration": {"level": r["level"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["ruleId"],
                        "level": rule_map[f["ruleId"]]["level"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["artifact"]},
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
    vulnerable = "\n".join([
        "authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer",
        "allow.everyone.if.no.acl.found=true",
        "listeners=PLAINTEXT://0.0.0.0:9092,SASL_SSL://0.0.0.0:9093",
        "auto.create.topics.enable=true",
        "protected-mode no",
        "user default on nopass ~* +@all +@dangerous",
    ])
    hardened = "\n".join([
        "authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer",
        "allow.everyone.if.no.acl.found=false",
        "listeners=SASL_SSL://10.40.2.10:9093",
        "auto.create.topics.enable=false",
        "ssl.protocol=TLSv1.3",
        "audit.log.sink=siem-worm-bucket",
        "protected-mode yes",
        "bind 127.0.0.1",
        "user default off",
        "user app_reader on >StrongSecret2028 ~app:* +@read -@dangerous",
    ])

    v_findings = audit_config_text(vulnerable, "fixtures/vulnerable_stream_cache.conf")
    h_findings = audit_config_text(hardened, "fixtures/hardened_stream_cache.conf")
    found_ids = {f["ruleId"] for f in v_findings}
    expected_ids = {r["id"] for r in RULES}

    assert found_ids == expected_ids, f"Missing rules: {expected_ids - found_ids}"
    assert len(h_findings) == 0, f"False positives on hardened baseline: {h_findings}"

    sarif = to_sarif(v_findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(v_findings)
    print(
        f"SELF-TEST PASS: {len(v_findings)} findings across 6/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="LaabeStreamCacheGuard v4.7.0")
    ap.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    ap.add_argument("--file", help="Path to Kafka/Redis configuration file to audit")
    ap.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON to stdout")
    args = ap.parse_args()

    if args.self_test:
        sys.exit(run_self_test())
    if not args.file:
        ap.print_help()
        sys.exit(2)
    with open(args.file, "r", encoding="utf-8") as fh:
        findings = audit_config_text(fh.read(), args.file)
    if args.sarif:
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
