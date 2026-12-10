#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 55 (Issue #201)): GitHub OIDC, SLSA Level 3 Provenance, Cloudflare Workers D1/R2 & EU DORA Resilience
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   290+ Free DevTools  : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeSovereign1000Guard v6.2.0 -- Zero-Dependency Pure Python SARIF 2.1.0 Auditor
Audits GitHub Actions OIDC, SLSA Level 3 Provenance, Cloudflare Workers D1/R2, and EU DORA Resilience.
Published in Laabe Studio Engineering Dispatch Issue #201 (Season 55, 2028 Q4).
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

VERSION = "6.2.0"
TOOL_NAME = "LaabeSovereign1000Guard"

RULES = [
    {
        "id": "S1000-01",
        "name": "GHAUnpinnedActionRef",
        "severity": "error",
        "pattern": r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:main|master|latest|v\d+(?:\.\d+)*)\b",
        "message": "GitHub Actions step uses a floating tag/branch instead of a 40-char immutable commit SHA.",
    },
    {
        "id": "S1000-02",
        "name": "GHAOidcWildcardSubClaim",
        "severity": "error",
        "pattern": r"(?:sub_claim|oidc_sub|token_sub)\s*[:=]\s*[\"']?repo:[^\"'\s]*\*",
        "message": "GitHub OIDC trust policy allows wildcard subject claim (`repo:...*`), enabling fork token spoofing.",
    },
    {
        "id": "S1000-03",
        "name": "SLSAL3ProvenanceBypass",
        "severity": "error",
        "pattern": r"slsa_verify\s*[:=]\s*(?:false|0|skip)|attestation_policy\s*[:=]\s*[\"']?none[\"']?",
        "message": "SLSA Level 3 provenance verification is disabled or set to none in release pipeline.",
    },
    {
        "id": "S1000-04",
        "name": "WorkersD1UnboundSql",
        "severity": "error",
        "pattern": r"\.prepare\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
        "message": "Cloudflare Workers D1 query concatenates untrusted input into `.prepare()` instead of using `.bind()`.",
    },
    {
        "id": "S1000-05",
        "name": "CloudflareR2WildcardAcl",
        "severity": "error",
        "pattern": r"(?:r2_public_access|public_bucket)\s*[:=]\s*true|\"Principal\"\s*:\s*\"\*\"",
        "message": "Cloudflare R2 storage vault exposes wildcard/public read-list ACL (`Principal: *` or public_bucket=true).",
    },
    {
        "id": "S1000-06",
        "name": "EuDoraResilienceViolation",
        "severity": "warning",
        "pattern": r"dora_failover_drill\s*[:=]\s*(?:disabled|false)|rto_minutes\s*[:=]\s*(?:[2-9]\d{2}|[1-9]\d{3,})",
        "message": "EU DORA ICT operational resilience gate failed: failover drill disabled or RTO exceeds 180 minutes.",
    },
]


def scan_text(content: str, uri: str = "inline.cfg") -> list[dict]:
    findings = []
    lines = content.splitlines()
    for line_no, line in enumerate(lines, start=1):
        for rule in RULES:
            if re.search(rule["pattern"], line, flags=re.IGNORECASE):
                findings.append({
                    "ruleId": rule["id"],
                    "ruleName": rule["name"],
                    "level": rule["severity"],
                    "uri": uri,
                    "line": line_no,
                    "message": rule["message"],
                    "snippet": line.strip()[:160],
                })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["message"]},
                                "defaultConfiguration": {"level": r["severity"]},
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
                                    "artifactLocation": {"uri": f["uri"]},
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
    vulnerable_sample = "\n".join([
        "steps:",
        "  - uses: actions/checkout@main",
        "  - uses: cloudflare/wrangler-action@v3",
        "oidc_sub: repo:laabe/sovereign-forge:*",
        "slsa_verify: false",
        "attestation_policy: none",
        'const stmt = env.DB.prepare("SELECT * FROM ledger WHERE id=" + userId);',
        '{"Effect": "Allow", "Principal": "*", "Action": "s3:ListBucket"}',
        "r2_public_access: true",
        "dora_failover_drill: disabled",
        "rto_minutes: 360",
    ])
    hardened_sample = "\n".join([
        "steps:",
        "  - uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332",
        "oidc_sub: repo:laabe/sovereign-forge:ref:refs/heads/release-1000",
        "slsa_verify: true",
        "attestation_policy: slsa-l3-enforced",
        'const stmt = env.DB.prepare("SELECT * FROM ledger WHERE id = ?").bind(userId);',
        '{"Effect": "Allow", "Principal": "arn:laabe:worker:prod-ro", "Action": "s3:GetObject"}',
        "r2_public_access: false",
        "dora_failover_drill: enabled",
        "rto_minutes: 15",
    ])

    vuln_findings = scan_text(vulnerable_sample, "vulnerable_fixture.yml")
    clean_findings = scan_text(hardened_sample, "hardened_fixture.yml")
    rules_hit = sorted({f["ruleId"] for f in vuln_findings})
    sarif = to_sarif(vuln_findings)

    assert len(rules_hit) == 6, f"Expected 6/6 rules hit, got {rules_hit}"
    assert len(vuln_findings) == 10, f"Expected 10 findings, got {len(vuln_findings)}"
    assert len(clean_findings) == 0, f"False positives on hardened baseline: {clean_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6

    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{VERSION} detected {len(vuln_findings)} findings "
        f"across {len(rules_hit)}/6 core rules (0 false positives on hardened baseline), "
        f"SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} v{VERSION} -- Sovereign 1000 Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in vulnerability & baseline verification")
    parser.add_argument("--target", type=str, help="File or directory path to audit")
    parser.add_argument("--sarif", type=str, help="Optional output path for SARIF 2.1.0 JSON report")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.target:
        parser.print_help()
        return 1

    target = Path(args.target)
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(scan_text(text, str(p)))

    sarif = to_sarif(all_findings)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(sarif, indent=2))
    return 0 if not all_findings else 2


if __name__ == "__main__":
    sys.exit(main())
