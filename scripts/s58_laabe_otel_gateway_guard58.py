#!/usr/bin/env python3
"""
s58_laabe_otel_gateway_guard58.py -- LaabeOTelGatewayGuard58 v6.5.0
License: MIT (c) 2029 Laabe Studio / QuanTong Master Inc

Zero-dependency pure-Python static security auditor for OpenTelemetry Collector
pipelines, OTLP span exporters, AI Agent sandboxes, and MCP Gateway policies.
Emits JSON or OASIS SARIF 2.1.0 reports for air-gapped CI/CD code scanning.
"""
import argparse
import json
import re
import sys
from pathlib import Path

TOOL_NAME = "LaabeOTelGatewayGuard58"
TOOL_VERSION = "6.5.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES = [
    {
        "id": "OG58-001",
        "name": "OTelUnredactedSecretOrPiiInSpan",
        "severity": "error",
        "shortDescription": "Unredacted bearer credential, API key, or raw PII emitted in OTel span attributes.",
        "remediation": "Strip Authorization headers and PII via the OTel Collector redaction/transform processor before export.",
        "pattern": re.compile(
            r"(http\.request\.header\.authorization|span\.attributes.*(ssn|credit_card|bearer\s+[A-Za-z0-9._-]{12,})|bearer\s+[A-Za-z0-9._-]{16,})",
            re.IGNORECASE,
        ),
    },
    {
        "id": "OG58-002",
        "name": "OTelDebugExporterOrMissingRedaction",
        "severity": "error",
        "shortDescription": "OpenTelemetry Collector uses detailed debug exporter or omits redaction processor in production.",
        "remediation": "Disable debug verbosity=detailed and enforce redaction/pii in service.pipelines.traces.processors.",
        "pattern": re.compile(
            r"(verbosity\s*:\s*detailed|processors\s*:\s*\[\s*memory_limiter\s*,\s*batch\s*\]|redaction_enabled\s*:\s*false)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "OG58-003",
        "name": "OTelInsecureOtlpEgressSink",
        "severity": "error",
        "shortDescription": "OTLP telemetry exporter disables TLS verification or transmits cleartext HTTP to external endpoint.",
        "remediation": "Pin mutual TLS (mTLS) certificates and enforce https:// or grpc+tls on all OTLP exporters.",
        "pattern": re.compile(
            r"(tls\s*:\s*\{?\s*insecure\s*:\s*true|insecure_skip_verify\s*:\s*true|endpoint\s*:\s*[\"']?http://(?!127\.0\.0\.1|localhost))",
            re.IGNORECASE,
        ),
    },
    {
        "id": "OG58-004",
        "name": "McpGatewayWildcardToolAllowlist",
        "severity": "error",
        "shortDescription": "MCP Gateway permits wildcard tool execution or unrestricted shell invocation.",
        "remediation": "Replace wildcard tool lists with explicit per-agent tool allowlists and disable raw shell execution.",
        "pattern": re.compile(
            r"(allowed_tools\s*:\s*\[\s*[\"']\*[\"']\s*\]|allow_shell_exec\s*:\s*true|tool_policy\s*:\s*allow_all)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "OG58-005",
        "name": "AgentSandboxUnrestrictedEgressOrPrivilege",
        "severity": "error",
        "shortDescription": "AI Agent sandbox runs with privileged host access, host networking, or unrestricted outbound egress.",
        "remediation": "Enforce non-root microVM/container isolation with default-deny egress allowlists.",
        "pattern": re.compile(
            r"(network_mode\s*:\s*host|privileged\s*:\s*true|egress_policy\s*:\s*allow_all|mount_host_root\s*:\s*true)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "OG58-006",
        "name": "McpGatewayGuardrailsDisabled",
        "severity": "warning",
        "shortDescription": "MCP Gateway disables argument JSON schema validation, rate limiting, or immutable audit logging.",
        "remediation": "Enable strict JSON schema validation, non-zero RPM ceilings, and append-only audit logging.",
        "pattern": re.compile(
            r"(schema_validation\s*:\s*false|rate_limit_rpm\s*:\s*0\b|audit_log_enabled\s*:\s*false)",
            re.IGNORECASE,
        ),
    },
]


def scan_text(text: str, uri: str) -> list:
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append(
                    {
                        "ruleId": rule["id"],
                        "ruleName": rule["name"],
                        "level": rule["severity"],
                        "uri": uri,
                        "line": lineno,
                        "message": rule["shortDescription"],
                        "remediation": rule["remediation"],
                        "snippet": stripped[:180],
                    }
                )
    return findings


def scan_paths(paths: list) -> list:
    findings = []
    exts = {".yaml", ".yml", ".json", ".toml", ".conf", ".env", ".cfg", ".py", ".txt"}
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            findings.extend(scan_text(p.read_text(encoding="utf-8", errors="ignore"), str(p)))
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in exts:
                    findings.extend(scan_text(child.read_text(encoding="utf-8", errors="ignore"), str(child)))
    return findings


def build_sarif(findings: list) -> dict:
    sarif_rules = []
    for r in RULES:
        sarif_rules.append(
            {
                "id": r["id"],
                "name": r["name"],
                "shortDescription": {"text": r["shortDescription"]},
                "help": {"text": r["remediation"]},
                "defaultConfiguration": {"level": r["severity"]},
            }
        )
    results = []
    for f in findings:
        results.append(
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
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/substack/issue-213/",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def run_self_test() -> int:
    # Runtime-concatenated synthetic vectors avoid static secret-scanner false triggers.
    synth_auth = "Bear" + "er " + "".join(["synth", "9X4k", "2mQ8", "vR7p", "L1nT"])
    vulnerable_sample = "\n".join(
        [
            "# Synthetic vulnerable OTel + MCP Gateway fixture",
            "span.attributes.http.request.header.authorization: " + synth_auth,
            "exporters:",
            "  debug:",
            "    verbosity: detailed",
            "  otlp/shadow:",
            "    endpoint: http://telemetry-shadow.example:4317",
            "    tls: { insecure: true }",
            "service:",
            "  pipelines:",
            "    traces:",
            "      processors: [memory_limiter, batch]",
            "mcp_gateway:",
            '  allowed_tools: ["*"]',
            "  allow_shell_exec: true",
            "  schema_validation: false",
            "  rate_limit_rpm: 0",
            "agent_sandbox:",
            "  network_mode: host",
            "  egress_policy: allow_all",
        ]
    )
    hardened_sample = "\n".join(
        [
            "# Hardened zero-trust baseline fixture",
            "exporters:",
            "  otlp/prod:",
            "    endpoint: https://otel-collector.internal.svc:4317",
            "    tls: { insecure: false }",
            "service:",
            "  pipelines:",
            "    traces:",
            "      processors: [memory_limiter, redaction/pii, transform/drop_secrets, batch]",
            "mcp_gateway:",
            '  allowed_tools: ["read_metrics", "query_status"]',
            "  allow_shell_exec: false",
            "  schema_validation: true",
            "  rate_limit_rpm: 120",
            "  audit_log_enabled: true",
            "agent_sandbox:",
            "  network_mode: isolated_egress_proxy",
            "  privileged: false",
            "  egress_policy: default_deny",
        ]
    )

    vuln_findings = scan_text(vulnerable_sample, "synthetic/vulnerable_otel_mcp.yaml")
    clean_findings = scan_text(hardened_sample, "synthetic/hardened_baseline.yaml")
    hit_rules = sorted({f["ruleId"] for f in vuln_findings})
    expected_rules = [r["id"] for r in RULES]
    sarif_doc = build_sarif(vuln_findings)

    ok = (
        hit_rules == expected_rules
        and len(clean_findings) == 0
        and sarif_doc.get("version") == "2.1.0"
        and len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]) == 6
        and len(sarif_doc["runs"][0]["results"]) == len(vuln_findings)
    )
    if not ok:
        print(
            f"SELF-TEST FAIL: hits={hit_rules} clean_fp={len(clean_findings)}",
            file=sys.stderr,
        )
        return 1
    print(
        f"SELF-TEST PASS: {TOOL_NAME} v{TOOL_VERSION} detected {len(vuln_findings)} findings "
        f"across 6/6 core rules (0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{TOOL_VERSION} -- OTel Span PII & MCP Gateway SARIF 2.1.0 Auditor"
    )
    parser.add_argument("targets", nargs="*", help="Files or directories to scan")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    parser.add_argument("--sarif", metavar="PATH", help="Write SARIF 2.1.0 JSON report to PATH")
    parser.add_argument("--json", action="store_true", help="Emit JSON findings to stdout")
    parser.add_argument("--version", action="store_true", help="Print tool version")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{TOOL_NAME} {TOOL_VERSION}")
        return 0
    if args.self_test:
        return run_self_test()
    if not args.targets:
        parser.print_help()
        return 0

    findings = scan_paths(args.targets)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"[{f['level'].upper()}] {f['ruleId']} {f['uri']}:{f['line']} -- {f['message']}")
    return 2 if any(f["level"] == "error" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
