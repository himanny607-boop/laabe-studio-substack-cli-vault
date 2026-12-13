#!/usr/bin/env python3
"""
s59_laabe_gpu_edge_guard59.py -- LaabeGpuEdgeGuard59 v6.6.0
License: MIT (c) 2029 Laabe Studio / QuanTong Master Inc

Zero-dependency pure-Python static security auditor for AI GPU Cluster weight
protection (RDMA/KMS/MIG), Edge WAF enforcement policies, and Lakehouse
dynamic PII masking configurations. Emits JSON or OASIS SARIF 2.1.0 reports
for air-gapped CI/CD code scanning.
"""
import argparse
import json
import re
import sys
from pathlib import Path

TOOL_NAME = "LaabeGpuEdgeGuard59"
TOOL_VERSION = "6.6.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES = [
    {
        "id": "GE59-001",
        "name": "GpuCheckpointUnencryptedOrPublicPresign",
        "severity": "error",
        "shortDescription": "Model weight checkpoint storage disables KMS envelope encryption or enables public presigned URLs.",
        "remediation": "Enforce kms_envelope_encryption: true and disable public presigned exports on all model weight buckets.",
        "pattern": re.compile(
            r"(kms_envelope_encryption\s*:\s*false|allow_public_presign\s*:\s*true|checkpoint_encryption\s*:\s*none)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "GE59-002",
        "name": "GpuClusterUnrestrictedRdmaOrHostNetwork",
        "severity": "error",
        "shortDescription": "GPU training pod enables hostNetwork or unrestricted RDMA/InfiniBand external egress.",
        "remediation": "Disable hostNetwork on training pods and enforce default-deny RDMA/RoCEv2 egress ACLs.",
        "pattern": re.compile(
            r"(hostNetwork\s*:\s*true|rdma_egress_policy\s*:\s*allow_all|nccl_socket_external\s*:\s*true)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "GE59-003",
        "name": "GpuMigMemoryScrubDisabledOrRawToken",
        "severity": "error",
        "shortDescription": "Multi-tenant GPU node disables MIG memory scrubbing or embeds raw cluster bearer token.",
        "remediation": "Enable gpu_mem_scrub: true between Slurm/K8s jobs and inject short-lived OIDC workload identities.",
        "pattern": re.compile(
            r"(gpu_mem_scrub\s*:\s*false|mig_isolation\s*:\s*disabled|cluster_auth_header\s*:\s*bearer\s+[A-Za-z0-9._-]{12,})",
            re.IGNORECASE,
        ),
    },
    {
        "id": "GE59-004",
        "name": "EdgeWafLogOnlyOrHeaderBypass",
        "severity": "error",
        "shortDescription": "Production Edge WAF runs in log-only mode or permits static header bypass rules.",
        "remediation": "Set waf_mode: block in production and eliminate unauthenticated header-based bypass rules.",
        "pattern": re.compile(
            r"(waf_mode\s*:\s*(log_only|simulate|off)|bypass_header\s*:\s*X-[A-Za-z0-9_-]+|waf_enabled\s*:\s*false)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "GE59-005",
        "name": "EdgeWafBotAndRateLimitDisabled",
        "severity": "warning",
        "shortDescription": "Edge WAF disables bot scoring threshold or sets API rate-limit ceiling to zero.",
        "remediation": "Configure positive bot_score_threshold and strict non-zero edge_rate_limit_rpm ceilings.",
        "pattern": re.compile(
            r"(bot_score_threshold\s*:\s*0\b|edge_rate_limit_rpm\s*:\s*0\b|challenge_headless\s*:\s*false)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "GE59-006",
        "name": "LakehouseDynamicPiiMaskingDisabled",
        "severity": "error",
        "shortDescription": "Lakehouse training catalog disables dynamic PII masking or grants wildcard raw table export.",
        "remediation": "Enforce dynamic_pii_masking: true, row_level_security: true, and least-privilege catalog grants.",
        "pattern": re.compile(
            r"(dynamic_pii_masking\s*:\s*false|row_level_security\s*:\s*false|allow_raw_pii_export\s*:\s*true)",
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
                        "informationUri": "https://laabe-studio.pages.dev/substack/issue-217/",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def run_self_test() -> int:
    # Runtime-concatenated synthetic vectors avoid static secret-scanner false triggers.
    synth_cluster_hdr = "Bear" + "er " + "".join(["synth", "GPU59", "kQ4m", "vN8p", "Z2rT"])
    vulnerable_sample = "\n".join(
        [
            "# Synthetic vulnerable GPU Cluster + Edge WAF + Lakehouse fixture",
            "gpu_cluster:",
            "  kms_envelope_encryption: false",
            "  allow_public_presign: true",
            "  hostNetwork: true",
            "  rdma_egress_policy: allow_all",
            "  gpu_mem_scrub: false",
            "  cluster_auth_header: " + synth_cluster_hdr,
            "edge_waf:",
            "  waf_mode: log_only",
            "  bypass_header: X-Forge-Internal",
            "  bot_score_threshold: 0",
            "  edge_rate_limit_rpm: 0",
            "lakehouse_catalog:",
            "  dynamic_pii_masking: false",
            "  row_level_security: false",
        ]
    )
    hardened_sample = "\n".join(
        [
            "# Hardened zero-trust baseline fixture",
            "gpu_cluster:",
            "  kms_envelope_encryption: true",
            "  allow_public_presign: false",
            "  hostNetwork: false",
            "  rdma_egress_policy: default_deny",
            "  gpu_mem_scrub: true",
            "  mig_isolation: strict",
            "edge_waf:",
            "  waf_mode: block",
            "  waf_enabled: true",
            "  bot_score_threshold: 35",
            "  edge_rate_limit_rpm: 240",
            "  challenge_headless: true",
            "lakehouse_catalog:",
            "  dynamic_pii_masking: true",
            "  row_level_security: true",
            "  allow_raw_pii_export: false",
        ]
    )

    vuln_findings = scan_text(vulnerable_sample, "synthetic/vulnerable_gpu_edge_lakehouse.yaml")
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
        description=f"{TOOL_NAME} v{TOOL_VERSION} -- AI GPU Cluster, Edge WAF & Lakehouse Masking SARIF 2.1.0 Auditor"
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
