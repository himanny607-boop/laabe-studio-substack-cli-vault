#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 36): SOC 2 Type II PBC Evidence Verification & Multi-Tool SARIF 2.1.0 Aggregation
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
Laabe Studio Zero-Dependency SOC 2 Type II PBC Evidence Verifier
and Multi-Tool SARIF 2.1.0 Aggregator (Substack Issue #125).

Pure Python 3 standard library only. Supports:
  1. Verifying SOC 2 Type II PBC evidence packets (CC6.1, CC6.6, CC6.7, CC7.2, CC8.1, A1.2)
     for freshness SLA, cryptographic SHA-256 checksum integrity, approver sign-off,
     and control assertion status.
  2. Aggregating and deduplicating multi-tool SARIF 2.1.0 runs (e.g., HelmChartGuard,
     EnvoyWAFGuard, CloudIAMDriftGuard) with automatic SOC 2 control mapping.
  3. Exporting a unified SARIF 2.1.0 report and JSON compliance scorecard.

Usage:
  python3 soc2_pbc_sarif_aggregator.py --self-test
  python3 soc2_pbc_sarif_aggregator.py --pbc pbc_bundle.json --sarif tool1.sarif tool2.sarif --out unified.sarif
"""

import argparse
import datetime
import hashlib
import json
import sys
from typing import Any, Dict, List, Tuple

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SOC2_RULE_MAP = {
    "SOC2-PBC-001": {
        "name": "MissingRequiredControlEvidence",
        "short": "Mandatory SOC 2 Type II Trust Services Criteria PBC artifact is missing.",
        "level": "error",
        "criteria": "CC6.1/CC7.2/CC8.1",
    },
    "SOC2-PBC-002": {
        "name": "ExpiredEvidenceFreshnessSLA",
        "short": "PBC evidence artifact exceeds maximum audit freshness window.",
        "level": "error",
        "criteria": "CC7.2",
    },
    "SOC2-PBC-003": {
        "name": "ChecksumTamperingOrMismatch",
        "short": "Computed SHA-256 digest does not match recorded PBC evidence manifest.",
        "level": "error",
        "criteria": "CC8.1",
    },
    "SOC2-PBC-004": {
        "name": "MissingIndependentApproverSignoff",
        "short": "PBC evidence lacks dual-control reviewer sign-off or contains self-approval.",
        "level": "warning",
        "criteria": "CC6.1/CC8.1",
    },
    "SOC2-PBC-005": {
        "name": "ControlAssertionFailed",
        "short": "Automated control probe reported FAIL state inside PBC evidence payload.",
        "level": "error",
        "criteria": "CC6.6/CC6.7",
    },
    "SOC2-PBC-006": {
        "name": "OpenHighSeveritySecurityFinding",
        "short": "Aggregated SARIF security scanner reports unresolved error-level finding affecting SOC 2 scope.",
        "level": "error",
        "criteria": "CC6.6/CC7.1",
    },
}

REQUIRED_CONTROLS = ("CC6.1", "CC6.6", "CC6.7", "CC7.2", "CC8.1", "A1.2")

SCANNER_RULE_TO_SOC2 = {
    "HLM001": "CC8.1",
    "HLM002": "CC8.1",
    "ENV001": "CC6.6",
    "ENV002": "CC6.7",
    "WAF001": "CC6.6",
    "IAM001": "CC6.1",
}


def canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_iso_utc(ts: str) -> datetime.datetime:
    clean = ts.replace("Z", "+00:00")
    dt = datetime.datetime.fromisoformat(clean)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def verify_pbc_bundle(
    bundle: Dict[str, Any],
    reference_time_utc: datetime.datetime,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    artifacts = bundle.get("artifacts", [])
    seen_controls = set()
    passed_controls = set()

    for idx, art in enumerate(artifacts):
        ctrl = str(art.get("control_id", "UNKNOWN")).strip().upper()
        seen_controls.add(ctrl)
        uri = str(art.get("artifact_uri", f"pbc/artifact_{idx}.json"))
        max_age_days = int(art.get("max_age_days", 30))
        art_failed = False

        # 1. Freshness check
        try:
            collected_at = parse_iso_utc(str(art.get("collected_at_utc", "")))
            age_days = (reference_time_utc - collected_at).total_seconds() / 86400.0
            if age_days > max_age_days or age_days < -1.0:
                art_failed = True
                findings.append({
                    "ruleId": "SOC2-PBC-002",
                    "level": "error",
                    "message": (
                        f"Control {ctrl} artifact '{uri}' age {age_days:.1f}d exceeds "
                        f"SLA window of {max_age_days}d."
                    ),
                    "uri": uri,
                    "control": ctrl,
                    "source_tool": "SOC2PBCVerifier",
                })
        except Exception as exc:
            art_failed = True
            findings.append({
                "ruleId": "SOC2-PBC-002",
                "level": "error",
                "message": f"Control {ctrl} artifact '{uri}' has unparseable timestamp: {exc}",
                "uri": uri,
                "control": ctrl,
                "source_tool": "SOC2PBCVerifier",
            })

        # 2. Cryptographic integrity check
        expected_sha = str(art.get("sha256", "")).strip().lower()
        actual_sha = canonical_sha256(art.get("payload", {}))
        if expected_sha != actual_sha:
            art_failed = True
            findings.append({
                "ruleId": "SOC2-PBC-003",
                "level": "error",
                "message": (
                    f"Control {ctrl} artifact '{uri}' SHA-256 mismatch "
                    f"(expected {expected_sha[:12]}..., got {actual_sha[:12]}...)."
                ),
                "uri": uri,
                "control": ctrl,
                "source_tool": "SOC2PBCVerifier",
            })

        # 3. Dual-control sign-off check
        owner = str(art.get("owner", "")).strip().lower()
        approver = str(art.get("approver", "")).strip().lower()
        if not approver or approver == owner:
            findings.append({
                "ruleId": "SOC2-PBC-004",
                "level": "warning",
                "message": (
                    f"Control {ctrl} artifact '{uri}' lacks independent approver "
                    f"(owner='{owner}', approver='{approver}')."
                ),
                "uri": uri,
                "control": ctrl,
                "source_tool": "SOC2PBCVerifier",
            })

        # 4. Control assertion status
        status = str(art.get("status", "FAIL")).strip().upper()
        if status != "PASS":
            art_failed = True
            findings.append({
                "ruleId": "SOC2-PBC-005",
                "level": "error",
                "message": f"Control {ctrl} artifact '{uri}' reported status '{status}' instead of PASS.",
                "uri": uri,
                "control": ctrl,
                "source_tool": "SOC2PBCVerifier",
            })

        if not art_failed:
            passed_controls.add(ctrl)

    # 5. Mandatory control coverage
    for req in REQUIRED_CONTROLS:
        if req not in seen_controls:
            findings.append({
                "ruleId": "SOC2-PBC-001",
                "level": "error",
                "message": f"Required SOC 2 Type II control '{req}' is absent from PBC evidence bundle.",
                "uri": "pbc_manifest.json",
                "control": req,
                "source_tool": "SOC2PBCVerifier",
            })

    summary = {
        "required_controls": list(REQUIRED_CONTROLS),
        "covered_controls": sorted(seen_controls),
        "passed_controls": sorted(passed_controls),
        "pbc_findings_count": len(findings),
    }
    return findings, summary


def aggregate_sarif_runs(sarif_docs: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    dedup_keys = set()
    aggregated: List[Dict[str, Any]] = []
    source_tools = set()
    duplicates_removed = 0

    for doc in sarif_docs:
        if doc.get("version") != SARIF_VERSION:
            raise ValueError(f"Unsupported SARIF version: {doc.get('version')}")
        for run in doc.get("runs", []):
            tool_name = (
                run.get("tool", {})
                .get("driver", {})
                .get("name", "UnknownScanner")
            )
            source_tools.add(tool_name)
            for res in run.get("results", []):
                rule_id = str(res.get("ruleId", "GEN000"))
                level = str(res.get("level", "warning")).lower()
                msg = str(res.get("message", {}).get("text", "")).strip()
                locs = res.get("locations", [])
                uri = "unknown"
                line = 1
                if locs:
                    phys = locs[0].get("physicalLocation", {})
                    uri = str(phys.get("artifactLocation", {}).get("uri", "unknown"))
                    line = int(phys.get("region", {}).get("startLine", 1))
                fp = hashlib.sha256(f"{rule_id}|{uri}|{line}|{msg}".encode("utf-8")).hexdigest()
                if fp in dedup_keys:
                    duplicates_removed += 1
                    continue
                dedup_keys.add(fp)
                soc2_ctrl = SCANNER_RULE_TO_SOC2.get(rule_id, "CC7.1")
                aggregated.append({
                    "ruleId": rule_id,
                    "level": level,
                    "message": f"[{tool_name} -> SOC2 {soc2_ctrl}] {msg}",
                    "uri": uri,
                    "line": line,
                    "control": soc2_ctrl,
                    "source_tool": tool_name,
                    "fingerprint": fp[:16],
                })
                if level == "error":
                    aggregated.append({
                        "ruleId": "SOC2-PBC-006",
                        "level": "error",
                        "message": f"Open blocker {rule_id} from {tool_name} impacts SOC 2 {soc2_ctrl} at {uri}:{line}.",
                        "uri": uri,
                        "line": line,
                        "control": soc2_ctrl,
                        "source_tool": "SOC2PBCVerifier",
                        "fingerprint": f"soc2-{fp[:12]}",
                    })

    stats = {
        "source_tools": sorted(source_tools),
        "unique_scanner_findings": len(dedup_keys),
        "duplicates_removed": duplicates_removed,
    }
    return aggregated, stats


def build_unified_sarif(
    pbc_findings: List[Dict[str, Any]],
    scanner_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    all_findings = pbc_findings + scanner_findings
    rules_dict: Dict[str, Dict[str, Any]] = {}

    for rid, meta in SOC2_RULE_MAP.items():
        rules_dict[rid] = {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "defaultConfiguration": {"level": meta["level"]},
            "properties": {"tags": ["SOC2-Type-II", meta["criteria"]]},
        }

    for item in scanner_findings:
        rid = item["ruleId"]
        if rid not in rules_dict:
            rules_dict[rid] = {
                "id": rid,
                "name": f"AggregatedRule_{rid}",
                "shortDescription": {"text": f"Aggregated DevSecOps finding mapped to SOC 2 {item['control']}."},
                "defaultConfiguration": {"level": item["level"]},
                "properties": {"tags": ["SOC2-Type-II", item["control"], item["source_tool"]]},
            }

    sarif_results = []
    for f in all_findings:
        sarif_results.append({
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("uri", "pbc_manifest.json")},
                        "region": {"startLine": int(f.get("line", 1))},
                    }
                }
            ],
            "properties": {
                "soc2_control": f.get("control", "CC7.1"),
                "source_tool": f.get("source_tool", "SOC2PBCVerifier"),
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeSOC2PBCAggregator",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def run_self_test() -> int:
    ref_time = parse_iso_utc("2028-02-25T17:00:00Z")

    good_payload_cc61 = {"mfa_enforced_pct": 100, "sso_users": 84}
    good_payload_cc66 = {"waf_mode": "block", "mtls_strict": True}
    stale_payload_cc72 = {"siem_retention_days": 365}
    tampered_payload_cc81 = {"helm_signed": True, "unsigned_releases": 0}
    failed_payload_cc67 = {"tls_min": "TLSv1.2", "require_client_cert": False}

    sample_bundle = {
        "audit_period": "2027-03-01 to 2028-02-25",
        "artifacts": [
            {
                "control_id": "CC6.1",
                "artifact_uri": "pbc/cc61_iam_mfa_export.json",
                "collected_at_utc": "2028-02-20T09:00:00Z",
                "max_age_days": 30,
                "owner": "alice@laabe.example",
                "approver": "bob@laabe.example",
                "status": "PASS",
                "payload": good_payload_cc61,
                "sha256": canonical_sha256(good_payload_cc61),
            },
            {
                "control_id": "CC6.6",
                "artifact_uri": "pbc/cc66_edge_waf_policy.json",
                "collected_at_utc": "2028-02-24T12:00:00Z",
                "max_age_days": 14,
                "owner": "alice@laabe.example",
                "approver": "alice@laabe.example",  # Self-approval -> SOC2-PBC-004
                "status": "PASS",
                "payload": good_payload_cc66,
                "sha256": canonical_sha256(good_payload_cc66),
            },
            {
                "control_id": "CC6.7",
                "artifact_uri": "pbc/cc67_envoy_mtls_audit.json",
                "collected_at_utc": "2028-02-25T02:00:00Z",
                "max_age_days": 14,
                "owner": "sora@laabe.example",
                "approver": "ciso@laabe.example",
                "status": "FAIL",  # Failed assertion -> SOC2-PBC-005
                "payload": failed_payload_cc67,
                "sha256": canonical_sha256(failed_payload_cc67),
            },
            {
                "control_id": "CC7.2",
                "artifact_uri": "pbc/cc72_siem_alert_log.json",
                "collected_at_utc": "2027-12-01T00:00:00Z",  # Stale >30d -> SOC2-PBC-002
                "max_age_days": 30,
                "owner": "devon@laabe.example",
                "approver": "ciso@laabe.example",
                "status": "PASS",
                "payload": stale_payload_cc72,
                "sha256": canonical_sha256(stale_payload_cc72),
            },
            {
                "control_id": "CC8.1",
                "artifact_uri": "pbc/cc81_helm_release_attestation.json",
                "collected_at_utc": "2028-02-25T08:00:00Z",
                "max_age_days": 30,
                "owner": "kieran@laabe.example",
                "approver": "ciso@laabe.example",
                "status": "PASS",
                "payload": tampered_payload_cc81,
                "sha256": "0" * 64,  # Digest mismatch -> SOC2-PBC-003
            },
            # A1.2 intentionally omitted -> SOC2-PBC-001
        ],
    }

    sarif_tool_1 = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "HelmChartGuard"}},
                "results": [
                    {
                        "ruleId": "HLM001",
                        "level": "error",
                        "message": {"text": "Unescaped tpl helper injects arbitrary EnvoyFilter YAML."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "charts/edge/templates/envoy.yaml"}, "region": {"startLine": 24}}}],
                    },
                    {
                        "ruleId": "HLM001",
                        "level": "error",
                        "message": {"text": "Unescaped tpl helper injects arbitrary EnvoyFilter YAML."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "charts/edge/templates/envoy.yaml"}, "region": {"startLine": 24}}}],
                    },
                ],
            }
        ],
    }

    sarif_tool_2 = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "EnvoyWAFGuard"}},
                "results": [
                    {
                        "ruleId": "ENV002",
                        "level": "error",
                        "message": {"text": "require_client_certificate disabled on treasury_core_v2."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "envoy/sds-prod.yaml"}, "region": {"startLine": 11}}}],
                    }
                ],
            }
        ],
    }

    pbc_findings, pbc_summary = verify_pbc_bundle(sample_bundle, ref_time)
    scanner_findings, scan_stats = aggregate_sarif_runs([sarif_tool_1, sarif_tool_2])
    unified = build_unified_sarif(pbc_findings, scanner_findings)

    pbc_rule_ids = sorted({f["ruleId"] for f in pbc_findings})
    all_rule_ids = sorted({r["ruleId"] for r in unified["runs"][0]["results"]})
    assert pbc_rule_ids == ["SOC2-PBC-001", "SOC2-PBC-002", "SOC2-PBC-003", "SOC2-PBC-004", "SOC2-PBC-005"], pbc_rule_ids
    assert scan_stats["duplicates_removed"] == 1, scan_stats
    assert scan_stats["unique_scanner_findings"] == 2, scan_stats
    assert "SOC2-PBC-006" in all_rule_ids, all_rule_ids
    assert unified["version"] == "2.1.0" and len(unified["runs"][0]["tool"]["driver"]["rules"]) == 8

    print(
        f"SELF-TEST PASS: {len(pbc_findings)} PBC findings across 5 core rules + "
        f"{scan_stats['unique_scanner_findings']} deduplicated multi-tool SARIF findings "
        f"(1 duplicate stripped, {len(unified['runs'][0]['results'])} total unified results), "
        f"SARIF 2.1.0 valid ({len(unified['runs'][0]['tool']['driver']['rules'])} rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SOC 2 Type II PBC Evidence Verifier & SARIF 2.1.0 Aggregator")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic verification suite")
    parser.add_argument("--pbc", type=str, help="Path to SOC 2 PBC JSON bundle")
    parser.add_argument("--sarif", nargs="*", default=[], help="Paths to external SARIF 2.1.0 reports")
    parser.add_argument("--out", type=str, help="Output path for unified SARIF 2.1.0 JSON")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.pbc:
        parser.error("Provide --pbc <bundle.json> or --self-test")

    with open(args.pbc, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)
    sarif_docs = []
    for sp in args.sarif:
        with open(sp, "r", encoding="utf-8") as sf:
            sarif_docs.append(json.load(sf))

    now = datetime.datetime.now(datetime.timezone.utc)
    pbc_findings, _ = verify_pbc_bundle(bundle, now)
    scanner_findings, _ = aggregate_sarif_runs(sarif_docs)
    unified = build_unified_sarif(pbc_findings, scanner_findings)
    out_text = json.dumps(unified, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as of:
            of.write(out_text)
    else:
        print(out_text)
    return 1 if any(r["level"] == "error" for r in unified["runs"][0]["results"]) else 0


if __name__ == "__main__":
    sys.exit(main())
