#!/usr/bin/env python3
"""
s110_obs_sbom110.py -- ObsSbom110 CLI #80
Zero-Dependency Python 3 Audit Engine for High-Cardinality Observability FinOps
and SLSA / SBOM Supply-Chain CVE Firewall Controls.
Adds 14 Core Rules (OBS-001..007 + SBOM-001..007) -> 878 Cumulative Vault Rules!
Publisher: Laabe Studio / QuanTong Master Inc
"""
import argparse
import json
import sys

VERSION = "1.0.0"
CLI_NUMBER = 80
NEW_CORE_RULES = 14
CUMULATIVE_RULES = 878


def audit_observability_finops(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if not cfg.get("otel_high_cardinality_label_drop_enabled", False):
        flag("OBS-001", "CRITICAL", 25, "OTel collector attribute dropper for unbounded user_id/uuid labels disabled.")
    if cfg.get("prometheus_max_active_series_k", 999999) > 250:
        flag("OBS-002", "HIGH", 15, "Prometheus active series budget exceeds 250k ceiling per cluster.")
    if not cfg.get("otel_tail_sampling_enabled", False):
        flag("OBS-003", "HIGH", 15, "OTel tail-based trace sampling disabled (head-sampling wastes ingest spend).")
    if cfg.get("healthy_trace_sample_rate", 1.0) > 0.05:
        flag("OBS-004", "MEDIUM", 10, "Healthy trace sample rate exceeds 5% FinOps guardrail.")
    if not cfg.get("error_trace_100pct_retention_enabled", False):
        flag("OBS-005", "HIGH", 15, "100% retention policy for 5xx/exception spans disabled.")
    if cfg.get("log_hot_retention_days", 999) > 14:
        flag("OBS-006", "MEDIUM", 10, "Hot observability log retention exceeds 14 days (archive older logs to S3/R2).")
    if not cfg.get("healthcheck_log_suppression_enabled", False):
        flag("OBS-007", "LOW", 10, "Liveness/readiness healthcheck log suppression disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "High-Cardinality Observability FinOps",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def audit_sbom_firewall(cfg: dict) -> dict:
    findings = []

    def flag(rule_id: str, sev: str, penalty: int, msg: str):
        findings.append({"rule_id": rule_id, "severity": sev, "penalty": penalty, "message": msg})

    if cfg.get("sbom_format", "") not in ("cyclonedx-1.6", "spdx-2.3"):
        flag("SBOM-001", "CRITICAL", 25, "Standard CycloneDX 1.6 or SPDX 2.3 SBOM generation disabled.")
    if not cfg.get("cosign_keyless_signature_verified", False):
        flag("SBOM-002", "CRITICAL", 25, "Sigstore Cosign container & SBOM attestation verification disabled.")
    if cfg.get("block_critical_cve_cvss_threshold", 10.0) > 9.0:
        flag("SBOM-003", "HIGH", 15, "Admission controller fails to block Critical CVEs (CVSS >= 9.0).")
    if not cfg.get("slsa_level3_provenance_required", False):
        flag("SBOM-004", "HIGH", 15, "SLSA Level-3 hermetic build provenance verification disabled.")
    if not cfg.get("immutable_sha256_image_digest_pinned", False):
        flag("SBOM-005", "MEDIUM", 10, "Mutable container tags allowed instead of immutable sha256 digests.")
    if cfg.get("cve_remediation_sla_hours", 999) > 48:
        flag("SBOM-006", "MEDIUM", 5, "Critical CVE patch/rebuild SLA exceeds 48 hours.")
    if not cfg.get("vex_exploitability_triage_enabled", False):
        flag("SBOM-007", "LOW", 5, "OpenVEX reachability & false-positive triage feed disabled.")

    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {
        "audit": "SLSA & SBOM Supply-Chain CVE Firewall",
        "rules_checked": 7,
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "findings": findings,
    }


def run_audit(cfg: dict, mode: str = "both") -> dict:
    reports = []
    if mode in ("obs", "both"):
        reports.append(audit_observability_finops(cfg))
    if mode in ("sbom", "both"):
        reports.append(audit_sbom_firewall(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": f"ObsSbom110 CLI #{CLI_NUMBER}",
        "version": VERSION,
        "new_core_rules": NEW_CORE_RULES,
        "cumulative_core_rules": CUMULATIVE_RULES,
        "overall_status": overall,
        "reports": reports,
    }


def self_test() -> int:
    clean_cfg = {
        "otel_high_cardinality_label_drop_enabled": True,
        "prometheus_max_active_series_k": 180,
        "otel_tail_sampling_enabled": True,
        "healthy_trace_sample_rate": 0.03,
        "error_trace_100pct_retention_enabled": True,
        "log_hot_retention_days": 7,
        "healthcheck_log_suppression_enabled": True,
        "sbom_format": "cyclonedx-1.6",
        "cosign_keyless_signature_verified": True,
        "block_critical_cve_cvss_threshold": 9.0,
        "slsa_level3_provenance_required": True,
        "immutable_sha256_image_digest_pinned": True,
        "cve_remediation_sla_hours": 24,
        "vex_exploitability_triage_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 878)

    mutations = [
        ("otel_high_cardinality_label_drop_enabled", False, 0, "OBS-001"),
        ("prometheus_max_active_series_k", 900, 0, "OBS-002"),
        ("otel_tail_sampling_enabled", False, 0, "OBS-003"),
        ("healthy_trace_sample_rate", 0.5, 0, "OBS-004"),
        ("log_hot_retention_days", 90, 0, "OBS-006"),
        ("sbom_format", "none", 1, "SBOM-001"),
        ("cosign_keyless_signature_verified", False, 1, "SBOM-002"),
        ("block_critical_cve_cvss_threshold", 9.8, 1, "SBOM-003"),
        ("immutable_sha256_image_digest_pinned", False, 1, "SBOM-005"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | ObsSbom110 v{VERSION} (CLI #80 | 14 Core Rules: OBS-001..007 + SBOM-001..007 -> 878 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="ObsSbom110 CLI #80 (878 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["obs", "sbom", "both"], default="both")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.config:
        ap.error("--config is required unless --self-test is passed")
    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    res = run_audit(cfg, args.mode)
    print(json.dumps(res, indent=2))
    return 0 if res["overall_status"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
