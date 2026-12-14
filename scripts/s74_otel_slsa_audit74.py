#!/usr/bin/env python3
"""
OtelSlsaAudit74 v8.4.0 -- Zero-Dependency Pure-ASCII Auditor
Season 74 (#275-#278) Companion CLI for:
  1) OpenTelemetry Tail-Sampling FinOps & Cardinality Cost-Cap Governance
  2) SLSA Level 3 Hermetic Provenance, Sigstore Fulcio OIDC & Rekor Fail-Closed Gates

Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive)
Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s74_otel_slsa_audit74.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s74_otel_slsa_audit74.py --otel-config otel.json
  PYTHONDONTWRITEBYTECODE=1 python3 -B s74_otel_slsa_audit74.py --slsa-config slsa.json
"""
import argparse
import json
import sys

VERSION = "8.4.0"


def audit_otel_finops(cfg):
    findings = []
    score = 100

    # 1. Tail sampling enabled with bounded decision_wait
    if not cfg.get("tail_sampling_enabled", False):
        findings.append(("CRITICAL", "OTEL-01", "Tail sampling disabled; 100% head-sampled spans blow up ingest spend."))
        score -= 25
    elif cfg.get("decision_wait_sec", 999) > 30:
        findings.append(("WARN", "OTEL-01W", "decision_wait_sec exceeds 30s, inflating collector RAM footprint."))
        score -= 10

    # 2. Error-first & high-latency retention policies configured
    if not cfg.get("retain_errors_100pct", False):
        findings.append(("HIGH", "OTEL-02", "Error traces not guaranteed 100% retention in tail policy."))
        score -= 15

    # 3. Baseline healthy traffic probabilistic cap (<= 10%)
    base_pct = cfg.get("healthy_baseline_sample_pct", 100.0)
    if base_pct > 25.0:
        findings.append(("CRITICAL", "OTEL-03", f"Healthy baseline sample rate too high ({base_pct}% > 25%)."))
        score -= 20
    elif base_pct > 10.0:
        findings.append(("WARN", "OTEL-03W", f"Healthy baseline sample rate elevated ({base_pct}% > 10%)."))
        score -= 15

    # 4. Collector memory_limiter processor enforced
    if not cfg.get("memory_limiter_enabled", False):
        findings.append(("HIGH", "OTEL-04", "memory_limiter processor missing; collector OOM-kill risk during bursts."))
        score -= 15

    # 5. High-cardinality attribute drop/scrub filter active
    if not cfg.get("cardinality_scrub_rules", False):
        findings.append(("HIGH", "OTEL-05", "No high-cardinality label scrubber (user_id/request_uuid in metrics)."))
        score -= 15

    # 6. Monthly FinOps budget circuit breaker & daily ingest cap
    if not cfg.get("daily_gb_budget_cap", 0) or cfg.get("daily_gb_budget_cap", 0) <= 0:
        findings.append(("HIGH", "OTEL-06", "No hard daily ingest GB budget cap configured."))
        score -= 10

    # 7. Trace-ID consistent load-balancing exporter before tail collectors
    if not cfg.get("trace_id_load_balancing", False):
        findings.append(("CRITICAL", "OTEL-07", "Missing traceID load-balancing exporter; split traces corrupt tail decisions."))
        score -= 15

    score = max(0, score)
    has_crit = any(sev in ("CRITICAL", "HIGH") for sev, _, _ in findings)
    status = "FAIL_OTEL_FINOPS_RISK" if has_crit else ("WARN" if findings else "PASS")
    return {"domain": "OTEL_FINOPS", "status": status, "score": score, "findings_count": len(findings), "findings": findings}


def audit_slsa_level3(cfg):
    findings = []
    score = 100

    # 1. Ephemeral isolated hosted builder (no persistent self-hosted runners)
    if not cfg.get("ephemeral_isolated_builder", False):
        findings.append(("CRITICAL", "SLSA-01", "Non-ephemeral builder detected; cross-job memory/cache poisoning possible."))
        score -= 25

    # 2. in-toto v1 SLSA Build Level 3 provenance generated out-of-band by builder
    if cfg.get("slsa_provenance_level", 0) < 3:
        findings.append(("CRITICAL", "SLSA-02", f"SLSA Build Level {cfg.get('slsa_provenance_level', 0)} < required Level 3."))
        score -= 20

    # 3. Keyless OIDC Fulcio short-lived certificates (no static long-lived signing keys)
    if not cfg.get("oidc_keyless_fulcio", False):
        findings.append(("HIGH", "SLSA-03", "Static signing key in use instead of short-lived Fulcio OIDC cert."))
        score -= 15

    # 4. Rekor transparency log fail-closed verification
    if not cfg.get("rekor_fail_closed", False):
        findings.append(("CRITICAL", "SLSA-04", "Rekor transparency log verification not fail-closed."))
        score -= 20

    # 5. Immutable @sha256 digest pinning for base images and deploy manifests
    if not cfg.get("immutable_digest_pinned", False):
        findings.append(("HIGH", "SLSA-05", "Mutable container tags allowed; @sha256 digest pinning missing."))
        score -= 15

    # 6. Signed CycloneDX/SPDX SBOM attestation attached to OCI artifact
    if not cfg.get("signed_sbom_attached", False):
        findings.append(("HIGH", "SLSA-06", "Signed SBOM attestation missing from OCI registry artifact."))
        score -= 10

    # 7. Protected workflow ref pinning (blocks forked pull_request_target signing)
    if not cfg.get("protected_ref_policy", False):
        findings.append(("HIGH", "SLSA-07", "Workflow ref policy does not restrict signing to protected tags/branches."))
        score -= 15
    elif cfg.get("cert_ttl_minutes", 60) > 15:
        findings.append(("WARN", "SLSA-07W", "Short-lived certificate TTL exceeds recommended 15 minutes."))
        score -= 15

    score = max(0, score)
    has_crit = any(sev in ("CRITICAL", "HIGH") for sev, _, _ in findings)
    status = "FAIL_SLSA_L3_RISK" if has_crit else ("WARN" if findings else "PASS")
    return {"domain": "SLSA_L3", "status": status, "score": score, "findings_count": len(findings), "findings": findings}


def run_self_test():
    otel_hardened = {
        "tail_sampling_enabled": True,
        "decision_wait_sec": 10,
        "retain_errors_100pct": True,
        "healthy_baseline_sample_pct": 5.0,
        "memory_limiter_enabled": True,
        "cardinality_scrub_rules": True,
        "daily_gb_budget_cap": 250,
        "trace_id_load_balancing": True,
    }
    otel_risk = {
        "tail_sampling_enabled": False,
        "decision_wait_sec": 60,
        "retain_errors_100pct": False,
        "healthy_baseline_sample_pct": 100.0,
        "memory_limiter_enabled": False,
        "cardinality_scrub_rules": False,
        "daily_gb_budget_cap": 0,
        "trace_id_load_balancing": False,
    }
    otel_warn = dict(otel_hardened)
    otel_warn["healthy_baseline_sample_pct"] = 18.0

    slsa_hardened = {
        "ephemeral_isolated_builder": True,
        "slsa_provenance_level": 3,
        "oidc_keyless_fulcio": True,
        "rekor_fail_closed": True,
        "immutable_digest_pinned": True,
        "signed_sbom_attached": True,
        "protected_ref_policy": True,
        "cert_ttl_minutes": 10,
    }
    slsa_risk = {
        "ephemeral_isolated_builder": False,
        "slsa_provenance_level": 1,
        "oidc_keyless_fulcio": False,
        "rekor_fail_closed": False,
        "immutable_digest_pinned": False,
        "signed_sbom_attached": False,
        "protected_ref_policy": False,
        "cert_ttl_minutes": 120,
    }
    slsa_warn = dict(slsa_hardened)
    slsa_warn["cert_ttl_minutes"] = 30

    r1 = audit_otel_finops(otel_hardened)
    r2 = audit_otel_finops(otel_risk)
    r3 = audit_otel_finops(otel_warn)
    r4 = audit_slsa_level3(slsa_hardened)
    r5 = audit_slsa_level3(slsa_risk)
    r6 = audit_slsa_level3(slsa_warn)

    assert r1["status"] == "PASS" and r1["score"] == 100 and r1["findings_count"] == 0, r1
    assert r2["status"] == "FAIL_OTEL_FINOPS_RISK" and r2["findings_count"] == 7, r2
    assert r3["status"] == "WARN" and r3["score"] == 85 and r3["findings_count"] == 1, r3
    assert r4["status"] == "PASS" and r4["score"] == 100 and r4["findings_count"] == 0, r4
    assert r5["status"] == "FAIL_SLSA_L3_RISK" and r5["findings_count"] == 7, r5
    assert r6["status"] == "WARN" and r6["score"] == 85 and r6["findings_count"] == 1, r6

    msg = (
        f"SELF-TEST PASS: OtelSlsaAudit74 v{VERSION} verified 6/6 scenarios | "
        f"OTEL hardened={r1['score']}/100, risk={r2['status']} ({r2['findings_count']} findings), warn={r3['score']}/100 | "
        f"SLSA hardened={r4['score']}/100, risk={r5['status']} ({r5['findings_count']} findings), warn={r6['score']}/100."
    )
    print(msg)
    return msg


def main():
    parser = argparse.ArgumentParser(description=f"OtelSlsaAudit74 v{VERSION} -- OTel Tail-Sampling FinOps & SLSA L3 Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run 6-scenario built-in verification suite")
    parser.add_argument("--otel-config", type=str, help="Path to OTel tail-sampling FinOps JSON config")
    parser.add_argument("--slsa-config", type=str, help="Path to SLSA Level 3 signing policy JSON config")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    results = []
    if args.otel_config:
        with open(args.otel_config, "r", encoding="ascii") as f:
            results.append(audit_otel_finops(json.load(f)))
    if args.slsa_config:
        with open(args.slsa_config, "r", encoding="ascii") as f:
            results.append(audit_slsa_level3(json.load(f)))

    if not results:
        parser.print_help()
        return 0

    print(json.dumps(results, indent=2))
    failed = any(r["status"].startswith("FAIL") for r in results)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
