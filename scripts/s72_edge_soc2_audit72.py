#!/usr/bin/env python3
"""
EdgeSoc2Audit72 v8.2.0 -- Zero-Dependency Edge Workers WAF & Automated SOC 2 Evidence Auditor
Season 72 Paid Dispatch CLI (Issues #267-#270)
Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive)
Pure Python 3 standard library, pure ASCII, zero external dependencies.
"""
import argparse
import hashlib
import json
import sys

VERSION = "8.2.0"


def audit_waf_policy(policy):
    """Audit an Edge Workers WAF + mTLS configuration dict."""
    findings = []
    score = 100

    if not policy.get("mtls_enforced", False):
        findings.append({"code": "WAF-001", "severity": "HIGH", "msg": "Origin mTLS not enforced; direct-to-origin bypass possible."})
        score -= 20
    if not policy.get("origin_ip_locked", False):
        findings.append({"code": "WAF-002", "severity": "HIGH", "msg": "Origin firewall not locked strictly to Edge egress CIDRs."})
        score -= 20
    if not policy.get("bot_score_threshold") or policy.get("bot_score_threshold", 0) < 30:
        findings.append({"code": "WAF-003", "severity": "MEDIUM", "msg": "Bot score threshold below recommended 30."})
        score -= 15
    if int(policy.get("rate_limit_rpm", 0)) <= 0 or int(policy.get("rate_limit_rpm", 0)) > 600:
        findings.append({"code": "WAF-004", "severity": "MEDIUM", "msg": "Edge rate_limit_rpm missing or overly permissive (>600 RPM)."})
        score -= 15
    if not policy.get("owasp_managed_ruleset", False):
        findings.append({"code": "WAF-005", "severity": "HIGH", "msg": "OWASP Core Managed Ruleset disabled at edge."})
        score -= 15
    if not policy.get("hmac_edge_header_signed", False):
        findings.append({"code": "WAF-006", "severity": "MEDIUM", "msg": "Edge-to-origin signed HMAC assertion header missing."})
        score -= 10
    if int(policy.get("worker_cpu_budget_ms", 999)) > 50:
        findings.append({"code": "WAF-007", "severity": "LOW", "msg": "Edge Worker CPU budget exceeds 50ms tail-latency guardrail."})
        score -= 5

    score = max(0, score)
    highs = sum(1 for f in findings if f["severity"] == "HIGH")
    if highs > 0 or score < 70:
        status = "FAIL_WAF_RISK"
    elif score < 95:
        status = "WARN_WAF_DRIFT"
    else:
        status = "PASS_WAF_HARDENED"

    return {
        "auditor": "EdgeSoc2Audit72",
        "version": VERSION,
        "domain": "EDGE_WAF",
        "status": status,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_soc2_pipeline(pipeline):
    """Audit an Automated SOC 2 Type II Continuous Evidence Pipeline dict."""
    findings = []
    score = 100

    if not pipeline.get("worm_object_lock", False):
        findings.append({"code": "SOC2-001", "severity": "HIGH", "msg": "Evidence bucket lacks S3 Object Lock / WORM immutability."})
        score -= 20
    if not pipeline.get("sha256_hash_chaining", False):
        findings.append({"code": "SOC2-002", "severity": "HIGH", "msg": "Evidence bundles are not cryptographically SHA-256 hash-chained."})
        score -= 20
    if int(pipeline.get("retention_days", 0)) < 365:
        findings.append({"code": "SOC2-003", "severity": "HIGH", "msg": "Audit evidence retention below 365-day Type II window."})
        score -= 15
    if int(pipeline.get("collection_cadence_min", 9999)) > 60:
        findings.append({"code": "SOC2-004", "severity": "MEDIUM", "msg": "Evidence collector cadence slower than 60-minute continuous SLO."})
        score -= 15
    if not pipeline.get("kms_cmk_encrypted", False):
        findings.append({"code": "SOC2-005", "severity": "HIGH", "msg": "Evidence store not encrypted with customer-managed KMS key."})
        score -= 15
    if not pipeline.get("drift_alert_webhook", False):
        findings.append({"code": "SOC2-006", "severity": "MEDIUM", "msg": "Automated control-drift alert webhook is disabled."})
        score -= 10
    if not pipeline.get("dual_review_ci_proof", False):
        findings.append({"code": "SOC2-007", "severity": "LOW", "msg": "CC8.1 dual-review PR provenance snapshots not attached."})
        score -= 5

    score = max(0, score)
    highs = sum(1 for f in findings if f["severity"] == "HIGH")
    if highs > 0 or score < 70:
        status = "FAIL_SOC2_RISK"
    elif score < 95:
        status = "WARN_SOC2_DRIFT"
    else:
        status = "PASS_SOC2_HARDENED"

    digest = hashlib.sha256(json.dumps(pipeline, sort_keys=True).encode("ascii")).hexdigest()
    return {
        "auditor": "EdgeSoc2Audit72",
        "version": VERSION,
        "domain": "SOC2_EVIDENCE",
        "status": status,
        "score": score,
        "finding_count": len(findings),
        "evidence_sha256": digest,
        "findings": findings,
    }


def run_self_test():
    """Execute 6 deterministic verification scenarios (3 WAF + 3 SOC2)."""
    waf_hardened = {
        "mtls_enforced": True,
        "origin_ip_locked": True,
        "bot_score_threshold": 40,
        "rate_limit_rpm": 240,
        "owasp_managed_ruleset": True,
        "hmac_edge_header_signed": True,
        "worker_cpu_budget_ms": 18,
    }
    waf_risk = {
        "mtls_enforced": False,
        "origin_ip_locked": False,
        "bot_score_threshold": 5,
        "rate_limit_rpm": 5000,
        "owasp_managed_ruleset": False,
        "hmac_edge_header_signed": False,
        "worker_cpu_budget_ms": 120,
    }
    waf_warn = dict(waf_hardened, bot_score_threshold=15)

    soc2_hardened = {
        "worm_object_lock": True,
        "sha256_hash_chaining": True,
        "retention_days": 400,
        "collection_cadence_min": 15,
        "kms_cmk_encrypted": True,
        "drift_alert_webhook": True,
        "dual_review_ci_proof": True,
    }
    soc2_risk = {
        "worm_object_lock": False,
        "sha256_hash_chaining": False,
        "retention_days": 30,
        "collection_cadence_min": 1440,
        "kms_cmk_encrypted": False,
        "drift_alert_webhook": False,
        "dual_review_ci_proof": False,
    }
    soc2_warn = dict(soc2_hardened, collection_cadence_min=180)

    r1 = audit_waf_policy(waf_hardened)
    r2 = audit_waf_policy(waf_risk)
    r3 = audit_waf_policy(waf_warn)
    r4 = audit_soc2_pipeline(soc2_hardened)
    r5 = audit_soc2_pipeline(soc2_risk)
    r6 = audit_soc2_pipeline(soc2_warn)

    assert r1["status"] == "PASS_WAF_HARDENED" and r1["score"] == 100 and r1["finding_count"] == 0
    assert r2["status"] == "FAIL_WAF_RISK" and r2["score"] == 0 and r2["finding_count"] == 7
    assert r3["status"] == "WARN_WAF_DRIFT" and r3["score"] == 85 and r3["finding_count"] == 1
    assert r4["status"] == "PASS_SOC2_HARDENED" and r4["score"] == 100 and r4["finding_count"] == 0
    assert r5["status"] == "FAIL_SOC2_RISK" and r5["score"] == 0 and r5["finding_count"] == 7
    assert r6["status"] == "WARN_SOC2_DRIFT" and r6["score"] == 85 and r6["finding_count"] == 1

    msg = (
        f"SELF-TEST PASS: EdgeSoc2Audit72 v{VERSION} verified 6/6 scenarios | "
        f"WAF hardened={r1['score']}/100, risk={r2['status']} ({r2['finding_count']} findings), warn={r3['score']}/100 | "
        f"SOC2 hardened={r4['score']}/100, risk={r5['status']} ({r5['finding_count']} findings), warn={r6['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="EdgeSoc2Audit72 -- Edge WAF & SOC 2 Evidence Pipeline Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in verification scenarios")
    parser.add_argument("--audit-waf", metavar="JSON_FILE", help="Audit an Edge WAF JSON policy file")
    parser.add_argument("--audit-soc2", metavar="JSON_FILE", help="Audit a SOC 2 Evidence Pipeline JSON file")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.audit_waf:
        with open(args.audit_waf, "r", encoding="ascii") as f:
            res = audit_waf_policy(json.load(f))
        print(json.dumps(res, indent=2))
        return 0 if res["status"] != "FAIL_WAF_RISK" else 2
    if args.audit_soc2:
        with open(args.audit_soc2, "r", encoding="ascii") as f:
            res = audit_soc2_pipeline(json.load(f))
        print(json.dumps(res, indent=2))
        return 0 if res["status"] != "FAIL_SOC2_RISK" else 2

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
