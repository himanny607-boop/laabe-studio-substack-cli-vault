#!/usr/bin/env python3
"""
BillingIamAudit71 v8.1.0 -- Zero-Dependency Pure-ASCII Production Auditor
Audits:
  1. Stripe Webhook Idempotency, HMAC Signature & Ledger Safety
  2. Multi-Cloud IAM Least-Privilege, OIDC Federation & PassRole Guardrails
Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s71_billing_iam_audit71.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s71_billing_iam_audit71.py --webhook-config webhook.json
  PYTHONDONTWRITEBYTECODE=1 python3 -B s71_billing_iam_audit71.py --iam-policy iam.json --json
"""
import argparse
import json
import sys

VERSION = "8.1.0"


def audit_stripe_webhook(cfg):
    findings = []
    score = 100

    if not cfg.get("verify_hmac_signature", False):
        findings.append(("CRITICAL", "WH01", "Stripe-Signature HMAC verification disabled"))
        score -= 30

    tol = int(cfg.get("timestamp_tolerance_sec", 9999))
    if tol > 300:
        findings.append(("HIGH", "WH02", "Replay timestamp tolerance exceeds 300s (%ds)" % tol))
        score -= 15

    if not cfg.get("db_unique_event_id", False):
        findings.append(("CRITICAL", "WH03", "Missing UNIQUE constraint on stripe_event_id ledger"))
        score -= 25

    if not cfg.get("atomic_tx_outbox", False):
        findings.append(("HIGH", "WH04", "Non-atomic fulfillment without transactional outbox"))
        score -= 15

    if not cfg.get("idempotency_key_on_mutations", False):
        findings.append(("HIGH", "WH05", "Outbound Stripe mutation lacks deterministic Idempotency-Key"))
        score -= 15

    if not cfg.get("dead_letter_queue_enabled", False):
        findings.append(("MEDIUM", "WH06", "Dead-letter queue (DLQ) not enabled for poison webhook events"))
        score -= 10

    ack_ms = int(cfg.get("sync_handler_timeout_ms", 60000))
    if ack_ms > 5000:
        findings.append(("MEDIUM", "WH07", "Webhook HTTP ACK exceeds 5000ms (%dms), risking retry storms" % ack_ms))
        score -= 10

    score = max(0, score)
    has_crit = any(sev == "CRITICAL" for sev, _, _ in findings)
    if has_crit or score < 70:
        status = "FAIL_WEBHOOK_RISK"
    elif findings:
        status = "WARN_WEBHOOK_DRIFT"
    else:
        status = "PASS_HARDENED"

    return {
        "domain": "stripe_webhook_idempotency",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": [{"severity": s, "code": c, "detail": d} for s, c, d in findings],
    }


def audit_multicloud_iam(policy):
    findings = []
    score = 100

    actions = [str(a).lower() for a in policy.get("actions", [])]
    resources = [str(r) for r in policy.get("resources", [])]

    if "*" in actions or "iam:*" in actions:
        findings.append(("CRITICAL", "IAM01", "Wildcard administrative action (* or iam:*) granted"))
        score -= 30

    if "iam:passrole" in actions and "*" in resources:
        findings.append(("CRITICAL", "IAM02", "Unrestricted iam:PassRole on Resource '*' enables escalation"))
        score -= 25

    if policy.get("static_access_keys_count", 0) > 0:
        findings.append(("HIGH", "IAM03", "Long-lived static access keys present (replace with OIDC WIF)"))
        score -= 15

    ttl = int(policy.get("max_session_ttl_sec", 43200))
    if ttl > 3600:
        findings.append(("HIGH", "IAM04", "Session TTL exceeds 3600s (%ds); enforce 900s-3600s JIT" % ttl))
        score -= 15

    if not policy.get("permission_boundary_attached", False):
        findings.append(("HIGH", "IAM05", "No IAM permission boundary or Org SCP attached"))
        score -= 15

    if not policy.get("oidc_subject_pinned", False):
        findings.append(("MEDIUM", "IAM06", "CI/CD OIDC trust policy lacks exact repo/branch sub claim pin"))
        score -= 10

    if not policy.get("cloudtrail_org_immutable", False):
        findings.append(("MEDIUM", "IAM07", "Org audit trail immutability / log validation not enforced"))
        score -= 10

    score = max(0, score)
    has_crit = any(sev == "CRITICAL" for sev, _, _ in findings)
    if has_crit or score < 70:
        status = "FAIL_IAM_RISK"
    elif findings:
        status = "WARN_IAM_DRIFT"
    else:
        status = "PASS_HARDENED"

    return {
        "domain": "multicloud_iam_least_privilege",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": [{"severity": s, "code": c, "detail": d} for s, c, d in findings],
    }


def run_self_test():
    # 1. Webhook hardened (100/100)
    wh_ok = audit_stripe_webhook({
        "verify_hmac_signature": True,
        "timestamp_tolerance_sec": 180,
        "db_unique_event_id": True,
        "atomic_tx_outbox": True,
        "idempotency_key_on_mutations": True,
        "dead_letter_queue_enabled": True,
        "sync_handler_timeout_ms": 1200,
    })
    assert wh_ok["score"] == 100 and wh_ok["status"] == "PASS_HARDENED", wh_ok

    # 2. Webhook critical risk (7 findings)
    wh_bad = audit_stripe_webhook({
        "verify_hmac_signature": False,
        "timestamp_tolerance_sec": 3600,
        "db_unique_event_id": False,
        "atomic_tx_outbox": False,
        "idempotency_key_on_mutations": False,
        "dead_letter_queue_enabled": False,
        "sync_handler_timeout_ms": 25000,
    })
    assert wh_bad["status"] == "FAIL_WEBHOOK_RISK" and wh_bad["finding_count"] == 7, wh_bad

    # 3. Webhook drift warning (85/100)
    wh_warn = audit_stripe_webhook({
        "verify_hmac_signature": True,
        "timestamp_tolerance_sec": 600,
        "db_unique_event_id": True,
        "atomic_tx_outbox": True,
        "idempotency_key_on_mutations": True,
        "dead_letter_queue_enabled": True,
        "sync_handler_timeout_ms": 2000,
    })
    assert wh_warn["score"] == 85 and wh_warn["status"] == "WARN_WEBHOOK_DRIFT", wh_warn

    # 4. IAM hardened (100/100)
    iam_ok = audit_multicloud_iam({
        "actions": ["s3:GetObject", "kms:Decrypt"],
        "resources": ["arn:aws:s3:::prod-ledger-2027/*"],
        "static_access_keys_count": 0,
        "max_session_ttl_sec": 900,
        "permission_boundary_attached": True,
        "oidc_subject_pinned": True,
        "cloudtrail_org_immutable": True,
    })
    assert iam_ok["score"] == 100 and iam_ok["status"] == "PASS_HARDENED", iam_ok

    # 5. IAM critical risk (7 findings)
    iam_bad = audit_multicloud_iam({
        "actions": ["*", "iam:PassRole"],
        "resources": ["*"],
        "static_access_keys_count": 4,
        "max_session_ttl_sec": 43200,
        "permission_boundary_attached": False,
        "oidc_subject_pinned": False,
        "cloudtrail_org_immutable": False,
    })
    assert iam_bad["status"] == "FAIL_IAM_RISK" and iam_bad["finding_count"] == 7, iam_bad

    # 6. IAM drift warning (85/100)
    iam_warn = audit_multicloud_iam({
        "actions": ["s3:GetObject"],
        "resources": ["arn:aws:s3:::prod-ledger-2027/*"],
        "static_access_keys_count": 0,
        "max_session_ttl_sec": 7200,
        "permission_boundary_attached": True,
        "oidc_subject_pinned": True,
        "cloudtrail_org_immutable": True,
    })
    assert iam_warn["score"] == 85 and iam_warn["status"] == "WARN_IAM_DRIFT", iam_warn

    msg = (
        "SELF-TEST PASS: BillingIamAudit71 v%s verified 6/6 scenarios | "
        "Webhook hardened=%d/100, risk=%s (%d findings), warn=%d/100 | "
        "IAM hardened=%d/100, risk=%s (%d findings), warn=%d/100."
    ) % (
        VERSION,
        wh_ok["score"], wh_bad["status"], wh_bad["finding_count"], wh_warn["score"],
        iam_ok["score"], iam_bad["status"], iam_bad["finding_count"], iam_warn["score"],
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="BillingIamAudit71 v%s CLI" % VERSION)
    parser.add_argument("--self-test", action="store_true", help="Run 6/6 built-in audit scenarios")
    parser.add_argument("--webhook-config", help="Path to Stripe webhook config JSON")
    parser.add_argument("--iam-policy", help="Path to Multi-Cloud IAM policy JSON")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    results = []
    if args.webhook_config:
        with open(args.webhook_config, "r", encoding="utf-8") as fh:
            results.append(audit_stripe_webhook(json.load(fh)))
    if args.iam_policy:
        with open(args.iam_policy, "r", encoding="utf-8") as fh:
            results.append(audit_multicloud_iam(json.load(fh)))

    if not results:
        parser.print_help()
        return 1

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for res in results:
            print("[%s] %s (%d/100) -- %d findings" % (res["domain"], res["status"], res["score"], res["finding_count"]))
            for f in res["findings"]:
                print("  - %s %s: %s" % (f["severity"], f["code"], f["detail"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
