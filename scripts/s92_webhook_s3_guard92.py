#!/usr/bin/env python3
"""
s92_webhook_s3_guard92.py -- WebhookS3Guard92 v10.2.0
Zero-dependency pure-ASCII Python CLI (CLI #62 -- 626 Cumulative Core Rules!):
  1) Payment Webhook Idempotency & Replay Audit (7 rules: WHOK-001..WHOK-007)
  2) S3 / CloudFront / R2 Storage & Egress FinOps Audit (7 rules: S3FN-001..S3FN-007)
Total Core Rules: 14 (612 + 14 = 626 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 92, #347-#350, CLI #62)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.2.0"

WHOK_RULE_IDS = [
    "WHOK-001", "WHOK-002", "WHOK-003", "WHOK-004",
    "WHOK-005", "WHOK-006", "WHOK-007",
]

S3FN_RULE_IDS = [
    "S3FN-001", "S3FN-002", "S3FN-003", "S3FN-004",
    "S3FN-005", "S3FN-006", "S3FN-007",
]


def audit_webhook_idempotency(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("hmac_constant_time_verified", False):
        flag("WHOK-001", "CRITICAL", 22, "Webhook signature verification lacks constant-time HMAC-SHA256 validation.")
    if cfg.get("replay_timestamp_tolerance_sec", 9999) > 300:
        flag("WHOK-002", "HIGH", 16, "Webhook replay window exceeds 300s tolerance; replay attacks possible.")
    if not cfg.get("atomic_idempotency_key_unique", False):
        flag("WHOK-003", "HIGH", 14, "Missing atomic UNIQUE(provider, event_id) idempotency persistence.")
    if not cfg.get("transactional_outbox_enabled", False):
        flag("WHOK-004", "HIGH", 14, "Billing state update and side-effect dispatch lack transactional outbox.")
    if not cfg.get("dlq_exponential_jitter_enabled", False):
        flag("WHOK-005", "MEDIUM", 12, "Webhook consumer lacks bounded DLQ and exponential jitter backoff.")
    if not cfg.get("fast_ack_2xx_under_2s", False):
        flag("WHOK-006", "MEDIUM", 12, "Synchronous heavy processing blocks 2xx ACK beyond 2s gateway timeout.")
    if cfg.get("idempotency_ttl_hours", 0) < 24:
        flag("WHOK-007", "MEDIUM", 10, "Idempotency key retention TTL < 24h; late provider retries may double-credit.")

    return {
        "domain": "payment_webhook_idempotency",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(WHOK_RULE_IDS),
        "findings": findings,
    }


def audit_s3_egress_finops(cfg):
    findings = []
    score = 100

    def flag(rule_id, severity, penalty, message):
        nonlocal score
        score = max(0, score - penalty)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "penalty": penalty,
            "message": message,
        })

    if not cfg.get("zero_egress_r2_or_cdn_shield", False):
        flag("S3FN-001", "CRITICAL", 22, "Direct S3 internet downloads active; route via R2 zero-egress or CDN Origin Shield.")
    if cfg.get("abort_incomplete_multipart_days", 999) > 7:
        flag("S3FN-002", "HIGH", 16, "Incomplete S3 multipart uploads not aborted within <= 7 days.")
    if not cfg.get("intelligent_tiering_lifecycle_enabled", False):
        flag("S3FN-003", "HIGH", 14, "Cold objects pinned in S3 Standard; enable Intelligent-Tiering/Glacier lifecycle.")
    if not cfg.get("noncurrent_version_expiration_enabled", False):
        flag("S3FN-004", "HIGH", 14, "Versioned buckets lack noncurrent version expiration rule.")
    if not cfg.get("gateway_vpc_endpoint_enabled", False):
        flag("S3FN-005", "MEDIUM", 12, "In-VPC workers pull S3 via NAT Gateway instead of zero-cost S3 Gateway Endpoint.")
    if not cfg.get("cache_control_immutable_max_age", False):
        flag("S3FN-006", "MEDIUM", 12, "Static releases missing Cache-Control max-age/immutable headers; low CDN hit ratio.")
    if cfg.get("egress_budget_alert_threshold_pct", 999) > 80:
        flag("S3FN-007", "MEDIUM", 10, "Storage egress anomaly alert threshold > 80% or unconfigured.")

    return {
        "domain": "s3_cloudfront_r2_storage_finops",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(S3FN_RULE_IDS),
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("webhook", "both"):
        reports.append(audit_webhook_idempotency(cfg))
    if mode in ("s3", "both"):
        reports.append(audit_s3_egress_finops(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "tool": "WebhookS3Guard92",
        "version": VERSION,
        "cli_index": 62,
        "core_rules_count": 14,
        "cumulative_vault_rules": 626,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "hmac_constant_time_verified": True,
        "replay_timestamp_tolerance_sec": 180,
        "atomic_idempotency_key_unique": True,
        "transactional_outbox_enabled": True,
        "dlq_exponential_jitter_enabled": True,
        "fast_ack_2xx_under_2s": True,
        "idempotency_ttl_hours": 72,
        "zero_egress_r2_or_cdn_shield": True,
        "abort_incomplete_multipart_days": 7,
        "intelligent_tiering_lifecycle_enabled": True,
        "noncurrent_version_expiration_enabled": True,
        "gateway_vpc_endpoint_enabled": True,
        "cache_control_immutable_max_age": True,
        "egress_budget_alert_threshold_pct": 75,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_vault_rules"] == 626)
    checks.append(sum(r["rules_checked"] for r in res_clean["reports"]) == 14)

    for k, val, rid in [
        ("hmac_constant_time_verified", False, "WHOK-001"),
        ("replay_timestamp_tolerance_sec", 900, "WHOK-002"),
        ("atomic_idempotency_key_unique", False, "WHOK-003"),
        ("idempotency_ttl_hours", 6, "WHOK-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "webhook")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("zero_egress_r2_or_cdn_shield", False, "S3FN-001"),
        ("abort_incomplete_multipart_days", 30, "S3FN-002"),
        ("gateway_vpc_endpoint_enabled", False, "S3FN-005"),
        ("egress_budget_alert_threshold_pct", 110, "S3FN-007"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "s3")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | WebhookS3Guard92 v{VERSION} (CLI #62 | 14 Core Rules: WHOK-001..007 + S3FN-001..007 -> 626 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="WebhookS3Guard92 CLI #62 (626 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["webhook", "s3", "both"], default="both")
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
