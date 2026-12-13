#!/usr/bin/env python3
"""
SQLiteDunningAudit65 v7.5.0 -- Zero-Dependency Python CLI
Audits SQLite WAL single-node production PRAGMA/Litestream configs and
Stripe Smart Dunning webhook state-machine resilience.
License: 100% Non-Exclusive (Laabe Studio / QuanTong Master Inc, Season 65).
"""

import argparse
import json
import sys


VERSION = "7.5.0"


def audit_sqlite_wal(cfg):
    findings = []
    score = 100

    jm = str(cfg.get("journal_mode", "")).upper()
    if jm != "WAL":
        findings.append({"severity": "CRITICAL", "code": "WAL_DISABLED", "detail": "journal_mode must be WAL for concurrent readers."})
        score -= 30

    sync = str(cfg.get("synchronous", "")).upper()
    if sync not in ("NORMAL", "FULL"):
        findings.append({"severity": "CRITICAL", "code": "UNSAFE_SYNC", "detail": "synchronous=OFF risks database corruption on power loss."})
        score -= 25

    busy_ms = int(cfg.get("busy_timeout_ms", 0))
    if busy_ms < 5000:
        findings.append({"severity": "HIGH", "code": "LOW_BUSY_TIMEOUT", "detail": "busy_timeout_ms < 5000 triggers SQLITE_BUSY under bursts."})
        score -= 15

    cache_kb = int(cfg.get("cache_size_kib", 0))
    if cache_kb < 64000:
        findings.append({"severity": "MEDIUM", "code": "SMALL_PAGE_CACHE", "detail": "Set PRAGMA cache_size = -64000 (64 MiB+) for hot working sets."})
        score -= 10

    if not bool(cfg.get("foreign_keys", False)):
        findings.append({"severity": "MEDIUM", "code": "FK_OFF", "detail": "PRAGMA foreign_keys = ON must be enabled per connection."})
        score -= 10

    wal_auto = int(cfg.get("wal_autocheckpoint_pages", 0))
    if wal_auto <= 0 or wal_auto > 4000:
        findings.append({"severity": "HIGH", "code": "CHECKPOINT_STARVATION", "detail": "wal_autocheckpoint_pages should be 1000-2000 to prevent unbounded WAL growth."})
        score -= 15

    if not bool(cfg.get("litestream_replication", False)):
        findings.append({"severity": "HIGH", "code": "NO_CONTINUOUS_BACKUP", "detail": "Enable Litestream continuous S3/R2 WAL replication for sub-second RPO."})
        score -= 15

    max_wal_mb = float(cfg.get("observed_wal_mb", 0.0))
    if max_wal_mb > 256.0:
        findings.append({"severity": "CRITICAL", "code": "WAL_BLOAT", "detail": "Observed WAL file exceeds 256 MiB; long-lived read transaction is blocking checkpoints."})
        score -= 20

    if not bool(cfg.get("immediate_write_tx", False)):
        findings.append({"severity": "MEDIUM", "code": "DEFERRED_WRITE_DEADLOCK", "detail": "Use BEGIN IMMEDIATE for write transactions to eliminate upgrade deadlocks."})
        score -= 10

    score = max(0, score)
    crit_or_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
    if crit_or_high > 0 or score < 70:
        status = "FAIL_WAL_CONTENTION"
    elif score < 95:
        status = "WARN_TUNE_PRAGMAS"
    else:
        status = "PASS_WAL_HARDENED"

    return {
        "module": "sqlite_wal",
        "version": VERSION,
        "status": status,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_stripe_dunning(cfg):
    findings = []
    score = 100

    if not bool(cfg.get("verify_webhook_signature", False)):
        findings.append({"severity": "CRITICAL", "code": "MISSING_WEBHOOK_SIG", "detail": "Verify Stripe-Signature HMAC header on raw request bytes."})
        score -= 25

    if not bool(cfg.get("idempotency_event_store", False)):
        findings.append({"severity": "CRITICAL", "code": "NO_IDEMPOTENCY_LOG", "detail": "Persist Stripe event.id in a UNIQUE SQLite table to prevent double-dunning."})
        score -= 20

    events = set(cfg.get("subscribed_events", []))
    required_events = {"invoice.payment_failed", "invoice.paid", "customer.subscription.deleted"}
    missing = sorted(required_events - events)
    if missing:
        findings.append({"severity": "HIGH", "code": "MISSING_EVENTS", "detail": "Missing critical webhooks: " + ", ".join(missing)})
        score -= 15

    retries = int(cfg.get("smart_retry_attempts", 0))
    if retries < 3 or retries > 5:
        findings.append({"severity": "HIGH", "code": "SUBOPTIMAL_RETRIES", "detail": "Configure 3-4 smart payment retries over 14-21 days."})
        score -= 15

    grace_days = int(cfg.get("grace_period_days", 0))
    if grace_days < 7:
        findings.append({"severity": "MEDIUM", "code": "HARSH_CUTOFF", "detail": "Grace period < 7 days churns recoverable soft-decline cards prematurely."})
        score -= 10

    if not bool(cfg.get("pre_dunning_expiry_alert", False)):
        findings.append({"severity": "MEDIUM", "code": "NO_PRE_DUNNING", "detail": "Send 14-day pre-expiry card update links before renewal fails."})
        score -= 10

    if not bool(cfg.get("sca_3ds_recovery_link", False)):
        findings.append({"severity": "HIGH", "code": "NO_3DS_RECOVERY", "detail": "Include Stripe Hosted Invoice / 3DS authentication link in dunning emails."})
        score -= 15

    if not bool(cfg.get("in_app_billing_banner", False)):
        findings.append({"severity": "LOW", "code": "NO_IN_APP_BANNER", "detail": "Show an in-app past_due banner with one-click Customer Portal deep link."})
        score -= 5

    score = max(0, score)
    crit_or_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
    if crit_or_high > 0 or score < 70:
        status = "FAIL_DUNNING_LEAK"
    elif score < 95:
        status = "WARN_OPTIMIZE_RECOVERY"
    else:
        status = "PASS_DUNNING_OPTIMAL"

    # Estimate involuntary churn recovery lift
    est_recovery_pct = round(min(74.0, 22.0 + (score * 0.50)), 1)
    return {
        "module": "stripe_dunning",
        "version": VERSION,
        "status": status,
        "score": score,
        "estimated_recovery_rate_pct": est_recovery_pct,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    # Scenario 1: Hardened SQLite WAL single-node production config
    wal_ok = audit_sqlite_wal({
        "journal_mode": "WAL",
        "synchronous": "NORMAL",
        "busy_timeout_ms": 5000,
        "cache_size_kib": 128000,
        "foreign_keys": True,
        "wal_autocheckpoint_pages": 1000,
        "litestream_replication": True,
        "observed_wal_mb": 18.4,
        "immediate_write_tx": True,
    })
    assert wal_ok["status"] == "PASS_WAL_HARDENED" and wal_ok["score"] == 100, wal_ok

    # Scenario 2: Broken SQLite config (rollback journal, no timeout, WAL bloat)
    wal_bad = audit_sqlite_wal({
        "journal_mode": "DELETE",
        "synchronous": "OFF",
        "busy_timeout_ms": 0,
        "cache_size_kib": 2000,
        "foreign_keys": False,
        "wal_autocheckpoint_pages": 0,
        "litestream_replication": False,
        "observed_wal_mb": 640.0,
        "immediate_write_tx": False,
    })
    assert wal_bad["status"] == "FAIL_WAL_CONTENTION" and wal_bad["finding_count"] == 9, wal_bad

    # Scenario 3: Mostly good SQLite config needing minor PRAGMA tuning
    wal_warn = audit_sqlite_wal({
        "journal_mode": "WAL",
        "synchronous": "NORMAL",
        "busy_timeout_ms": 5000,
        "cache_size_kib": 16000,
        "foreign_keys": True,
        "wal_autocheckpoint_pages": 1000,
        "litestream_replication": True,
        "observed_wal_mb": 32.0,
        "immediate_write_tx": False,
    })
    assert wal_warn["status"] == "WARN_TUNE_PRAGMAS" and wal_warn["score"] == 80, wal_warn

    # Scenario 4: Optimal Stripe Smart Dunning state machine
    dun_ok = audit_stripe_dunning({
        "verify_webhook_signature": True,
        "idempotency_event_store": True,
        "subscribed_events": ["invoice.payment_failed", "invoice.paid", "customer.subscription.deleted"],
        "smart_retry_attempts": 4,
        "grace_period_days": 14,
        "pre_dunning_expiry_alert": True,
        "sca_3ds_recovery_link": True,
        "in_app_billing_banner": True,
    })
    assert dun_ok["status"] == "PASS_DUNNING_OPTIMAL" and dun_ok["score"] == 100, dun_ok

    # Scenario 5: Leaky Stripe dunning setup (no sig verify, no idempotency, harsh cutoff)
    dun_bad = audit_stripe_dunning({
        "verify_webhook_signature": False,
        "idempotency_event_store": False,
        "subscribed_events": ["invoice.paid"],
        "smart_retry_attempts": 1,
        "grace_period_days": 2,
        "pre_dunning_expiry_alert": False,
        "sca_3ds_recovery_link": False,
        "in_app_billing_banner": False,
    })
    assert dun_bad["status"] == "FAIL_DUNNING_LEAK" and dun_bad["finding_count"] == 8, dun_bad

    # Scenario 6: Solid Stripe dunning missing pre-dunning & in-app banner
    dun_warn = audit_stripe_dunning({
        "verify_webhook_signature": True,
        "idempotency_event_store": True,
        "subscribed_events": ["invoice.payment_failed", "invoice.paid", "customer.subscription.deleted"],
        "smart_retry_attempts": 3,
        "grace_period_days": 14,
        "pre_dunning_expiry_alert": False,
        "sca_3ds_recovery_link": True,
        "in_app_billing_banner": False,
    })
    assert dun_warn["status"] == "WARN_OPTIMIZE_RECOVERY" and dun_warn["score"] == 85, dun_warn

    msg = (
        f"SELF-TEST PASS: SQLiteDunningAudit65 v{VERSION} verified 6/6 scenarios | "
        f"SQLite WAL hardened={wal_ok['score']}/100, contention={wal_bad['status']} ({wal_bad['finding_count']} findings), warn={wal_warn['score']}/100 | "
        f"Stripe Dunning optimal={dun_ok['score']}/100, leak={dun_bad['status']} ({dun_bad['finding_count']} findings), tune={dun_warn['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="SQLiteDunningAudit65 v7.5.0 -- Zero-Dependency WAL & Stripe Dunning Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-scenario verification suite.")
    parser.add_argument("--sqlite-json", type=str, help="Path to JSON file containing SQLite WAL configuration.")
    parser.add_argument("--stripe-json", type=str, help="Path to JSON file containing Stripe dunning policy.")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    out = {}
    if args.sqlite_json:
        with open(args.sqlite_json, "r", encoding="utf-8") as f:
            out["sqlite_wal"] = audit_sqlite_wal(json.load(f))
    if args.stripe_json:
        with open(args.stripe_json, "r", encoding="utf-8") as f:
            out["stripe_dunning"] = audit_stripe_dunning(json.load(f))
    if not out:
        parser.print_help()
        sys.exit(1)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
