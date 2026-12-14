#!/usr/bin/env python3
"""
AgentMigrationAudit73 v8.3.0 -- Zero-Dependency Pure ASCII Python CLI
Audits:
  1) Multi-Agent Loop Breaker Policy manifests (recursion depth, token budget,
     idempotency keys, circuit cooldown, sandbox egress isolation).
  2) Zero-Downtime Expand-Contract Schema Migration plans (lock_timeout_ms,
     statement_timeout_ms, dual-write backfill batching, concurrent index build,
     destructive DDL guardrails, rollback verification).
Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive)
"""
import argparse
import json
import sys

VERSION = "8.3.0"


def audit_agent_loop_policy(cfg):
    findings = []
    score = 100

    max_depth = cfg.get("max_recursion_depth", 999)
    if max_depth > 12:
        findings.append("CRIT: max_recursion_depth=%s exceeds safe bound (<=12)" % max_depth)
        score -= 22
    elif max_depth > 8:
        findings.append("WARN: max_recursion_depth=%s above tight target (<=8)" % max_depth)
        score -= 8

    if not cfg.get("hard_token_budget_usd") or cfg.get("hard_token_budget_usd", 0) > 250:
        findings.append("CRIT: hard_token_budget_usd missing or > $250 per workflow run")
        score -= 20

    if not cfg.get("tool_call_idempotency_required", False):
        findings.append("CRIT: tool_call_idempotency_required is disabled (duplicate side-effect risk)")
        score -= 18

    if not cfg.get("semantic_loop_hash_window", 0) >= 3:
        findings.append("CRIT: semantic_loop_hash_window < 3 (cannot detect repeated tool-call cycles)")
        score -= 16

    if not cfg.get("circuit_breaker_cooldown_sec", 0) >= 30:
        findings.append("CRIT: circuit_breaker_cooldown_sec < 30s (rapid retry thrash risk)")
        score -= 12

    if not cfg.get("egress_allowlist_enforced", False):
        findings.append("CRIT: egress_allowlist_enforced is false (unbounded outbound agent calls)")
        score -= 14

    if cfg.get("max_child_agent_fanout", 99) > 6:
        findings.append("CRIT: max_child_agent_fanout=%s exceeds safe ceiling (<=6)" % cfg.get("max_child_agent_fanout"))
        score -= 12

    if not cfg.get("dead_letter_escalation_webhook", ""):
        findings.append("WARN: dead_letter_escalation_webhook empty (no human pager handoff)")
        score -= 7

    score = max(0, score)
    crit_count = sum(1 for f in findings if f.startswith("CRIT:"))
    status = "FAIL_AGENT_LOOP_RISK" if crit_count > 0 else ("PASS_WITH_WARNINGS" if findings else "PASS_HARDENED")
    return {"domain": "agent_loop_breaker", "status": status, "score": score, "findings": findings}


def audit_schema_migration(cfg):
    findings = []
    score = 100

    lock_ms = cfg.get("lock_timeout_ms", 99999)
    if lock_ms <= 0 or lock_ms > 2000:
        findings.append("CRIT: lock_timeout_ms=%s unsafe (must be 1..2000ms to prevent queue pileup)" % lock_ms)
        score -= 22

    stmt_ms = cfg.get("statement_timeout_ms", 999999)
    if stmt_ms <= 0 or stmt_ms > 15000:
        findings.append("CRIT: statement_timeout_ms=%s unsafe (must be 1..15000ms)" % stmt_ms)
        score -= 18

    if not cfg.get("expand_contract_phased", False):
        findings.append("CRIT: expand_contract_phased is false (breaking in-place DDL detected)")
        score -= 20

    if not cfg.get("create_index_concurrently", False):
        findings.append("CRIT: create_index_concurrently disabled (blocks table writes during index build)")
        score -= 16

    batch_rows = cfg.get("backfill_batch_rows", 999999)
    if batch_rows <= 0 or batch_rows > 5000:
        findings.append("CRIT: backfill_batch_rows=%s too large (causes replication lag / WAL bloat)" % batch_rows)
        score -= 14

    if cfg.get("allow_drop_column_in_same_release", True):
        findings.append("CRIT: allow_drop_column_in_same_release is true (breaks rolling app nodes)")
        score -= 16

    if not cfg.get("shadow_read_checksum_verified", False):
        findings.append("CRIT: shadow_read_checksum_verified is false (unverified backfill parity)")
        score -= 12

    if cfg.get("backfill_throttle_sleep_ms", 0) < 50:
        findings.append("WARN: backfill_throttle_sleep_ms < 50ms (consider pacing IOPS on primary)")
        score -= 15

    score = max(0, score)
    crit_count = sum(1 for f in findings if f.startswith("CRIT:"))
    status = "FAIL_MIGRATION_RISK" if crit_count > 0 else ("PASS_WITH_WARNINGS" if findings else "PASS_HARDENED")
    return {"domain": "zero_downtime_migration", "status": status, "score": score, "findings": findings}


def run_self_test():
    # 3 Agent Loop Breaker scenarios + 3 Zero-Downtime Migration scenarios = 6/6
    agent_hardened = {
        "max_recursion_depth": 6,
        "hard_token_budget_usd": 45.0,
        "tool_call_idempotency_required": True,
        "semantic_loop_hash_window": 5,
        "circuit_breaker_cooldown_sec": 60,
        "egress_allowlist_enforced": True,
        "max_child_agent_fanout": 4,
        "dead_letter_escalation_webhook": "pagerduty://agent-safety",
    }
    agent_risk = {
        "max_recursion_depth": 64,
        "hard_token_budget_usd": 5000.0,
        "tool_call_idempotency_required": False,
        "semantic_loop_hash_window": 0,
        "circuit_breaker_cooldown_sec": 5,
        "egress_allowlist_enforced": False,
        "max_child_agent_fanout": 32,
        "dead_letter_escalation_webhook": "pagerduty://agent-safety",
    }
    agent_warn = dict(agent_hardened)
    agent_warn["max_recursion_depth"] = 10
    agent_warn["dead_letter_escalation_webhook"] = ""

    mig_hardened = {
        "lock_timeout_ms": 1000,
        "statement_timeout_ms": 8000,
        "expand_contract_phased": True,
        "create_index_concurrently": True,
        "backfill_batch_rows": 2000,
        "allow_drop_column_in_same_release": False,
        "shadow_read_checksum_verified": True,
        "backfill_throttle_sleep_ms": 100,
    }
    mig_risk = {
        "lock_timeout_ms": 0,
        "statement_timeout_ms": 120000,
        "expand_contract_phased": False,
        "create_index_concurrently": False,
        "backfill_batch_rows": 250000,
        "allow_drop_column_in_same_release": True,
        "shadow_read_checksum_verified": False,
        "backfill_throttle_sleep_ms": 100,
    }
    mig_warn = dict(mig_hardened)
    mig_warn["backfill_throttle_sleep_ms"] = 10

    r1 = audit_agent_loop_policy(agent_hardened)
    r2 = audit_agent_loop_policy(agent_risk)
    r3 = audit_agent_loop_policy(agent_warn)
    r4 = audit_schema_migration(mig_hardened)
    r5 = audit_schema_migration(mig_risk)
    r6 = audit_schema_migration(mig_warn)

    assert r1["status"] == "PASS_HARDENED" and r1["score"] == 100, r1
    assert r2["status"] == "FAIL_AGENT_LOOP_RISK" and len(r2["findings"]) == 7, r2
    assert r3["status"] == "PASS_WITH_WARNINGS" and r3["score"] == 85, r3
    assert r4["status"] == "PASS_HARDENED" and r4["score"] == 100, r4
    assert r5["status"] == "FAIL_MIGRATION_RISK" and len(r5["findings"]) == 7, r5
    assert r6["status"] == "PASS_WITH_WARNINGS" and r6["score"] == 85, r6

    msg = (
        "SELF-TEST PASS: AgentMigrationAudit73 v%s verified 6/6 scenarios | "
        "AGENT hardened=%d/100, risk=%s (%d findings), warn=%d/100 | "
        "MIGRATION hardened=%d/100, risk=%s (%d findings), warn=%d/100."
        % (
            VERSION,
            r1["score"], r2["status"], len(r2["findings"]), r3["score"],
            r4["score"], r5["status"], len(r5["findings"]), r6["score"],
        )
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="AgentMigrationAudit73 v%s" % VERSION)
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in verification scenarios")
    parser.add_argument("--mode", choices=["agent", "migration"], help="Audit mode for JSON config")
    parser.add_argument("--config", help="Path to JSON policy/migration manifest")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.mode or not args.config:
        parser.print_help()
        return 2
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_agent_loop_policy(cfg) if args.mode == "agent" else audit_schema_migration(cfg)
    print(json.dumps(res, indent=2))
    return 0 if not res["status"].startswith("FAIL_") else 1


if __name__ == "__main__":
    sys.exit(main())
