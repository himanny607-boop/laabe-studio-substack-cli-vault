#!/usr/bin/env python3
"""
s87_eu_ai_db_finops87.py -- EuAiDbFinOps87 v9.7.0
Zero-dependency pure-ASCII Python CLI (CLI #57 -- 556 Cumulative Core Rules!):
  1) EU AI Act 2027 High-Risk Compliance & Provenance Audit (7 rules: EUAI-001..EUAI-007)
  2) PostgreSQL & Snowflake Query FinOps Governance Audit (7 rules: DBFO-001..DBFO-007)
Total Core Rules: 14 (542 + 14 = 556 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 87, #327-#330, CLI #57)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.7.0"

EUAI_RULE_IDS = [
    "EUAI-001", "EUAI-002", "EUAI-003", "EUAI-004",
    "EUAI-005", "EUAI-006", "EUAI-007",
]

DBFO_RULE_IDS = [
    "DBFO-001", "DBFO-002", "DBFO-003", "DBFO-004",
    "DBFO-005", "DBFO-006", "DBFO-007",
]


def audit_eu_ai_act_compliance(cfg):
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

    if not cfg.get("eu_ai_act_annex_iii_registry_signed", False):
        flag("EUAI-001", "CRITICAL", 25, "High-risk AI systems lack signed Article 5 ban screening and EU Annex III database registration.")
    if not cfg.get("annex_iv_technical_dossier_complete", False):
        flag("EUAI-002", "CRITICAL", 20, "Annex IV technical documentation, training data lineage, and copyright summaries are incomplete.")
    if not cfg.get("human_oversight_kill_switch_verified", False):
        flag("EUAI-003", "HIGH", 15, "High-risk automated decisions lack verified human-in-the-loop override and emergency kill switches.")
    if int(cfg.get("min_audit_log_retention_days", 0)) < 180:
        flag("EUAI-004", "HIGH", 15, "Immutable WORM decision audit log retention falls below the mandatory 180-day EU compliance floor.")
    if not cfg.get("synthetic_content_watermark_enforced", False):
        flag("EUAI-005", "MEDIUM", 10, "Generative outputs lack Article 50 C2PA cryptographic provenance and machine-readable watermarking.")
    if int(cfg.get("max_bias_drift_eval_interval_days", 365)) > 90:
        flag("EUAI-006", "MEDIUM", 10, "Red-team robustness, bias, and production drift evaluation cadence exceeds 90 days.")
    if not cfg.get("serious_incident_72h_reporting_ready", False):
        flag("EUAI-007", "LOW", 5, "Automated 72-hour serious AI incident escalation runbook for EU national authorities is not verified.")

    if score >= 95:
        status = "PASS_EU_AI_ACT_CONFORMANT"
    elif score >= 80:
        status = "WARN_EU_AI_ACT_REMEDIATE"
    else:
        status = "FAIL_EU_AI_ACT_FINE_EXPOSURE"

    return {
        "domain": "EU_AI_ACT_2027_COMPLIANCE",
        "version": VERSION,
        "rules_evaluated": len(EUAI_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_db_query_finops(cfg):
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

    if int(cfg.get("snowflake_auto_suspend_seconds", 600)) > 60:
        flag("DBFO-001", "CRITICAL", 25, "Snowflake virtual warehouse AUTO_SUSPEND exceeds 60 seconds, burning idle compute credits.")
    if not cfg.get("snowflake_resource_monitor_hard_cap", False):
        flag("DBFO-002", "CRITICAL", 20, "Snowflake account and warehouses lack automated hard credit Resource Monitor circuit breakers.")
    if int(cfg.get("postgres_statement_timeout_sec", 300)) > 30 or not cfg.get("pgbouncer_transaction_pooling_enabled", False):
        flag("DBFO-003", "HIGH", 15, "PostgreSQL lacks 30-second statement_timeout guardrails or PgBouncer transaction pooling.")
    if int(cfg.get("max_query_partition_scan_gb", 2000)) > 250:
        flag("DBFO-004", "HIGH", 15, "Analytical query execution lacks partition pruning guardrails (max_query_partition_scan_gb > 250 GB).")
    if int(cfg.get("postgres_index_bloat_pct", 50)) > 20:
        flag("DBFO-005", "MEDIUM", 10, "PostgreSQL B-tree index bloat exceeds 20 percent, inflating storage IOPS and memory instance sizing.")
    if int(cfg.get("max_zero_copy_clone_ttl_days", 90)) > 7:
        flag("DBFO-006", "MEDIUM", 10, "Snowflake dev/CI zero-copy clones lack an automated 7-day TTL reaper, leaking Time-Travel storage spend.")
    if not cfg.get("daily_query_cost_attribution_enabled", False):
        flag("DBFO-007", "LOW", 5, "Daily per-tenant query cost attribution across pg_stat_statements and QUERY_HISTORY is disabled.")

    if score >= 95:
        status = "PASS_DB_QUERY_FINOPS_GOVERNED"
    elif score >= 80:
        status = "WARN_DB_QUERY_FINOPS_OPTIMIZE"
    else:
        status = "FAIL_DB_QUERY_SPEND_BLEED"

    return {
        "domain": "POSTGRES_SNOWFLAKE_QUERY_FINOPS",
        "version": VERSION,
        "rules_evaluated": len(DBFO_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    euai_pass = {
        "eu_ai_act_annex_iii_registry_signed": True,
        "annex_iv_technical_dossier_complete": True,
        "human_oversight_kill_switch_verified": True,
        "min_audit_log_retention_days": 365,
        "synthetic_content_watermark_enforced": True,
        "max_bias_drift_eval_interval_days": 30,
        "serious_incident_72h_reporting_ready": True,
    }
    euai_fail = {
        "eu_ai_act_annex_iii_registry_signed": False,
        "annex_iv_technical_dossier_complete": False,
        "human_oversight_kill_switch_verified": False,
        "min_audit_log_retention_days": 30,
        "synthetic_content_watermark_enforced": False,
        "max_bias_drift_eval_interval_days": 180,
        "serious_incident_72h_reporting_ready": False,
    }
    euai_warn = dict(euai_pass, max_bias_drift_eval_interval_days=120, serious_incident_72h_reporting_ready=False)

    dbfo_pass = {
        "snowflake_auto_suspend_seconds": 60,
        "snowflake_resource_monitor_hard_cap": True,
        "postgres_statement_timeout_sec": 20,
        "pgbouncer_transaction_pooling_enabled": True,
        "max_query_partition_scan_gb": 180,
        "postgres_index_bloat_pct": 12,
        "max_zero_copy_clone_ttl_days": 5,
        "daily_query_cost_attribution_enabled": True,
    }
    dbfo_fail = {
        "snowflake_auto_suspend_seconds": 3600,
        "snowflake_resource_monitor_hard_cap": False,
        "postgres_statement_timeout_sec": 0,
        "pgbouncer_transaction_pooling_enabled": False,
        "max_query_partition_scan_gb": 48000,
        "postgres_index_bloat_pct": 44,
        "max_zero_copy_clone_ttl_days": 94,
        "daily_query_cost_attribution_enabled": False,
    }
    dbfo_warn = dict(dbfo_pass, max_zero_copy_clone_ttl_days=14, daily_query_cost_attribution_enabled=False)

    r1 = audit_eu_ai_act_compliance(euai_pass)
    r2 = audit_eu_ai_act_compliance(euai_fail)
    r3 = audit_eu_ai_act_compliance(euai_warn)
    r4 = audit_db_query_finops(dbfo_pass)
    r5 = audit_db_query_finops(dbfo_fail)
    r6 = audit_db_query_finops(dbfo_warn)

    euai_fired = [f["rule_id"] for f in r2["findings"]]
    dbfo_fired = [f["rule_id"] for f in r5["findings"]]

    euai_bound = audit_eu_ai_act_compliance(dict(euai_pass, min_audit_log_retention_days=180, max_bias_drift_eval_interval_days=90))
    dbfo_bound = audit_db_query_finops(dict(dbfo_pass, snowflake_auto_suspend_seconds=60, postgres_statement_timeout_sec=30, max_query_partition_scan_gb=250, postgres_index_bloat_pct=20, max_zero_copy_clone_ttl_days=7))
    combined_json = json.dumps({"eu_ai_act": r1, "db_finops": r4}, ensure_ascii=True)

    checks = [
        ("T1_EUAI_PASS", r1["score"] == 100 and r1["status"] == "PASS_EU_AI_ACT_CONFORMANT" and r1["finding_count"] == 0),
        ("T2_EUAI_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_EU_AI_ACT_FINE_EXPOSURE" and r2["finding_count"] == 7),
        ("T3_EUAI_WARN", r3["score"] == 85 and r3["status"] == "WARN_EU_AI_ACT_REMEDIATE" and r3["finding_count"] == 2),
        ("T4_DBFO_PASS", r4["score"] == 100 and r4["status"] == "PASS_DB_QUERY_FINOPS_GOVERNED" and r4["finding_count"] == 0),
        ("T5_DBFO_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_DB_QUERY_SPEND_BLEED" and r5["finding_count"] == 7),
        ("T6_DBFO_WARN", r6["score"] == 85 and r6["status"] == "WARN_DB_QUERY_FINOPS_OPTIMIZE" and r6["finding_count"] == 2),
        ("T7_EXACT_14_RULES", euai_fired == EUAI_RULE_IDS and dbfo_fired == DBFO_RULE_IDS and (len(euai_fired) + len(dbfo_fired)) == 14),
        ("T8_EUAI_BOUNDARIES", euai_bound["score"] == 100 and euai_bound["finding_count"] == 0),
        ("T9_DBFO_BOUNDARIES", dbfo_bound["score"] == 100 and dbfo_bound["finding_count"] == 0),
        ("T10_PURE_ASCII_JSON", all(ord(ch) < 128 for ch in combined_json)),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | EuAiDbFinOps87 v{VERSION} (CLI #57 | 14 Core Rules: EUAI-001..007 + DBFO-001..007 -> 556 Cumulative Rules!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="EuAiDbFinOps87 v9.7.0 -- 14-Rule EU AI Act & Postgres/Snowflake Query FinOps CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 10-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["euai", "dbfo", "both"], default="both", help="Audit domain (euai, dbfo, or both)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    if args.mode == "euai":
        res = audit_eu_ai_act_compliance(cfg)
    elif args.mode == "dbfo":
        res = audit_db_query_finops(cfg)
    else:
        res = {
            "eu_ai_act": audit_eu_ai_act_compliance(cfg),
            "db_finops": audit_db_query_finops(cfg),
        }
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
