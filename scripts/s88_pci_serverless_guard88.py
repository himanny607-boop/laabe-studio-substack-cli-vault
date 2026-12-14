#!/usr/bin/env python3
"""
s88_pci_serverless_guard88.py -- PciServerlessGuard88 v9.8.0
Zero-dependency pure-ASCII Python CLI (CLI #58 -- 570 Cumulative Core Rules!):
  1) PCI-DSS 4.0 & Chargeback Defense Audit (7 rules: PCIS-001..PCIS-007)
  2) Serverless Egress & Bill-Shock Governance Audit (7 rules: SVLS-001..SVLS-007)
Total Core Rules: 14 (556 + 14 = 570 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 88, #331-#334, CLI #58)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.8.0"

PCIS_RULE_IDS = [
    "PCIS-001", "PCIS-002", "PCIS-003", "PCIS-004",
    "PCIS-005", "PCIS-006", "PCIS-007",
]

SVLS_RULE_IDS = [
    "SVLS-001", "SVLS-002", "SVLS-003", "SVLS-004",
    "SVLS-005", "SVLS-006", "SVLS-007",
]


def audit_pci_chargeback(cfg):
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

    if not cfg.get("saq_a_hosted_tokenization_enforced", False):
        flag("PCIS-001", "CRITICAL", 25, "Raw cardholder PAN touches application DOM or backend memory; SAQ-A hosted fields required.")
    if not cfg.get("pci_4_client_script_sri_csp_locked", False):
        flag("PCIS-002", "CRITICAL", 20, "PCI-DSS 4.0 req 6.4.3/11.6.1 violated: checkout scripts lack SRI integrity and CSP tamper alert.")
    if not cfg.get("three_ds2_risk_stepup_enabled", False):
        flag("PCIS-003", "HIGH", 15, "High-risk cross-border or prepaid BIN transactions lack automated 3DS2 step-up verification.")
    if float(cfg.get("chargeback_dispute_ratio_pct", 1.5)) > 0.65:
        flag("PCIS-004", "HIGH", 15, "Monthly chargeback dispute ratio exceeds 0.65 percent Visa/Mastercard monitoring threshold.")
    if not cfg.get("pan_never_logged_scrubbed", False):
        flag("PCIS-005", "MEDIUM", 10, "Structured log scrubbing does not block accidental PAN/CVV fields in telemetry sinks.")
    if int(cfg.get("checkout_velocity_max_per_min", 100)) > 5:
        flag("PCIS-006", "MEDIUM", 10, "Card-testing velocity limit exceeds 5 attempts/minute per fingerprint/IP.")
    if not cfg.get("webhook_hmac_replay_guard_enabled", False):
        flag("PCIS-007", "LOW", 5, "Payment webhook handlers lack HMAC timestamp window validation against replay attacks.")

    if score >= 95:
        status = "PASS_PCI_SHIELD_CONFORMANT"
    elif score >= 80:
        status = "WARN_PCI_REMEDIATE"
    else:
        status = "FAIL_PCI_CHARGEBACK_EXPOSURE"

    return {
        "domain": "PCI_DSS_4_0_CHARGEBACK_DEFENSE",
        "version": VERSION,
        "rules_evaluated": len(PCIS_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_serverless_bill_shock(cfg):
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

    if int(cfg.get("lambda_reserved_concurrency_cap", 2000)) > 200:
        flag("SVLS-001", "CRITICAL", 25, "Serverless functions lack a strict reserved concurrency ceiling (<= 200), risking recursive bill shock.")
    if int(cfg.get("nat_gateway_egress_cap_gb_hr", 2000)) > 250:
        flag("SVLS-002", "CRITICAL", 20, "NAT Gateway / cloud egress circuit breaker exceeds 250 GB/hr.")
    if not cfg.get("waf_edge_rate_limit_enforced", False):
        flag("SVLS-003", "HIGH", 15, "Public SSR/API serverless routes lack edge WAF rate-limiting before compute invocation.")
    if int(cfg.get("max_function_timeout_sec", 900)) > 30:
        flag("SVLS-004", "HIGH", 15, "Synchronous API handler timeout exceeds 30 seconds, amplifying hung socket GB-seconds cost.")
    if not cfg.get("s3_vpc_gateway_endpoint_enabled", False):
        flag("SVLS-005", "MEDIUM", 10, "Object storage traffic routes over paid NAT Gateway instead of free S3/DynamoDB VPC Gateway Endpoint.")
    if int(cfg.get("billing_anomaly_hard_stop_usd", 50000)) > 2500:
        flag("SVLS-006", "MEDIUM", 10, "Automated cloud budget webhook hard throttle threshold exceeds $2,500/day.")
    if not cfg.get("idempotency_dlq_recursion_guard", False):
        flag("SVLS-007", "LOW", 5, "Event-driven queues lack idempotency keys and dead-letter recursion depth limits.")

    if score >= 95:
        status = "PASS_SERVERLESS_COST_SHIELDED"
    elif score >= 80:
        status = "WARN_SERVERLESS_EGRESS_RISK"
    else:
        status = "FAIL_SERVERLESS_BILL_SHOCK"

    return {
        "domain": "SERVERLESS_EGRESS_BILL_SHOCK",
        "version": VERSION,
        "rules_evaluated": len(SVLS_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    pcis_pass = {
        "saq_a_hosted_tokenization_enforced": True,
        "pci_4_client_script_sri_csp_locked": True,
        "three_ds2_risk_stepup_enabled": True,
        "chargeback_dispute_ratio_pct": 0.22,
        "pan_never_logged_scrubbed": True,
        "checkout_velocity_max_per_min": 3,
        "webhook_hmac_replay_guard_enabled": True,
    }
    pcis_fail = {
        "saq_a_hosted_tokenization_enforced": False,
        "pci_4_client_script_sri_csp_locked": False,
        "three_ds2_risk_stepup_enabled": False,
        "chargeback_dispute_ratio_pct": 1.85,
        "pan_never_logged_scrubbed": False,
        "checkout_velocity_max_per_min": 60,
        "webhook_hmac_replay_guard_enabled": False,
    }
    pcis_warn = dict(pcis_pass, checkout_velocity_max_per_min=12, webhook_hmac_replay_guard_enabled=False)

    svls_pass = {
        "lambda_reserved_concurrency_cap": 150,
        "nat_gateway_egress_cap_gb_hr": 180,
        "waf_edge_rate_limit_enforced": True,
        "max_function_timeout_sec": 15,
        "s3_vpc_gateway_endpoint_enabled": True,
        "billing_anomaly_hard_stop_usd": 1500,
        "idempotency_dlq_recursion_guard": True,
    }
    svls_fail = {
        "lambda_reserved_concurrency_cap": 3000,
        "nat_gateway_egress_cap_gb_hr": 4000,
        "waf_edge_rate_limit_enforced": False,
        "max_function_timeout_sec": 900,
        "s3_vpc_gateway_endpoint_enabled": False,
        "billing_anomaly_hard_stop_usd": 90000,
        "idempotency_dlq_recursion_guard": False,
    }
    svls_warn = dict(svls_pass, billing_anomaly_hard_stop_usd=4000, idempotency_dlq_recursion_guard=False)

    r1 = audit_pci_chargeback(pcis_pass)
    r2 = audit_pci_chargeback(pcis_fail)
    r3 = audit_pci_chargeback(pcis_warn)
    r4 = audit_serverless_bill_shock(svls_pass)
    r5 = audit_serverless_bill_shock(svls_fail)
    r6 = audit_serverless_bill_shock(svls_warn)

    pcis_fired = [f["rule_id"] for f in r2["findings"]]
    svls_fired = [f["rule_id"] for f in r5["findings"]]

    pcis_bound = audit_pci_chargeback(dict(pcis_pass, chargeback_dispute_ratio_pct=0.65, checkout_velocity_max_per_min=5))
    svls_bound = audit_serverless_bill_shock(dict(svls_pass, lambda_reserved_concurrency_cap=200, nat_gateway_egress_cap_gb_hr=250, max_function_timeout_sec=30, billing_anomaly_hard_stop_usd=2500))
    combined_json = json.dumps({"pci_chargeback": r1, "serverless_bill_shock": r4}, ensure_ascii=True)

    checks = [
        ("T1_PCIS_PASS", r1["score"] == 100 and r1["status"] == "PASS_PCI_SHIELD_CONFORMANT" and r1["finding_count"] == 0),
        ("T2_PCIS_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_PCI_CHARGEBACK_EXPOSURE" and r2["finding_count"] == 7),
        ("T3_PCIS_WARN", r3["score"] == 85 and r3["status"] == "WARN_PCI_REMEDIATE" and r3["finding_count"] == 2),
        ("T4_SVLS_PASS", r4["score"] == 100 and r4["status"] == "PASS_SERVERLESS_COST_SHIELDED" and r4["finding_count"] == 0),
        ("T5_SVLS_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_SERVERLESS_BILL_SHOCK" and r5["finding_count"] == 7),
        ("T6_SVLS_WARN", r6["score"] == 85 and r6["status"] == "WARN_SERVERLESS_EGRESS_RISK" and r6["finding_count"] == 2),
        ("T7_EXACT_14_RULES", pcis_fired == PCIS_RULE_IDS and svls_fired == SVLS_RULE_IDS and (len(pcis_fired) + len(svls_fired)) == 14),
        ("T8_PCIS_BOUNDARIES", pcis_bound["score"] == 100 and pcis_bound["finding_count"] == 0),
        ("T9_SVLS_BOUNDARIES", svls_bound["score"] == 100 and svls_bound["finding_count"] == 0),
        ("T10_PURE_ASCII_JSON", all(ord(ch) < 128 for ch in combined_json)),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | PciServerlessGuard88 v{VERSION} (CLI #58 | 14 Core Rules: PCIS-001..007 + SVLS-001..007 -> 570 Cumulative Rules!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="PciServerlessGuard88 v9.8.0 -- 14-Rule PCI-DSS 4.0 & Serverless Bill-Shock CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 10-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["pcis", "svls", "both"], default="both", help="Audit domain (pcis, svls, or both)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    if args.mode == "pcis":
        res = audit_pci_chargeback(cfg)
    elif args.mode == "svls":
        res = audit_serverless_bill_shock(cfg)
    else:
        res = {
            "pci_chargeback": audit_pci_chargeback(cfg),
            "serverless_bill_shock": audit_serverless_bill_shock(cfg),
        }
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
