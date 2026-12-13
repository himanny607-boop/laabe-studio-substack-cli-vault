#!/usr/bin/env python3
"""
LaabeTokenTaxAudit60 v7.0.0 -- Zero-Dependency Pure-Python CLI Verifier
License: MIT | Publisher: Laabe Studio / QuanTong Master Inc
Purpose:
  1. Audit multi-agent LLM token bills and verify >= 65% cost reduction via:
     - Prompt Prefix Caching (90% read discount on cached system/tool definitions)
     - Tiered Model Routing (72% volume routed to fast Flash/Mini tier, 28% Frontier)
     - Tool Output Compaction & Context Pruning (38% prompt token trim)
     - Batch API Async Offload (50% discount on non-interactive eval/indexing)
  2. Estimate US Solo Founder Schedule C deductions, QBI 20% deduction,
     Self-Employment (SE) tax, and Form 1040-ES quarterly estimated payments.
     (Educational planning tool -- confirm final filings with a licensed CPA.)
"""

import sys
import json
import argparse


def audit_ai_token_bill(payload):
    """Compute baseline vs optimized monthly AI Agent token spend."""
    monthly_reqs = int(payload.get("monthly_requests", 120000))
    avg_in_tok = float(payload.get("avg_input_tokens", 14000))
    avg_out_tok = float(payload.get("avg_output_tokens", 1800))

    # Frontier pricing baseline ($ per 1M tokens)
    frontier_in = float(payload.get("frontier_in_per_1m", 3.00))
    frontier_out = float(payload.get("frontier_out_per_1m", 15.00))
    fast_in = float(payload.get("fast_in_per_1m", 0.25))
    fast_out = float(payload.get("fast_out_per_1m", 1.25))

    # Optimization knobs
    cache_hit_ratio = float(payload.get("prompt_cache_hit_ratio", 0.70))
    cache_read_mult = float(payload.get("cache_read_multiplier", 0.10))
    fast_tier_share = float(payload.get("fast_tier_route_share", 0.72))
    context_trim_ratio = float(payload.get("context_trim_ratio", 0.35))
    batch_share = float(payload.get("batch_api_share", 0.25))

    total_in_m = (monthly_reqs * avg_in_tok) / 1_000_000.0
    total_out_m = (monthly_reqs * avg_out_tok) / 1_000_000.0
    baseline_usd = total_in_m * frontier_in + total_out_m * frontier_out

    # Step 1: Context pruning trims redundant tool schemas & verbose JSON logs
    trimmed_in_m = total_in_m * (1.0 - context_trim_ratio)
    # Step 2: Prompt prefix caching discounts repeated system/few-shot tokens
    effective_in_mult = (1.0 - cache_hit_ratio) + (cache_hit_ratio * cache_read_mult)
    # Step 3: Tiered routing splits traffic between fast and frontier models
    blended_in_rate = (fast_tier_share * fast_in + (1.0 - fast_tier_share) * frontier_in) * effective_in_mult
    blended_out_rate = fast_tier_share * fast_out + (1.0 - fast_tier_share) * frontier_out
    # Step 4: Async batch offload grants 50% off eligible workloads
    batch_mult = (1.0 - batch_share) + (batch_share * 0.50)

    optimized_usd = (trimmed_in_m * blended_in_rate + total_out_m * blended_out_rate) * batch_mult
    savings_usd = max(0.0, baseline_usd - optimized_usd)
    savings_pct = (savings_usd / baseline_usd * 100.0) if baseline_usd > 0 else 0.0

    findings = []
    if cache_hit_ratio < 0.50:
        findings.append("RULE-TOK-01: Enable deterministic static prompt prefixes to reach >=65% cache hit rate.")
    if fast_tier_share < 0.60:
        findings.append("RULE-TOK-02: Route classification, extraction, and triage calls to fast tier models.")
    if context_trim_ratio < 0.25:
        findings.append("RULE-TOK-03: Strip verbose tool JSON payloads and apply rolling summary windows.")
    if batch_share < 0.15:
        findings.append("RULE-TOK-04: Move nightly evals, embeddings, and digest jobs to 50%-off Batch API.")

    return {
        "monthly_requests": monthly_reqs,
        "baseline_monthly_usd": round(baseline_usd, 2),
        "optimized_monthly_usd": round(optimized_usd, 2),
        "monthly_savings_usd": round(savings_usd, 2),
        "annual_savings_usd": round(savings_usd * 12.0, 2),
        "savings_percent": round(savings_pct, 2),
        "meets_65pct_target": savings_pct >= 65.0,
        "findings": findings,
    }


def audit_schedule_c_tax_stack(payload):
    """Estimate US Solo Founder Schedule C net profit, SE tax, QBI, and Form 1040-ES quarterly reserve."""
    gross_revenue = float(payload.get("gross_revenue_usd", 185000.0))
    deductions = payload.get("deductions", {})
    ai_api_cloud = float(deductions.get("ai_api_and_cloud_usd", 14400.0))
    software_saas = float(deductions.get("software_saas_usd", 4800.0))
    hardware_sec179 = float(deductions.get("hardware_sec179_usd", 4200.0))
    home_office = float(deductions.get("home_office_usd", 3600.0))
    contractors_legal = float(deductions.get("contractors_legal_usd", 9500.0))
    marketing_ads = float(deductions.get("marketing_ads_usd", 5500.0))
    solo_401k_contrib = float(payload.get("solo_401k_contribution_usd", 23500.0))
    filing_status = str(payload.get("filing_status", "single")).lower()

    total_sched_c_deductions = (
        ai_api_cloud + software_saas + hardware_sec179 + home_office + contractors_legal + marketing_ads
    )
    net_sched_c_profit = max(0.0, gross_revenue - total_sched_c_deductions)

    # US Self-Employment Tax (92.35% net earnings * 15.3%, simplified social security wage cap awareness)
    se_taxable = net_sched_c_profit * 0.9235
    ss_cap = 176100.0
    ss_tax = min(se_taxable, ss_cap) * 0.124
    medicare_tax = se_taxable * 0.029
    se_tax = ss_tax + medicare_tax
    half_se_deduction = se_tax * 0.50

    # Adjusted Gross Income estimate after 1/2 SE tax + Solo 401(k)
    agi_est = max(0.0, net_sched_c_profit - half_se_deduction - solo_401k_contrib)
    std_deduction = 30000.0 if filing_status == "married_joint" else 15000.0
    pre_qbi_taxable = max(0.0, agi_est - std_deduction)
    # Section 199A QBI 20% deduction (capped at 20% of taxable income before QBI)
    qbi_deduction = min(net_sched_c_profit * 0.20, pre_qbi_taxable * 0.20)
    taxable_income = max(0.0, pre_qbi_taxable - qbi_deduction)

    # Simplified progressive federal brackets (single 2026/2027 planning estimate)
    brackets = [
        (11925.0, 0.10),
        (48475.0, 0.12),
        (103350.0, 0.22),
        (197300.0, 0.24),
        (250525.0, 0.32),
        (626350.0, 0.35),
        (1e12, 0.37),
    ]
    fed_income_tax = 0.0
    prev = 0.0
    for cap, rate in brackets:
        if taxable_income > prev:
            span = min(taxable_income, cap) - prev
            fed_income_tax += span * rate
            prev = cap
        else:
            break

    total_fed_est = fed_income_tax + se_tax
    quarterly_1040es = total_fed_est / 4.0
    effective_rate = (total_fed_est / gross_revenue * 100.0) if gross_revenue > 0 else 0.0

    checklist_warnings = []
    if ai_api_cloud <= 0:
        checklist_warnings.append("TAX-CHK-01: Track OpenAI/Anthropic/Gemini/Cloud invoices under Schedule C Line 18/27a.")
    if solo_401k_contrib == 0 and net_sched_c_profit > 80000:
        checklist_warnings.append("TAX-CHK-02: Evaluate Solo 401(k) or SEP-IRA before year-end to lower AGI.")
    if net_sched_c_profit > 110000:
        checklist_warnings.append("TAX-CHK-03: Model S-Corp election (Form 2553) with CPA once net profit exceeds $110k.")

    return {
        "gross_revenue_usd": round(gross_revenue, 2),
        "total_schedule_c_deductions_usd": round(total_sched_c_deductions, 2),
        "net_schedule_c_profit_usd": round(net_sched_c_profit, 2),
        "self_employment_tax_usd": round(se_tax, 2),
        "qbi_20pct_deduction_usd": round(qbi_deduction, 2),
        "solo_401k_contribution_usd": round(solo_401k_contrib, 2),
        "estimated_federal_income_tax_usd": round(fed_income_tax, 2),
        "total_estimated_federal_and_se_tax_usd": round(total_fed_est, 2),
        "quarterly_form_1040es_payment_usd": round(quarterly_1040es, 2),
        "effective_rate_on_gross_percent": round(effective_rate, 2),
        "checklist_warnings": checklist_warnings,
    }


def run_self_test():
    # Test 1: Unoptimized high-burn AI startup vs optimized stack
    tok_res = audit_ai_token_bill({
        "monthly_requests": 150000,
        "avg_input_tokens": 16000,
        "avg_output_tokens": 1500,
        "prompt_cache_hit_ratio": 0.72,
        "fast_tier_route_share": 0.75,
        "context_trim_ratio": 0.35,
        "batch_api_share": 0.30,
    })
    assert tok_res["meets_65pct_target"], f"Expected >=65% token savings, got {tok_res['savings_percent']}%"

    # Test 2: Unoptimized warning trigger
    warn_res = audit_ai_token_bill({
        "monthly_requests": 50000,
        "prompt_cache_hit_ratio": 0.10,
        "fast_tier_route_share": 0.10,
        "context_trim_ratio": 0.05,
        "batch_api_share": 0.0,
    })
    assert len(warn_res["findings"]) == 4, f"Expected 4 token findings, got {len(warn_res['findings'])}"

    # Test 3: Schedule C solo founder stack verification
    tax_res = audit_schedule_c_tax_stack({
        "gross_revenue_usd": 192000.0,
        "solo_401k_contribution_usd": 23500.0,
        "deductions": {
            "ai_api_and_cloud_usd": 15600.0,
            "software_saas_usd": 4800.0,
            "hardware_sec179_usd": 4500.0,
            "home_office_usd": 3600.0,
            "contractors_legal_usd": 11000.0,
            "marketing_ads_usd": 6500.0,
        },
    })
    assert tax_res["net_schedule_c_profit_usd"] == 146000.0
    assert tax_res["qbi_20pct_deduction_usd"] > 15000.0
    assert tax_res["quarterly_form_1040es_payment_usd"] > 0.0

    msg = (
        f"SELF-TEST PASS: LaabeTokenTaxAudit60 v7.0.0 verified {tok_res['savings_percent']}% AI token bill reduction "
        f"(${tok_res['baseline_monthly_usd']} -> ${tok_res['optimized_monthly_usd']}/mo), "
        f"4/4 optimization rules triggered on naive baseline, and Schedule C quarterly Form 1040-ES estimate "
        f"(${tax_res['quarterly_form_1040es_payment_usd']}/qtr on ${tax_res['net_schedule_c_profit_usd']} net profit)."
    )
    print(msg)
    return msg


def main():
    parser = argparse.ArgumentParser(description="LaabeTokenTaxAudit60 v7.0.0 -- AI Token & Schedule C CLI Verifier")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic verification suite")
    parser.add_argument("--input", type=str, help="Path to JSON config with 'token_audit' and 'schedule_c' objects")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        out = {
            "tool": "LaabeTokenTaxAudit60 v7.0.0",
            "token_audit": audit_ai_token_bill(cfg.get("token_audit", {})),
            "schedule_c_estimate": audit_schedule_c_tax_stack(cfg.get("schedule_c", {})),
        }
        print(json.dumps(out, indent=2))
        return

    # Default interactive demo output
    out = {
        "tool": "LaabeTokenTaxAudit60 v7.0.0",
        "token_audit": audit_ai_token_bill({}),
        "schedule_c_estimate": audit_schedule_c_tax_stack({}),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
