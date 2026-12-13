#!/usr/bin/env python3
"""
s61_solo_founder_tax_os_audit61.py -- Laabe Studio Season 61 Zero-Dependency CLI (v7.1.0)
2027 US Solo Founder Financial OS: Schedule C vs. S-Corp Election Breakeven,
Solo 401(k) Contribution Planner, Quarterly Form 1040-ES Safe Harbor & Expense Audit.

100% Pure Python Standard Library. Zero external packages, zero network telemetry.
Disclaimer: Educational engineering modeling tool; verify final filings with a licensed CPA.
"""
import argparse
import json
import sys
from dataclasses import dataclass, asdict

VERSION = "7.1.0"
SS_WAGE_BASE_2027_EST = 181200.0
SE_NET_EARNINGS_FACTOR = 0.9235
SE_SS_RATE = 0.124
SE_MEDICARE_RATE = 0.029
QBI_RATE = 0.20
SOLO_401K_EMPLOYEE_LIMIT = 24000.0
SOLO_401K_TOTAL_LIMIT = 72000.0


@dataclass
class FounderInput:
    gross_revenue: float
    ordinary_expenses: float
    scorp_reasonable_salary: float
    scorp_admin_overhead: float = 2800.0
    effective_federal_marginal_rate: float = 0.24
    home_office_sqft: int = 250
    equipment_sec179: float = 4500.0


def compute_schedule_c(inp: FounderInput) -> dict:
    home_office_ded = min(inp.home_office_sqft, 300) * 5.0
    net_profit = max(0.0, inp.gross_revenue - inp.ordinary_expenses - home_office_ded - inp.equipment_sec179)
    se_taxable = net_profit * SE_NET_EARNINGS_FACTOR
    ss_tax = min(se_taxable, SS_WAGE_BASE_2027_EST) * SE_SS_RATE
    medicare_tax = se_taxable * SE_MEDICARE_RATE
    total_se_tax = ss_tax + medicare_tax
    half_se_ded = total_se_tax * 0.50

    # Solo 401(k): employee deferral + 20% of (net_profit - half_se_ded)
    emp_deferral = min(SOLO_401K_EMPLOYEE_LIMIT, net_profit * 0.80)
    er_contrib = min(max(0.0, (net_profit - half_se_ded) * 0.20), SOLO_401K_TOTAL_LIMIT - emp_deferral)
    solo_401k_max = round(min(SOLO_401K_TOTAL_LIMIT, emp_deferral + er_contrib), 2)

    qbi_base = max(0.0, net_profit - half_se_ded)
    qbi_ded = qbi_base * QBI_RATE
    est_taxable_income = max(0.0, net_profit - half_se_ded - qbi_ded - 15750.0)
    est_income_tax = est_taxable_income * inp.effective_federal_marginal_rate
    total_tax = total_se_tax + est_income_tax
    qtr_1040es = total_tax / 4.0

    return {
        "entity": "Schedule_C_Sole_Prop",
        "home_office_simplified_ded": round(home_office_ded, 2),
        "net_profit": round(net_profit, 2),
        "se_tax": round(total_se_tax, 2),
        "half_se_deduction": round(half_se_ded, 2),
        "qbi_deduction_20pct": round(qbi_ded, 2),
        "solo_401k_max_room": solo_401k_max,
        "est_federal_income_tax": round(est_income_tax, 2),
        "total_annual_tax": round(total_tax, 2),
        "quarterly_1040es_estimate": round(qtr_1040es, 2),
    }


def compute_scorp(inp: FounderInput) -> dict:
    home_office_ded = min(inp.home_office_sqft, 300) * 5.0
    pre_salary_profit = max(0.0, inp.gross_revenue - inp.ordinary_expenses - home_office_ded - inp.equipment_sec179 - inp.scorp_admin_overhead)
    salary = min(inp.scorp_reasonable_salary, pre_salary_profit)
    salary_ratio = (salary / pre_salary_profit) if pre_salary_profit > 0 else 0.0

    # FICA (Employer + Employee combined 15.3% up to wage base on W-2 salary only)
    ss_fica = min(salary, SS_WAGE_BASE_2027_EST) * SE_SS_RATE
    med_fica = salary * SE_MEDICARE_RATE
    total_payroll_tax = ss_fica + med_fica
    employer_payroll_ded = total_payroll_tax * 0.50

    k1_distribution = max(0.0, pre_salary_profit - salary - employer_payroll_ded)

    # Solo 401(k): employee deferral + 25% of W-2 wages
    emp_deferral = min(SOLO_401K_EMPLOYEE_LIMIT, salary)
    er_contrib = min(salary * 0.25, SOLO_401K_TOTAL_LIMIT - emp_deferral)
    solo_401k_max = round(min(SOLO_401K_TOTAL_LIMIT, emp_deferral + er_contrib), 2)

    qbi_ded = k1_distribution * QBI_RATE
    est_taxable_income = max(0.0, salary + k1_distribution - qbi_ded - 15750.0)
    est_income_tax = est_taxable_income * inp.effective_federal_marginal_rate
    total_tax_plus_admin = total_payroll_tax + est_income_tax + inp.scorp_admin_overhead

    compliance_flags = []
    if salary_ratio < 0.35:
        compliance_flags.append("WARN_LOW_REASONABLE_SALARY_UNDER_35PCT")
    if salary_ratio > 0.70:
        compliance_flags.append("INFO_SALARY_HIGH_REDUCED_SCORP_SPREAD")
    if inp.home_office_sqft > 300:
        compliance_flags.append("INFO_HOME_OFFICE_CAPPED_AT_300_SQFT_SIMPLIFIED")

    return {
        "entity": "S_Corp_Form_2553",
        "pre_salary_profit": round(pre_salary_profit, 2),
        "w2_reasonable_salary": round(salary, 2),
        "salary_to_profit_ratio": round(salary_ratio, 4),
        "k1_distribution": round(k1_distribution, 2),
        "payroll_fica_tax": round(total_payroll_tax, 2),
        "qbi_deduction_on_k1": round(qbi_ded, 2),
        "solo_401k_max_room": solo_401k_max,
        "scorp_admin_overhead": round(inp.scorp_admin_overhead, 2),
        "est_federal_income_tax": round(est_income_tax, 2),
        "total_annual_cost": round(total_tax_plus_admin, 2),
        "compliance_flags": compliance_flags,
    }


def evaluate_founder_os(inp: FounderInput) -> dict:
    sc = compute_schedule_c(inp)
    sp = compute_scorp(inp)
    net_annual_savings = round(sc["total_annual_tax"] - sp["total_annual_cost"], 2)
    recommended = "ELECT_S_CORP_2553" if net_annual_savings > 1500.0 else "STAY_SCHEDULE_C"
    return {
        "version": VERSION,
        "inputs": asdict(inp),
        "schedule_c": sc,
        "s_corp": sp,
        "scorp_net_annual_savings_usd": net_annual_savings,
        "recommendation": recommended,
    }


def run_self_test() -> int:
    # Case 1: High-profit solo founder ($210k revenue, $24k expenses, $78k W-2 salary) -> S-Corp wins decisively
    case_high = FounderInput(
        gross_revenue=210000.0,
        ordinary_expenses=24000.0,
        scorp_reasonable_salary=78000.0,
        scorp_admin_overhead=2800.0,
        effective_federal_marginal_rate=0.24,
        home_office_sqft=250,
        equipment_sec179=4500.0,
    )
    res_high = evaluate_founder_os(case_high)
    assert res_high["recommendation"] == "ELECT_S_CORP_2553", f"Expected S-Corp win: {res_high}"
    assert res_high["scorp_net_annual_savings_usd"] > 5000.0, f"Unexpected savings: {res_high}"
    assert len(res_high["s_corp"]["compliance_flags"]) == 0, f"Unexpected compliance flags: {res_high}"

    # Case 2: Early-stage solo founder ($62k revenue, $10k expenses, $36k W-2) -> Stay Schedule C
    case_early = FounderInput(
        gross_revenue=62000.0,
        ordinary_expenses=10000.0,
        scorp_reasonable_salary=36000.0,
        scorp_admin_overhead=2800.0,
        effective_federal_marginal_rate=0.22,
        home_office_sqft=150,
        equipment_sec179=1200.0,
    )
    res_early = evaluate_founder_os(case_early)
    assert res_early["recommendation"] == "STAY_SCHEDULE_C", f"Expected Stay Schedule C: {res_early}"

    # Case 3: Aggressive low salary compliance trigger check
    case_flag = FounderInput(
        gross_revenue=220000.0,
        ordinary_expenses=20000.0,
        scorp_reasonable_salary=40000.0,
    )
    res_flag = evaluate_founder_os(case_flag)
    assert "WARN_LOW_REASONABLE_SALARY_UNDER_35PCT" in res_flag["s_corp"]["compliance_flags"]

    print(
        f"SELF-TEST PASS: SoloFounderTaxOSAudit61 v{VERSION} verified 3/3 scenarios | "
        f"High-Profit ($210k rev) S-Corp net annual savings = ${res_high['scorp_net_annual_savings_usd']:.2f} "
        f"(Schedule C Qtr 1040-ES = ${res_high['schedule_c']['quarterly_1040es_estimate']:.2f}, "
        f"Solo 401k room = ${res_high['s_corp']['solo_401k_max_room']:.2f}) | "
        f"Early-Stage ($62k rev) correctly advised STAY_SCHEDULE_C | "
        f"Low-salary audit trigger verified."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="2027 US Solo Founder Financial OS Tax Audit CLI (v7.1.0)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    parser.add_argument("--revenue", type=float, default=185000.0, help="Annual gross revenue USD")
    parser.add_argument("--expenses", type=float, default=22000.0, help="Annual ordinary deductible expenses USD")
    parser.add_argument("--salary", type=float, default=72000.0, help="Proposed S-Corp W-2 reasonable salary USD")
    parser.add_argument("--admin", type=float, default=2800.0, help="Annual S-Corp payroll + Form 1120-S admin cost USD")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    out = evaluate_founder_os(FounderInput(
        gross_revenue=args.revenue,
        ordinary_expenses=args.expenses,
        scorp_reasonable_salary=args.salary,
        scorp_admin_overhead=args.admin,
    ))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
