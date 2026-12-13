#!/usr/bin/env python3
"""
LLMEvalOTelAudit66 v7.6.0 -- Zero-Dependency Python CLI
Audits:
  1) LLM Eval Golden Suites (deterministic graders, CI regression gates, latency/cost budgets, prompt version pins)
  2) Zero-PII OpenTelemetry Observability Pipelines (OTLP collector redaction processors, PII regex/entropy scan, sampling & TLS)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s66_llm_eval_otel_audit66.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s66_llm_eval_otel_audit66.py --audit-eval eval_suite.json
  PYTHONDONTWRITEBYTECODE=1 python3 -B s66_llm_eval_otel_audit66.py --audit-otel otel_pipeline.json
"""
import sys
import re
import json
import argparse
from dataclasses import dataclass, asdict
from typing import Dict, List, Any, Tuple

VERSION = "7.6.0"

PII_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "api_key": re.compile(r"\b(?:sk|pk|rk)_(?:live|test|prod)_[A-Za-z0-9]{12,}\b"),
    "bearer_jwt": re.compile(r"Bearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
}


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    deduction: int


def audit_llm_eval_suite(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Audit an LLM Golden Evaluation Suite config for CI determinism and regression safety."""
    findings: List[Finding] = []
    score = 100

    golden_cases = int(cfg.get("golden_case_count", 0))
    if golden_cases < 50:
        findings.append(Finding("CRITICAL", "EVAL_TINY_DATASET", f"golden_case_count={golden_cases} (< 50 minimum for statistical power)", 25))
    elif golden_cases < 150:
        findings.append(Finding("WARN", "EVAL_SMALL_DATASET", f"golden_case_count={golden_cases} (recommend >= 150 stratified cases)", 10))

    temp = float(cfg.get("judge_temperature", 1.0))
    if temp > 0.0:
        findings.append(Finding("CRITICAL", "EVAL_NON_DETERMINISTIC_TEMP", f"judge_temperature={temp} (must be 0.0 for deterministic CI gating)", 20))

    if not cfg.get("prompt_hash_pinned", False):
        findings.append(Finding("CRITICAL", "EVAL_UNPINNED_PROMPT", "prompt_hash_pinned=False (prompt templates must be SHA256 pinned)", 15))

    if not cfg.get("model_snapshot_pinned", False):
        findings.append(Finding("CRITICAL", "EVAL_UNPINNED_MODEL", "model_snapshot_pinned=False (floating alias causes silent drift)", 15))

    pass_rate = float(cfg.get("golden_pass_rate", 0.0))
    min_gate = float(cfg.get("ci_min_pass_rate", 0.95))
    if pass_rate < min_gate:
        findings.append(Finding("CRITICAL", "EVAL_GATE_REGRESSION", f"golden_pass_rate={pass_rate:.3f} < ci_min_pass_rate={min_gate:.3f}", 30))

    if not cfg.get("block_merge_on_fail", False):
        findings.append(Finding("CRITICAL", "EVAL_ADVISORY_ONLY", "block_merge_on_fail=False (advisory evals get ignored under release pressure)", 15))

    p95_ms = float(cfg.get("p95_latency_ms", 9999.0))
    budget_ms = float(cfg.get("latency_budget_ms", 1800.0))
    if p95_ms > budget_ms:
        findings.append(Finding("WARN", "EVAL_LATENCY_OVER_BUDGET", f"p95_latency_ms={p95_ms:.1f} > budget={budget_ms:.1f}", 10))

    cost_per_1k = float(cfg.get("cost_usd_per_1k_runs", 99.0))
    max_cost = float(cfg.get("cost_budget_usd_per_1k", 2.50))
    if cost_per_1k > max_cost:
        findings.append(Finding("WARN", "EVAL_COST_OVER_BUDGET", f"cost_usd_per_1k_runs={cost_per_1k:.2f} > budget={max_cost:.2f}", 10))

    if not cfg.get("pii_canary_cases_included", False):
        findings.append(Finding("CRITICAL", "EVAL_NO_PII_CANARY", "pii_canary_cases_included=False (missing adversarial PII exfiltration tests)", 15))

    for f in findings:
        score -= f.deduction
    score = max(0, score)

    has_crit = any(f.severity == "CRITICAL" for f in findings)
    status = "FAIL_EVAL_REGRESSION" if (has_crit or score < 70) else ("WARN_TUNE" if score < 100 else "PASS_HARDENED")
    return {
        "component": "llm_eval_golden_suite",
        "score": score,
        "status": status,
        "findings_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def scan_spans_for_pii(spans: List[Dict[str, Any]]) -> List[Tuple[str, str, str]]:
    hits: List[Tuple[str, str, str]] = []
    for sp in spans:
        tid = str(sp.get("trace_id", "unknown"))
        attrs = sp.get("attributes", {})
        for k, v in attrs.items():
            s = str(v)
            for ptype, pat in PII_PATTERNS.items():
                if pat.search(s):
                    hits.append((tid, k, ptype))
    return hits


def audit_otel_zero_pii_pipeline(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Audit an OpenTelemetry OTLP Collector & Zero-PII Observability Pipeline."""
    findings: List[Finding] = []
    score = 100

    processors = set(cfg.get("collector_processors", []))
    required_procs = {"redaction", "attributes", "batch", "memory_limiter"}
    missing = sorted(required_procs - processors)
    if missing:
        findings.append(Finding("CRITICAL", "OTEL_MISSING_PROCESSORS", f"Missing required collector processors: {','.join(missing)}", 25))

    if not cfg.get("redaction_allow_all_keys_false", False):
        findings.append(Finding("CRITICAL", "OTEL_ALLOW_ALL_KEYS_OPEN", "redaction.allow_all_keys must be false (strict allowlist mode)", 20))

    if not cfg.get("tls_mtls_enabled", False):
        findings.append(Finding("CRITICAL", "OTEL_PLAINTEXT_OTLP", "tls_mtls_enabled=False (OTLP gRPC/HTTP transport must enforce mTLS)", 15))

    if cfg.get("log_raw_llm_prompts", True):
        findings.append(Finding("CRITICAL", "OTEL_RAW_PROMPT_LOGGING", "log_raw_llm_prompts=True (raw user prompts leak PII into log sinks)", 20))

    tail_pct = float(cfg.get("tail_sampling_error_pct", 0.0))
    if tail_pct < 100.0:
        findings.append(Finding("WARN", "OTEL_DROPPING_ERROR_TRACES", f"tail_sampling_error_pct={tail_pct}% (recommend 100% error capture)", 10))

    retention_days = int(cfg.get("trace_retention_days", 365))
    if retention_days > 30:
        findings.append(Finding("WARN", "OTEL_LONG_RETENTION", f"trace_retention_days={retention_days} (recommend <= 30 days for data minimization)", 5))

    collector_lat = float(cfg.get("collector_overhead_ms", 0.0))
    if collector_lat > 65.0:
        findings.append(Finding("WARN", "OTEL_HIGH_COLLECTOR_LATENCY", f"collector_overhead_ms={collector_lat:.1f}ms > 65.0ms SLA", 10))

    pii_hits = scan_spans_for_pii(cfg.get("sample_spans", []))
    if pii_hits:
        summary = "; ".join(f"{t}:{k}={p}" for (t, k, p) in pii_hits[:5])
        findings.append(Finding("CRITICAL", "OTEL_RAW_PII_DETECTED", f"Detected {len(pii_hits)} raw PII span leak(s): {summary}", 35))

    for f in findings:
        score -= f.deduction
    score = max(0, score)

    has_crit = any(f.severity == "CRITICAL" for f in findings)
    status = "FAIL_PII_LEAK" if (has_crit or score < 70) else ("WARN_TUNE" if score < 100 else "PASS_ZERO_PII")
    return {
        "component": "otel_zero_pii_pipeline",
        "score": score,
        "status": status,
        "findings_count": len(findings),
        "pii_leaks_detected": len(pii_hits),
        "findings": [asdict(f) for f in findings],
    }


def run_self_test() -> int:
    # 3 LLM Eval scenarios
    eval_hardened = audit_llm_eval_suite({
        "golden_case_count": 240,
        "judge_temperature": 0.0,
        "prompt_hash_pinned": True,
        "model_snapshot_pinned": True,
        "golden_pass_rate": 0.985,
        "ci_min_pass_rate": 0.960,
        "block_merge_on_fail": True,
        "p95_latency_ms": 1120.0,
        "latency_budget_ms": 1800.0,
        "cost_usd_per_1k_runs": 1.42,
        "cost_budget_usd_per_1k": 2.50,
        "pii_canary_cases_included": True,
    })
    eval_regress = audit_llm_eval_suite({
        "golden_case_count": 20,
        "judge_temperature": 0.7,
        "prompt_hash_pinned": False,
        "model_snapshot_pinned": False,
        "golden_pass_rate": 0.81,
        "ci_min_pass_rate": 0.95,
        "block_merge_on_fail": False,
        "p95_latency_ms": 2650.0,
        "latency_budget_ms": 1800.0,
        "cost_usd_per_1k_runs": 4.90,
        "cost_budget_usd_per_1k": 2.50,
        "pii_canary_cases_included": False,
    })
    eval_warn = audit_llm_eval_suite({
        "golden_case_count": 110,
        "judge_temperature": 0.0,
        "prompt_hash_pinned": True,
        "model_snapshot_pinned": True,
        "golden_pass_rate": 0.97,
        "ci_min_pass_rate": 0.95,
        "block_merge_on_fail": True,
        "p95_latency_ms": 1950.0,
        "latency_budget_ms": 1800.0,
        "cost_usd_per_1k_runs": 1.80,
        "cost_budget_usd_per_1k": 2.50,
        "pii_canary_cases_included": True,
    })

    # 3 OTel Zero-PII scenarios
    otel_hardened = audit_otel_zero_pii_pipeline({
        "collector_processors": ["memory_limiter", "redaction", "attributes", "batch"],
        "redaction_allow_all_keys_false": True,
        "tls_mtls_enabled": True,
        "log_raw_llm_prompts": False,
        "tail_sampling_error_pct": 100.0,
        "trace_retention_days": 14,
        "collector_overhead_ms": 34.0,
        "sample_spans": [
            {"trace_id": "a1b2c3d4", "attributes": {"user.email": "[REDACTED:EMAIL]", "llm.model": "eval-v2027-03"}}
        ],
    })
    otel_leak = audit_otel_zero_pii_pipeline({
        "collector_processors": ["batch"],
        "redaction_allow_all_keys_false": False,
        "tls_mtls_enabled": False,
        "log_raw_llm_prompts": True,
        "tail_sampling_error_pct": 20.0,
        "trace_retention_days": 180,
        "collector_overhead_ms": 82.0,
        "sample_spans": [
            {
                "trace_id": "deadbeef",
                "attributes": {
                    "user.email": "alex.chen@acme-corp.example",
                    "kyc.ssn": "842-19-6044",
                    "http.auth": "sk_live_98f2a7c14e9b2027",
                },
            }
        ],
    })
    otel_tune = audit_otel_zero_pii_pipeline({
        "collector_processors": ["memory_limiter", "redaction", "attributes", "batch"],
        "redaction_allow_all_keys_false": True,
        "tls_mtls_enabled": True,
        "log_raw_llm_prompts": False,
        "tail_sampling_error_pct": 50.0,
        "trace_retention_days": 90,
        "collector_overhead_ms": 42.0,
        "sample_spans": [
            {"trace_id": "99887766", "attributes": {"http.status_code": "200"}}
        ],
    })

    assert eval_hardened["score"] == 100 and eval_hardened["status"] == "PASS_HARDENED"
    assert eval_regress["status"] == "FAIL_EVAL_REGRESSION" and eval_regress["findings_count"] == 9
    assert eval_warn["score"] == 80 and eval_warn["status"] == "WARN_TUNE"

    assert otel_hardened["score"] == 100 and otel_hardened["status"] == "PASS_ZERO_PII"
    assert otel_leak["status"] == "FAIL_PII_LEAK" and otel_leak["findings_count"] == 8 and otel_leak["pii_leaks_detected"] == 3
    assert otel_tune["score"] == 85 and otel_tune["status"] == "WARN_TUNE"

    print(
        f"SELF-TEST PASS: LLMEvalOTelAudit66 v{VERSION} verified 6/6 scenarios | "
        f"LLM Eval hardened={eval_hardened['score']}/100, regression={eval_regress['status']} "
        f"({eval_regress['findings_count']} findings), warn={eval_warn['score']}/100 | "
        f"OTel Zero-PII optimal={otel_hardened['score']}/100, leak={otel_leak['status']} "
        f"({otel_leak['findings_count']} findings, {otel_leak['pii_leaks_detected']} PII leaks), tune={otel_tune['score']}/100."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"LLMEvalOTelAudit66 v{VERSION} -- LLM Golden Eval & Zero-PII OTel Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-scenario deterministic verification suite")
    parser.add_argument("--audit-eval", metavar="JSON_FILE", help="Audit an LLM Eval Golden Suite JSON config")
    parser.add_argument("--audit-otel", metavar="JSON_FILE", help="Audit an OpenTelemetry Zero-PII pipeline JSON config")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.audit_eval:
        with open(args.audit_eval, "r", encoding="utf-8") as f:
            res = audit_llm_eval_suite(json.load(f))
        print(json.dumps(res, indent=2))
        return 0 if res["status"] != "FAIL_EVAL_REGRESSION" else 2
    if args.audit_otel:
        with open(args.audit_otel, "r", encoding="utf-8") as f:
            res = audit_otel_zero_pii_pipeline(json.load(f))
        print(json.dumps(res, indent=2))
        return 0 if res["status"] != "FAIL_PII_LEAK" else 2

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
