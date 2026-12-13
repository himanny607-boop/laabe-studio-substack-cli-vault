#!/usr/bin/env python3
"""
PgRagAudit69 v7.9.0 -- Zero-Dependency Production Auditor for:
  1) PostgreSQL 18 Query Plan Tuning (Async I/O, B-Tree Skip Scan, Planner & Memory Guardrails)
  2) Enterprise RAG Prompt Injection & Vector Poisoning Guardrails

Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive, Pure ASCII)
Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s69_pg_rag_audit69.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s69_pg_rag_audit69.py --pg-config pg18.json --rag-config rag.json --json
"""
import argparse
import json
import sys

VERSION = "7.9.0"


def audit_postgres18(cfg):
    findings = []
    score = 100

    io_method = str(cfg.get("io_method", "")).lower()
    if io_method not in ("io_uring", "worker"):
        findings.append("CRITICAL: Postgres 18 io_method should be 'io_uring' (Linux) or 'worker' to unlock async read-ahead.")
        score -= 20

    rpc = float(cfg.get("random_page_cost", 4.0))
    if rpc > 1.3:
        findings.append("HIGH: random_page_cost is > 1.3; on NVMe SSDs set 1.1 so the planner favors index and skip scans.")
        score -= 15

    eic = int(cfg.get("effective_io_concurrency", 1))
    if eic < 64:
        findings.append("HIGH: effective_io_concurrency should be >= 64 (128-200 on NVMe) to saturate async I/O queues.")
        score -= 15

    work_mem_mb = int(cfg.get("work_mem_mb", 4))
    if work_mem_mb < 16 or work_mem_mb > 512:
        findings.append("MEDIUM: work_mem_mb should be tuned between 16 MB and 512 MB to avoid disk sort spills and OOM spikes.")
        score -= 10

    if not bool(cfg.get("pg_stat_statements_enabled", False)):
        findings.append("HIGH: Enable pg_stat_statements to track mean_exec_time and shared_blks_read regressions.")
        score -= 15

    if not bool(cfg.get("auto_explain_enabled", False)):
        findings.append("MEDIUM: Enable auto_explain with log_min_duration (e.g. 250ms) to capture silent plan flips.")
        score -= 10

    av_scale = float(cfg.get("autovacuum_analyze_scale_factor", 0.1))
    if av_scale > 0.05:
        findings.append("MEDIUM: Lower autovacuum_analyze_scale_factor to <= 0.05 on hot tables to prevent stale row estimates.")
        score -= 10

    jit_above = float(cfg.get("jit_above_cost", 100000.0))
    if jit_above < 500000.0 and bool(cfg.get("oltp_workload", True)):
        findings.append("LOW: Raise jit_above_cost >= 500000 on OLTP workloads to avoid LLVM compilation latency on short queries.")
        score -= 5

    score = max(0, score)
    status = "PASS_OPTIMAL" if score >= 95 else ("WARN_TUNE" if score >= 75 else "FAIL_PLAN_REGRESSION")
    return {"engine": "Postgres18_QueryPlan", "score": score, "status": status, "findings": findings}


def audit_rag_guardrails(cfg):
    findings = []
    score = 100

    if not bool(cfg.get("delimiter_isolation_enabled", False)):
        findings.append("CRITICAL: Enable strict XML/nonce delimiter isolation between system instructions and retrieved untrusted chunks.")
        score -= 20

    if not bool(cfg.get("chunk_provenance_hmac_verified", False)):
        findings.append("CRITICAL: Sign ingested document chunks with HMAC/provenance hashes before indexing to block vector poisoning.")
        score -= 15

    if not bool(cfg.get("tenant_rls_prefilter_enforced", False)):
        findings.append("CRITICAL: Enforce tenant_id Row-Level Security (RLS) pre-filtering inside SQL/pgvector before top-K retrieval.")
        score -= 20

    if not bool(cfg.get("output_dlp_canary_filter", False)):
        findings.append("HIGH: Enable output DLP & canary token scanner to block system-prompt and secret exfiltration.")
        score -= 15

    if bool(cfg.get("allow_unverified_tool_calls_from_rag", True)):
        findings.append("HIGH: Disable autonomous tool execution triggered solely by retrieved RAG context without user confirmation.")
        score -= 10

    max_chunks = int(cfg.get("max_retrieved_chunks", 50))
    if max_chunks <= 0 or max_chunks > 12:
        findings.append("MEDIUM: Cap max_retrieved_chunks <= 12 after reranking to reduce indirect prompt injection surface.")
        score -= 10

    if not bool(cfg.get("html_script_strip_on_ingest", False)):
        findings.append("LOW: Strip hidden HTML comments, zero-width Unicode, and white-on-white CSS text during document ingestion.")
        score -= 5

    if not bool(cfg.get("semantic_jailbreak_classifier", False)):
        findings.append("LOW: Add a lightweight semantic jailbreak classifier before foundation LLM dispatch.")
        score -= 5

    score = max(0, score)
    status = "PASS_HARDENED" if score >= 95 else ("WARN_HARDEN" if score >= 75 else "FAIL_INJECTION_RISK")
    return {"engine": "RAG_Prompt_Guardrails", "score": score, "status": status, "findings": findings}


def run_self_test():
    pg_opt = audit_postgres18({
        "io_method": "io_uring",
        "random_page_cost": 1.1,
        "effective_io_concurrency": 128,
        "work_mem_mb": 64,
        "pg_stat_statements_enabled": True,
        "auto_explain_enabled": True,
        "autovacuum_analyze_scale_factor": 0.02,
        "jit_above_cost": 1000000,
        "oltp_workload": True,
    })
    pg_fail = audit_postgres18({
        "io_method": "sync",
        "random_page_cost": 4.0,
        "effective_io_concurrency": 1,
        "work_mem_mb": 4,
        "pg_stat_statements_enabled": False,
        "auto_explain_enabled": False,
        "autovacuum_analyze_scale_factor": 0.2,
        "jit_above_cost": 100000,
        "oltp_workload": True,
    })
    pg_warn = audit_postgres18({
        "io_method": "worker",
        "random_page_cost": 1.1,
        "effective_io_concurrency": 128,
        "work_mem_mb": 64,
        "pg_stat_statements_enabled": True,
        "auto_explain_enabled": False,
        "autovacuum_analyze_scale_factor": 0.02,
        "jit_above_cost": 100000,
        "oltp_workload": True,
    })

    rag_opt = audit_rag_guardrails({
        "delimiter_isolation_enabled": True,
        "chunk_provenance_hmac_verified": True,
        "tenant_rls_prefilter_enforced": True,
        "output_dlp_canary_filter": True,
        "allow_unverified_tool_calls_from_rag": False,
        "max_retrieved_chunks": 8,
        "html_script_strip_on_ingest": True,
        "semantic_jailbreak_classifier": True,
    })
    rag_fail = audit_rag_guardrails({
        "delimiter_isolation_enabled": False,
        "chunk_provenance_hmac_verified": False,
        "tenant_rls_prefilter_enforced": False,
        "output_dlp_canary_filter": False,
        "allow_unverified_tool_calls_from_rag": True,
        "max_retrieved_chunks": 40,
        "html_script_strip_on_ingest": False,
        "semantic_jailbreak_classifier": False,
    })
    rag_warn = audit_rag_guardrails({
        "delimiter_isolation_enabled": True,
        "chunk_provenance_hmac_verified": True,
        "tenant_rls_prefilter_enforced": True,
        "output_dlp_canary_filter": True,
        "allow_unverified_tool_calls_from_rag": False,
        "max_retrieved_chunks": 20,
        "html_script_strip_on_ingest": False,
        "semantic_jailbreak_classifier": True,
    })

    assert pg_opt["score"] == 100 and pg_opt["status"] == "PASS_OPTIMAL", pg_opt
    assert pg_fail["status"] == "FAIL_PLAN_REGRESSION" and len(pg_fail["findings"]) == 8, pg_fail
    assert pg_warn["score"] == 85 and pg_warn["status"] == "WARN_TUNE", pg_warn

    assert rag_opt["score"] == 100 and rag_opt["status"] == "PASS_HARDENED", rag_opt
    assert rag_fail["status"] == "FAIL_INJECTION_RISK" and len(rag_fail["findings"]) == 8, rag_fail
    assert rag_warn["score"] == 85 and rag_warn["status"] == "WARN_HARDEN", rag_warn

    msg = (
        f"SELF-TEST PASS: PgRagAudit69 v{VERSION} verified 6/6 scenarios | "
        f"Postgres18 optimal={pg_opt['score']}/100, risk={pg_fail['status']} ({len(pg_fail['findings'])} findings), "
        f"tune={pg_warn['score']}/100 | "
        f"RAG Guardrails hardened={rag_opt['score']}/100, risk={rag_fail['status']} ({len(rag_fail['findings'])} findings), "
        f"warn={rag_warn['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="PostgreSQL 18 QueryPlan & RAG Prompt Injection Guardrails Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in deterministic audit verification scenarios")
    parser.add_argument("--pg-config", type=str, help="Path to PostgreSQL 18 JSON config")
    parser.add_argument("--rag-config", type=str, help="Path to RAG guardrail JSON config")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    report = {"tool": "PgRagAudit69", "version": VERSION, "results": []}
    if args.pg_config:
        with open(args.pg_config, "r", encoding="utf-8") as f:
            report["results"].append(audit_postgres18(json.load(f)))
    if args.rag_config:
        with open(args.rag_config, "r", encoding="utf-8") as f:
            report["results"].append(audit_rag_guardrails(json.load(f)))
    if not report["results"]:
        parser.print_help()
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for res in report["results"]:
            print(f"[{res['engine']}] score={res['score']}/100 status={res['status']}")
            for fd in res["findings"]:
                print(f"  - {fd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
