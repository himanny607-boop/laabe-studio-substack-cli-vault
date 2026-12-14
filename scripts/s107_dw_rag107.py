#!/usr/bin/env python3
"""DwRag107 (CLI #77): Enterprise Data Warehouse FinOps & Vector-DB RAG Hallucination Defense Auditor (836 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.7"
DWF_RULE_IDS = [f"DWF-{i:03d}" for i in range(1, 8)]
RAG_RULE_IDS = [f"RAG-{i:03d}" for i in range(1, 8)]


def audit_warehouse_finops(cfg):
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

    if int(cfg.get("warehouse_auto_suspend_seconds", 9999)) > 60:
        flag("DWF-001", "CRITICAL", 25, "Data warehouse auto-suspend threshold exceeds 60s, burning idle compute credits.")
    if not cfg.get("partition_pruning_enforced", False):
        flag("DWF-002", "CRITICAL", 25, "Full-table scan guard / mandatory partition-key pruning filter disabled.")
    if int(cfg.get("statement_timeout_seconds", 9999)) > 300:
        flag("DWF-003", "HIGH", 15, "Runaway analytical query statement timeout exceeds 300s ceiling.")
    if not cfg.get("bi_result_cache_enabled", False):
        flag("DWF-004", "HIGH", 15, "BI dashboard query result caching disabled; repeated identical scans detected.")
    if not cfg.get("cold_parquet_storage_tiering", False):
        flag("DWF-005", "HIGH", 10, "Cold partition (>90d) automated Parquet / object-store tiering policy missing.")
    if not cfg.get("cross_region_egress_blocked", False):
        flag("DWF-006", "MEDIUM", 5, "Unchecked cross-region / cross-cloud warehouse data egress transfers allowed.")
    if not cfg.get("per_team_warehouse_quota_tags", False):
        flag("DWF-007", "LOW", 5, "Mandatory FinOps team/workload credit quota tags missing.")

    return {
        "audit": "Enterprise Data Warehouse FinOps",
        "rules_checked": len(DWF_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_rag_hallucination_defense(cfg):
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

    if float(cfg.get("citation_grounding_min_score", 0.0)) < 0.85:
        flag("RAG-001", "CRITICAL", 25, "RAG claim-to-chunk citation grounding verifier score threshold < 0.85.")
    if not cfg.get("tenant_metadata_prefilter_enforced", False):
        flag("RAG-002", "CRITICAL", 25, "Vector-DB tenant_id ACL metadata pre-filter disabled; cross-tenant leak risk.")
    if not cfg.get("hybrid_bm25_dense_search_enabled", False):
        flag("RAG-003", "HIGH", 15, "Hybrid BM25 lexical + dense vector retrieval disabled; exact-ID recall degraded.")
    if not cfg.get("chunk_prompt_injection_sanitizer", False):
        flag("RAG-004", "HIGH", 15, "Retrieved chunk indirect prompt-injection & control-token sanitizer disabled.")
    if not cfg.get("embedding_sha256_cache_enabled", False):
        flag("RAG-005", "HIGH", 10, "SHA-256 document chunk deduplication & embedding cache disabled; re-embedding waste.")
    if int(cfg.get("reranker_top_k_limit", 999)) > 8:
        flag("RAG-006", "MEDIUM", 5, "Context window Top-K limit > 8 causes lost-in-the-middle hallucination & token bloat.")
    if not cfg.get("zero_evidence_abstention_enabled", False):
        flag("RAG-007", "LOW", 5, "Strict abstention fallback ('insufficient evidence') disabled on low similarity hits.")

    return {
        "audit": "Vector-DB RAG Hallucination Defense",
        "rules_checked": len(RAG_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("dw", "both"):
        reports.append(audit_warehouse_finops(cfg))
    if mode in ("rag", "both"):
        reports.append(audit_rag_hallucination_defense(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "DwRag107",
        "cli_number": 77,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 836,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "warehouse_auto_suspend_seconds": 30,
        "partition_pruning_enforced": True,
        "statement_timeout_seconds": 120,
        "bi_result_cache_enabled": True,
        "cold_parquet_storage_tiering": True,
        "cross_region_egress_blocked": True,
        "per_team_warehouse_quota_tags": True,
        "citation_grounding_min_score": 0.90,
        "tenant_metadata_prefilter_enforced": True,
        "hybrid_bm25_dense_search_enabled": True,
        "chunk_prompt_injection_sanitizer": True,
        "embedding_sha256_cache_enabled": True,
        "reranker_top_k_limit": 6,
        "zero_evidence_abstention_enabled": True,
    }
    checks = []
    res_clean = run_audit(clean_cfg, "both")
    checks.append(res_clean["overall_status"] == "PASS" and res_clean["cumulative_core_rules"] == 836)
    checks.append(run_audit(clean_cfg, "dw")["reports"][0]["rules_checked"] == 7)
    checks.append(run_audit(clean_cfg, "rag")["reports"][0]["rules_checked"] == 7)

    mutations = [
        ("warehouse_auto_suspend_seconds", 600, 0, "DWF-001"),
        ("partition_pruning_enforced", False, 0, "DWF-002"),
        ("statement_timeout_seconds", 1800, 0, "DWF-003"),
        ("citation_grounding_min_score", 0.40, 1, "RAG-001"),
        ("tenant_metadata_prefilter_enforced", False, 1, "RAG-002"),
        ("chunk_prompt_injection_sanitizer", False, 1, "RAG-004"),
        ("reranker_top_k_limit", 32, 1, "RAG-006"),
    ]
    for key, val, idx, rid in mutations:
        bad = dict(clean_cfg)
        bad[key] = val
        r = run_audit(bad, "both")["reports"][idx]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | DwRag107 v{VERSION} (CLI #77 | 14 Core Rules: DWF-001..007 + RAG-001..007 -> 836 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="DwRag107 CLI #77 (836 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["dw", "rag", "both"], default="both")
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
