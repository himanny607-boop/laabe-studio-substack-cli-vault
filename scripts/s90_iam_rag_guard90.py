#!/usr/bin/env python3
"""
s90_iam_rag_guard90.py -- IamRagGuard90 v10.0.0
Zero-dependency pure-ASCII Python CLI (CLI #60 -- 598 Cumulative Core Rules!):
  1) Zero-Trust IAM Drift & Blast-Radius Audit (7 rules: IAMZ-001..IAMZ-007)
  2) Production RAG Vector DB FinOps & Isolation Audit (7 rules: RAGF-001..RAGF-007)
Total Core Rules: 14 (584 + 14 = 598 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 90, #339-#342, CLI #60)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "10.0.0"

IAMZ_RULE_IDS = [
    "IAMZ-001", "IAMZ-002", "IAMZ-003", "IAMZ-004",
    "IAMZ-005", "IAMZ-006", "IAMZ-007",
]

RAGF_RULE_IDS = [
    "RAGF-001", "RAGF-002", "RAGF-003", "RAGF-004",
    "RAGF-005", "RAGF-006", "RAGF-007",
]


def audit_zero_trust_iam(cfg):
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

    if cfg.get("wildcard_admin_policies_count", 1) > 0:
        flag("IAMZ-001", "CRITICAL", 22, "Wildcard iam:* or Resource:* policies detected; enforce least-privilege action scoping.")
    if not cfg.get("ephemeral_oidc_federation_enabled", False):
        flag("IAMZ-002", "HIGH", 16, "Static IAM credentials active; migrate workloads to short-lived OIDC federation.")
    if cfg.get("max_sts_session_minutes", 999) > 60:
        flag("IAMZ-003", "HIGH", 14, "STS token TTL exceeds 60 minutes; cap ephemeral sessions at <= 60m.")
    if not cfg.get("cross_account_external_id_enforced", False):
        flag("IAMZ-004", "HIGH", 14, "Cross-account AssumeRole missing mandatory sts:ExternalId condition.")
    if not cfg.get("permission_boundaries_attached", False):
        flag("IAMZ-005", "MEDIUM", 12, "Developer/CI roles lack IAM permission boundaries to cap privilege escalation.")
    if cfg.get("stale_access_keys_over_30d", 1) > 0:
        flag("IAMZ-006", "MEDIUM", 12, "Stale static access keys older than 30 days remain enabled.")
    if not cfg.get("terraform_drift_continuous_gate", False):
        flag("IAMZ-007", "MEDIUM", 10, "Continuous IAM state drift detection gate is disabled.")

    return {
        "domain": "zero_trust_iam_drift",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(IAMZ_RULE_IDS),
        "findings": findings,
    }


def audit_rag_vectordb_finops(cfg):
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

    if not cfg.get("mandatory_tenant_prefilter_hmac", False):
        flag("RAGF-001", "CRITICAL", 22, "Vector queries lack mandatory HMAC tenant_id pre-filter; cross-tenant chunk leak risk.")
    if not cfg.get("vector_quantization_sq8_or_pq", False):
        flag("RAGF-002", "HIGH", 16, "Unquantized FP32 vectors in hot RAM; enable SQ8/PQ quantization to cut memory by 60%+.")
    if not cfg.get("cold_shard_object_storage_tiering", False):
        flag("RAGF-003", "HIGH", 14, "Cold vector collections pinned in NVMe/RAM; enable tiered S3/GCS archival offload.")
    if cfg.get("max_top_k_per_query", 999) > 32:
        flag("RAGF-004", "MEDIUM", 14, "Unbounded top_k (>32) amplifies reranker latency and compute spend.")
    if not cfg.get("embedding_dedup_content_hash", False):
        flag("RAGF-005", "MEDIUM", 12, "Missing SHA-256 content-hash deduplication before embedding ingestion.")
    if not cfg.get("hnsw_ef_search_adaptive_cap", False):
        flag("RAGF-006", "MEDIUM", 12, "Adaptive HNSW ef_search ceiling missing; tail queries risk CPU saturation.")
    if cfg.get("monthly_idle_index_pct", 100) > 15:
        flag("RAGF-007", "LOW", 10, "Idle vector index capacity exceeds 15%; reclaim unused shards via TTL lifecycle.")

    return {
        "domain": "production_rag_vectordb_finops",
        "status": "PASS" if not findings else "FAIL",
        "score": score,
        "rules_checked": len(RAGF_RULE_IDS),
        "findings": findings,
    }


def run_self_test():
    healthy_iam = {
        "wildcard_admin_policies_count": 0,
        "ephemeral_oidc_federation_enabled": True,
        "max_sts_session_minutes": 15,
        "cross_account_external_id_enforced": True,
        "permission_boundaries_attached": True,
        "stale_access_keys_over_30d": 0,
        "terraform_drift_continuous_gate": True,
    }
    healthy_rag = {
        "mandatory_tenant_prefilter_hmac": True,
        "vector_quantization_sq8_or_pq": True,
        "cold_shard_object_storage_tiering": True,
        "max_top_k_per_query": 24,
        "embedding_dedup_content_hash": True,
        "hnsw_ef_search_adaptive_cap": True,
        "monthly_idle_index_pct": 8,
    }

    tests = []

    def check(name, cond):
        tests.append((name, bool(cond)))

    r1 = audit_zero_trust_iam(healthy_iam)
    check("01_healthy_iam_100", r1["score"] == 100 and r1["status"] == "PASS")

    r2 = audit_rag_vectordb_finops(healthy_rag)
    check("02_healthy_rag_100", r2["score"] == 100 and r2["status"] == "PASS")

    r3 = audit_zero_trust_iam({})
    check("03_empty_iam_all_7_rules", len(r3["findings"]) == 7 and r3["score"] == 0)

    r4 = audit_rag_vectordb_finops({})
    check("04_empty_rag_all_7_rules", len(r4["findings"]) == 7 and r4["score"] == 0)

    c5 = dict(healthy_iam, wildcard_admin_policies_count=2, ephemeral_oidc_federation_enabled=False)
    r5 = audit_zero_trust_iam(c5)
    check("05_iam_wildcard_oidc_IAMZ_001_002", {f["rule_id"] for f in r5["findings"]} == {"IAMZ-001", "IAMZ-002"})

    c6 = dict(healthy_iam, max_sts_session_minutes=120, cross_account_external_id_enforced=False)
    r6 = audit_zero_trust_iam(c6)
    check("06_iam_sts_ext_IAMZ_003_004", {f["rule_id"] for f in r6["findings"]} == {"IAMZ-003", "IAMZ-004"})

    c7 = dict(healthy_iam, permission_boundaries_attached=False, stale_access_keys_over_30d=3, terraform_drift_continuous_gate=False)
    r7 = audit_zero_trust_iam(c7)
    check("07_iam_boundary_stale_drift_005_006_007", {f["rule_id"] for f in r7["findings"]} == {"IAMZ-005", "IAMZ-006", "IAMZ-007"})

    c8 = dict(healthy_rag, mandatory_tenant_prefilter_hmac=False)
    r8 = audit_rag_vectordb_finops(c8)
    check("08_rag_tenant_leak_RAGF_001", r8["findings"][0]["rule_id"] == "RAGF-001" and r8["status"] == "FAIL")

    c9 = dict(healthy_rag, vector_quantization_sq8_or_pq=False, cold_shard_object_storage_tiering=False, max_top_k_per_query=100)
    r9 = audit_rag_vectordb_finops(c9)
    check("09_rag_finops_RAGF_002_003_004", {f["rule_id"] for f in r9["findings"]} == {"RAGF-002", "RAGF-003", "RAGF-004"})

    c10 = dict(healthy_rag, embedding_dedup_content_hash=False, hnsw_ef_search_adaptive_cap=False, monthly_idle_index_pct=40)
    r10 = audit_rag_vectordb_finops(c10)
    check("10_rag_dedup_hnsw_idle_005_006_007", {f["rule_id"] for f in r10["findings"]} == {"RAGF-005", "RAGF-006", "RAGF-007"})

    passed = sum(1 for _, ok in tests if ok)
    for name, ok in tests:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    if passed != len(tests):
        print(f"SELF-TEST {passed}/{len(tests)} FAILED", file=sys.stderr)
        sys.exit(1)
    print(f"SELF-TEST {passed}/{len(tests)} PASS | IamRagGuard90 v{VERSION} (CLI #60 | 14 Core Rules: IAMZ-001..007 + RAGF-001..007 -> 598 Cumulative Rules!)")


def main():
    parser = argparse.ArgumentParser(description="IamRagGuard90 v10.0.0 -- Zero-Trust IAM Drift & Production RAG Vector DB FinOps CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 10-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["iamz", "ragf", "both"], default="both", help="Audit domain (iamz, ragf, or both)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    if args.mode == "iamz":
        res = audit_zero_trust_iam(cfg)
    elif args.mode == "ragf":
        res = audit_rag_vectordb_finops(cfg)
    else:
        res = {
            "zero_trust_iam_drift": audit_zero_trust_iam(cfg),
            "production_rag_vectordb_finops": audit_rag_vectordb_finops(cfg),
        }
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
