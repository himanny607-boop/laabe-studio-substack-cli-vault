#!/usr/bin/env python3
"""CacheTTFT103 (CLI #73): Redis Cache-Stampede & Production LLM TTFT GPU Autoscaling Auditor (780 Cumulative Core Rules)."""
import argparse
import json
import sys

VERSION = "1.0.3"
CACHE_RULE_IDS = [f"CACHE-{i:03d}" for i in range(1, 8)]
TTFT_RULE_IDS = [f"TTFT-{i:03d}" for i in range(1, 8)]


def audit_redis_cache_stampede(cfg):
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

    if not cfg.get("singleflight_mutex_enabled", False):
        flag("CACHE-001", "CRITICAL", 25, "Singleflight request coalescing disabled; thundering-herd DB overload risk.")
    if not cfg.get("probabilistic_early_revalidation", False):
        flag("CACHE-002", "HIGH", 15, "XFetch probabilistic early revalidation missing on hot keys.")
    if float(cfg.get("ttl_jitter_ratio", 0.0)) < 0.10:
        flag("CACHE-003", "HIGH", 15, "TTL jitter ratio below 0.10; synchronized cache expiration cliff risk.")
    if not cfg.get("stale_while_revalidate_enabled", False):
        flag("CACHE-004", "MEDIUM", 10, "Stale-while-revalidate grace window disabled during origin slowdowns.")
    if not cfg.get("negative_cache_null_ttl_sec", 0):
        flag("CACHE-005", "HIGH", 15, "Missing null-result negative caching against cache-penetration probes.")
    if int(cfg.get("max_hot_key_qps_per_shard", 999999)) > 50000:
        flag("CACHE-006", "HIGH", 15, "Hot-key shard QPS exceeds 50k without local L1/replica read splitting.")
    if not cfg.get("redis_eviction_policy", "") in ("allkeys-lfu", "volatile-lfu"):
        flag("CACHE-007", "MEDIUM", 5, "Redis maxmemory-policy is not LFU-based; hot keys risk premature eviction.")

    return {
        "audit": "Redis Cache-Stampede & Hot-Key Resilience",
        "rules_checked": len(CACHE_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def audit_llm_ttft_autoscaling(cfg):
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

    if int(cfg.get("p95_ttft_sla_ms", 9999)) > 600:
        flag("TTFT-001", "CRITICAL", 25, "Production LLM P95 TTFT SLA target exceeds 600 ms.")
    if not cfg.get("kv_cache_queue_metric_autoscale", False):
        flag("TTFT-002", "CRITICAL", 25, "Autoscaler lacks vLLM waiting-queue & KV-cache usage signal.")
    if not cfg.get("prefix_cache_session_affinity", False):
        flag("TTFT-003", "HIGH", 15, "Prefix-cache aware consistent hashing disabled at inference router.")
    if float(cfg.get("gpu_mem_utilization_cap", 1.0)) > 0.92:
        flag("TTFT-004", "HIGH", 15, "GPU memory utilization cap > 0.92 risks PagedAttention KV-cache OOM.")
    if not cfg.get("continuous_batching_enabled", False):
        flag("TTFT-005", "HIGH", 10, "Continuous iteration-level batching disabled on serving pods.")
    if int(cfg.get("warm_standby_gpu_replicas", 0)) < 1:
        flag("TTFT-006", "MEDIUM", 5, "Zero warm-standby GPU replicas; cold image pull blows TTFT SLA.")
    if int(cfg.get("scale_down_stabilization_sec", 0)) < 180:
        flag("TTFT-007", "LOW", 5, "GPU scale-down stabilization window < 180s causes replica thrashing.")

    return {
        "audit": "Production LLM TTFT & GPU Autoscaling",
        "rules_checked": len(TTFT_RULE_IDS),
        "score": score,
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def run_audit(cfg, mode="both"):
    reports = []
    if mode in ("cache", "both"):
        reports.append(audit_redis_cache_stampede(cfg))
    if mode in ("ttft", "both"):
        reports.append(audit_llm_ttft_autoscaling(cfg))
    overall = "PASS" if all(r["status"] == "PASS" for r in reports) else "FAIL"
    return {
        "cli": "CacheTTFT103",
        "cli_number": 73,
        "version": VERSION,
        "core_rules_this_cli": 14,
        "cumulative_core_rules": 780,
        "overall_status": overall,
        "reports": reports,
    }


def self_test():
    clean_cfg = {
        "singleflight_mutex_enabled": True,
        "probabilistic_early_revalidation": True,
        "ttl_jitter_ratio": 0.18,
        "stale_while_revalidate_enabled": True,
        "negative_cache_null_ttl_sec": 30,
        "max_hot_key_qps_per_shard": 24000,
        "redis_eviction_policy": "allkeys-lfu",
        "p95_ttft_sla_ms": 380,
        "kv_cache_queue_metric_autoscale": True,
        "prefix_cache_session_affinity": True,
        "gpu_mem_utilization_cap": 0.90,
        "continuous_batching_enabled": True,
        "warm_standby_gpu_replicas": 2,
        "scale_down_stabilization_sec": 300,
    }
    checks = []
    res_ok = run_audit(clean_cfg, "both")
    checks.append(res_ok["overall_status"] == "PASS" and res_ok["cumulative_core_rules"] == 780)

    for k, val, rid in [
        ("singleflight_mutex_enabled", False, "CACHE-001"),
        ("probabilistic_early_revalidation", False, "CACHE-002"),
        ("ttl_jitter_ratio", 0.0, "CACHE-003"),
        ("negative_cache_null_ttl_sec", 0, "CACHE-005"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "cache")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    for k, val, rid in [
        ("p95_ttft_sla_ms", 1800, "TTFT-001"),
        ("kv_cache_queue_metric_autoscale", False, "TTFT-002"),
        ("prefix_cache_session_affinity", False, "TTFT-003"),
        ("gpu_mem_utilization_cap", 0.98, "TTFT-004"),
        ("warm_standby_gpu_replicas", 0, "TTFT-006"),
    ]:
        bad = dict(clean_cfg, **{k: val})
        r = run_audit(bad, "ttft")["reports"][0]
        checks.append(r["status"] == "FAIL" and any(f["rule_id"] == rid for f in r["findings"]))

    passed = sum(1 for c in checks if c)
    assert passed == 10, f"Expected 10/10, got {passed}/10"
    print(f"SELF-TEST {passed}/10 PASS | CacheTTFT103 v{VERSION} (CLI #73 | 14 Core Rules: CACHE-001..007 + TTFT-001..007 -> 780 Cumulative Rules!)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="CacheTTFT103 CLI #73 (780 Cumulative Core Rules)")
    ap.add_argument("--config", help="Path to JSON config file")
    ap.add_argument("--mode", choices=["cache", "ttft", "both"], default="both")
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
