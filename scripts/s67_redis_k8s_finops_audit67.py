#!/usr/bin/env python3
"""
RedisK8sFinOpsAudit67 v7.7.0 -- Zero-Dependency Python CLI
Audits:
  1) Redis Cluster Cache Stampede Defense (singleflight coalescing, probabilistic XFetch, TTL jitter, memory eviction safety, hot-key isolation)
  2) Kubernetes FinOps Spot & HPA Autoscaling Safety (On-Demand baseline ratio, PodDisruptionBudgets, graceful Spot termination drain, HPA stabilization & cost waste)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s67_redis_k8s_finops_audit67.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s67_redis_k8s_finops_audit67.py --audit-redis redis_cluster.json
  PYTHONDONTWRITEBYTECODE=1 python3 -B s67_redis_k8s_finops_audit67.py --audit-k8s k8s_finops.json
"""
import sys
import json
import argparse
from dataclasses import dataclass, asdict
from typing import Dict, List, Any

VERSION = "7.7.0"


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    deduction: int


def audit_redis_stampede(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Audit a Redis Cluster cache configuration for thundering-herd and stampede resilience."""
    findings: List[Finding] = []
    score = 100

    if not cfg.get("singleflight_coalescing", False):
        findings.append(Finding("CRITICAL", "REDIS_NO_SINGLEFLIGHT", "singleflight_coalescing=False (concurrent misses will hammer origin DB)", 25))

    jitter_pct = float(cfg.get("ttl_jitter_pct", 0.0))
    if jitter_pct < 10.0:
        findings.append(Finding("CRITICAL", "REDIS_NO_TTL_JITTER", f"ttl_jitter_pct={jitter_pct:.1f}% (< 10% risks synchronized expiry cliffs)", 20))
    elif jitter_pct < 20.0:
        findings.append(Finding("WARN", "REDIS_LOW_TTL_JITTER", f"ttl_jitter_pct={jitter_pct:.1f}% (recommend >= 20% for fleet-wide smoothing)", 10))

    if not cfg.get("probabilistic_xfetch", False):
        findings.append(Finding("WARN", "REDIS_NO_XFETCH", "probabilistic_xfetch=False (hot keys refresh only after hard TTL expiry)", 10))

    if not cfg.get("stale_while_revalidate", False):
        findings.append(Finding("WARN", "REDIS_NO_SWR", "stale_while_revalidate=False (origin spikes directly degrade tail latency)", 10))

    eviction = str(cfg.get("maxmemory_policy", "noeviction"))
    if eviction == "noeviction":
        findings.append(Finding("CRITICAL", "REDIS_NOEVICTION_OOM", "maxmemory_policy=noeviction (cache writes fail hard once memory fills)", 20))
    elif eviction not in ("allkeys-lfu", "allkeys-lru", "volatile-lfu", "volatile-lru"):
        findings.append(Finding("WARN", "REDIS_SUBOPTIMAL_EVICTION", f"maxmemory_policy={eviction} (recommend allkeys-lfu for hot-key stability)", 5))

    hit_ratio = float(cfg.get("cache_hit_ratio", 0.0))
    if hit_ratio < 0.85:
        findings.append(Finding("CRITICAL", "REDIS_LOW_HIT_RATIO", f"cache_hit_ratio={hit_ratio:.3f} (< 0.850 indicates severe miss amplification)", 20))
    elif hit_ratio < 0.93:
        findings.append(Finding("WARN", "REDIS_MODERATE_HIT_RATIO", f"cache_hit_ratio={hit_ratio:.3f} (target >= 0.930 for production workloads)", 5))

    max_hotkey_qps_pct = float(cfg.get("top_hotkey_qps_share_pct", 0.0))
    if max_hotkey_qps_pct > 25.0 and not cfg.get("l1_local_hotkey_cache", False):
        findings.append(Finding("CRITICAL", "REDIS_UNSHIELDED_HOTKEY", f"top_hotkey_qps_share_pct={max_hotkey_qps_pct:.1f}% with l1_local_hotkey_cache=False", 20))

    if not cfg.get("circuit_breaker_origin_limit", False):
        findings.append(Finding("CRITICAL", "REDIS_NO_ORIGIN_BREAKER", "circuit_breaker_origin_limit=False (origin DB lacks concurrency ceiling)", 15))

    for f in findings:
        score -= f.deduction
    score = max(0, score)

    has_crit = any(f.severity == "CRITICAL" for f in findings)
    status = "FAIL_STAMPEDE_RISK" if (has_crit or score < 70) else ("WARN_TUNE" if score < 100 else "PASS_HARDENED")
    return {
        "component": "redis_cache_stampede_defense",
        "score": score,
        "status": status,
        "findings_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def audit_k8s_finops_spot(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Audit a Kubernetes Spot + HPA cluster configuration for preemption safety and FinOps efficiency."""
    findings: List[Finding] = []
    score = 100

    od_ratio = float(cfg.get("on_demand_baseline_ratio", 0.0))
    if od_ratio < 0.20:
        findings.append(Finding("CRITICAL", "K8S_ZERO_OD_FLOOR", f"on_demand_baseline_ratio={od_ratio:.2f} (< 0.20 risks total outage on Spot reclaim)", 25))
    elif od_ratio > 0.70:
        findings.append(Finding("WARN", "K8S_OVER_PROVISIONED_OD", f"on_demand_baseline_ratio={od_ratio:.2f} (> 0.70 leaves major Spot savings on table)", 10))

    if not cfg.get("pdb_enforced", False):
        findings.append(Finding("CRITICAL", "K8S_NO_PDB", "pdb_enforced=False (voluntary drains and rolling updates can drop all replicas)", 20))

    if not cfg.get("spot_interruption_handler", False):
        findings.append(Finding("CRITICAL", "K8S_NO_SPOT_HANDLER", "spot_interruption_handler=False (2-minute reclaim notices are ignored)", 20))

    grace_sec = int(cfg.get("termination_grace_period_sec", 0))
    if grace_sec < 30:
        findings.append(Finding("CRITICAL", "K8S_SHORT_GRACE_PERIOD", f"termination_grace_period_sec={grace_sec}s (< 30s drops in-flight HTTP/gRPC traffic)", 15))

    pool_diversity = int(cfg.get("spot_instance_families_count", 1))
    if pool_diversity < 3:
        findings.append(Finding("CRITICAL", "K8S_SINGLE_SPOT_FAMILY", f"spot_instance_families_count={pool_diversity} (< 3 families causes correlated reclaims)", 15))
    elif pool_diversity < 4:
        findings.append(Finding("WARN", "K8S_NARROW_SPOT_DIVERSITY", f"spot_instance_families_count={pool_diversity} (recommend >= 4 instance families)", 5))

    stab_sec = int(cfg.get("hpa_scale_down_stabilization_sec", 0))
    if stab_sec < 120:
        findings.append(Finding("WARN", "K8S_HPA_FLAPPING_RISK", f"hpa_scale_down_stabilization_sec={stab_sec}s (< 120s triggers scale flapping)", 10))

    cpu_req_util = float(cfg.get("avg_cpu_request_utilization", 0.0))
    if cpu_req_util < 0.35:
        findings.append(Finding("WARN", "K8S_FINOPS_CPU_WASTE", f"avg_cpu_request_utilization={cpu_req_util:.2f} (< 0.35 indicates severe idle slack)", 10))

    if not cfg.get("topology_spread_multi_az", False):
        findings.append(Finding("CRITICAL", "K8S_SINGLE_AZ_CONCENTRATION", "topology_spread_multi_az=False (replicas not spread across availability zones)", 15))

    for f in findings:
        score -= f.deduction
    score = max(0, score)

    has_crit = any(f.severity == "CRITICAL" for f in findings)
    status = "FAIL_FINOPS_UNSAFE" if (has_crit or score < 70) else ("WARN_OPTIMIZE" if score < 100 else "PASS_OPTIMAL")
    return {
        "component": "k8s_finops_spot_autoscaler",
        "score": score,
        "status": status,
        "findings_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def run_self_test() -> int:
    redis_hardened = {
        "singleflight_coalescing": True,
        "ttl_jitter_pct": 25.0,
        "probabilistic_xfetch": True,
        "stale_while_revalidate": True,
        "maxmemory_policy": "allkeys-lfu",
        "cache_hit_ratio": 0.964,
        "top_hotkey_qps_share_pct": 18.0,
        "l1_local_hotkey_cache": True,
        "circuit_breaker_origin_limit": True,
    }
    redis_stampede = {
        "singleflight_coalescing": False,
        "ttl_jitter_pct": 0.0,
        "probabilistic_xfetch": False,
        "stale_while_revalidate": False,
        "maxmemory_policy": "noeviction",
        "cache_hit_ratio": 0.68,
        "top_hotkey_qps_share_pct": 42.0,
        "l1_local_hotkey_cache": False,
        "circuit_breaker_origin_limit": False,
    }
    redis_warn = {
        "singleflight_coalescing": True,
        "ttl_jitter_pct": 15.0,
        "probabilistic_xfetch": False,
        "stale_while_revalidate": True,
        "maxmemory_policy": "allkeys-lfu",
        "cache_hit_ratio": 0.95,
        "top_hotkey_qps_share_pct": 12.0,
        "l1_local_hotkey_cache": True,
        "circuit_breaker_origin_limit": True,
    }

    k8s_optimal = {
        "on_demand_baseline_ratio": 0.30,
        "pdb_enforced": True,
        "spot_interruption_handler": True,
        "termination_grace_period_sec": 60,
        "spot_instance_families_count": 5,
        "hpa_scale_down_stabilization_sec": 300,
        "avg_cpu_request_utilization": 0.64,
        "topology_spread_multi_az": True,
    }
    k8s_unsafe = {
        "on_demand_baseline_ratio": 0.0,
        "pdb_enforced": False,
        "spot_interruption_handler": False,
        "termination_grace_period_sec": 10,
        "spot_instance_families_count": 1,
        "hpa_scale_down_stabilization_sec": 30,
        "avg_cpu_request_utilization": 0.21,
        "topology_spread_multi_az": False,
    }
    k8s_tune = {
        "on_demand_baseline_ratio": 0.35,
        "pdb_enforced": True,
        "spot_interruption_handler": True,
        "termination_grace_period_sec": 45,
        "spot_instance_families_count": 3,
        "hpa_scale_down_stabilization_sec": 180,
        "avg_cpu_request_utilization": 0.28,
        "topology_spread_multi_az": True,
    }

    r1 = audit_redis_stampede(redis_hardened)
    r2 = audit_redis_stampede(redis_stampede)
    r3 = audit_redis_stampede(redis_warn)
    k1 = audit_k8s_finops_spot(k8s_optimal)
    k2 = audit_k8s_finops_spot(k8s_unsafe)
    k3 = audit_k8s_finops_spot(k8s_tune)

    assert r1["score"] == 100 and r1["status"] == "PASS_HARDENED", r1
    assert r2["status"] == "FAIL_STAMPEDE_RISK" and r2["findings_count"] == 8, r2
    assert r3["score"] == 80 and r3["status"] == "WARN_TUNE", r3
    assert k1["score"] == 100 and k1["status"] == "PASS_OPTIMAL", k1
    assert k2["status"] == "FAIL_FINOPS_UNSAFE" and k2["findings_count"] == 8, k2
    assert k3["score"] == 85 and k3["status"] == "WARN_OPTIMIZE", k3

    print(
        f"SELF-TEST PASS: RedisK8sFinOpsAudit67 v{VERSION} verified 6/6 scenarios | "
        f"Redis hardened={r1['score']}/100, stampede={r2['status']} ({r2['findings_count']} findings), warn={r3['score']}/100 | "
        f"K8s FinOps optimal={k1['score']}/100, unsafe={k2['status']} ({k2['findings_count']} findings), tune={k3['score']}/100."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"RedisK8sFinOpsAudit67 v{VERSION}")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-scenario verification suite")
    parser.add_argument("--audit-redis", type=str, help="Path to Redis cluster JSON config")
    parser.add_argument("--audit-k8s", type=str, help="Path to K8s FinOps Spot/HPA JSON config")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.audit_redis and not args.audit_k8s:
        parser.print_help()
        return 1

    results = []
    exit_code = 0
    if args.audit_redis:
        with open(args.audit_redis, "r", encoding="utf-8") as f:
            res = audit_redis_stampede(json.load(f))
        results.append(res)
        if res["status"].startswith("FAIL"):
            exit_code = 2
    if args.audit_k8s:
        with open(args.audit_k8s, "r", encoding="utf-8") as f:
            res = audit_k8s_finops_spot(json.load(f))
        results.append(res)
        if res["status"].startswith("FAIL"):
            exit_code = 2

    print(json.dumps({"version": VERSION, "results": results}, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
