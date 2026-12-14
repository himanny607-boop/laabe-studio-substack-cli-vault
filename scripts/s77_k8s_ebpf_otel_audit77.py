#!/usr/bin/env python3
"""
s77_k8s_ebpf_otel_audit77.py -- K8sEbpfOtelAudit77 v8.7.0
Zero-dependency pure-ASCII Python CLI for:
  1) Kubernetes eBPF Zero-Trust Micro-Segmentation & SPIFFE mTLS Posture Audit
  2) OpenTelemetry Cardinality Governance & Tail-Sampling FinOps Cost Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 77, #287-#290)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "8.7.0"


def audit_k8s_ebpf_zerotrust(cfg):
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

    if not cfg.get("cilium_ebpf_kube_proxy_replacement", False):
        flag("EBPF-001", "CRITICAL", 25, "eBPF kube-proxy replacement is disabled; iptables O(N) chains remain exposed.")
    if not cfg.get("default_deny_l3_l4_policy", False):
        flag("EBPF-002", "CRITICAL", 20, "Cluster namespaces lack default-deny L3/L4 CiliumNetworkPolicy baseline.")
    if cfg.get("spiffe_mtls_mode", "") not in ("strict_spiffe_ebpf", "wireguard_spiffe_strict"):
        flag("EBPF-003", "HIGH", 15, "East-west pod encryption lacks strict SPIFFE/SPIRE identity enforcement.")
    if not cfg.get("ebpf_lsm_runtime_enforcement", False):
        flag("EBPF-004", "HIGH", 15, "Kernel eBPF LSM / Tetragon syscall enforcement for container escapes is disabled.")
    if not cfg.get("xdp_ingress_ddos_filter", False):
        flag("EBPF-005", "MEDIUM", 10, "XDP native driver early-drop protection is not attached on ingress NICs.")
    if int(cfg.get("svid_ttl_minutes", 9999)) > 60:
        flag("EBPF-006", "MEDIUM", 10, "SPIFFE SVID leaf certificate TTL exceeds 60-minute short-lived rotation ceiling.")
    if not cfg.get("hubble_audit_ringbuf_exported", False):
        flag("EBPF-007", "LOW", 5, "Hubble L3/L4/L7 drop telemetry is not exported to immutable forensic storage.")

    if score >= 95:
        status = "PASS_EBPF_ZEROTRUST_HARDENED"
    elif score >= 80:
        status = "WARN_EBPF_ZEROTRUST_TUNE"
    else:
        status = "FAIL_EBPF_ZEROTRUST_RISK"

    return {
        "domain": "K8S_EBPF_ZEROTRUST",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_otel_cost_control(cfg):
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

    if not cfg.get("tail_sampling_gateway_enabled", False):
        flag("OTEL-001", "CRITICAL", 25, "Two-tier OpenTelemetry Collector tail-sampling gateway is disabled.")
    if float(cfg.get("healthy_trace_sample_pct", 100.0)) > 5.0:
        flag("OTEL-002", "HIGH", 20, "Healthy 2xx trace retention exceeds 5.0% FinOps ceiling.")
    if not cfg.get("retain_100pct_errors_and_slow_p99", False):
        flag("OTEL-003", "HIGH", 15, "Tail-sampling policies do not guarantee 100% capture of 5xx errors and p99 latency spikes.")
    if int(cfg.get("max_metric_cardinality_per_series", 999999)) > 5000:
        flag("OTEL-004", "HIGH", 15, "Unbounded Prometheus/OTLP metric label cardinality exceeds 5,000 series guard.")
    if not cfg.get("drop_high_churn_pod_uid_labels", False):
        flag("OTEL-005", "MEDIUM", 10, "Collector transform processor does not strip high-churn pod_uid/request_id metric labels.")
    if not cfg.get("otlp_zstd_batch_compression", False):
        flag("OTEL-006", "MEDIUM", 10, "OTLP gRPC exporter lacks zstd compression and memory_limiter backpressure guard.")
    if float(cfg.get("observability_pct_of_cloud_spend", 99.0)) > 8.0:
        flag("OTEL-007", "LOW", 5, "Total observability spend exceeds 8.0% of compute infrastructure bill.")

    if score >= 95:
        status = "PASS_OTEL_FINOPS_OPTIMIZED"
    elif score >= 80:
        status = "WARN_OTEL_FINOPS_TUNE"
    else:
        status = "FAIL_OTEL_COST_RUNAWAY"

    return {
        "domain": "OTEL_COST_CONTROL",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    ebpf_pass = {
        "cilium_ebpf_kube_proxy_replacement": True,
        "default_deny_l3_l4_policy": True,
        "spiffe_mtls_mode": "strict_spiffe_ebpf",
        "ebpf_lsm_runtime_enforcement": True,
        "xdp_ingress_ddos_filter": True,
        "svid_ttl_minutes": 30,
        "hubble_audit_ringbuf_exported": True,
    }
    ebpf_fail = {
        "cilium_ebpf_kube_proxy_replacement": False,
        "default_deny_l3_l4_policy": False,
        "spiffe_mtls_mode": "permissive",
        "ebpf_lsm_runtime_enforcement": False,
        "xdp_ingress_ddos_filter": False,
        "svid_ttl_minutes": 1440,
        "hubble_audit_ringbuf_exported": False,
    }
    ebpf_warn = dict(ebpf_pass, xdp_ingress_ddos_filter=False)

    otel_pass = {
        "tail_sampling_gateway_enabled": True,
        "healthy_trace_sample_pct": 2.0,
        "retain_100pct_errors_and_slow_p99": True,
        "max_metric_cardinality_per_series": 2500,
        "drop_high_churn_pod_uid_labels": True,
        "otlp_zstd_batch_compression": True,
        "observability_pct_of_cloud_spend": 4.8,
    }
    otel_fail = {
        "tail_sampling_gateway_enabled": False,
        "healthy_trace_sample_pct": 100.0,
        "retain_100pct_errors_and_slow_p99": False,
        "max_metric_cardinality_per_series": 85000,
        "drop_high_churn_pod_uid_labels": False,
        "otlp_zstd_batch_compression": False,
        "observability_pct_of_cloud_spend": 24.5,
    }
    otel_warn = dict(otel_pass, otlp_zstd_batch_compression=False)

    checks = [
        ("ebpf_pass", audit_k8s_ebpf_zerotrust(ebpf_pass)["status"] == "PASS_EBPF_ZEROTRUST_HARDENED"),
        ("ebpf_warn", audit_k8s_ebpf_zerotrust(ebpf_warn)["status"] == "WARN_EBPF_ZEROTRUST_TUNE"),
        ("ebpf_fail", audit_k8s_ebpf_zerotrust(ebpf_fail)["status"] == "FAIL_EBPF_ZEROTRUST_RISK"),
        ("otel_pass", audit_otel_cost_control(otel_pass)["status"] == "PASS_OTEL_FINOPS_OPTIMIZED"),
        ("otel_warn", audit_otel_cost_control(otel_warn)["status"] == "WARN_OTEL_FINOPS_TUNE"),
        ("otel_fail", audit_otel_cost_control(otel_fail)["status"] == "FAIL_OTEL_COST_RUNAWAY"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF_TEST: {passed}/{len(checks)} PASS (K8sEbpfOtelAudit77 v{VERSION})")
    return 0 if passed == len(checks) else 1


def main():
    parser = argparse.ArgumentParser(description="K8s eBPF Zero-Trust & OpenTelemetry Cost Control Auditor (Season 77)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case verification suite")
    parser.add_argument("--mode", choices=["ebpf", "otel"], help="Audit domain")
    parser.add_argument("--input", help="Path to JSON config file")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.mode or not args.input:
        parser.print_help()
        sys.exit(2)

    with open(args.input, "r", encoding="ascii") as f:
        cfg = json.load(f)

    result = audit_k8s_ebpf_zerotrust(cfg) if args.mode == "ebpf" else audit_otel_cost_control(cfg)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    sys.exit(0 if result["score"] >= 80 else 1)


if __name__ == "__main__":
    main()
