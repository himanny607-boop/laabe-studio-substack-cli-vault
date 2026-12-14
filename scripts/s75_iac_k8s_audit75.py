#!/usr/bin/env python3
"""
s75_iac_k8s_audit75.py -- IacK8sAudit75 v8.5.0
Zero-dependency pure-ASCII Python CLI for:
  1) OpenTofu / IaC State Encryption, Drift-Gate & CI Plan-Lock Posture Audit
  2) Kubernetes Zero-Trust mTLS, SPIFFE Identity, Cilium L7 & PSA Posture Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 75 Diamond Edition, #279-#282)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "8.5.0"


def audit_opentofu(cfg):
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

    if not cfg.get("state_encryption_enabled", False):
        flag("TOFU-001", "CRITICAL", 25, "OpenTofu native state & plan encryption is disabled.")
    if cfg.get("kms_key_provider", "") not in ("aws_kms", "gcp_kms", "openbao_transit"):
        flag("TOFU-002", "HIGH", 15, "State encryption lacks a managed KMS/Transit key provider.")
    if not cfg.get("remote_state_locking", False):
        flag("TOFU-003", "HIGH", 15, "Remote state locking is disabled; concurrent apply corruption risk.")
    if not cfg.get("ci_plan_signature_verified", False):
        flag("TOFU-004", "CRITICAL", 20, "CI saved plan artifact lacks cryptographic signature check before apply.")
    if not cfg.get("drift_gate_fail_closed", False):
        flag("TOFU-005", "HIGH", 15, "Scheduled drift detector is not configured to fail closed on out-of-band edits.")
    if int(cfg.get("drift_max_age_minutes", 999)) > 60:
        flag("TOFU-006", "MEDIUM", 10, "Drift scan interval exceeds 60 minutes SLA threshold.")
    if not cfg.get("provider_lockfile_enforced", False):
        flag("TOFU-007", "MEDIUM", 10, ".terraform.lock.hcl strict provider hash verification is not enforced.")

    if score == 100:
        status = "PASS_TOFU_HARDENED"
    elif score >= 80:
        status = "WARN_TOFU_MINOR_DRIFT"
    else:
        status = "FAIL_TOFU_DRIFT_RISK"

    return {
        "engine": "IacK8sAudit75",
        "version": VERSION,
        "mode": "tofu",
        "status": status,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_k8s_zerotrust(cfg):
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

    if cfg.get("peer_auth_mode", "") != "STRICT":
        flag("K8S-001", "CRITICAL", 25, "Mesh PeerAuthentication is not STRICT; plaintext east-west downgrade possible.")
    if not cfg.get("default_deny_network_policy", False):
        flag("K8S-002", "CRITICAL", 20, "Namespace lacks default-deny ingress/egress Cilium or Kubernetes NetworkPolicy.")
    if int(cfg.get("spiffe_svid_ttl_minutes", 9999)) > 60:
        flag("K8S-003", "HIGH", 15, "Workload SPIFFE SVID TTL exceeds 60 minutes; rotate short-lived certs.")
    if cfg.get("pod_security_admission", "") != "restricted":
        flag("K8S-004", "HIGH", 15, "Pod Security Admission profile is not enforced at 'restricted' level.")
    if cfg.get("automount_service_account_token", True):
        flag("K8S-005", "MEDIUM", 10, "Pods automount ServiceAccount tokens by default without explicit opt-in.")
    if not cfg.get("etcd_kms_v2_encryption", False):
        flag("K8S-006", "HIGH", 15, "etcd Secrets are not protected by KMSv2 envelope encryption.")
    if not cfg.get("dns_egress_allowlist_enabled", False):
        flag("K8S-007", "MEDIUM", 10, "CoreDNS / Cilium L7 FQDN egress allowlist is disabled; covert DNS tunnel risk.")

    if score == 100:
        status = "PASS_K8S_ZEROTRUST"
    elif score >= 80:
        status = "WARN_K8S_MINOR_GAP"
    else:
        status = "FAIL_K8S_ZEROTRUST_RISK"

    return {
        "engine": "IacK8sAudit75",
        "version": VERSION,
        "mode": "k8s",
        "status": status,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    tofu_hardened = audit_opentofu({
        "state_encryption_enabled": True,
        "kms_key_provider": "aws_kms",
        "remote_state_locking": True,
        "ci_plan_signature_verified": True,
        "drift_gate_fail_closed": True,
        "drift_max_age_minutes": 15,
        "provider_lockfile_enforced": True,
    })
    tofu_risk = audit_opentofu({
        "state_encryption_enabled": False,
        "kms_key_provider": "none",
        "remote_state_locking": False,
        "ci_plan_signature_verified": False,
        "drift_gate_fail_closed": False,
        "drift_max_age_minutes": 1440,
        "provider_lockfile_enforced": False,
    })
    tofu_warn = audit_opentofu({
        "state_encryption_enabled": True,
        "kms_key_provider": "gcp_kms",
        "remote_state_locking": True,
        "ci_plan_signature_verified": True,
        "drift_gate_fail_closed": True,
        "drift_max_age_minutes": 120,
        "provider_lockfile_enforced": True,
    })

    k8s_hardened = audit_k8s_zerotrust({
        "peer_auth_mode": "STRICT",
        "default_deny_network_policy": True,
        "spiffe_svid_ttl_minutes": 15,
        "pod_security_admission": "restricted",
        "automount_service_account_token": False,
        "etcd_kms_v2_encryption": True,
        "dns_egress_allowlist_enabled": True,
    })
    k8s_risk = audit_k8s_zerotrust({
        "peer_auth_mode": "PERMISSIVE",
        "default_deny_network_policy": False,
        "spiffe_svid_ttl_minutes": 720,
        "pod_security_admission": "privileged",
        "automount_service_account_token": True,
        "etcd_kms_v2_encryption": False,
        "dns_egress_allowlist_enabled": False,
    })
    k8s_warn = audit_k8s_zerotrust({
        "peer_auth_mode": "STRICT",
        "default_deny_network_policy": True,
        "spiffe_svid_ttl_minutes": 15,
        "pod_security_admission": "restricted",
        "automount_service_account_token": True,
        "etcd_kms_v2_encryption": True,
        "dns_egress_allowlist_enabled": True,
    })

    checks = [
        tofu_hardened["status"] == "PASS_TOFU_HARDENED" and tofu_hardened["score"] == 100,
        tofu_risk["status"] == "FAIL_TOFU_DRIFT_RISK" and tofu_risk["finding_count"] == 7,
        tofu_warn["status"] == "WARN_TOFU_MINOR_DRIFT" and tofu_warn["score"] == 90,
        k8s_hardened["status"] == "PASS_K8S_ZEROTRUST" and k8s_hardened["score"] == 100,
        k8s_risk["status"] == "FAIL_K8S_ZEROTRUST_RISK" and k8s_risk["finding_count"] == 7,
        k8s_warn["status"] == "WARN_K8S_MINOR_GAP" and k8s_warn["score"] == 90,
    ]
    if not all(checks):
        print("SELF-TEST FAIL:", checks, file=sys.stderr)
        return 1

    print(
        f"SELF-TEST PASS: IacK8sAudit75 v{VERSION} verified 6/6 scenarios | "
        f"TOFU hardened={tofu_hardened['score']}/100, risk={tofu_risk['status']} ({tofu_risk['finding_count']} findings), warn={tofu_warn['score']}/100 | "
        f"K8S hardened={k8s_hardened['score']}/100, risk={k8s_risk['status']} ({k8s_risk['finding_count']} findings), warn={k8s_warn['score']}/100."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="IacK8sAudit75 v8.5.0 -- OpenTofu Drift-Gate & Kubernetes Zero-Trust mTLS Auditor"
    )
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in deterministic verification scenarios")
    parser.add_argument("--mode", choices=["tofu", "k8s"], help="Audit target domain")
    parser.add_argument("--input", help="Path to JSON posture manifest")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.mode or not args.input:
        parser.error("Provide --self-test or both --mode and --input <file.json>")

    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)

    res = audit_opentofu(data) if args.mode == "tofu" else audit_k8s_zerotrust(data)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[{res['mode'].upper()}] {res['status']} | Score: {res['score']}/100 | Findings: {res['finding_count']}")
        for item in res["findings"]:
            print(f"  - {item['rule_id']} ({item['severity']}, -{item['penalty']}): {item['message']}")
    sys.exit(0 if res["score"] >= 80 else 2)


if __name__ == "__main__":
    main()
