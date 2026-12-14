#!/usr/bin/env python3
"""
s78_agent_slsa_audit78.py -- AgentSlsaAudit78 v8.8.0
Zero-dependency pure-ASCII Python CLI for:
  1) Autonomous AI Agent MicroVM Sandboxing & MCP Tool-Authorization Audit
  2) GitHub Actions Keyless OIDC Federation & SLSA Level 3 Supply-Chain Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 78, #291-#294)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "8.8.0"


def audit_agent_sandbox(cfg):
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

    if cfg.get("isolation_runtime", "") not in ("firecracker_microvm", "gvisor_runsc", "kata_vm"):
        flag("AGSB-001", "CRITICAL", 25, "AI agent tool execution lacks hardware-virtualized MicroVM or gVisor isolation.")
    if not cfg.get("egress_default_deny_firewall", False):
        flag("AGSB-002", "CRITICAL", 20, "Agent sandbox lacks default-deny egress firewall and IMDS 169.254.169.254 block.")
    if not cfg.get("mcp_tool_schema_allowlist", False):
        flag("AGSB-003", "HIGH", 15, "MCP tool router does not enforce strict JSON schema and argument allowlists.")
    if not cfg.get("hitl_approval_for_destructive_tools", False):
        flag("AGSB-004", "HIGH", 15, "Destructive state-changing tools bypass human-in-the-loop cryptographic approval.")
    if cfg.get("host_docker_sock_mounted", True):
        flag("AGSB-005", "HIGH", 10, "Host container socket (/var/run/docker.sock) is exposed inside agent workspace.")
    if not cfg.get("readonly_rootfs_ephemeral_tmp", False):
        flag("AGSB-006", "MEDIUM", 10, "Agent root filesystem is writable instead of immutable rootfs with ephemeral /tmp.")
    if int(cfg.get("agent_token_ttl_minutes", 999)) > 15:
        flag("AGSB-007", "LOW", 5, "Agent ephemeral credential TTL exceeds 15-minute maximum lease window.")

    if score >= 95:
        status = "PASS_AGENT_SANDBOX_HARDENED"
    elif score >= 80:
        status = "WARN_AGENT_SANDBOX_TUNE"
    else:
        status = "FAIL_AGENT_SANDBOX_BREACH_RISK"

    return {
        "domain": "AI_AGENT_SANDBOXING",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_github_slsa_oidc(cfg):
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

    if not cfg.get("oidc_keyless_cloud_auth", False):
        flag("SLSA-001", "CRITICAL", 25, "GitHub Actions workflows still rely on static cloud IAM keys instead of OIDC federation.")
    if not cfg.get("third_party_actions_sha_pinned", False):
        flag("SLSA-002", "CRITICAL", 20, "Third-party GitHub Actions are referenced by mutable tags instead of full 40-char commit SHAs.")
    if cfg.get("default_workflow_permissions", "write-all") != "read-all":
        flag("SLSA-003", "HIGH", 15, "Default GITHUB_TOKEN permission is not locked to least-privilege read-all/contents:read.")
    if int(cfg.get("slsa_provenance_level", 0)) < 3:
        flag("SLSA-004", "HIGH", 15, "Build artifacts lack isolated non-falsifiable SLSA Level 3 provenance generation.")
    if not cfg.get("cosign_rekor_keyless_verify", False):
        flag("SLSA-005", "MEDIUM", 10, "Release admission gate does not verify Sigstore/Cosign Rekor transparency log proofs.")
    if not cfg.get("oidc_subject_claim_branch_pinned", False):
        flag("SLSA-006", "MEDIUM", 10, "Cloud IAM OIDC trust policy omits strict repository + protected branch/environment sub claims.")
    if not cfg.get("ephemeral_self_hosted_runners", False):
        flag("SLSA-007", "LOW", 5, "Build runners persist state across jobs instead of destroying VM state per job.")

    if score >= 95:
        status = "PASS_SLSA_L3_OIDC_VERIFIED"
    elif score >= 80:
        status = "WARN_SLSA_OIDC_TUNE"
    else:
        status = "FAIL_SUPPLY_CHAIN_EXPOSED"

    return {
        "domain": "GITHUB_ACTIONS_SLSA_OIDC",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    sb_pass = {
        "isolation_runtime": "firecracker_microvm",
        "egress_default_deny_firewall": True,
        "mcp_tool_schema_allowlist": True,
        "hitl_approval_for_destructive_tools": True,
        "host_docker_sock_mounted": False,
        "readonly_rootfs_ephemeral_tmp": True,
        "agent_token_ttl_minutes": 10,
    }
    sb_fail = {
        "isolation_runtime": "shared_host_docker",
        "egress_default_deny_firewall": False,
        "mcp_tool_schema_allowlist": False,
        "hitl_approval_for_destructive_tools": False,
        "host_docker_sock_mounted": True,
        "readonly_rootfs_ephemeral_tmp": False,
        "agent_token_ttl_minutes": 1440,
    }
    sb_warn = dict(sb_pass, readonly_rootfs_ephemeral_tmp=False, agent_token_ttl_minutes=30)

    slsa_pass = {
        "oidc_keyless_cloud_auth": True,
        "third_party_actions_sha_pinned": True,
        "default_workflow_permissions": "read-all",
        "slsa_provenance_level": 3,
        "cosign_rekor_keyless_verify": True,
        "oidc_subject_claim_branch_pinned": True,
        "ephemeral_self_hosted_runners": True,
    }
    slsa_fail = {
        "oidc_keyless_cloud_auth": False,
        "third_party_actions_sha_pinned": False,
        "default_workflow_permissions": "write-all",
        "slsa_provenance_level": 1,
        "cosign_rekor_keyless_verify": False,
        "oidc_subject_claim_branch_pinned": False,
        "ephemeral_self_hosted_runners": False,
    }
    slsa_warn = dict(slsa_pass, cosign_rekor_keyless_verify=False, ephemeral_self_hosted_runners=False)

    r1 = audit_agent_sandbox(sb_pass)
    r2 = audit_agent_sandbox(sb_fail)
    r3 = audit_agent_sandbox(sb_warn)
    r4 = audit_github_slsa_oidc(slsa_pass)
    r5 = audit_github_slsa_oidc(slsa_fail)
    r6 = audit_github_slsa_oidc(slsa_warn)

    checks = [
        ("T1_AGENT_SANDBOX_PASS", r1["score"] == 100 and r1["status"] == "PASS_AGENT_SANDBOX_HARDENED"),
        ("T2_AGENT_SANDBOX_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_AGENT_SANDBOX_BREACH_RISK"),
        ("T3_AGENT_SANDBOX_WARN", r3["score"] == 85 and r3["status"] == "WARN_AGENT_SANDBOX_TUNE"),
        ("T4_SLSA_OIDC_PASS", r4["score"] == 100 and r4["status"] == "PASS_SLSA_L3_OIDC_VERIFIED"),
        ("T5_SLSA_OIDC_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_SUPPLY_CHAIN_EXPOSED"),
        ("T6_SLSA_OIDC_WARN", r6["score"] == 85 and r6["status"] == "WARN_SLSA_OIDC_TUNE"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    if passed != 6:
        print("SELF-TEST FAILED:", checks)
        return 1
    print("AgentSlsaAudit78 v" + VERSION + " self-test: 6/6 PASS (AGSB=100/0/85, SLSA_OIDC=100/0/85)")
    return 0


def main():
    parser = argparse.ArgumentParser(description="AgentSlsaAudit78 v8.8.0 -- AI Agent Sandboxing & SLSA OIDC Auditor")
    parser.add_argument("--mode", choices=["agent", "slsa"], help="Audit domain: agent or slsa")
    parser.add_argument("--input", help="Path to JSON configuration file")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.mode or not args.input:
        parser.print_help()
        sys.exit(2)

    with open(args.input, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    result = audit_agent_sandbox(cfg) if args.mode == "agent" else audit_github_slsa_oidc(cfg)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    sys.exit(0 if result["score"] >= 80 else 1)


if __name__ == "__main__":
    main()
