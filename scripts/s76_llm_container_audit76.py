#!/usr/bin/env python3
"""
s76_llm_container_audit76.py -- LlmContainerAudit76 v8.6.0
Zero-dependency pure-ASCII Python CLI for:
  1) LLM PII Guardrails, Canary Vault & Indirect Prompt-Injection Firewall Audit
  2) Rootless & Distroless Container Runtime Hardening Posture Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 76, #283-#286)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "8.6.0"


def audit_llm_guardrails(cfg):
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

    if not cfg.get("streaming_pii_redaction_enabled", False):
        flag("LLM-001", "CRITICAL", 25, "Ingress/egress streaming PII redaction gateway is disabled.")
    if cfg.get("pii_entity_mode", "") not in ("strict_mask", "format_preserving_vault"):
        flag("LLM-002", "HIGH", 15, "PII redaction lacks strict masking or reversible vault tokenization.")
    if not cfg.get("unicode_smuggling_normalizer", False):
        flag("LLM-003", "HIGH", 15, "Unicode homoglyph and zero-width smuggling normalizer is disabled.")
    if not cfg.get("indirect_rag_injection_guard", False):
        flag("LLM-004", "CRITICAL", 20, "Retrieved RAG chunks are not isolated from system instruction hierarchy.")
    if not cfg.get("system_prompt_canary_trap", False):
        flag("LLM-005", "HIGH", 15, "Canary token exfiltration trap is missing on LLM egress stream.")
    if int(cfg.get("guardrail_p95_latency_ms", 999)) > 120:
        flag("LLM-006", "MEDIUM", 10, "Guardrail pipeline p95 latency exceeds 120 ms production SLA budget.")
    if not cfg.get("mcp_tool_sandbox_hitl", False):
        flag("LLM-007", "MEDIUM", 10, "Destructive MCP tool calls lack least-privilege sandbox and HITL approval.")

    if score >= 95:
        status = "PASS_LLM_GUARDRAIL_HARDENED"
    elif score >= 80:
        status = "WARN_LLM_GUARDRAIL_TUNE"
    else:
        status = "FAIL_LLM_GUARDRAIL_RISK"

    return {
        "domain": "LLM_PII_GUARDRAILS",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_rootless_containers(cfg):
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

    if not cfg.get("rootless_userns_enabled", False):
        flag("CTR-001", "CRITICAL", 25, "Container runtime lacks rootless user namespace remapping (UID != 0).")
    if not cfg.get("distroless_zero_shell_base", False):
        flag("CTR-002", "HIGH", 15, "Image contains interactive shell or package manager instead of distroless base.")
    if not cfg.get("read_only_root_filesystem", False):
        flag("CTR-003", "HIGH", 15, "Container root filesystem is writable; enable readOnlyRootFilesystem.")
    if not cfg.get("drop_all_linux_capabilities", False):
        flag("CTR-004", "CRITICAL", 20, "Linux capabilities are not dropped to ALL with allowPrivilegeEscalation=false.")
    if cfg.get("seccomp_profile", "") not in ("RuntimeDefault", "LocalhostCustom"):
        flag("CTR-005", "HIGH", 15, "Seccomp syscall filter profile is unconfined or missing.")
    if int(cfg.get("image_cve_scan_age_hours", 999)) > 24:
        flag("CTR-006", "MEDIUM", 10, "Signed SBOM/CVE image attestation exceeds 24-hour freshness threshold.")
    if not cfg.get("cosign_digest_pinned", False):
        flag("CTR-007", "MEDIUM", 10, "Workload deployment is not pinned by immutable SHA-256 digest with Cosign verify.")

    if score >= 95:
        status = "PASS_CONTAINER_HARDENED"
    elif score >= 80:
        status = "WARN_CONTAINER_TUNE"
    else:
        status = "FAIL_CONTAINER_HARDENING_RISK"

    return {
        "domain": "ROOTLESS_DISTROLESS_CONTAINERS",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    llm_hardened = {
        "streaming_pii_redaction_enabled": True,
        "pii_entity_mode": "format_preserving_vault",
        "unicode_smuggling_normalizer": True,
        "indirect_rag_injection_guard": True,
        "system_prompt_canary_trap": True,
        "guardrail_p95_latency_ms": 64,
        "mcp_tool_sandbox_hitl": True,
    }
    llm_risk = {
        "streaming_pii_redaction_enabled": False,
        "pii_entity_mode": "none",
        "unicode_smuggling_normalizer": False,
        "indirect_rag_injection_guard": False,
        "system_prompt_canary_trap": False,
        "guardrail_p95_latency_ms": 280,
        "mcp_tool_sandbox_hitl": False,
    }
    llm_warn = dict(llm_hardened, guardrail_p95_latency_ms=145)

    ctr_hardened = {
        "rootless_userns_enabled": True,
        "distroless_zero_shell_base": True,
        "read_only_root_filesystem": True,
        "drop_all_linux_capabilities": True,
        "seccomp_profile": "RuntimeDefault",
        "image_cve_scan_age_hours": 6,
        "cosign_digest_pinned": True,
    }
    ctr_risk = {
        "rootless_userns_enabled": False,
        "distroless_zero_shell_base": False,
        "read_only_root_filesystem": False,
        "drop_all_linux_capabilities": False,
        "seccomp_profile": "Unconfined",
        "image_cve_scan_age_hours": 168,
        "cosign_digest_pinned": False,
    }
    ctr_warn = dict(ctr_hardened, image_cve_scan_age_hours=36)

    r1 = audit_llm_guardrails(llm_hardened)
    r2 = audit_llm_guardrails(llm_risk)
    r3 = audit_llm_guardrails(llm_warn)
    r4 = audit_rootless_containers(ctr_hardened)
    r5 = audit_rootless_containers(ctr_risk)
    r6 = audit_rootless_containers(ctr_warn)

    assert r1["score"] == 100 and r1["status"] == "PASS_LLM_GUARDRAIL_HARDENED" and r1["finding_count"] == 0
    assert r2["score"] == 0 and r2["status"] == "FAIL_LLM_GUARDRAIL_RISK" and r2["finding_count"] == 7
    assert r3["score"] == 90 and r3["status"] == "WARN_LLM_GUARDRAIL_TUNE" and r3["finding_count"] == 1
    assert r4["score"] == 100 and r4["status"] == "PASS_CONTAINER_HARDENED" and r4["finding_count"] == 0
    assert r5["score"] == 0 and r5["status"] == "FAIL_CONTAINER_HARDENING_RISK" and r5["finding_count"] == 7
    assert r6["score"] == 90 and r6["status"] == "WARN_CONTAINER_TUNE" and r6["finding_count"] == 1

    msg = (
        f"SELF-TEST PASS: LlmContainerAudit76 v{VERSION} verified 6/6 scenarios | "
        f"LLM hardened={r1['score']}/100, risk={r2['status']} ({r2['finding_count']} findings), warn={r3['score']}/100 | "
        f"CTR hardened={r4['score']}/100, risk={r5['status']} ({r5['finding_count']} findings), warn={r6['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="LlmContainerAudit76 v8.6.0 -- Zero-Dependency LLM & Container Security CLI")
    parser.add_argument("--self-test", action="store_true", help="Run 6-scenario built-in verification suite")
    parser.add_argument("--domain", choices=("llm", "container"), help="Audit domain")
    parser.add_argument("--config", help="Path to JSON posture configuration file")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.domain or not args.config:
        parser.print_help()
        sys.exit(2)

    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)

    result = audit_llm_guardrails(cfg) if args.domain == "llm" else audit_rootless_containers(cfg)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["score"] >= 80 else 1)


if __name__ == "__main__":
    main()
