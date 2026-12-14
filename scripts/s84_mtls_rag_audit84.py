#!/usr/bin/env python3
"""
s84_mtls_rag_audit84.py -- MtlsRagAudit84 v9.4.0
Zero-dependency pure-ASCII Python CLI (CLI #54 -- 514 Cumulative Core Rules!):
  1) Zero-Trust Service Mesh, SPIFFE/SPIRE SVID & Strict mTLS Audit (7 rules: MTLS-001..MTLS-007)
  2) Multi-Tenant Enterprise RAG Vector & Retrieval Isolation Audit (7 rules: RISO-001..RISO-007)
Total Core Rules: 14 (500 + 14 = 514 cumulative core rules in substack-cli-vault)
Publisher: Laabe Studio / QuanTong Master Inc (Season 84, #315-#318, CLI #54)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.4.0"

MTLS_RULE_IDS = [
    "MTLS-001", "MTLS-002", "MTLS-003", "MTLS-004",
    "MTLS-005", "MTLS-006", "MTLS-007",
]

RISO_RULE_IDS = [
    "RISO-001", "RISO-002", "RISO-003", "RISO-004",
    "RISO-005", "RISO-006", "RISO-007",
]


def audit_spiffe_mtls_mesh(cfg):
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

    if not cfg.get("strict_mtls_cluster_wide_enabled", False):
        flag("MTLS-001", "CRITICAL", 25, "Mesh PeerAuthentication is not STRICT cluster-wide, allowing cleartext PERMISSIVE east-west downgrades.")
    if int(cfg.get("spiffe_svid_ttl_minutes", 1440)) > 60:
        flag("MTLS-002", "CRITICAL", 20, "SPIFFE X.509 SVID certificate lifetime exceeds 60 minutes, expanding stolen-key replay windows.")
    if not cfg.get("spire_node_and_workload_attestation_enforced", False):
        flag("MTLS-003", "HIGH", 15, "SPIRE registration lacks cryptographic node and Kubernetes workload attestation before issuing SVIDs.")
    if not cfg.get("l7_default_deny_authz_policy_enabled", False):
        flag("MTLS-004", "HIGH", 15, "Service mesh omits default-deny L7 AuthorizationPolicy bound to explicit caller SPIFFE IDs.")
    if not cfg.get("tls_min_version_1_3_aead_only", False):
        flag("MTLS-005", "MEDIUM", 10, "Sidecar TLS listeners still negotiate TLS 1.2 legacy ciphers instead of enforcing TLS 1.3 AEAD suites.")
    if not cfg.get("federated_trust_bundle_allowlist_pinned", False):
        flag("MTLS-006", "MEDIUM", 10, "Cross-cluster trust domains lack an explicit SPIRE federated bundle allowlist, risking rogue domain spoofing.")
    if not cfg.get("automated_sds_cert_rotation_telemetry_enabled", False):
        flag("MTLS-007", "LOW", 5, "Secret Discovery Service (SDS) lacks real-time SVID rotation failure alerts before certificate expiry.")

    if score >= 95:
        status = "PASS_ZERO_TRUST_MTLS_HARDENED"
    elif score >= 80:
        status = "WARN_MTLS_MESH_TUNE"
    else:
        status = "FAIL_ZERO_TRUST_MESH_EXPOSED"

    return {
        "domain": "SPIFFE_MTLS_SERVICE_MESH",
        "version": VERSION,
        "rules_evaluated": len(MTLS_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_enterprise_rag_isolation(cfg):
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

    if not cfg.get("pre_retrieval_signed_tenant_filter_enforced", False):
        flag("RISO-001", "CRITICAL", 25, "Vector search queries do not enforce a mandatory server-side tenant_id filter derived from verified JWT/SVID identity.")
    if not cfg.get("tenant_isolated_vector_namespace_or_index", False):
        flag("RISO-002", "CRITICAL", 20, "Multi-tenant embeddings share an unpartitioned flat vector index without physical or namespace-level tenant isolation.")
    if not cfg.get("document_level_acl_post_filter_verified", False):
        flag("RISO-003", "HIGH", 15, "Retrieved chunks skip document-level RBAC/ABAC entitlement verification before entering the LLM prompt context.")
    if not cfg.get("semantic_cache_keyed_by_tenant_and_acl", False):
        flag("RISO-004", "HIGH", 15, "Semantic response cache is shared globally instead of keying strictly on tenant_id plus caller permission hash.")
    if not cfg.get("per_tenant_kms_envelope_encryption_enabled", False):
        flag("RISO-005", "MEDIUM", 10, "Document chunks and vector payloads lack per-tenant KMS customer-managed key (CMK) envelope encryption.")
    if int(cfg.get("acl_sync_cache_ttl_minutes", 120)) > 15:
        flag("RISO-006", "MEDIUM", 10, "Document permission sync TTL exceeds 15 minutes, allowing revoked employees to retrieve sensitive RAG chunks.")
    if not cfg.get("cross_tenant_canary_leak_probe_enabled", False):
        flag("RISO-007", "LOW", 5, "RAG pipeline lacks automated cross-tenant canary embedding probes and zero-leak audit logging.")

    if score >= 95:
        status = "PASS_ENTERPRISE_RAG_ISOLATED"
    elif score >= 80:
        status = "WARN_RAG_ISOLATION_TUNE"
    else:
        status = "FAIL_CROSS_TENANT_RAG_LEAK_RISK"

    return {
        "domain": "ENTERPRISE_RAG_ISOLATION",
        "version": VERSION,
        "rules_evaluated": len(RISO_RULE_IDS),
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    mtls_pass = {
        "strict_mtls_cluster_wide_enabled": True,
        "spiffe_svid_ttl_minutes": 45,
        "spire_node_and_workload_attestation_enforced": True,
        "l7_default_deny_authz_policy_enabled": True,
        "tls_min_version_1_3_aead_only": True,
        "federated_trust_bundle_allowlist_pinned": True,
        "automated_sds_cert_rotation_telemetry_enabled": True,
    }
    mtls_fail = {
        "strict_mtls_cluster_wide_enabled": False,
        "spiffe_svid_ttl_minutes": 1440,
        "spire_node_and_workload_attestation_enforced": False,
        "l7_default_deny_authz_policy_enabled": False,
        "tls_min_version_1_3_aead_only": False,
        "federated_trust_bundle_allowlist_pinned": False,
        "automated_sds_cert_rotation_telemetry_enabled": False,
    }
    mtls_warn = dict(mtls_pass, federated_trust_bundle_allowlist_pinned=False, automated_sds_cert_rotation_telemetry_enabled=False)

    riso_pass = {
        "pre_retrieval_signed_tenant_filter_enforced": True,
        "tenant_isolated_vector_namespace_or_index": True,
        "document_level_acl_post_filter_verified": True,
        "semantic_cache_keyed_by_tenant_and_acl": True,
        "per_tenant_kms_envelope_encryption_enabled": True,
        "acl_sync_cache_ttl_minutes": 10,
        "cross_tenant_canary_leak_probe_enabled": True,
    }
    riso_fail = {
        "pre_retrieval_signed_tenant_filter_enforced": False,
        "tenant_isolated_vector_namespace_or_index": False,
        "document_level_acl_post_filter_verified": False,
        "semantic_cache_keyed_by_tenant_and_acl": False,
        "per_tenant_kms_envelope_encryption_enabled": False,
        "acl_sync_cache_ttl_minutes": 180,
        "cross_tenant_canary_leak_probe_enabled": False,
    }
    riso_warn = dict(riso_pass, acl_sync_cache_ttl_minutes=45, cross_tenant_canary_leak_probe_enabled=False)

    r1 = audit_spiffe_mtls_mesh(mtls_pass)
    r2 = audit_spiffe_mtls_mesh(mtls_fail)
    r3 = audit_spiffe_mtls_mesh(mtls_warn)
    r4 = audit_enterprise_rag_isolation(riso_pass)
    r5 = audit_enterprise_rag_isolation(riso_fail)
    r6 = audit_enterprise_rag_isolation(riso_warn)

    mtls_fired = [f["rule_id"] for f in r2["findings"]]
    riso_fired = [f["rule_id"] for f in r5["findings"]]

    checks = [
        ("T1_MTLS_PASS", r1["score"] == 100 and r1["status"] == "PASS_ZERO_TRUST_MTLS_HARDENED" and r1["finding_count"] == 0),
        ("T2_MTLS_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_ZERO_TRUST_MESH_EXPOSED" and r2["finding_count"] == 7),
        ("T3_MTLS_WARN", r3["score"] == 85 and r3["status"] == "WARN_MTLS_MESH_TUNE" and r3["finding_count"] == 2),
        ("T4_RISO_PASS", r4["score"] == 100 and r4["status"] == "PASS_ENTERPRISE_RAG_ISOLATED" and r4["finding_count"] == 0),
        ("T5_RISO_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_CROSS_TENANT_RAG_LEAK_RISK" and r5["finding_count"] == 7),
        ("T6_RISO_WARN", r6["score"] == 85 and r6["status"] == "WARN_RAG_ISOLATION_TUNE" and r6["finding_count"] == 2),
        ("T7_EXACT_14_RULES", mtls_fired == MTLS_RULE_IDS and riso_fired == RISO_RULE_IDS and (len(mtls_fired) + len(riso_fired)) == 14),
        ("T8_TTL_BOUNDARIES", audit_spiffe_mtls_mesh(dict(mtls_pass, spiffe_svid_ttl_minutes=60))["score"] == 100 and audit_enterprise_rag_isolation(dict(riso_pass, acl_sync_cache_ttl_minutes=15))["score"] == 100),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | MtlsRagAudit84 v{VERSION} (CLI #54 | 14 Core Rules: MTLS-001..007 + RISO-001..007 -> 514 Cumulative Rules!)")
    if passed != len(checks):
        for name, ok in checks:
            if not ok:
                print(f"FAIL: {name}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="MtlsRagAudit84 v9.4.0 -- 14-Rule SPIFFE mTLS Mesh & Enterprise RAG Isolation CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 8-case verification suite across all 14 core rules")
    parser.add_argument("--mode", choices=["mtls", "rag"], default="mtls", help="Audit domain (mtls or rag)")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_spiffe_mtls_mesh(cfg) if args.mode == "mtls" else audit_enterprise_rag_isolation(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
