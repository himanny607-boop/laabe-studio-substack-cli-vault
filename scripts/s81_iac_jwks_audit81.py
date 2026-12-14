#!/usr/bin/env python3
"""
s81_iac_jwks_audit81.py -- IacJwksAudit81 v9.1.0
Zero-dependency pure-ASCII Python CLI for:
  1) Terraform Remote State Locking, S3 Object Lock, KMS CMK & Drift Gate Audit
  2) Zero-Downtime JWT / JWKS Asymmetric Key Rotation, kid Pinning & Alg Confusion Audit
Publisher: Laabe Studio / QuanTong Master Inc (Season 81, #303-#306)
License: 100% Non-Exclusive
"""
import argparse
import json
import sys

VERSION = "9.1.0"


def audit_terraform_state_locking(cfg):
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

    if not cfg.get("remote_state_locking_enforced", False):
        flag("TFSL-001", "CRITICAL", 25, "Terraform backend lacks mandatory remote state locking (S3 native lockfile or DynamoDB LockID), risking split-brain state corruption.")
    if not cfg.get("state_bucket_sse_kms_cmk_enabled", False):
        flag("TFSL-002", "CRITICAL", 20, "Remote state bucket does not enforce SSE-KMS customer-managed key encryption and TLS-only bucket policy.")
    if not cfg.get("state_versioning_and_object_lock_enabled", False):
        flag("TFSL-003", "HIGH", 15, "State bucket omits versioning or Object Lock compliance retention against accidental/malicious deletion.")
    if not cfg.get("ci_blocks_lock_false_and_force_unlock", False):
        flag("TFSL-004", "HIGH", 15, "CI/CD wrapper allows -lock=false or unreviewed force-unlock invocations in production workspaces.")
    if not cfg.get("scheduled_refresh_only_drift_detection", False):
        flag("TFSL-005", "MEDIUM", 10, "Continuous terraform plan -refresh-only drift checks are not scheduled to catch ClickOps mutations.")
    if not cfg.get("ephemeral_write_only_secrets_enforced", False):
        flag("TFSL-006", "MEDIUM", 10, "Sensitive credentials are persisted in tfstate instead of ephemeral write-only attributes and external secret managers.")
    if not cfg.get("opa_plan_policy_gate_required", False):
        flag("TFSL-007", "LOW", 5, "Automated OPA/Conftest plan inspection gate is missing before production terraform apply.")

    if score >= 95:
        status = "PASS_TERRAFORM_STATE_LOCKED"
    elif score >= 80:
        status = "WARN_TERRAFORM_STATE_TUNE"
    else:
        status = "FAIL_TERRAFORM_DRIFT_EXPOSED"

    return {
        "domain": "TERRAFORM_STATE_LOCKING_AND_DRIFT",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_jwt_jwks_rotation(cfg):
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

    if not cfg.get("strict_asymmetric_alg_allowlist", False):
        flag("JWKS-001", "CRITICAL", 25, "JWT verifier lacks strict asymmetric alg allowlist (EdDSA/ES256/RS256), exposing alg=none or HS256 key-confusion attacks.")
    if not cfg.get("jku_x5u_inline_jwk_headers_rejected", False):
        flag("JWKS-002", "CRITICAL", 20, "Verifier honors untrusted jku, x5u, or embedded jwk token headers instead of pinning a trusted IdP JWKS URI.")
    if not cfg.get("dual_key_rotation_overlap_window_enabled", False):
        flag("JWKS-003", "HIGH", 15, "Key rotation replaces active signing key without a dual-key JWKS overlap window (>= 2x max access token TTL).")
    if not cfg.get("kid_format_validated_and_pinned", False):
        flag("JWKS-004", "HIGH", 15, "JWT kid header is not strictly validated against an immutable allowlist pattern, risking cache-key or path injection.")
    if int(cfg.get("access_token_ttl_minutes", 120)) > 15:
        flag("JWKS-005", "MEDIUM", 10, "JWT access token TTL exceeds 15-minute ceiling, widening emergency key revocation blast radius.")
    if not cfg.get("jwks_cache_with_cooldown_refresh", False):
        flag("JWKS-006", "MEDIUM", 10, "JWKS client lacks bounded cache TTL with rate-limited cooldown refresh on unknown kid (IdP stampede risk).")
    if not cfg.get("iss_aud_nbf_exp_strictly_verified", False):
        flag("JWKS-007", "LOW", 5, "Verifier does not strictly validate iss, aud, exp, and nbf claims with bounded clock skew (<= 30s).")

    if score >= 95:
        status = "PASS_JWKS_ROTATION_HARDENED"
    elif score >= 80:
        status = "WARN_JWKS_ROTATION_TUNE"
    else:
        status = "FAIL_JWT_VERIFICATION_EXPOSED"

    return {
        "domain": "JWT_JWKS_ASYMMETRIC_ROTATION",
        "version": VERSION,
        "score": score,
        "status": status,
        "finding_count": len(findings),
        "findings": findings,
    }


def run_self_test():
    tf_pass = {
        "remote_state_locking_enforced": True,
        "state_bucket_sse_kms_cmk_enabled": True,
        "state_versioning_and_object_lock_enabled": True,
        "ci_blocks_lock_false_and_force_unlock": True,
        "scheduled_refresh_only_drift_detection": True,
        "ephemeral_write_only_secrets_enforced": True,
        "opa_plan_policy_gate_required": True,
    }
    tf_fail = {
        "remote_state_locking_enforced": False,
        "state_bucket_sse_kms_cmk_enabled": False,
        "state_versioning_and_object_lock_enabled": False,
        "ci_blocks_lock_false_and_force_unlock": False,
        "scheduled_refresh_only_drift_detection": False,
        "ephemeral_write_only_secrets_enforced": False,
        "opa_plan_policy_gate_required": False,
    }
    tf_warn = dict(tf_pass, ephemeral_write_only_secrets_enforced=False, opa_plan_policy_gate_required=False)

    jwks_pass = {
        "strict_asymmetric_alg_allowlist": True,
        "jku_x5u_inline_jwk_headers_rejected": True,
        "dual_key_rotation_overlap_window_enabled": True,
        "kid_format_validated_and_pinned": True,
        "access_token_ttl_minutes": 10,
        "jwks_cache_with_cooldown_refresh": True,
        "iss_aud_nbf_exp_strictly_verified": True,
    }
    jwks_fail = {
        "strict_asymmetric_alg_allowlist": False,
        "jku_x5u_inline_jwk_headers_rejected": False,
        "dual_key_rotation_overlap_window_enabled": False,
        "kid_format_validated_and_pinned": False,
        "access_token_ttl_minutes": 180,
        "jwks_cache_with_cooldown_refresh": False,
        "iss_aud_nbf_exp_strictly_verified": False,
    }
    jwks_warn = dict(jwks_pass, access_token_ttl_minutes=60, iss_aud_nbf_exp_strictly_verified=False)

    r1 = audit_terraform_state_locking(tf_pass)
    r2 = audit_terraform_state_locking(tf_fail)
    r3 = audit_terraform_state_locking(tf_warn)
    r4 = audit_jwt_jwks_rotation(jwks_pass)
    r5 = audit_jwt_jwks_rotation(jwks_fail)
    r6 = audit_jwt_jwks_rotation(jwks_warn)

    checks = [
        ("T1_TF_STATE_PASS", r1["score"] == 100 and r1["status"] == "PASS_TERRAFORM_STATE_LOCKED"),
        ("T2_TF_STATE_FAIL", r2["score"] == 0 and r2["status"] == "FAIL_TERRAFORM_DRIFT_EXPOSED"),
        ("T3_TF_STATE_WARN", r3["score"] == 85 and r3["status"] == "WARN_TERRAFORM_STATE_TUNE"),
        ("T4_JWKS_ROT_PASS", r4["score"] == 100 and r4["status"] == "PASS_JWKS_ROTATION_HARDENED"),
        ("T5_JWKS_ROT_FAIL", r5["score"] == 0 and r5["status"] == "FAIL_JWT_VERIFICATION_EXPOSED"),
        ("T6_JWKS_ROT_WARN", r6["score"] == 85 and r6["status"] == "WARN_JWKS_ROTATION_TUNE"),
    ]
    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS | IacJwksAudit81 v{VERSION} (CLI #51)")
    if passed != len(checks):
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="IacJwksAudit81 v9.1.0 -- Terraform State Locking & JWT/JWKS Rotation CLI")
    parser.add_argument("--self-test", action="store_true", help="Run built-in 6-case verification suite")
    parser.add_argument("--mode", choices=["terraform", "jwks"], default="terraform", help="Audit domain")
    parser.add_argument("--config", help="Path to JSON configuration file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.config:
        parser.error("Provide --config <file.json> or --self-test")
    with open(args.config, "r", encoding="ascii") as f:
        cfg = json.load(f)
    res = audit_terraform_state_locking(cfg) if args.mode == "terraform" else audit_jwt_jwks_rotation(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
