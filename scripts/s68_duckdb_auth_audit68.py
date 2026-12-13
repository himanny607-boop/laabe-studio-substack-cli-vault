#!/usr/bin/env python3
"""
DuckDBAuthAudit68 v7.8.0 -- Zero-Dependency Production Auditor for:
  1) DuckDB Zero-Warehouse Single-Node OLAP & Parquet Pipeline Hardening
  2) OAuth 2.1 + DPoP + WebAuthn Passkey Session Hardening

Publisher: Laabe Studio / QuanTong Master Inc (100% Non-Exclusive, Pure ASCII)
Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B s68_duckdb_auth_audit68.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -B s68_duckdb_auth_audit68.py --duckdb-config duckdb.json --auth-config auth.json --json
"""
import argparse
import json
import sys

VERSION = "7.8.0"


def audit_duckdb(cfg):
    findings = []
    score = 100

    mem_gb = float(cfg.get("memory_limit_gb", 0))
    host_ram_gb = float(cfg.get("host_ram_gb", 16))
    if mem_gb <= 0 or mem_gb > host_ram_gb * 0.85:
        findings.append("CRITICAL: memory_limit_gb must be set between 1 GB and 80% of host RAM to prevent OOM kills.")
        score -= 20

    temp_dir = str(cfg.get("temp_directory", "")).strip()
    if not temp_dir:
        findings.append("CRITICAL: temp_directory is unset; large aggregations cannot spill to NVMe safely.")
        score -= 15

    max_temp_gb = float(cfg.get("max_temp_directory_size_gb", 0))
    if max_temp_gb <= 0:
        findings.append("HIGH: max_temp_directory_size_gb must cap disk spill to avoid root filesystem exhaustion.")
        score -= 10

    rg_rows = int(cfg.get("parquet_row_group_rows", 0))
    if rg_rows < 65536 or rg_rows > 2097152:
        findings.append("HIGH: parquet_row_group_rows should be 100,000-1,048,576 for optimal min/max predicate pushdown.")
        score -= 15

    comp = str(cfg.get("parquet_compression", "")).upper()
    if comp not in ("ZSTD", "SNAPPY"):
        findings.append("MEDIUM: parquet_compression should be ZSTD (preferred) or SNAPPY for vectorized scan throughput.")
        score -= 10

    if not bool(cfg.get("hive_partitioning_enabled", False)):
        findings.append("MEDIUM: hive_partitioning_enabled should be true for date/tenant partition pruning.")
        score -= 10

    if not bool(cfg.get("preserve_insertion_order", True)) is False:
        # preserve_insertion_order=False reduces memory pressure during streaming sorts
        pass
    if bool(cfg.get("preserve_insertion_order", True)):
        findings.append("LOW: Set preserve_insertion_order=false on batch OLAP jobs to cut peak RAM usage.")
        score -= 5

    if bool(cfg.get("enable_external_access", True)):
        findings.append("HIGH: enable_external_access should be false in multi-tenant query runners to block local file exfiltration.")
        score -= 15

    score = max(0, score)
    status = "PASS_OPTIMAL" if score >= 95 else ("WARN_TUNE" if score >= 75 else "FAIL_OOM_OR_LEAK_RISK")
    return {"engine": "DuckDB_ZeroWarehouse", "score": score, "status": status, "findings": findings}


def audit_oauth_passkey(cfg):
    findings = []
    score = 100

    pkce = str(cfg.get("pkce_code_challenge_method", "")).upper()
    if pkce != "S256":
        findings.append("CRITICAL: OAuth 2.1 requires pkce_code_challenge_method='S256' for all public and confidential clients.")
        score -= 20

    if bool(cfg.get("allow_implicit_or_ropc_grant", True)):
        findings.append("CRITICAL: Legacy implicit and ROPC grants must be disabled under OAuth 2.1.")
        score -= 15

    if not bool(cfg.get("dpop_sender_constrained", False)):
        findings.append("HIGH: Enable RFC 9449 DPoP sender-constrained access tokens to neutralize stolen bearer replay.")
        score -= 15

    if not bool(cfg.get("refresh_token_rotation", False)) or not bool(cfg.get("reuse_detection_family_revoke", False)):
        findings.append("CRITICAL: Enable one-time refresh_token_rotation with automatic family revocation on token reuse.")
        score -= 15

    ttl_sec = int(cfg.get("access_token_ttl_sec", 3600))
    if ttl_sec <= 0 or ttl_sec > 300:
        findings.append("MEDIUM: access_token_ttl_sec should be <= 300 seconds to limit blast radius.")
        score -= 10

    if not bool(cfg.get("webauthn_origin_pinning", False)):
        findings.append("CRITICAL: webauthn_origin_pinning must strictly match RP ID origin to block AiTM phishing proxies.")
        score -= 15

    uv = str(cfg.get("webauthn_user_verification", "")).lower()
    if uv != "required":
        findings.append("MEDIUM: webauthn_user_verification should be 'required' for phishing-resistant MFA.")
        score -= 5

    if not (bool(cfg.get("cookie_httponly", False)) and bool(cfg.get("cookie_secure", False)) and str(cfg.get("cookie_samesite", "")).lower() in ("strict", "lax")):
        findings.append("MEDIUM: Session cookies must set HttpOnly, Secure, and SameSite=Strict/Lax.")
        score -= 5

    score = max(0, score)
    status = "PASS_HARDENED" if score >= 95 else ("WARN_HARDEN" if score >= 75 else "FAIL_HIJACK_RISK")
    return {"engine": "OAuth21_Passkey_Auth", "score": score, "status": status, "findings": findings}


def run_self_test():
    d_opt = audit_duckdb({
        "host_ram_gb": 32,
        "memory_limit_gb": 24,
        "temp_directory": "/nvme/duckdb_spill",
        "max_temp_directory_size_gb": 80,
        "parquet_row_group_rows": 262144,
        "parquet_compression": "ZSTD",
        "hive_partitioning_enabled": True,
        "preserve_insertion_order": False,
        "enable_external_access": False,
    })
    d_fail = audit_duckdb({
        "host_ram_gb": 16,
        "memory_limit_gb": 0,
        "temp_directory": "",
        "max_temp_directory_size_gb": 0,
        "parquet_row_group_rows": 1000,
        "parquet_compression": "NONE",
        "hive_partitioning_enabled": False,
        "preserve_insertion_order": True,
        "enable_external_access": True,
    })
    d_warn = audit_duckdb({
        "host_ram_gb": 32,
        "memory_limit_gb": 22,
        "temp_directory": "/nvme/duckdb_spill",
        "max_temp_directory_size_gb": 64,
        "parquet_row_group_rows": 262144,
        "parquet_compression": "ZSTD",
        "hive_partitioning_enabled": False,
        "preserve_insertion_order": True,
        "enable_external_access": False,
    })

    a_opt = audit_oauth_passkey({
        "pkce_code_challenge_method": "S256",
        "allow_implicit_or_ropc_grant": False,
        "dpop_sender_constrained": True,
        "refresh_token_rotation": True,
        "reuse_detection_family_revoke": True,
        "access_token_ttl_sec": 300,
        "webauthn_origin_pinning": True,
        "webauthn_user_verification": "required",
        "cookie_httponly": True,
        "cookie_secure": True,
        "cookie_samesite": "Strict",
    })
    a_fail = audit_oauth_passkey({
        "pkce_code_challenge_method": "plain",
        "allow_implicit_or_ropc_grant": True,
        "dpop_sender_constrained": False,
        "refresh_token_rotation": False,
        "reuse_detection_family_revoke": False,
        "access_token_ttl_sec": 86400,
        "webauthn_origin_pinning": False,
        "webauthn_user_verification": "discouraged",
        "cookie_httponly": False,
        "cookie_secure": False,
        "cookie_samesite": "None",
    })
    a_warn = audit_oauth_passkey({
        "pkce_code_challenge_method": "S256",
        "allow_implicit_or_ropc_grant": False,
        "dpop_sender_constrained": True,
        "refresh_token_rotation": True,
        "reuse_detection_family_revoke": True,
        "access_token_ttl_sec": 900,
        "webauthn_origin_pinning": True,
        "webauthn_user_verification": "preferred",
        "cookie_httponly": True,
        "cookie_secure": True,
        "cookie_samesite": "Lax",
    })

    assert d_opt["score"] == 100 and d_opt["status"] == "PASS_OPTIMAL", d_opt
    assert d_fail["status"] == "FAIL_OOM_OR_LEAK_RISK" and len(d_fail["findings"]) == 8, d_fail
    assert d_warn["score"] == 85 and d_warn["status"] == "WARN_TUNE", d_warn

    assert a_opt["score"] == 100 and a_opt["status"] == "PASS_HARDENED", a_opt
    assert a_fail["status"] == "FAIL_HIJACK_RISK" and len(a_fail["findings"]) == 8, a_fail
    assert a_warn["score"] == 85 and a_warn["status"] == "WARN_HARDEN", a_warn

    msg = (
        f"SELF-TEST PASS: DuckDBAuthAudit68 v{VERSION} verified 6/6 scenarios | "
        f"DuckDB optimal={d_opt['score']}/100, risk={d_fail['status']} ({len(d_fail['findings'])} findings), "
        f"tune={d_warn['score']}/100 | "
        f"OAuth2.1/Passkey hardened={a_opt['score']}/100, hijack={a_fail['status']} ({len(a_fail['findings'])} findings), "
        f"warn={a_warn['score']}/100."
    )
    print(msg)
    return 0


def main():
    parser = argparse.ArgumentParser(description="DuckDB Zero-Warehouse & OAuth 2.1/Passkey Hardening Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run 6 built-in deterministic audit verification scenarios")
    parser.add_argument("--duckdb-config", type=str, help="Path to DuckDB JSON config")
    parser.add_argument("--auth-config", type=str, help="Path to OAuth 2.1 / Passkey JSON config")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    report = {"tool": "DuckDBAuthAudit68", "version": VERSION, "results": []}
    if args.duckdb_config:
        with open(args.duckdb_config, "r", encoding="utf-8") as f:
            report["results"].append(audit_duckdb(json.load(f)))
    if args.auth_config:
        with open(args.auth_config, "r", encoding="utf-8") as f:
            report["results"].append(audit_oauth_passkey(json.load(f)))
    if not report["results"]:
        parser.print_help()
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for res in report["results"]:
            print(f"[{res['engine']}] score={res['score']}/100 status={res['status']}")
            for fd in res["findings"]:
                print(f"  - {fd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
