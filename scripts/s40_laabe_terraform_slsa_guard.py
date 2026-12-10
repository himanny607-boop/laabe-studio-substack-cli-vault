#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 40): Terraform State Drift & SLSA Provenance Supply-Chain Auditing
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""LaabeTerraformSLSAGuard -- Zero-Dependency Pure Python 3 Auditor (SARIF 2.1.0).

Published in Laabe Studio Engineering Dispatch Issue #141 (Season 40, April 2028).
Audits Terraform backend/state/plan manifests and SLSA v1.0 build provenance attestations
across 6 production zero-trust rules with zero third-party dependencies.
"""

import argparse
import json
import re
import sys
from typing import Any, Dict, List

TOOL_NAME = "LaabeTerraformSLSAGuard"
TOOL_VERSION = "4.0.0"

RULES = {
    "TFS001": {
        "id": "TFS001",
        "name": "TFSTATE_UNENCRYPTED_BACKEND",
        "level": "error",
        "shortDescription": "Terraform remote backend missing mandatory SSE-KMS encryption.",
        "help": "Set encrypt = true and specify a dedicated customer-managed kms_key_id on the remote state backend.",
    },
    "TFS002": {
        "id": "TFS002",
        "name": "TFSTATE_MISSING_LOCK_TABLE",
        "level": "error",
        "shortDescription": "Terraform remote state backend lacks DynamoDB/native lock enforcement or ran with -lock=false.",
        "help": "Configure dynamodb_table (or use_lockfile) and prohibit -lock=false in CI pipelines.",
    },
    "TFS003": {
        "id": "TFS003",
        "name": "TFSTATE_PLAINTEXT_SECRET_LEAK",
        "level": "error",
        "shortDescription": "Plaintext credential or private key material exposed in Terraform state attributes.",
        "help": "Use ephemeral resources, external Secrets Manager references, and rotate exposed credentials immediately.",
    },
    "TFS004": {
        "id": "TFS004",
        "name": "TFDRIFT_DESTRUCTIVE_REPLACE_UNAPPROVED",
        "level": "error",
        "shortDescription": "Destructive resource replacement detected in plan/drift without signed approval token.",
        "help": "Protect stateful KMS/RDS resources with lifecycle.prevent_destroy and require signed drift approval.",
    },
    "SLSA005": {
        "id": "SLSA005",
        "name": "SLSA_UNSIGNED_BUILD_PROVENANCE",
        "level": "error",
        "shortDescription": "Release artifact lacks valid SLSA v1.0 signed DSSE/Cosign provenance attestation.",
        "help": "Generate isolated SLSA Level 3 provenance and verify keyless/KMS Cosign signatures before deployment.",
    },
    "SLSA006": {
        "id": "SLSA006",
        "name": "SLSA_UNPINNED_BUILDER_DIGEST",
        "level": "warning",
        "shortDescription": "SLSA builder reference or CI reusable workflow is not pinned to an immutable SHA-256/Git commit digest.",
        "help": "Pin every builder_id and workflow ref to an immutable 40-char commit SHA or sha256 digest.",
    },
}

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk_live_[0-9a-zA-Z]{16,}"),
    re.compile(r"whsec_[0-9a-zA-Z]{16,}"),
    re.compile(r"BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY"),
]

SENSITIVE_KEYS = {"password", "master_password", "secret_key", "signing_key", "private_key", "api_token"}


def _walk_secrets(obj: Any, path: str, hits: List[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            nxt = f"{path}.{k}" if path else str(k)
            if str(k).lower() in SENSITIVE_KEYS and isinstance(v, str) and len(v) >= 8 and not v.startswith("${"):
                hits.append(f"{nxt}=<redacted_plaintext_secret>")
            else:
                _walk_secrets(v, nxt, hits)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_secrets(item, f"{path}[{idx}]", hits)
    elif isinstance(obj, str):
        for pat in SECRET_PATTERNS:
            if pat.search(obj):
                hits.append(f"{path}=<matched_secret_pattern>")
                break


def audit_bundle(doc: Dict[str, Any], source_uri: str = "bundle.json") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    def add(rule_id: str, msg: str) -> None:
        findings.append({
            "ruleId": rule_id,
            "level": RULES[rule_id]["level"],
            "message": msg,
            "uri": source_uri,
        })

    backend = doc.get("terraform_backend", {})
    if not backend.get("encrypt", False) or not str(backend.get("kms_key_id", "")).strip():
        add("TFS001", "Remote backend must enable encrypt=true with an explicit kms_key_id.")

    lock_table = str(backend.get("dynamodb_table", "")).strip()
    use_lockfile = bool(backend.get("use_lockfile", False))
    cli_flags = [str(x) for x in doc.get("ci_apply_flags", [])]
    if (not lock_table and not use_lockfile) or any(f.startswith("-lock=false") for f in cli_flags):
        add("TFS002", "State locking is missing or bypassed via -lock=false.")

    secret_hits: List[str] = []
    _walk_secrets(doc.get("state_snapshot", {}), "state_snapshot", secret_hits)
    if secret_hits:
        add("TFS003", f"Detected {len(secret_hits)} plaintext secret(s) in state: {', '.join(secret_hits[:3])}")

    for change in doc.get("plan_changes", []):
        actions = change.get("actions", [])
        if "delete" in actions and "create" in actions:
            critical = change.get("resource_type", "") in {
                "aws_kms_key", "aws_db_instance", "aws_s3_bucket", "google_kms_crypto_key"
            }
            approved = bool(change.get("signed_drift_approval", False))
            if critical and not approved:
                add("TFS004", f"Unapproved destructive replacement on {change.get('address', 'unknown')}.")

    prov = doc.get("slsa_provenance", {})
    pred_type = str(prov.get("predicateType", ""))
    sig_verified = bool(prov.get("cosign_verified", False))
    if not pred_type.startswith("https://slsa.dev/provenance/v1") or not sig_verified:
        add("SLSA005", "Artifact provenance must use SLSA v1.x predicateType with verified Cosign signature.")

    builder_ref = str(prov.get("builder_ref", ""))
    pinned = bool(re.search(r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$", builder_ref))
    if not pinned:
        add("SLSA006", f"Builder reference '{builder_ref}' is not pinned to an immutable 40-char SHA or sha256 digest.")

    return findings


def to_sarif(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    rules_arr = [
        {
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["shortDescription"]},
            "help": {"text": r["help"]},
            "defaultConfiguration": {"level": r["level"]},
        }
        for r in RULES.values()
    ]
    results_arr = [
        {
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["uri"]}}}],
        }
        for f in findings
    ]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def run_self_test() -> int:
    vulnerable = {
        "terraform_backend": {"bucket": "prod-tfstate-vault", "encrypt": False, "kms_key_id": "", "dynamodb_table": ""},
        "ci_apply_flags": ["apply", "-lock=false", "-auto-approve"],
        "state_snapshot": {
            "resources": [
                {"type": "aws_db_instance", "attributes": {"master_password": "ProdLedgerPassword2028!"}},
                {"type": "stripe_webhook", "attributes": {"signing_key": "whsec_9a8b7c6d5e4f3a2b1c0d"}},
            ]
        },
        "plan_changes": [
            {"address": "aws_kms_key.vault_cmk", "resource_type": "aws_kms_key", "actions": ["delete", "create"], "signed_drift_approval": False}
        ],
        "slsa_provenance": {
            "predicateType": "unsigned-draft",
            "cosign_verified": False,
            "builder_ref": "org/workflows/.github/workflows/release.yml@main",
        },
    }
    hardened = {
        "terraform_backend": {
            "bucket": "prod-tfstate-vault",
            "encrypt": True,
            "kms_key_id": "arn:aws:kms:us-west-2:123456789012:key/11112222-3333-4444-5555-666677778888",
            "dynamodb_table": "tf-prod-locks",
        },
        "ci_apply_flags": ["apply", "-lock=true", "signed.tfplan"],
        "state_snapshot": {
            "resources": [
                {"type": "aws_db_instance", "attributes": {"identifier": "ledger-prod", "manage_master_user_password": True}}
            ]
        },
        "plan_changes": [
            {"address": "aws_kms_key.vault_cmk", "resource_type": "aws_kms_key", "actions": ["update"], "signed_drift_approval": True}
        ],
        "slsa_provenance": {
            "predicateType": "https://slsa.dev/provenance/v1",
            "cosign_verified": True,
            "builder_ref": "org/workflows/.github/workflows/release.yml@8f3c2d1e9a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d",
        },
    }

    vuln_findings = audit_bundle(vulnerable, "vulnerable_fixture.json")
    hard_findings = audit_bundle(hardened, "hardened_fixture.json")
    sarif = to_sarif(vuln_findings)

    hit_rules = {f["ruleId"] for f in vuln_findings}
    expected_rules = set(RULES.keys())
    if hit_rules != expected_rules:
        print(f"SELF-TEST FAIL: expected {sorted(expected_rules)}, got {sorted(hit_rules)}", file=sys.stderr)
        return 1
    if len(hard_findings) != 0:
        print(f"SELF-TEST FAIL: false positives on hardened baseline: {hard_findings}", file=sys.stderr)
        return 1
    if sarif.get("version") != "2.1.0" or len(sarif["runs"][0]["tool"]["driver"]["rules"]) != 6:
        print("SELF-TEST FAIL: invalid SARIF 2.1.0 structure", file=sys.stderr)
        return 1

    print(
        f"SELF-TEST PASS: {len(vuln_findings)} findings across {len(hit_rules)}/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Laabe Studio Terraform State/Drift & SLSA v1.0 Auditor")
    parser.add_argument("--input", help="Path to JSON bundle containing terraform_backend, state_snapshot, plan_changes, slsa_provenance")
    parser.add_argument("--sarif-out", help="Optional output path for SARIF 2.1.0 report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in vulnerable + hardened regression suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.input:
        parser.error("Provide --input <file.json> or --self-test")

    with open(args.input, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    findings = audit_bundle(doc, args.input)
    sarif = to_sarif(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fh:
            json.dump(sarif, fh, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    return 1 if any(f["level"] == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
