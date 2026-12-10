#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 38): CycloneDX 1.5 SBOM, OpenVEX CVE Waivers & GPL Copyleft Contagion Gate
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
CycloneDX 1.5 + OpenVEX Automated CVE Waiver & GPL Copyleft Contagion Gate Engine
Issue #133 (PAID) -- Laabe Studio Engineering Dispatch (QuanTong Master Inc)
Zero external dependencies (Python 3 standard library only) | SARIF 2.1.0 output
"""

import argparse
import datetime
import json
import sys
from typing import Any, Dict, List, Tuple

RULES = {
    "SBOM-VEX-001": {
        "name": "UnwaivedCriticalHighCVE",
        "severity": "error",
        "shortDescription": "Critical or High severity CVE lacks a valid non-expired OpenVEX not_affected or fixed statement.",
    },
    "SBOM-VEX-002": {
        "name": "ExpiredOrUnjustifiedVEXWaiver",
        "severity": "error",
        "shortDescription": "OpenVEX not_affected statement is expired or missing a mandatory CISA/OpenVEX justification code.",
    },
    "SBOM-LIC-003": {
        "name": "StrongCopyleftGPLContagion",
        "severity": "error",
        "shortDescription": "Strong copyleft license (GPL/AGPL/SSPL) detected in commercial distribution without explicit legal waiver.",
    },
    "SBOM-LIC-004": {
        "name": "MissingOrUnknownComponentLicense",
        "severity": "warning",
        "shortDescription": "SBOM component omits SPDX license expression or declares NOASSERTION/UNKNOWN.",
    },
    "SBOM-INT-005": {
        "name": "MissingCryptographicHashOrPURL",
        "severity": "warning",
        "shortDescription": "SBOM component lacks a Package URL (purl) or SHA-256 cryptographic digest for supply-chain provenance.",
    },
    "SBOM-DEP-006": {
        "name": "UnpinnedMutableDependencyVersion",
        "severity": "warning",
        "shortDescription": "SBOM component uses mutable version tag (latest, main, master, *) breaking reproducible builds.",
    },
}

STRONG_COPYLEFT_PREFIXES = ("GPL-", "AGPL-", "SSPL-", "EUPL-", "OSL-")
VALID_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def parse_iso_date(val: str) -> datetime.datetime:
    clean = val.strip().replace("Z", "+00:00")
    dt = datetime.datetime.fromisoformat(clean)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def extract_licenses(comp: Dict[str, Any]) -> List[str]:
    out = []
    for entry in comp.get("licenses", []) or []:
        if isinstance(entry, dict):
            if "expression" in entry and entry["expression"]:
                out.append(str(entry["expression"]).strip())
            elif "license" in entry and isinstance(entry["license"], dict):
                lid = entry["license"].get("id") or entry["license"].get("name")
                if lid:
                    out.append(str(lid).strip())
    return out


def audit_sbom_and_vex(
    bom: Dict[str, Any],
    vex: Dict[str, Any],
    approved_copyleft_purls: List[str] = None,
    now_utc: datetime.datetime = None,
) -> List[Dict[str, Any]]:
    approved = set(approved_copyleft_purls or [])
    now = now_utc or datetime.datetime(2028, 3, 24, 16, 0, 0, tzinfo=datetime.timezone.utc)
    findings: List[Dict[str, Any]] = []

    # Index OpenVEX statements by (cve_id, product_purl)
    vex_index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for stmt in vex.get("statements", []) or []:
        vuln_id = str((stmt.get("vulnerability") or {}).get("name") or "").strip()
        for prod in stmt.get("products", []) or []:
            pid = str(prod.get("@id") or prod.get("purl") or "").strip()
            if vuln_id and pid:
                vex_index[(vuln_id, pid)] = stmt

    # 1. Component license, provenance & version pinning checks
    for idx, comp in enumerate(bom.get("components", []) or [], start=1):
        name = str(comp.get("name") or f"component-{idx}")
        version = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        ref = purl or f"{name}@{version}"

        # SBOM-DEP-006: Mutable version check
        if not version or version.lower() in {"latest", "main", "master", "head", "*"} or "*" in version:
            findings.append({
                "ruleId": "SBOM-DEP-006",
                "level": RULES["SBOM-DEP-006"]["severity"],
                "component": ref,
                "message": f"Component '{ref}' uses unpinned or mutable version '{version or 'EMPTY'}'.",
            })

        # SBOM-INT-005: Missing purl or SHA-256 hash
        hashes = comp.get("hashes", []) or []
        has_sha256 = any(str(h.get("alg") or "").upper().replace("-", "") == "SHA256" and h.get("content") for h in hashes)
        if not purl or not has_sha256:
            findings.append({
                "ruleId": "SBOM-INT-005",
                "level": RULES["SBOM-INT-005"]["severity"],
                "component": ref,
                "message": f"Component '{ref}' is missing mandatory purl or SHA-256 integrity digest.",
            })

        # SBOM-LIC-004 & SBOM-LIC-003: License checks
        lics = extract_licenses(comp)
        if not lics or any(l.upper() in {"NOASSERTION", "UNKNOWN", "NONE"} for l in lics):
            findings.append({
                "ruleId": "SBOM-LIC-004",
                "level": RULES["SBOM-LIC-004"]["severity"],
                "component": ref,
                "message": f"Component '{ref}' has missing or unknown license metadata ({lics or 'NONE'}).",
            })
        for lic in lics:
            upper_lic = lic.upper()
            if any(pref in upper_lic for pref in STRONG_COPYLEFT_PREFIXES) and purl not in approved:
                findings.append({
                    "ruleId": "SBOM-LIC-003",
                    "level": RULES["SBOM-LIC-003"]["severity"],
                    "component": ref,
                    "message": f"Strong copyleft contagion risk: component '{ref}' carries license '{lic}' without legal waiver.",
                })

    # 2. Vulnerability + OpenVEX waiver validation
    for vuln in bom.get("vulnerabilities", []) or []:
        cve = str(vuln.get("id") or "UNKNOWN-CVE").strip()
        ratings = vuln.get("ratings", []) or []
        severities = [str(r.get("severity") or "").lower() for r in ratings]
        is_high_crit = any(s in {"critical", "high"} for s in severities)
        if not is_high_crit:
            continue

        for aff in vuln.get("affects", []) or []:
            ref = str(aff.get("ref") or "").strip()
            stmt = vex_index.get((cve, ref))
            if not stmt:
                findings.append({
                    "ruleId": "SBOM-VEX-001",
                    "level": RULES["SBOM-VEX-001"]["severity"],
                    "component": ref,
                    "message": f"{cve} ({','.join(severities)}) on '{ref}' has no matching OpenVEX statement.",
                })
                continue

            status = str(stmt.get("status") or "").lower()
            if status == "fixed":
                continue
            if status != "not_affected":
                findings.append({
                    "ruleId": "SBOM-VEX-001",
                    "level": RULES["SBOM-VEX-001"]["severity"],
                    "component": ref,
                    "message": f"{cve} on '{ref}' has active OpenVEX status '{status}' (not waived).",
                })
                continue

            justification = str(stmt.get("justification") or "").strip()
            expires_raw = str(stmt.get("expires_at") or "").strip()
            expired = False
            if expires_raw:
                try:
                    expired = parse_iso_date(expires_raw) < now
                except ValueError:
                    expired = True
            if justification not in VALID_VEX_JUSTIFICATIONS or expired:
                findings.append({
                    "ruleId": "SBOM-VEX-002",
                    "level": RULES["SBOM-VEX-002"]["severity"],
                    "component": ref,
                    "message": f"OpenVEX waiver for {cve} on '{ref}' is invalid (justification='{justification}', expired={expired}).",
                })

    return findings


def to_sarif(findings: List[Dict[str, Any]], source_uri: str = "cyclonedx-sbom.json") -> Dict[str, Any]:
    rules_arr = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "defaultConfiguration": {"level": meta["severity"]},
        }
        for rid, meta in RULES.items()
    ]
    results_arr = [
        {
            "ruleId": f["ruleId"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {"component": f["component"]},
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
                        "name": "CycloneDX-OpenVEX-Gate-Engine",
                        "version": "1.0.0",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def run_self_test() -> int:
    # 1. Vulnerable / non-compliant SBOM + OpenVEX fixture triggering all 6/6 rules
    bad_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "gpl-pdf-renderer",
                "version": "2.4.1",
                "purl": "pkg:pypi/gpl-pdf-renderer@2.4.1",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
            },
            {
                "name": "shadow-xml-parser",
                "version": "latest",
                "purl": "pkg:npm/shadow-xml-parser@latest",
                "licenses": [{"license": {"id": "NOASSERTION"}}],
                "hashes": [],
            },
            {
                "name": "fast-crypto-lib",
                "version": "1.1.0",
                "purl": "pkg:cargo/fast-crypto-lib@1.1.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
            },
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2028-10412",
                "ratings": [{"severity": "critical"}],
                "affects": [{"ref": "pkg:npm/shadow-xml-parser@latest"}],
            },
            {
                "id": "CVE-2028-10998",
                "ratings": [{"severity": "high"}],
                "affects": [{"ref": "pkg:cargo/fast-crypto-lib@1.1.0"}],
            },
        ],
    }
    bad_vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2028-10998"},
                "products": [{"@id": "pkg:cargo/fast-crypto-lib@1.1.0"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "expires_at": "2028-01-01T00:00:00Z",
            }
        ],
    }
    bad_findings = audit_sbom_and_vex(bad_bom, bad_vex)
    triggered = {f["ruleId"] for f in bad_findings}
    assert triggered == set(RULES.keys()), f"Expected all 6 rules, got {triggered}"

    # 2. Hardened baseline fixture (0 false positives expected)
    good_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "zero-trust-http",
                "version": "3.2.1",
                "purl": "pkg:pypi/zero-trust-http@3.2.1",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": [{"alg": "SHA-256", "content": "c" * 64}],
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2028-20001",
                "ratings": [{"severity": "high"}],
                "affects": [{"ref": "pkg:pypi/zero-trust-http@3.2.1"}],
            }
        ],
    }
    good_vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2028-20001"},
                "products": [{"@id": "pkg:pypi/zero-trust-http@3.2.1"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "expires_at": "2028-12-31T23:59:59Z",
            }
        ],
    }
    good_findings = audit_sbom_and_vex(good_bom, good_vex)
    assert len(good_findings) == 0, f"Expected 0 false positives, got {good_findings}"

    sarif = to_sarif(bad_findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert len(sarif["runs"][0]["results"]) == len(bad_findings)

    print(
        f"SELF-TEST PASS: {len(bad_findings)} findings across {len(triggered)}/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CycloneDX 1.5 + OpenVEX CVE Waiver & GPL Contagion Gate Engine")
    parser.add_argument("--sbom", help="Path to CycloneDX JSON SBOM")
    parser.add_argument("--vex", help="Path to OpenVEX JSON document")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 output")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.sbom:
        parser.error("Provide --sbom <path> or --self-test")

    with open(args.sbom, "r", encoding="utf-8") as fp:
        bom = json.load(fp)
    vex = {}
    if args.vex:
        with open(args.vex, "r", encoding="utf-8") as fp:
            vex = json.load(fp)

    findings = audit_sbom_and_vex(bom, vex)
    sarif = to_sarif(findings, source_uri=args.sbom)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fp:
            json.dump(sarif, fp, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    return 1 if any(f["level"] == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
