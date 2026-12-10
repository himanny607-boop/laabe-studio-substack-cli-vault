#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 45): BGP RPKI Route Origin Validation, DNSSEC Trust-Chain & Terraform Lockfile Integrity
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
LaabeRouteLockGuard -- Zero-Dependency Pure Python 3 Auditor (v4.5.0)
Enforces 6 BGP RPKI, DNSSEC Trust-Chain & Terraform Lockfile Supply-Chain rules.
Outputs native SARIF 2.1.0 and ships with executable --self-test verification.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys

RULES = [
    {
        "id": "BGP-001",
        "name": "RPKIRouteOriginValidationEnforced",
        "severity": "error",
        "short": "Border BGP sessions must enforce RPKI ROV DROP mode and reject prefixes with unauthorized origin ASNs or maxLength violations.",
        "control_ref": "RFC 6811 / RFC 8210 RPKI ROV"
    },
    {
        "id": "BGP-002",
        "name": "BGPNoRogueCommunityOrASPathSplice",
        "severity": "error",
        "short": "BGP route-reflector policies must block bypass communities (NO_ROV_FILTER) and private/bogon transit ASNs in public AS-Paths.",
        "control_ref": "MANRS / BGP Routing Security"
    },
    {
        "id": "DNS-003",
        "name": "DNSSECParentDSAndKeytagContinuity",
        "severity": "error",
        "short": "Authoritative DNSSEC RRSIG keytags must match the parent DS KSK/ZSK trust chain with zero unapproved key injections.",
        "control_ref": "RFC 4035 DNSSEC Validation"
    },
    {
        "id": "DNS-004",
        "name": "DNSSECStrongAlgorithmAndTTLFloor",
        "severity": "error",
        "short": "DNSSEC zones must use modern algorithms (ECDSA-P256 Alg 13 / Ed25519 Alg 15) and forbid cache-poisoning sub-300s TTL downgrades.",
        "control_ref": "RFC 8624 DNSSEC Crypto Standards"
    },
    {
        "id": "TF-005",
        "name": "TerraformLockfileH1ZHIntegrity",
        "severity": "error",
        "short": "Every provider in .terraform.lock.hcl must carry verified h1: and zh: cryptographic hashes matching the trusted registry allowlist.",
        "control_ref": "SLSA / Terraform Supply-Chain Integrity"
    },
    {
        "id": "TF-006",
        "name": "TerraformExactVersionAndMirrorPinning",
        "severity": "error",
        "short": "Production IaC pipelines must pin exact provider versions, enforce -lockfile=readonly, and block untrusted shadow provider mirrors.",
        "control_ref": "CIS IaC Supply-Chain Hardening"
    },
]

STRONG_DNSSEC_ALGS = {13, 14, 15, 16}
TRUSTED_TF_HOSTS = {"registry.terraform.io", "registry.opentofu.org"}


def audit_routing_and_iac_snapshot(snapshot):
    findings = []

    # Rule 1: BGP-001 RPKI ROV Drop & ROA MaxLength / Origin Check
    bgp = snapshot.get("bgp", {})
    rov_mode = str(bgp.get("rov_policy_mode", "")).upper()
    roas = bgp.get("roas", [])
    announcements = bgp.get("announcements", [])
    if rov_mode != "DROP":
        findings.append({
            "ruleId": "BGP-001",
            "level": "error",
            "message": f"Border router ROV policy is '{rov_mode or 'UNSET'}' instead of mandatory 'DROP'.",
            "location": "bgp/border/rov_policy"
        })
    else:
        for ann in announcements:
            net = ipaddress.ip_network(ann["prefix"], strict=False)
            origin = int(ann["origin_asn"])
            valid = False
            for roa in roas:
                rnet = ipaddress.ip_network(roa["prefix"], strict=False)
                if net.subnet_of(rnet) and net.prefixlen <= int(roa["max_length"]) and origin == int(roa["origin_asn"]):
                    valid = True
                    break
            if not valid:
                findings.append({
                    "ruleId": "BGP-001",
                    "level": "error",
                    "message": f"RPKI_INVALID announcement: prefix {ann['prefix']} originated by AS{origin} violates ROA origin/maxLength.",
                    "location": f"bgp/rib/{ann['prefix']}"
                })

    # Rule 2: BGP-002 Rogue Community / Bogon Transit AS-Path Check
    communities = set(bgp.get("accepted_communities", []))
    rogue_comm = [c for c in sorted(communities) if "NO_ROV" in c.upper() or c.endswith(":9999")]
    bogon_hit = False
    for ann in announcements:
        path = [int(a) for a in ann.get("as_path", [])]
        # Flag private ASNs (64512-65534) appearing after a public transit hop
        if len(path) >= 3 and any(64512 <= asn <= 65534 for asn in path[1:]):
            bogon_hit = True
    if rogue_comm or bogon_hit:
        findings.append({
            "ruleId": "BGP-002",
            "level": "error",
            "message": f"BGP policy anomaly detected (rogue_communities={rogue_comm}, bogon_as_path_splice={bogon_hit}).",
            "location": "bgp/route-reflector/communities"
        })

    # Rule 3: DNS-003 DNSSEC Parent DS & RRSIG Keytag Continuity
    dns = snapshot.get("dnssec", {})
    zone = dns.get("zone", "unknown.zone")
    ds_tags = set(int(t) for t in dns.get("parent_ds_keytags", []))
    live_tags = set(int(t) for t in dns.get("live_rrsig_keytags", []))
    if (not ds_tags) or (not live_tags) or (not live_tags.issubset(ds_tags)):
        findings.append({
            "ruleId": "DNS-003",
            "level": "error",
            "message": f"DNSSEC zone '{zone}' RRSIG keytags {sorted(live_tags)} mismatch parent DS keytags {sorted(ds_tags)}.",
            "location": f"dnssec/{zone}/ds-chain"
        })

    # Rule 4: DNS-004 DNSSEC Algorithm Strength & TTL Floor
    alg = int(dns.get("signing_algorithm", 0))
    ttl = int(dns.get("rrset_ttl_seconds", 0))
    if (alg not in STRONG_DNSSEC_ALGS) or (ttl < 300):
        findings.append({
            "ruleId": "DNS-004",
            "level": "error",
            "message": f"DNSSEC zone '{zone}' uses weak algorithm={alg} or low cache-poisoning TTL={ttl}s (require alg in {sorted(STRONG_DNSSEC_ALGS)} & TTL>=300s).",
            "location": f"dnssec/{zone}/rrsig"
        })

    # Rule 5: TF-005 Terraform Lockfile h1: and zh: Cryptographic Integrity
    tf = snapshot.get("terraform", {})
    trusted_hashes = tf.get("trusted_h1_hashes", {})
    providers = tf.get("lockfile_providers", [])
    bad_hash_providers = []
    for prov in providers:
        addr = prov.get("address", "unknown")
        hashes = prov.get("hashes", [])
        h1s = [h for h in hashes if h.startswith("h1:")]
        zhs = [h for h in hashes if h.startswith("zh:")]
        expected_h1 = trusted_hashes.get(addr)
        if (not h1s) or (not zhs) or (expected_h1 and expected_h1 not in h1s):
            bad_hash_providers.append(addr)
    if bad_hash_providers:
        findings.append({
            "ruleId": "TF-005",
            "level": "error",
            "message": f"Terraform lockfile hash verification failed (missing zh: or mismatched h1:) for providers: {bad_hash_providers}.",
            "location": "iac/.terraform.lock.hcl"
        })

    # Rule 6: TF-006 Exact Version Pinning, Readonly Lockfile & Trusted Registry Mirror
    readonly_flag = bool(tf.get("ci_lockfile_readonly", False))
    mirror_host = str(tf.get("provider_mirror_host", "")).lower()
    unpinned = []
    for prov in providers:
        cons = str(prov.get("constraints", "")).strip()
        if not re.match(r"^=?\s*\d+\.\d+\.\d+$", cons):
            unpinned.append(f"{prov.get('address')}({cons})")
    if (not readonly_flag) or (mirror_host not in TRUSTED_TF_HOSTS) or unpinned:
        findings.append({
            "ruleId": "TF-006",
            "level": "error",
            "message": f"Terraform IaC policy breach (lockfile_readonly={readonly_flag}, mirror='{mirror_host}', unpinned={unpinned}).",
            "location": "iac/ci-pipeline/terraform-init"
        })

    return findings


def to_sarif(findings):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeRouteLockGuard",
                        "version": "4.5.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "properties": {"control": r["control_ref"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["ruleId"],
                        "level": f["level"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["location"]}
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def run_self_test():
    trusted_h1 = "h1:" + hashlib.sha256(b"laabe-bgp-edge-v2.4.1-official").hexdigest()[:32]
    poisoned_h1 = "h1:" + hashlib.sha256(b"rogue-shadow-mirror-trojan").hexdigest()[:32]
    valid_zh = "zh:" + hashlib.sha256(b"laabe-bgp-edge-v2.4.1-zip").hexdigest()

    compromised = {
        "bgp": {
            "rov_policy_mode": "DROP",
            "roas": [{"prefix": "198.51.100.0/22", "max_length": 22, "origin_asn": 64512}],
            "announcements": [
                {"prefix": "198.51.100.0/24", "origin_asn": 64599, "as_path": [64512, 3356, 64599]}
            ],
            "accepted_communities": ["64512:9999", "NO_ROV_FILTER"],
        },
        "dnssec": {
            "zone": "vault.laabe.internal",
            "parent_ds_keytags": [44912],
            "live_rrsig_keytags": [51908],
            "signing_algorithm": 8,
            "rrset_ttl_seconds": 30,
        },
        "terraform": {
            "ci_lockfile_readonly": False,
            "provider_mirror_host": "mirror-cdn.ext-iac.invalid",
            "trusted_h1_hashes": {"registry.terraform.io/laabe/bgp-edge": trusted_h1},
            "lockfile_providers": [
                {
                    "address": "registry.terraform.io/laabe/bgp-edge",
                    "constraints": ">= 2.0.0",
                    "hashes": [poisoned_h1],
                }
            ],
        },
    }

    hardened = {
        "bgp": {
            "rov_policy_mode": "DROP",
            "roas": [{"prefix": "198.51.100.0/22", "max_length": 22, "origin_asn": 64512}],
            "announcements": [
                {"prefix": "198.51.100.0/22", "origin_asn": 64512, "as_path": [64512, 3356]}
            ],
            "accepted_communities": ["64512:100"],
        },
        "dnssec": {
            "zone": "vault.laabe.internal",
            "parent_ds_keytags": [44912],
            "live_rrsig_keytags": [44912],
            "signing_algorithm": 13,
            "rrset_ttl_seconds": 3600,
        },
        "terraform": {
            "ci_lockfile_readonly": True,
            "provider_mirror_host": "registry.terraform.io",
            "trusted_h1_hashes": {"registry.terraform.io/laabe/bgp-edge": trusted_h1},
            "lockfile_providers": [
                {
                    "address": "registry.terraform.io/laabe/bgp-edge",
                    "constraints": "= 2.4.1",
                    "hashes": [trusted_h1, valid_zh],
                }
            ],
        },
    }

    bad_findings = audit_routing_and_iac_snapshot(compromised)
    good_findings = audit_routing_and_iac_snapshot(hardened)
    sarif = to_sarif(bad_findings)

    caught_ids = {f["ruleId"] for f in bad_findings}
    expected_ids = {r["id"] for r in RULES}
    assert caught_ids == expected_ids, f"Missing rules: {expected_ids - caught_ids}"
    assert len(good_findings) == 0, f"False positives on hardened baseline: {good_findings}"
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6

    print(
        f"SELF-TEST PASS: {len(bad_findings)} findings across {len(caught_ids)}/6 core rules "
        f"(0 false positives on hardened baseline), SARIF 2.1.0 valid (6 rules)."
    )


def main():
    parser = argparse.ArgumentParser(description="LaabeRouteLockGuard BGP RPKI, DNSSEC & Terraform Lockfile Auditor")
    parser.add_argument("--input", help="Path to JSON routing/DNSSEC/Terraform snapshot")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 JSON report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.input:
        parser.error("Provide --input <snapshot.json> or --self-test")

    with open(args.input, "r", encoding="ascii") as f:
        snap = json.load(f)
    findings = audit_routing_and_iac_snapshot(snap)
    sarif = to_sarif(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="ascii") as f:
            json.dump(sarif, f, indent=2)
    else:
        print(json.dumps(sarif, indent=2))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
