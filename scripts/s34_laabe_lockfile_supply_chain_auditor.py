#!/usr/bin/env python3
# ==============================================================================
# Laabe Studio Substack CLI Vault — Open-Source Single-File Security Auditor
# Substack Deep-Dive Column (Season 34): Multi-Ecosystem Lockfile Typosquatting & SHA Hash Integrity Verification
# Read the full architecture essay, threat model & remediation playbook:
#   Substack Newsletter : https://laabestudio.substack.com/
#   292 Free DevTools   : https://himanny607-boop.github.io/laabe-studio-site/
#   Enterprise Vault    : https://laabe-studio.pages.dev/
# License: MIT (Open-Source CLI Companion Edition; excludes full newsletter prose)
# ==============================================================================
"""
lockfile_supply_chain_auditor.py
Zero-Dependency Pure Python 3 Multi-Ecosystem Lockfile Typosquatting & Hash Integrity Scanner
Supports: package-lock.json (npm), requirements.txt (PyPI), Cargo.lock (Rust), go.sum (Go)
Outputs: Human summary + SARIF 2.1.0 JSON
Laabe Studio (QuanTong Master Inc) | Substack Issue #117 (Season 34, PAID)
"""
import argparse
import json
import re
import sys

POPULAR_PACKAGES = {
    "npm": [
        "lodash", "express", "react", "axios", "chalk", "typescript",
        "webpack", "next", "eslint", "prettier", "dotenv", "jsonwebtoken",
        "supabase", "postgres", "zod", "tailwindcss", "vite", "commander",
    ],
    "pypi": [
        "requests", "urllib3", "numpy", "pandas", "fastapi", "pydantic",
        "django", "flask", "cryptography", "boto3", "psycopg2", "sqlalchemy",
        "pillow", "pytest", "httpx", "pyyaml", "uvicorn", "celery",
    ],
    "cargo": [
        "serde", "tokio", "reqwest", "clap", "rand", "anyhow",
        "thiserror", "axum", "sqlx", "tracing", "hyper", "chrono",
    ],
    "go": [
        "github.com/gin-gonic/gin", "github.com/stretchr/testify",
        "github.com/spf13/cobra", "github.com/golang-jwt/jwt",
        "github.com/jackc/pgx", "golang.org/x/crypto",
    ],
}

RULES = [
    {
        "id": "SC001",
        "name": "LockfileTyposquattingSuspect",
        "severity": "error",
        "shortDescription": "Package name is within edit distance 1-2 or visual confusable of a high-value package.",
    },
    {
        "id": "SC002",
        "name": "MissingCryptographicIntegrityHash",
        "severity": "error",
        "shortDescription": "Lockfile dependency entry lacks a pinned cryptographic integrity digest.",
    },
    {
        "id": "SC003",
        "name": "WeakLegacyHashAlgorithm",
        "severity": "warning",
        "shortDescription": "Dependency integrity digest uses deprecated SHA-1 or MD5 instead of SHA-256/SHA-512.",
    },
    {
        "id": "SC004",
        "name": "InsecureNonHttpsRegistryUrl",
        "severity": "error",
        "shortDescription": "Dependency resolved URL uses plaintext HTTP or an untrusted direct archive mirror.",
    },
    {
        "id": "SC005",
        "name": "UnpinnedFloatingVersionSpec",
        "severity": "warning",
        "shortDescription": "Dependency omits exact version pinning (==) or uses wildcard/git branch specifiers.",
    },
    {
        "id": "SC006",
        "name": "DependencyConfusionUnscopedPrivateName",
        "severity": "warning",
        "shortDescription": "Unscoped internal-looking package name exposed to public registry dependency confusion.",
    },
]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_confusables(name: str) -> str:
    trans = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "_": "-"})
    return name.lower().translate(trans)


def check_typosquat(ecosystem: str, pkg_name: str):
    clean = pkg_name.lower().strip()
    if "/" in clean and ecosystem == "npm":
        clean = clean.split("/")[-1]
    norm = normalize_confusables(clean)
    for popular in POPULAR_PACKAGES.get(ecosystem, []):
        pop_l = popular.lower()
        if clean == pop_l:
            return None
        dist = levenshtein(clean, pop_l)
        if 1 <= dist <= 2 and len(clean) >= 4:
            return f"Package '{pkg_name}' is edit-distance {dist} from popular {ecosystem} package '{popular}'."
        if norm == normalize_confusables(pop_l) and clean != pop_l:
            return f"Package '{pkg_name}' uses confusable character substitution mimicking '{popular}'."
    return None


def check_internal_confusion(pkg_name: str):
    lower = pkg_name.lower()
    if lower.startswith("@"):
        return None
    internal_markers = ("internal-", "corp-", "private-", "-internal", "-corp-auth", "acme-core")
    for mk in internal_markers:
        if mk in lower:
            return f"Unscoped internal-looking package '{pkg_name}' is vulnerable to public registry dependency confusion."
    return None


def scan_npm_package_lock(content: str, filepath: str) -> list:
    findings = []
    data = json.loads(content)
    packages = data.get("packages", {})
    if not packages and "dependencies" in data:
        packages = {f"node_modules/{k}": v for k, v in data["dependencies"].items()}
    for path_key, meta in packages.items():
        if not path_key or not isinstance(meta, dict):
            continue
        pkg_name = path_key.split("node_modules/")[-1]
        typo_msg = check_typosquat("npm", pkg_name)
        if typo_msg:
            findings.append({"ruleId": "SC001", "file": filepath, "line": 1, "pkg": pkg_name, "message": typo_msg})
        conf_msg = check_internal_confusion(pkg_name)
        if conf_msg:
            findings.append({"ruleId": "SC006", "file": filepath, "line": 1, "pkg": pkg_name, "message": conf_msg})
        integrity = str(meta.get("integrity", "")).strip()
        resolved = str(meta.get("resolved", "")).strip()
        if not integrity:
            findings.append({
                "ruleId": "SC002", "file": filepath, "line": 1, "pkg": pkg_name,
                "message": f"npm package '{pkg_name}' has no SRI integrity hash in package-lock.json.",
            })
        elif integrity.startswith("sha1-") or integrity.startswith("md5-"):
            findings.append({
                "ruleId": "SC003", "file": filepath, "line": 1, "pkg": pkg_name,
                "message": f"npm package '{pkg_name}' uses weak integrity algorithm ({integrity[:12]}...).",
            })
        if resolved.startswith("http://") or ("git+http://" in resolved):
            findings.append({
                "ruleId": "SC004", "file": filepath, "line": 1, "pkg": pkg_name,
                "message": f"npm package '{pkg_name}' resolves over plaintext HTTP: {resolved}",
            })
    return findings


def scan_requirements_txt(content: str, filepath: str) -> list:
    findings = []
    lines = content.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        line_no = i + 1
        i += 1
        if not raw or raw.startswith("#") or raw.startswith("-r "):
            continue
        block = raw
        while block.endswith("\\") and i < len(lines):
            block = block[:-1] + " " + lines[i].strip()
            i += 1
        if "http://" in block:
            findings.append({
                "ruleId": "SC004", "file": filepath, "line": line_no, "pkg": block.split()[0],
                "message": f"Plaintext HTTP URL in requirements.txt line {line_no}.",
            })
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]+)?\s*([^\s;#]+)?", block)
        if not m:
            continue
        pkg, op, _ver = m.group(1), m.group(2) or "", m.group(3) or ""
        typo_msg = check_typosquat("pypi", pkg)
        if typo_msg:
            findings.append({"ruleId": "SC001", "file": filepath, "line": line_no, "pkg": pkg, "message": typo_msg})
        conf_msg = check_internal_confusion(pkg)
        if conf_msg:
            findings.append({"ruleId": "SC006", "file": filepath, "line": line_no, "pkg": pkg, "message": conf_msg})
        if op != "==":
            findings.append({
                "ruleId": "SC005", "file": filepath, "line": line_no, "pkg": pkg,
                "message": f"PyPI dependency '{pkg}' is not strictly pinned with '==' (found '{op or 'unpinned'}').",
            })
        if "--hash=" not in block:
            findings.append({
                "ruleId": "SC002", "file": filepath, "line": line_no, "pkg": pkg,
                "message": f"PyPI dependency '{pkg}' is missing --hash=sha256:... integrity verification.",
            })
        elif "--hash=md5:" in block or "--hash=sha1:" in block:
            findings.append({
                "ruleId": "SC003", "file": filepath, "line": line_no, "pkg": pkg,
                "message": f"PyPI dependency '{pkg}' uses weak MD5/SHA1 hash.",
            })
    return findings


def scan_cargo_lock(content: str, filepath: str) -> list:
    findings = []
    blocks = re.split(r"\[\[package\]\]", content)[1:]
    for idx, blk in enumerate(blocks, 1):
        nm = re.search(r'name\s*=\s*"([^"]+)"', blk)
        if not nm:
            continue
        pkg = nm.group(1)
        typo_msg = check_typosquat("cargo", pkg)
        if typo_msg:
            findings.append({"ruleId": "SC001", "file": filepath, "line": idx, "pkg": pkg, "message": typo_msg})
        src = re.search(r'source\s*=\s*"([^"]+)"', blk)
        chk = re.search(r'checksum\s*=\s*"([^"]+)"', blk)
        if src and not chk:
            findings.append({
                "ruleId": "SC002", "file": filepath, "line": idx, "pkg": pkg,
                "message": f"Cargo external crate '{pkg}' has no SHA-256 checksum.",
            })
        if src and "http://" in src.group(1):
            findings.append({
                "ruleId": "SC004", "file": filepath, "line": idx, "pkg": pkg,
                "message": f"Cargo crate '{pkg}' fetches from plaintext HTTP source.",
            })
    return findings


def scan_go_sum(content: str, filepath: str) -> list:
    findings = []
    for line_no, line in enumerate(content.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 3:
            findings.append({
                "ruleId": "SC002", "file": filepath, "line": line_no, "pkg": parts[0] if parts else "unknown",
                "message": f"Malformed go.sum entry missing h1: hash at line {line_no}.",
            })
            continue
        mod, _ver, digest = parts[0], parts[1], parts[2]
        typo_msg = check_typosquat("go", mod)
        if typo_msg:
            findings.append({"ruleId": "SC001", "file": filepath, "line": line_no, "pkg": mod, "message": typo_msg})
        if not digest.startswith("h1:"):
            findings.append({
                "ruleId": "SC003", "file": filepath, "line": line_no, "pkg": mod,
                "message": f"Go module '{mod}' does not use standard SHA-256 h1: digest.",
            })
    return findings


def to_sarif_210(findings: list) -> dict:
    sev_map = {r["id"]: r["severity"] for r in RULES}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeLockfileSupplyChainAuditor",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/pro/",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["shortDescription"]},
                                "defaultConfiguration": {"level": r["severity"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["ruleId"],
                        "level": sev_map.get(f["ruleId"], "warning"),
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["file"]},
                                    "region": {"startLine": int(f["line"])},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def run_self_test() -> int:
    sample_npm = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/lodahs": {
                "version": "4.17.21",
                "resolved": "http://mirror.untrusted.example/lodahs.tgz",
                "integrity": "sha1-deadbeef1234567890",
            },
            "node_modules/internal-billing-sdk": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/internal-billing-sdk/-/internal-billing-sdk-1.0.0.tgz",
            },
        },
    })
    sample_req = "\n".join([
        "reqeusts>=2.31.0",
        "fastapi==0.115.0 --hash=sha256:abcdef0123456789",
    ])
    sample_cargo = """
[[package]]
name = "serd3"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    sample_gosum = "github.com/gin-gonic/gni v1.9.1 sha1:0000000000000000\n"

    all_findings = []
    all_findings.extend(scan_npm_package_lock(sample_npm, "package-lock.json"))
    all_findings.extend(scan_requirements_txt(sample_req, "requirements.txt"))
    all_findings.extend(scan_cargo_lock(sample_cargo, "Cargo.lock"))
    all_findings.extend(scan_go_sum(sample_gosum, "go.sum"))

    sarif = to_sarif_210(all_findings)
    rule_ids_hit = sorted({f["ruleId"] for f in all_findings})
    expected_rules = ["SC001", "SC002", "SC003", "SC004", "SC005", "SC006"]
    assert sarif["version"] == "2.1.0", "Invalid SARIF version"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 6
    assert rule_ids_hit == expected_rules, f"Missing rules: {rule_ids_hit}"
    print(
        f"SELF-TEST PASS: {len(all_findings)} supply-chain findings across "
        f"{len(rule_ids_hit)} rules ({','.join(rule_ids_hit)}), SARIF 2.1.0 valid (6 rules)."
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-Ecosystem Lockfile Typosquatting & Hash Integrity Scanner")
    ap.add_argument("--self-test", action="store_true", help="Run built-in multi-ecosystem verification suite")
    ap.add_argument("--npm", help="Path to package-lock.json")
    ap.add_argument("--pypi", help="Path to requirements.txt")
    ap.add_argument("--cargo", help="Path to Cargo.lock")
    ap.add_argument("--gosum", help="Path to go.sum")
    ap.add_argument("--sarif-out", help="Write SARIF 2.1.0 report JSON to path")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    findings = []
    if args.npm:
        with open(args.npm, "r", encoding="utf-8") as f:
            findings.extend(scan_npm_package_lock(f.read(), args.npm))
    if args.pypi:
        with open(args.pypi, "r", encoding="utf-8") as f:
            findings.extend(scan_requirements_txt(f.read(), args.pypi))
    if args.cargo:
        with open(args.cargo, "r", encoding="utf-8") as f:
            findings.extend(scan_cargo_lock(f.read(), args.cargo))
    if args.gosum:
        with open(args.gosum, "r", encoding="utf-8") as f:
            findings.extend(scan_go_sum(f.read(), args.gosum))

    sarif = to_sarif_210(findings)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2)
    print(f"Scanned lockfiles: {len(findings)} finding(s).")
    return 1 if any(f["ruleId"] in ("SC001", "SC002", "SC004") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
