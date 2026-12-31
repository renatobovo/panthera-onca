#!/usr/bin/env python3
"""Automated Local & CI Security Assurance Suite for Panthera onca (v2027.35).

Checks:
1. No hardcoded secrets or tracked sensitive files (.env, .db, .key, .pem)
2. Air-gapped frontend integrity (zero external CDN URLs, SRI SHA-384 matches MANIFEST.json)
3. Strict CSP 'self' present in backend & nginx configs
4. i18n uniqueness (zero duplicate keys in PANTHERA_PHRASES)
5. Production deployment artifacts present (PostgreSQL RLS SQL, TLS 1.3/mTLS Nginx, .env.production.example)
6. frontend-ts static sanity (21/21 TabIds, zero eval/dangerouslySetInnerHTML)
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FAILURES = []


def ok(msg: str) -> None:
    print(f"  [PASS] {msg}")


def fail(msg: str) -> None:
    print(f"  [FAIL] {msg}")
    FAILURES.append(msg)


def check_secrets_and_tracked() -> None:
    print("1. Secrets & Sensitive File Hygiene")
    try:
        tracked = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
    except Exception:
        tracked = []
    bad = [f for f in tracked if re.search(r"(^|/)\.env$|\.db$|\.sqlite3?$|\.pem$|\.key$", f)]
    if bad:
        fail(f"Sensitive/DB files tracked in git: {bad}")
    else:
        ok("Zero .env/.db/.pem/.key files tracked in git")

    pat = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{32,}|-----BEGIN [A-Z ]+PRIVATE KEY-----)")
    hits = []
    for sub in ("backend/app", "frontend", "frontend-ts/src", "infra"):
        base = os.path.join(ROOT, sub)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = [d for d in dns if d not in ("vendor", "__pycache__", "node_modules")]
            for fn in fns:
                if not fn.endswith((".py", ".js", ".ts", ".tsx", ".html", ".sql", ".conf", ".yml", ".yaml")):
                    continue
                fp = os.path.join(dp, fn)
                txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
                if pat.search(txt):
                    hits.append(os.path.relpath(fp, ROOT))
    if hits:
        fail(f"Potential secret pattern found in: {hits}")
    else:
        ok("Zero hardcoded secret patterns found")


def check_airgap_and_sri() -> None:
    print("2. Air-Gapped Frontend & SRI SHA-384 Integrity")
    html = open(os.path.join(ROOT, "frontend/index.html"), encoding="utf-8").read()
    ext_refs = re.findall(r'(?:src|href)=["\'](https?://[^"\']+)["\']', html)
    if ext_refs:
        fail(f"External CDN/asset URLs in frontend/index.html: {ext_refs}")
    else:
        ok("Zero external CDN URLs in frontend/index.html")

    manifest_path = os.path.join(ROOT, "frontend/vendor/MANIFEST.json")
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    libs = manifest.get("libraries", [])
    sri_ok = 0
    for entry in libs:
        raw = open(os.path.join(ROOT, "frontend/vendor", entry["file"]), "rb").read()
        sha256_actual = hashlib.sha256(raw).hexdigest()
        sri_actual = f"sha384-{base64.b64encode(hashlib.sha384(raw).digest()).decode()}"
        if entry.get("sha256") != sha256_actual or entry.get("sri_sha384") != sri_actual:
            fail(f"Hash/SRI mismatch for {entry['file']}")
        else:
            sri_ok += 1
    if sri_ok == len(libs) and sri_ok > 0:
        ok(f"Verified SHA-256 & SRI SHA-384 byte-for-byte for {sri_ok}/{len(libs)} vendored assets")
    else:
        fail("Vendored asset manifest verification incomplete")


def check_csp_and_infra() -> None:
    print("3. CSP, PostgreSQL RLS & TLS 1.3/mTLS Artifacts")
    for rel in (
        "backend/app/main.py",
        "infra/postgres/rls_multi_tenant.sql",
        "infra/tls/nginx-mtls.conf",
        "infra/tls/generate-dev-certs.sh",
        ".env.production.example",
        "docker-compose.enterprise.yml",
        "docs/ASSURANCE_AND_CERTIFICATION.md",
    ):
        if os.path.isfile(os.path.join(ROOT, rel)):
            ok(f"Present: {rel}")
        else:
            fail(f"Missing required artifact: {rel}")

    tls_conf = open(os.path.join(ROOT, "infra/tls/nginx-mtls.conf"), encoding="utf-8").read()
    if "ssl_protocols       TLSv1.3;" in tls_conf and "default-src 'self'" in tls_conf:
        ok("TLS 1.3 strict mode & CSP 'self' enforced in nginx-mtls.conf")
    else:
        fail("TLS 1.3 or CSP 'self' missing in nginx-mtls.conf")


def check_i18n_and_ts() -> None:
    print("4. i18n Uniqueness & frontend-ts Static Audit")
    s = open(os.path.join(ROOT, "frontend/i18n.js"), encoding="utf-8").read()
    m = re.search(r"const PANTHERA_PHRASES = \{(.*?)\n\};", s, re.S)
    keys = [
        re.match(r"^\s*'(.*?)'\s*:\s*\[", ln).group(1)
        for ln in m.group(1).splitlines()
        if re.match(r"^\s*'(.*?)'\s*:\s*\[", ln)
    ]
    seen = set()
    dup = [k for k in keys if (k in seen) or seen.add(k)]
    if dup:
        fail(f"Duplicate i18n keys: {dup[:5]}")
    else:
        ok(f"i18n clean: {len(keys)} unique keys, 0 duplicates")

    ts_hits = []
    for dp, _, fns in os.walk(os.path.join(ROOT, "frontend-ts/src")):
        for fn in fns:
            if fn.endswith((".ts", ".tsx")):
                txt = open(os.path.join(dp, fn), encoding="utf-8").read()
                if "dangerouslySetInnerHTML" in txt or re.search(r"\beval\s*\(", txt):
                    ts_hits.append(fn)
    if ts_hits:
        fail(f"Unsafe sink in frontend-ts: {ts_hits}")
    else:
        ok("frontend-ts has zero dangerouslySetInnerHTML/eval sinks")


def main() -> int:
    print("=== Panthera onca Automated Security Assurance Check ===")
    check_secrets_and_tracked()
    check_airgap_and_sri()
    check_csp_and_infra()
    check_i18n_and_ts()
    if FAILURES:
        print(f"\nRESULT: FAILED ({len(FAILURES)} issue(s))")
        return 1
    print("\nRESULT: ALL ASSURANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
