#!/usr/bin/env python3
"""
Satpam Kode Otomatis Rp0 (Fail-Closed) — Ekosistem Autopilot V7.9
Lokasi repo: .github/scripts/satpam_autopush.py

7 Pagar Mutlak Satpam (1 pelanggaran = EXIT CODE 1 -> publikasi dibatalkan, web live lama tetap aman):
  1. PRIVAT_FILE_BLOCK         : Blokir nama file privat / brankas / keuangan / 2FA / rahasia
  2. SECRET_TOKEN_LEAK         : Blokir token / kunci API / private key bocor
  3. ZERO_GDRIVE_WEB_SHORTCUT  : Blokir tautan publik Google Drive/Docs/Sheets/Slides
  4. HTML_CSP_AND_NOOPENER     : Wajib CSP & rel="noopener" di HTML penuh (kecualikan google*.html)
  5. JS_SYNTAX_CHECK           : Cek sintaks JS via `node --check`
  6. JSON_XML_FORMAT_CHECK     : Cek validitas format `.json` & `.xml` (termasuk sitemap.xml)
  7. INTERNAL_JARGON_BLOCK     : Blokir jargon dapur internal di teks publik

Jalankan:
  python3 .github/scripts/satpam_autopush.py --root . --report satpam_report.json
  python3 .github/scripts/satpam_autopush.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

SKIP_DIRS = {".git", ".github", "node_modules", "__pycache__", ".venv", "venv"}

TEXT_PUBLIC_EXTS = {".html", ".htm", ".js", ".mjs", ".css", ".json", ".xml", ".txt", ".md"}

# Pagar 1: Pola nama file/folder privat yang haram masuk repo publik
PRIVATE_NAME_PATTERNS = [
    re.compile(r"(^|[_\-/\s])(brankas|warisan|keuangan[_\-]?pribadi|finance[_\-]?privat|privat|rahasia|surat[_\-]?pribadi)([_\-/.\s]|$)", re.I),
    re.compile(r"(^|[_\-/\s])(2fa|recovery[_\-]?codes?|backup[_\-]?codes?|ktp|npwp|paspor|rekening[_\-]?pribadi)([_\-/.\s]|$)", re.I),
    re.compile(r"(^|/)\.env(\.|$)", re.I),
    re.compile(r"\.(pem|key|p12|pfx|kdbx|sqlite3?)$", re.I),
]

# Pagar 2: Pola token / kunci API / private key bocor
SECRET_PATTERNS = [
    ("GITHUB_PAT", re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,})\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("STRIPE_SECRET", re.compile(r"\b(sk_live_|rk_live_)[0-9A-Za-z]{20,}\b")),
    ("OPENAI_OR_SK_KEY", re.compile(r"\bsk-(proj-)?[A-Za-z0-9\-_]{32,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

# Pagar 3: Tautan mentah Google Drive / Docs / Sheets / Slides
GDRIVE_URL_RE = re.compile(
    r"https?://(drive|docs|sheets|slides)\.google\.com/[^\s\"'<>)]+",
    re.I,
)

# Pagar 4: HTML CSP & target="_blank" wajib rel="noopener"
GOOGLE_SITE_VERIFY_RE = re.compile(r"^google[a-z0-9]+\.html$", re.I)
CSP_META_RE = re.compile(
    r"<meta[^>]+http-equiv\s*=\s*[\"']content-security-policy[\"'][^>]*>",
    re.I,
)
ANCHOR_TAG_RE = re.compile(r"<a\b[^>]*>", re.I | re.S)
TARGET_BLANK_RE = re.compile(r"\btarget\s*=\s*[\"']_blank[\"']", re.I)
REL_ATTR_RE = re.compile(r"\brel\s*=\s*[\"']([^\"']*)[\"']", re.I)

# Pagar 7: Jargon dapur internal yang dilarang bocor ke publik
INTERNAL_JARGON_PATTERNS = [
    ("LRN_CODE", re.compile(r"\bLRN-\d{2,3}\b")),
    ("AUDIT_RECEIPT", re.compile(r"\bAUDIT_RECEIPT(\.json)?\b")),
    ("PRINSIP_POLICY", re.compile(r"\bPRINSIP_POLICY(\.json)?\b")),
    ("FOUNDER_SIM", re.compile(r"\bFOUNDER_SIM_3LAPIS\b")),
    ("HIERARKI_INTERNAL", re.compile(r"\b00_Hierarki(_dan_Aturan_Prioritas_Prinsip)?\b")),
    ("ARSIP_REVISI", re.compile(r"\b99_Arsip_Revisi\b")),
    ("HONESTY_LABEL", re.compile(r"\[(TERVERIFIKASI-KODE|LOLOS-SIMULASI-FOUNDER|BUTUH-CEK-MANUSIA|PORTABLE_NO_SANDBOX)\]")),
    ("PROMPT_CORE", re.compile(r"\bPROMPT MAHA KARYA\b", re.I)),
    ("INTERNAL_GATE", re.compile(r"\b(ZERO_GDRIVE_WEB_SHORTCUT|STEP0_PIXEL_OPEN_LOCK|ANTI_BOX_PRISON_GATE|TRIO_DIVERGENCE_GATE)\b")),
]


def _iter_repo_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            files.append(Path(dirpath) / fn)
    return sorted(files)


def _read_text_safe(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8")
    except Exception:
        try:
            return p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return None


def audit_repository(root: Path) -> Dict[str, Any]:
    violations: List[Dict[str, str]] = []
    files = _iter_repo_files(root)
    node_bin = shutil.which("node")

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        name = fpath.name

        # Pagar 1: Blokir nama file privat/brankas/keuangan
        for pat in PRIVATE_NAME_PATTERNS:
            if pat.search(rel):
                violations.append({
                    "gate": "1_PRIVAT_FILE_BLOCK",
                    "file": rel,
                    "detail": f"Nama file/jalur terdeteksi privat atau sensitif: {rel}",
                })
                break

        if ext not in TEXT_PUBLIC_EXTS:
            continue

        content = _read_text_safe(fpath)
        if content is None:
            continue

        # Pagar 2: Blokir token/kunci API bocor
        for label, pat in SECRET_PATTERNS:
            if pat.search(content):
                violations.append({
                    "gate": "2_SECRET_TOKEN_LEAK",
                    "file": rel,
                    "detail": f"Terdeteksi pola rahasia/token ({label}).",
                })

        # Pagar 3: Blokir tautan publik Google Drive/Docs
        m_gd = GDRIVE_URL_RE.search(content)
        if m_gd:
            violations.append({
                "gate": "3_ZERO_GDRIVE_WEB_SHORTCUT",
                "file": rel,
                "detail": f"Tautan publik Google Drive/Docs dilarang di web publik: {m_gd.group(0)[:80]}",
            })

        # Pagar 4: Wajib CSP & rel="noopener" di HTML penuh (kecualikan google*.html)
        if ext in (".html", ".htm") and not GOOGLE_SITE_VERIFY_RE.match(name):
            is_full_html = bool(re.search(r"<html\b", content, re.I)) or bool(re.search(r"<head\b", content, re.I))
            if is_full_html and not CSP_META_RE.search(content):
                violations.append({
                    "gate": "4_HTML_CSP_MISSING",
                    "file": rel,
                    "detail": "HTML penuh wajib memuat <meta http-equiv=\"Content-Security-Policy\" ...>.",
                })
            for a_match in ANCHOR_TAG_RE.finditer(content):
                tag = a_match.group(0)
                if TARGET_BLANK_RE.search(tag):
                    rel_m = REL_ATTR_RE.search(tag)
                    rel_tokens = set((rel_m.group(1).lower().split()) if rel_m else [])
                    if "noopener" not in rel_tokens:
                        violations.append({
                            "gate": "4_HTML_MISSING_NOOPENER",
                            "file": rel,
                            "detail": f"Tautan target=\"_blank\" wajib memakai rel=\"noopener\": {tag[:90]}",
                        })

        # Pagar 5: Cek sintaks JS (node --check)
        if ext in (".js", ".mjs"):
            if not node_bin:
                violations.append({
                    "gate": "5_JS_SYNTAX_CHECK",
                    "file": rel,
                    "detail": "Binary `node` tidak tersedia untuk menjalankan `node --check`.",
                })
            else:
                res = subprocess.run([node_bin, "--check", str(fpath)], capture_output=True, text=True)
                if res.returncode != 0:
                    err_line = (res.stderr or res.stdout or "SyntaxError").strip().splitlines()[0]
                    violations.append({
                        "gate": "5_JS_SYNTAX_CHECK",
                        "file": rel,
                        "detail": f"Galat sintaks JS (node --check): {err_line[:160]}",
                    })

        # Pagar 6: Cek format JSON & XML
        if ext == ".json":
            try:
                json.loads(content)
            except Exception as exc:
                violations.append({
                    "gate": "6_JSON_FORMAT_INVALID",
                    "file": rel,
                    "detail": f"Format JSON tidak valid: {exc}",
                })
        elif ext == ".xml":
            try:
                ET.fromstring(content)
            except Exception as exc:
                violations.append({
                    "gate": "6_XML_FORMAT_INVALID",
                    "file": rel,
                    "detail": f"Format XML tidak valid: {exc}",
                })

        # Pagar 7: Blokir jargon dapur internal di teks publik
        for label, pat in INTERNAL_JARGON_PATTERNS:
            m_j = pat.search(content)
            if m_j:
                violations.append({
                    "gate": "7_INTERNAL_JARGON_BLOCK",
                    "file": rel,
                    "detail": f"Jargon internal ({label}) terdeteksi di konten publik: {m_j.group(0)}",
                })

    return {
        "tool": "satpam_autopush",
        "files_scanned": len(files),
        "violation_count": len(violations),
        "status": "PASS" if not violations else "FAIL",
        "violations": violations,
    }


def run_self_test() -> int:
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="satpam_selftest_") as td:
        base = Path(td)

        # 1. Clean repo PASS (including google*.html verification exemption)
        clean = base / "clean_repo"
        clean.mkdir()
        (clean / "google1234567890abcdef.html").write_text("google-site-verification: google1234567890abcdef.html", encoding="utf-8")
        (clean / "index.html").write_text(
            '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
            '</head><body><a href="https://example.com" target="_blank" rel="noopener noreferrer">Halo</a></body></html>',
            encoding="utf-8",
        )
        (clean / "app.js").write_text("const ok = () => 1 + 1;\n", encoding="utf-8")
        (clean / "data.json").write_text('{"ok": true}\n', encoding="utf-8")
        (clean / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?><urlset></urlset>\n', encoding="utf-8")
        r_clean = audit_repository(clean)
        results.append({"case": "clean_repo_with_google_verify", "ok": r_clean["status"] == "PASS", "violations": r_clean["violation_count"]})

        # 2. Dirty repo testing all 7 pagar
        dirty = base / "dirty_repo"
        dirty.mkdir()
        (dirty / "brankas_keuangan_pribadi.txt").write_text("catatan", encoding="utf-8")
        (dirty / "bad.html").write_text(
            '<!doctype html><html><head></head><body>'
            '<a href="https://drive.google.com/file/d/abc/view" target="_blank">Drive</a>'
            '<p>Status [TERVERIFIKASI-KODE] LRN-129</p>'
            '<script>const k = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";</script>'
            '</body></html>',
            encoding="utf-8",
        )
        (dirty / "broken.js").write_text("function broken( { return 1;\n", encoding="utf-8")
        (dirty / "broken.json").write_text('{"a": 1,}', encoding="utf-8")
        (dirty / "broken.xml").write_text("<urlset><url></urlset>", encoding="utf-8")
        r_dirty = audit_repository(dirty)
        gates = sorted({v["gate"] for v in r_dirty["violations"]})
        expected = [
            "1_PRIVAT_FILE_BLOCK",
            "2_SECRET_TOKEN_LEAK",
            "3_ZERO_GDRIVE_WEB_SHORTCUT",
            "4_HTML_CSP_MISSING",
            "4_HTML_MISSING_NOOPENER",
            "5_JS_SYNTAX_CHECK",
            "6_JSON_FORMAT_INVALID",
            "6_XML_FORMAT_INVALID",
            "7_INTERNAL_JARGON_BLOCK",
        ]
        results.append({
            "case": "dirty_repo_all_7_gates",
            "ok": r_dirty["status"] == "FAIL" and gates == expected,
            "gates_triggered": gates,
        })

    all_ok = all(r["ok"] for r in results)
    print(json.dumps({"check": "satpam-self-test", "status": "PASS" if all_ok else "FAIL", "results": results}, indent=2, ensure_ascii=False))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Satpam Kode Otomatis Rp0 (7 Pagar Mutlak Fail-Closed)")
    parser.add_argument("--root", default=".", help="Folder root repositori yang diaudit")
    parser.add_argument("--report", default="", help="Path opsional output laporan JSON")
    parser.add_argument("--self-test", action="store_true", help="Jalankan uji mandiri 7 pagar")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    report = audit_repository(Path(args.root).resolve())
    out = json.dumps(report, indent=2, ensure_ascii=False)
    print(out)

    if args.report:
        Path(args.report).write_text(out + "\n", encoding="utf-8")

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(f"## Satpam Auto-Push: `{report['status']}`\n")
            fh.write(f"- Berkas dipindai: **{report['files_scanned']}**\n")
            fh.write(f"- Pelanggaran ditemukan: **{report['violation_count']}**\n")
            for v in report["violations"][:30]:
                fh.write(f"  - `{v['gate']}` — `{v['file']}`: {v['detail']}\n")

    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
