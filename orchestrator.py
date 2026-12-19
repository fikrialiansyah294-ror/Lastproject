#!/usr/bin/env python3
"""
Orkestrator 3-bahasa: Python (otak) + Go (fuzz path) + Rust (TLS+probe).
Target dibaca dari targets.txt atau env TARGET_URL. Aman: tidak pernah shell=True.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from recon.impersonate import ensure_curl_impersonate, http_get

from updater import load_state
from updater import run as run_updater

# di dalam main(), sebelum loop target:
if time.time() - load_state().get("last_check", 0) > 86400:
    asyncio.run(run_updater(force=False, check_only=False))


VERSION = "2.0.0"
TARGET_FILE = Path(os.environ.get("TARGET_FILE", "targets.txt"))
GO_BIN = Path(os.environ.get("GO_BIN", "go-probe/go-probe"))
RS_BIN = Path(os.environ.get("RS_BIN", "probe-rs/target/release/probe-rs"))
NUCLEI = Path(os.environ.get("NUCLEI_BIN", Path.home() / ".local/bin/nuclei"))
OUT_JSON = Path(os.environ.get("REPORT_FILE", "report.json"))
OUT_SARIF = Path(os.environ.get("SARIF_FILE", "report.sarif"))

RS_PATHS = ["/", "/robots.txt", "/.env", "/.git/config", "/sitemap.xml",
            "/server-status", "/actuator/env", "/swagger-ui.html"]

VECTORS: list[tuple[str, str, str, Any, list[str]]] = [
    ("SQLi-error", "/?id=1'", "GET", None, ["SQL syntax", "mysql_fetch", "ORA-01756", "SQLite3::", "unclosed quotation"]),
    ("XSS", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "GET", None, ["<script>alert(1)</script>"]),
    ("LFI", "/?file=../../../../etc/passwd", "GET", None, ["root:x:0:0", "root:*:0:0"]),
    ("SSTI", "/?name={{7*7}}", "GET", None, ["49"]),
    ("CmdInj", "/?cmd=;id", "GET", None, ["uid=", "gid="]),
    ("SSRF", "/?url=http://127.0.0.1:80/", "GET", None, ["localhost", "127.0.0.1"]),
    ("CRLF", "/?x=%0d%0aSet-Cookie:crlf=1", "GET", None, []),
    ("OpenRedirect", "/?next=//evil.example", "GET", None, []),
    ("CORS", "/", "GET", None, []),
    ("GraphQL", "/graphql?query={__schema{types{name}}}", "GET", None, ["__schema", "queryType"]),
]

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

@dataclass
class Finding:
    target: str
    vector: str
    severity: str
    evidence: str
    source: str  # py | go | rust | nuclei
    payload: str = ""
    extra: dict = field(default_factory=dict)

def log(m: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)

def normalize_target(raw: str) -> str | None:
    """Normalisasi + validasi ketat: hanya http/https, host valid, tidak ada shell meta."""
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    if not re.fullmatch(r"[A-Za-z0-9._\-:/\?=&%#\[\]]+", raw):
        return None
    if not re.match(r"^https?://", raw):
        raw = "https://" + raw
    return raw.rstrip("/")

def read_targets() -> list[str]:
    targets: list[str] = []
    if os.environ.get("TARGET_URL"):
        targets.extend(os.environ["TARGET_URL"].split(","))
    if TARGET_FILE.exists():
        targets.extend(TARGET_FILE.read_text().splitlines())
    seen, out = set(), []
    for t in targets:
        n = normalize_target(t)
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out

async def py_probe(target: str, sem: asyncio.Semaphore) -> list[Finding]:
    res: list[Finding] = []
    for name, path, method, data, marks in VECTORS:
        async with sem:
            full = target + path
            host = target.split("://", 1)[-1].split("/", 1)[0]
            status, hdrs, text = await http_get(
                full, host,
                method=method, data=data,
                headers={"Accept-Language": "en-US,en;q=0.9,id;q=0.8"},
                timeout=15, follow=False,
            )

        if status == 0:
            continue
        body = (text or "")[:20000].lower()
        for m in marks:
            if m.lower() in body:
                sev = "high" if name in ("SQLi-error", "SSTI", "CmdInj", "LFI") else "medium"
                res.append(Finding(target, name, sev, m, "py", path, {"status": status}))
                break
        if name == "CORS":
            acao = hdrs.get("access-control-allow-origin", "")
            if acao == "*":
                res.append(Finding(target, "CORS-misconfig", "medium", f"ACAO={acao}", "py", path))
        if name == "OpenRedirect":
            loc = hdrs.get("location", "")
            if "evil.example" in loc:
                res.append(Finding(target, "OpenRedirect", "medium", loc, "py", path))
        if name == "CRLF" and "crlf=1" in hdrs.get("set-cookie", ""):
            res.append(Finding(target, "CRLF", "low", hdrs.get("set-cookie", ""), "py", path))
    return res

async def run_rust(target: str) -> list[Finding]:
    if not RS_BIN.exists():
        return []
    payload = json.dumps({"url": target, "paths": RS_PATHS, "concurrency": 16})
    proc = await asyncio.create_subprocess_exec(
        str(RS_BIN), stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate(payload.encode())
    if proc.returncode != 0:
        log(f"⚠ rust probe {target}: {err.decode()[:120]}")
        return []
        log(f"rust probe {target}: {len(out.decode())} byte output, rc={proc.returncode}")

    try:
        hits = json.loads(out.decode() or "[]")
    except json.JSONDecodeError:
        return []
    findings: list[Finding] = []
    for h in hits:
        # 1) banner server
        if h.get("path") == "/" and (h.get("server") or h.get("powered_by")):
            findings.append(Finding(
                target, "Server-banner", "info",
                f"server={h.get('server')} x-powered={h.get('powered_by')}",
                "rust", h.get("path", ""),
                {"title": h.get("title", ""), "tls": h.get("tls", ""), "ja3": h.get("ja3", "")}))
        # 2) fingerprint TLS sebagai temuan info terpisah (sekali per path /)
        if h.get("path") == "/":
            tls = h.get("tls", "")
            findings.append(Finding(
                target, "TLS-fingerprint", "info",
                f"tls={tls or 'n/a'} ja3={h.get('ja3', '')[:16]}…",
                "rust", "/", {"ja3": h.get("ja3", ""), "tls": tls}))
    return findings

async def waf_baseline(target: str) -> int | None:
    """Ambil size halaman blokir WAF sebagai baseline. None kalau gagal."""
    try:
        r = await http_get(f"{target}/", follow=False)
        if r and r.get("status") in (403, 503) and "cloudflare" in (r.get("headers", {}).get("server", "")).lower():
            return len(r.get("body", ""))
    except Exception:
        pass
    return None

async def run_go(target: str) -> list[Finding]:
    if not GO_BIN.exists():
        return []
    proc = await asyncio.create_subprocess_exec(
        str(GO_BIN), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate((target + "\n").encode())
    if proc.returncode != 0:
        log(f"⚠ go probe {target}: {err.decode()[:120]}")
        return []
    try:
        hits = json.loads(out.decode() or "[]")
    except json.JSONDecodeError:
        return []
    base = await waf_baseline(target)
    findings: list[Finding] = []
    for h in hits:
        p = h.get("path", "")
        size = h.get("size")
        if base is not None and isinstance(size, int) and abs(size - base) <= 120:
            continue  # halaman blokir WAF, bukan temuan
        sev = "high" if p in ("/.env", "/.git/config", "/config.json") else "medium"
        findings.append(Finding(target, "Exposed-path", sev, f"{p} → HTTP {h.get('status')}",
                                "go", p, {"size": size, "server": h.get("server")}))
    return findings

async def run_nuclei(target: str) -> list[Finding]:
    if not NUCLEI.exists():
        return []
    proc = await asyncio.create_subprocess_exec(
        str(NUCLEI), "-u", target, "-jsonl", "-silent", "-severity", "low,medium,high,critical",
        "-t", "cves/", "-t", "exposures/", "-t", "misconfiguration/", "-rl", "60",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    findings: list[Finding] = []
    for line in out.decode().splitlines():
        try:
            j = json.loads(line)
        except json.JSONDecodeError:
            continue
        findings.append(Finding(target, j.get("template-id", "nuclei"), j.get("info", {}).get("severity", "info"),
                                j.get("matched-at", ""), "nuclei", j.get("matched-at", ""),
                                {"name": j.get("info", {}).get("name", "")}))
    return findings
    
async def run_dalfox(target: str) -> list[Finding]:
    out = []
    try:
        p = await asyncio.create_subprocess_exec(
            str(BIN_DIR / "dalfox"), "url", target, "--silence", "-o", "/dev/stdout",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await p.communicate()
        for line in so.decode(errors="ignore").splitlines():
            if line.strip():
                out.append(Finding(target, "XSS", "high", line[:120], "dalfox", "", {}))
    except Exception as e:
        log(f"⚠ dalfox {target}: {e}")
    return out

async def scan_target(target: str, sem: asyncio.Semaphore) -> list[Finding]:
    log(f"→ scan {target}")
    parts = await asyncio.gather(
        py_probe(target, sem), run_rust(target), run_go(target), run_nuclei(target),
        run_dalfox(target),
        return_exceptions=True,
    )
    out: list[Finding] = []
    for p in parts:
        if isinstance(p, list):
            out.extend(p)
        elif isinstance(p, Exception):
            log(f"⚠ {target}: {p}")
    return out

def to_sarif(findings: list[Finding]) -> dict:
    rules = {}
    results = []
    for f in findings:
        rules.setdefault(f.vector, {"id": f.vector, "name": f.vector})
        results.append({
            "ruleId": f.vector,
            "level": {"high": "error", "medium": "warning", "low": "note", "info": "note"}.get(f.severity, "note"),
            "message": {"text": f"[{f.source}] {f.vector}: {f.evidence} (payload={f.payload})"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "targets.txt"}}}],
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "recon-3lang", "version": VERSION, "rules": list(rules.values())}},
                      "results": results}]}

async def main() -> int:
    targets = read_targets()
    if not targets:
        log("✗ Tidak ada target. Isi targets.txt atau set TARGET_URL.")
        return 2
    log(f"recon-3lang v{VERSION} | target: {len(targets)}")
    if not await ensure_curl_impersonate():
        log("[!] curl-impersonate gagal diunduh — fallback httpx (JA3 bukan Chrome)")
    sem = asyncio.Semaphore(int(os.environ.get("CONCURRENCY", "8")))
    t0 = time.time()
    all_findings: list[Finding] = []
    for t in targets:
        all_findings.extend(await scan_target(t, sem))
    # dedup
    seen, uniq = set(), []
    for f in all_findings:
        k = (f.target, f.vector, f.evidence, f.source)
        if k not in seen:
            seen.add(k); uniq.append(f)
    OUT_JSON.write_text(json.dumps([asdict(f) for f in uniq], indent=2))
    OUT_SARIF.write_text(json.dumps(to_sarif(uniq), indent=2))
    sev: dict[str, int] = {}
    src: dict[str, int] = {}
    for f in uniq:
        sev[f.severity] = sev.get(f.severity, 0) + 1
        src[f.source] = src.get(f.source, 0) + 1
    log(f"Selesai {time.time()-t0:.1f}s | temuan: {len(uniq)} {sev} | sumber: {src}")
    for f in uniq[:40]:
        log(f"  [{f.severity:6}] {f.source:7} {f.vector:16} {f.target} → {f.evidence[:60]}")
    return 0

if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
