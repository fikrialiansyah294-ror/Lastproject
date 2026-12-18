"""updater.py — auto-update semua tool, library, dan templates recon-3lang.

Cara pakai:
    python updater.py            # cek + unduh yang baru
    python updater.py --force    # unduh ulang walau versi sama
    python updater.py --check    # cuma lapor, tidak mengunduh

Sumber resmi (semua via GitHub API / registri resmi):
  - nuclei, httpx, subfinder, ffuf, dalfox, gitleaks, amass : GitHub releases
  - curl-impersonate (lwthiker)                             : GitHub releases
  - templates nuclei                                        : nuclei -update-templates
  - crate Rust (probe-rs)                                   : cargo update
  - modul Go (go-probe)                                     : go get -u
  - Python (httpx, dsb)                                     : pip install -U
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tarfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

# ── Konstanta ────────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent
BIN_DIR = Path.home() / ".local" / "bin"
STATE_FILE = ROOT / "tool_versions.json"
CACHE_DIR = Path.home() / ".cache" / "recon-updater"
LOG_FILE = ROOT / "update.log"

GH_API = "https://api.github.com"
UA = "recon-3lang-updater/1.0"

# Daftar tool biner. `asset` = pola nama file rilis (substring, huruf kecil).
# Kalau None → ambil semua asset yang cocok OS/arch lewat `pick_asset`.
@dataclass(frozen=True)
class BinTool:
    name: str
    repo: str                 # owner/name di GitHub
    bin_name: str             # nama file di BIN_DIR
    asset: str | None = None  # substring wajib di nama asset
    archive: str = "auto"     # "zip" | "tar.gz" | "tar" | "auto"
    post: tuple[str, ...] = ()  # perintah setelah ekstrak, mis. ("-update-templates",)


TOOLS: tuple[BinTool, ...] = (
    BinTool("nuclei",    "projectdiscovery/nuclei",    "nuclei",
            asset="linux_amd64.zip", archive="zip"),
    BinTool("httpx",     "projectdiscovery/httpx",     "httpx",
            asset="linux_amd64.zip", archive="zip"),
    BinTool("subfinder", "projectdiscovery/subfinder", "subfinder",
            asset="linux_amd64.zip", archive="zip"),
    BinTool("dalfox",    "hahwul/dalfox",              "dalfox",
            asset="linux_amd64.tar.gz", archive="tar.gz"),
    BinTool("ffuf",      "ffuf/ffuf",                  "ffuf",
            asset="linux_amd64.tar.gz", archive="tar.gz"),
    BinTool("gitleaks",  "gitleaks/gitleaks",          "gitleaks",
            asset="linux_x64.tar.gz", archive="tar.gz"),
    BinTool("amass",     "owasp-amass/amass",          "amass",
            asset="linux_amd64.tar.gz", archive="tar.gz"),
    BinTool("curl_chrome116", "lwthiker/curl-impersonate", "curl_chrome116",
            asset="x86_64-linux-gnu.tar.gz", archive="tar.gz"),
)

# Modul Python yang di-pin di requirements. Paket lain boleh ditambah.
PY_PACKAGES: tuple[str, ...] = ("httpx", "rich")

# Direktori proyek untuk update crate/modul.
RUST_PROBE = ROOT / "probe-rs"
GO_PROBE = ROOT / "go-probe"

CONCURRENCY = 6
HTTP_TIMEOUT = 30


# ── Logging ──────────────────────────────────────────────────────────────────
def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


# ── State ────────────────────────────────────────────────────────────────────
def load_state() -> dict[str, Any]:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {"tools": {}, "last_check": 0}


def save_state(state: dict[str, Any]) -> None:
    state["last_check"] = int(time.time())
    STATE_FILE.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


# ── GitHub API ───────────────────────────────────────────────────────────────
def _gh_headers() -> dict[str, str]:
    h = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


async def latest_release(
    client: httpx.AsyncClient, repo: str, retries: int = 3
) -> dict[str, Any] | None:
    """Ambil rilis terbaru (tag, assets). None kalau gagal setelah retry."""
    url = f"{GH_API}/repos/{repo}/releases/latest"
    for attempt in range(retries):
        try:
            r = await client.get(url, headers=_gh_headers(), timeout=HTTP_TIMEOUT)
            if r.status_code == 403 and "rate limit" in r.text.lower():
                log(f"  ! rate limit GitHub untuk {repo} — coba lagi nanti")
                return None
            if r.status_code == 404:
                log(f"  ! {repo}: tidak ada rilis 'latest' (mungkin hanya pre-release)")
                return None
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError) as e:
            if attempt + 1 == retries:
                log(f"  ! {repo}: gagal query ({e.__class__.__name__})")
                return None
            await asyncio.sleep(1.5 * (attempt + 1))
    return None


def pick_asset(release: dict[str, Any], pattern: str | None) -> dict[str, Any] | None:
    assets = release.get("assets") or []
    if not assets:
        return None

    def is_junk(n: str) -> bool:
        n = n.lower()
        return any(x in n for x in ("sha256", "checksum", ".sig", ".asc", "sbom", ".txt"))

    if pattern:
        p = pattern.lower()
        for a in assets:
            if p in a.get("name", "").lower() and not is_junk(a["name"]):
                return a

    # fallback: tebak dari OS + arch
    def score(a: dict[str, Any]) -> int:
        n = a.get("name", "").lower()
        if is_junk(n):
            return -1
        s = 0
        if "linux" in n: s += 4
        if "amd64" in n or "x86_64" in n or "x64" in n: s += 2
        if n.endswith(".zip"): s += 1
        if n.endswith(".tar.gz"): s += 1
        return s

    best = max(assets, key=score)
    if score(best) > 0:
        log(f"  ~ fallback asset: {best['name']} (pola '{pattern}' tidak ketemu)")
        return best
    return None

# ── Unduh + ekstrak ──────────────────────────────────────────────────────────
async def download(
    client: httpx.AsyncClient, url: str, dest: Path, retries: int = 3
) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(retries):
        try:
            async with client.stream("GET", url, headers={"User-Agent": UA},
                                     follow_redirects=True, timeout=120) as r:
                r.raise_for_status()
                with tmp.open("wb") as f:
                    async for chunk in r.aiter_bytes(1 << 16):
                        f.write(chunk)
            tmp.replace(dest)
            return True
        except (httpx.HTTPError, OSError) as e:
            tmp.unlink(missing_ok=True)
            if attempt + 1 == retries:
                log(f"  ! unduh gagal {url.rsplit('/', 1)[-1]}: {e.__class__.__name__}")
                return False
            await asyncio.sleep(1.5 * (attempt + 1))
    return False


def extract_binary(archive: Path, bin_name: str, dest: Path) -> bool:
    """Ambil file `bin_name` dari zip/tar, tulis ke dest, chmod +x."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()
    try:
        if name.endswith(".zip") or zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z:
                target = next((m for m in z.namelist()
                               if Path(m).name == bin_name), None)
                if target is None:
                    log(f"  ! {bin_name} tidak ada di {archive.name}")
                    return False
                with z.open(target) as src, dest.open("wb") as out:
                    out.write(src.read())
        else:
            with tarfile.open(archive, "r:*") as tf:
                target = next((m for m in tf.getmembers()
                               if m.isfile() and Path(m.name).name == bin_name), None)
                if target is None:
                    log(f"  ! {bin_name} tidak ada di {archive.name}")
                    return False
                src = tf.extractfile(target)
                if src is None:
                    return False
                with dest.open("wb") as out:
                    out.write(src.read())
        dest.chmod(0o755)
        return True
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as e:
        log(f"  ! ekstrak {archive.name} gagal: {e.__class__.__name__}")
        return False

def extract_many(archive: Path, names: tuple[str, ...], dest_dir: Path) -> bool:
    """Ekstrak beberapa file bernama `names` ke dest_dir, chmod +x."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    found: set[str] = set()
    try:
        if archive.name.lower().endswith(".zip") or zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z:
                for m in z.namelist():
                    base = Path(m).name
                    if base in names:
                        (dest_dir / base).write_bytes(z.read(m))
                        found.add(base)
        else:
            with tarfile.open(archive, "r:*") as tf:
                for m in tf.getmembers():
                    base = Path(m.name).name
                    if m.isfile() and base in names:
                        src = tf.extractfile(m)
                        if src:
                            (dest_dir / base).write_bytes(src.read())
                            found.add(base)
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as e:
        log(f"  ! ekstrak {archive.name} gagal: {e.__class__.__name__}")
        return False

    missing = [n for n in names if n not in found]
    if missing:
        log(f"  ! {archive.name}: tidak ada {missing}")
    for n in found:
        (dest_dir / n).chmod(0o755)
    return not missing

# ── Update satu tool biner ───────────────────────────────────────────────────
async def update_tool(
    client: httpx.AsyncClient,
    tool: BinTool,
    state: dict[str, Any],
    sem: asyncio.Semaphore,
    *,
    force: bool,
    check_only: bool,
) -> tuple[str, bool]:
    """Return (tool.name, berubah?)."""
    async with sem:
        rel = await latest_release(client, tool.repo)
        if rel is None:
            return tool.name, False
        tag = rel.get("tag_name") or ""
        if not tag:
            return tool.name, False

        prev = (state["tools"].get(tool.name) or {}).get("version")
        dest = BIN_DIR / tool.bin_name
        installed = dest.exists()
        if prev == tag and installed and not force:
            log(f"  = {tool.name:14} {tag} (terbaru)")
            return tool.name, False

        if check_only:
            log(f"  ↑ {tool.name:14} {prev or '(belum ada)'} → {tag}")
            return tool.name, False

        asset = pick_asset(rel, tool.asset)
        if asset is None:
            log(f"  ! {tool.name}: asset '{tool.asset}' tidak ada di rilis {tag}")
            return tool.name, False

        archive = CACHE_DIR / f"{tool.name}-{tag}-{asset['name']}"
        ok = await download(client, asset["browser_download_url"], archive)
        if ok:
            if tool.name == "curl_chrome116":
                # biner + library dari satu tar yang sama
                ok = extract_many(
                    archive,
                    ("curl_chrome116", "curl-impersonate-chrome"),
                    BIN_DIR,
                )
            else:
                ok = extract_binary(archive, tool.bin_name, dest)
        archive.unlink(missing_ok=True)
        if not ok:
            return tool.name, False

        # curl-impersonate butuh library di sebelahnya.
        # curl-impersonate butuh library di sebelahnya.
        if tool.name == "curl_chrome116":
            lib_asset = pick_asset(rel, "libcurl-impersonate-v0.6.1.x86_64-linux-gnu.tar.gz")
            if lib_asset:
                lib_dest = BIN_DIR / "libcurl-impersonate-chrome.so"
                lib_arch = CACHE_DIR / f"lib-{tag}.tar.gz"
                if await download(client, lib_asset["browser_download_url"], lib_arch):
                    extract_binary(lib_arch, "libcurl-impersonate-chrome.so.4.8.0", lib_dest)
                lib_arch.unlink(missing_ok=True)

        for extra in tool.post:
            subprocess.run([str(dest), *extra], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        state["tools"][tool.name] = {"version": tag, "updated_at": int(time.time())}
        log(f"  ✓ {tool.name:14} {prev or '(baru)'} → {tag}")
        return tool.name, True


# ── Update templates nuclei ──────────────────────────────────────────────────
async def update_nuclei_templates(check_only: bool) -> bool:
    nuclei = BIN_DIR / "nuclei"
    if not nuclei.exists():
        return False
    if check_only:
        log("  ? nuclei-templates: cek manual via `nuclei -update-templates`")
        return False
    p = await asyncio.create_subprocess_exec(
        str(nuclei), "-update-templates", "-silent",
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    rc = await p.wait()
    log(f"  {'✓' if rc == 0 else '!'} nuclei-templates {'diperbarui' if rc == 0 else 'gagal'}")
    return rc == 0


# ── Update crate Rust ────────────────────────────────────────────────────────
async def update_rust(check_only: bool) -> bool:
    if not (RUST_PROBE / "Cargo.toml").exists():
        return False
    if check_only:
        log("  ? probe-rs: cek via `cargo update --dry-run`")
        return False
    p = await asyncio.create_subprocess_exec(
        "cargo", "update", cwd=str(RUST_PROBE),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await p.communicate()
    changed = p.returncode == 0 and (b"Locking" in out or b"Updating" in out)
    log(f"  {'✓' if changed else '='} probe-rs cargo {'diperbarui' if changed else 'tidak berubah'}")
    if changed:
        b = await asyncio.create_subprocess_exec(
            "cargo", "build", "--release", cwd=str(RUST_PROBE),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        log(f"  {'✓' if await b.wait() == 0 else '!'} probe-rs build --release")
    return changed


# ── Update modul Go ──────────────────────────────────────────────────────────
async def update_go(check_only: bool) -> bool:
    if not (GO_PROBE / "go.mod").exists():
        return False
    if check_only:
        log("  ? go-probe: cek via `go list -u -m all`")
        return False
    p = await asyncio.create_subprocess_exec(
        "go", "get", "-u", "./...", cwd=str(GO_PROBE),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await p.communicate()
    changed = p.returncode == 0 and (b"upgraded" in out or b"added" in out)
    log(f"  {'✓' if changed else '='} go-probe modul {'diperbarui' if changed else 'tidak berubah'}")
    if changed:
        b = await asyncio.create_subprocess_exec(
            "go", "build", "-o", "go-probe", ".", cwd=str(GO_PROBE),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        log(f"  {'✓' if await b.wait() == 0 else '!'} go-probe build")
    return changed


# ── Update paket Python ──────────────────────────────────────────────────────
async def update_python(check_only: bool, state: dict[str, Any]) -> bool:
    cmd = [sys.executable, "-m", "pip", "list", "--format=json", *PY_PACKAGES]
    p = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    out, _ = await p.communicate()
    try:
        current = {d["name"].lower(): d["version"] for d in json.loads(out or b"[]")}
    except (ValueError, KeyError):
        current = {}

    prev = (state["tools"].get("python") or {}).get("versions") or {}
    if current and current == prev and not check_only:
        log("  = python paket (tidak berubah)")
        return False
    if check_only:
        log(f"  ? python: terpasang {current}, tercatat {prev}")
        return False

    p = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "pip", "install", "--upgrade", "--quiet", *PY_PACKAGES,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    await p.communicate()
    ok = p.returncode == 0

    # baca ulang versi setelah upgrade
    p = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    out, _ = await p.communicate()
    try:
        new = {d["name"].lower(): d["version"] for d in json.loads(out or b"[]")}
    except (ValueError, KeyError):
        new = current

    if ok and new:
        state["tools"]["python"] = {"versions": new, "updated_at": int(time.time())}
        log(f"  ✓ python paket {prev or '(baru)'} → {new}")
    else:
        log("  ! python paket gagal")
    return ok and new != prev

# ── Main ─────────────────────────────────────────────────────────────────────
async def run(*, force: bool, check_only: bool) -> int:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    sem = asyncio.Semaphore(CONCURRENCY)
    log(f"updater v1.0 | mode={'check' if check_only else ('force' if force else 'normal')}")

    async with httpx.AsyncClient(follow_redirects=True) as client:
        results = await asyncio.gather(
            *(update_tool(client, t, state, sem, force=force, check_only=check_only)
              for t in TOOLS),
            return_exceptions=True,
        )

    changed = [r[0] for r in results if isinstance(r, tuple) and r[1]]
    for r in results:
        if isinstance(r, Exception):
            log(f"  ! tool error: {r}")

    log("— library & templates —")
    await update_nuclei_templates(check_only)
    await update_rust(check_only)
    await update_go(check_only)
    await update_python(check_only, state)

    save_state(state)
    log(f"selesai | tool berubah: {len(changed)} {changed or ''}")
    return 0


def main() -> int:
    force = "--force" in sys.argv
    check_only = "--check" in sys.argv
    return asyncio.run(run(force=force, check_only=check_only))


if __name__ == "__main__":
    sys.exit(main())
