"""impersonate.py — HTTP GET dengan sidik jari TLS Chrome via curl-impersonate.

Dipakai orchestrator.py:
    from impersonate import ensure_curl_impersonate, http_get
"""
from __future__ import annotations

import asyncio
import os
import random
import tarfile
from pathlib import Path

import httpx

# ── Konstanta ────────────────────────────────────────────────────────────────
BIN_DIR = Path.home() / ".local" / "bin"
CURL_IMP = BIN_DIR / "curl_chrome116"
CURL_IMP_LIB = BIN_DIR / "libcurl-impersonate-chrome.so"

# Rilis resmi lwthiker/curl-impersonate. Ganti versi di sini kalau mau naik.
CURL_IMP_VERSION = "v0.6.1"
CURL_IMP_URL = (
    "https://github.com/lwthiker/curl-impersonate/releases/download/"
    f"{CURL_IMP_VERSION}/curl-impersonate-{CURL_IMP_VERSION}.x86_64-linux-gnu.tar.gz"
)

# UA pool — harus selaras dengan Chrome 116 yang ditiru curl_chrome116.
UA_POOL = [
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"),
]

TIMEOUT = 12

# ── Unduh / pasang binary ────────────────────────────────────────────────────
async def ensure_curl_impersonate() -> bool:
    """Pastikan curl_chrome116 + libcurl-impersonate-chrome.so ada di BIN_DIR.

    Idempoten: kalau binary sudah ada dan bisa dieksekusi, langsung True.
    Gagal unduh → False, pemanggil fallback ke httpx.
    """
    if CURL_IMP.exists() and os.access(CURL_IMP, os.X_OK) and CURL_IMP_LIB.exists():
        return True

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    tar = BIN_DIR / f"curl-impersonate-{CURL_IMP_VERSION}.tar.gz"

    p = await asyncio.create_subprocess_exec(
        "curl", "-sSL", "--retry", "2", "--max-time", "90",
        "-o", str(tar), CURL_IMP_URL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    if await p.wait() != 0 or not tar.exists():
        tar.unlink(missing_ok=True)
        return False

    # Ekstrak hanya dua file yang dibutuhkan, ratakan ke BIN_DIR.
    try:
        with tarfile.open(tar, "r:gz") as tf:
            wanted = {"curl_chrome116", "curl-impersonate-chrome"}
            for m in tf.getmembers():
                name = Path(m.name).name
                if name in wanted and m.isfile():
                    src = tf.extractfile(m)
                    if src is None:
                        continue
                    dest = BIN_DIR / name
                    with open(dest, "wb") as f:
                        f.write(src.read())
                    if name == "curl_chrome116":
                        dest.chmod(0o755)
    except (tarfile.TarError, OSError):
        tar.unlink(missing_ok=True)
        return False

    # Library ada di arsip terpisah — unduh dan pasang.
    if not CURL_IMP_LIB.exists():
        lib_tar = BIN_DIR / f"libcurl-impersonate-{CURL_IMP_VERSION}.tar.gz"
        p = await asyncio.create_subprocess_exec(
            "curl", "-sSL", "--retry", "2", "--max-time", "90",
            "-o", str(lib_tar),
            f"https://github.com/lwthiker/curl-impersonate/releases/download/v{CURL_IMP_VERSION}/libcurl-impersonate-v{CURL_IMP_VERSION}.x86_64-linux-gnu.tar.gz",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        if await p.wait() == 0 and lib_tar.exists():
            try:
                with tarfile.open(lib_tar, "r:gz") as tf:
                    m = tf.getmember("libcurl-impersonate-chrome.so.4.8.0")
                    src = tf.extractfile(m)
                    if src is not None:
                        with open(CURL_IMP_LIB, "wb") as f:
                            f.write(src.read())
            except (tarfile.TarError, OSError):
                pass
        lib_tar.unlink(missing_ok=True)

    # Library ada di arsip terpisah — unduh dan pasang.
    if not CURL_IMP_LIB.exists():
        lib_tar = BIN_DIR / f"libcurl-impersonate-{CURL_IMP_VERSION}.tar.gz"
        p = await asyncio.create_subprocess_exec(
            "curl", "-sSL", "--retry", "2", "--max-time", "90",
            "-o", str(lib_tar),
            f"https://github.com/lwthiker/curl-impersonate/releases/download/v{CURL_IMP_VERSION}/libcurl-impersonate-v{CURL_IMP_VERSION}.x86_64-linux-gnu.tar.gz",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        if await p.wait() == 0 and lib_tar.exists():
            try:
                with tarfile.open(lib_tar, "r:gz") as tf:
                    m = tf.getmember("libcurl-impersonate-chrome.so.4.8.0")
                    src = tf.extractfile(m)
                    if src is not None:
                        with open(CURL_IMP_LIB, "wb") as f:
                            f.write(src.read())
            except (tarfile.TarError, OSError):
                pass
        lib_tar.unlink(missing_ok=True)

    # Library ada di arsip terpisah — unduh dan pasang.
    if not CURL_IMP_LIB.exists():
        lib_tar = BIN_DIR / f"libcurl-impersonate-{CURL_IMP_VERSION}.tar.gz"
        p = await asyncio.create_subprocess_exec(
            "curl", "-sSL", "--retry", "2", "--max-time", "90",
            "-o", str(lib_tar),
            f"https://github.com/lwthiker/curl-impersonate/releases/download/v{CURL_IMP_VERSION}/libcurl-impersonate-v{CURL_IMP_VERSION}.x86_64-linux-gnu.tar.gz",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        if await p.wait() == 0 and lib_tar.exists():
            try:
                with tarfile.open(lib_tar, "r:gz") as tf:
                    m = tf.getmember("libcurl-impersonate-chrome.so.4.8.0")
                    src = tf.extractfile(m)
                    if src is not None:
                        with open(CURL_IMP_LIB, "wb") as f:
                            f.write(src.read())
            except (tarfile.TarError, OSError):
                pass
        lib_tar.unlink(missing_ok=True)
    finally:
        tar.unlink(missing_ok=True)

    return CURL_IMP.exists() and CURL_IMP_LIB.exists()


# ── Parsing respons curl -D - ────────────────────────────────────────────────
def _parse_curl_dump(raw: str) -> tuple[int, dict[str, str], str]:
    """Pisahkan output `curl -D -` jadi (status, headers, body).

    curl -D - menulis blok header untuk SETIAP hop redirect, dipisah CRLF kosong.
    Blok terakhir sebelum body adalah respons final. Body diambil setelah
    pemisah CRLF kosong terakhir.
    """
    if not raw:
        return 0, {}, ""

    # Normalisasi: curl selalu pakai \r\n, tapi decode bisa mengubah apa saja.
    norm = raw.replace("\r\n", "\n")

    # Cari blok header terakhir: setiap blok mulai dengan "HTTP/".
    lines = norm.split("\n")
    last_status_idx = -1
    for i, line in enumerate(lines):
        if line.startswith("HTTP/"):
            last_status_idx = i
    if last_status_idx < 0:
        return 0, {}, norm

    status = 0
    hdrs: dict[str, str] = {}
    i = last_status_idx
    first = lines[i].split()
    if len(first) >= 2 and first[1].isdigit():
        status = int(first[1])
    i += 1
    while i < len(lines) and lines[i].strip():
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        i += 1
    body = "\n".join(lines[i + 1:]) if i + 1 < len(lines) else ""
    return status, hdrs, body


# ── GET utama ────────────────────────────────────────────────────────────────
async def http_get(
    full: str,
    host: str,
    *,
    method: str = "GET",
    data: str | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = TIMEOUT,
    follow: bool = True,
) -> tuple[int, dict[str, str], str]:
    extra: list[str] = []
    if headers:
        for k, v in headers.items():
            extra += ["-H", f"{k}: {v}"]

    if CURL_IMP.exists() and CURL_IMP_LIB.exists():
        cmd = [
            str(CURL_IMP),
            "-sS",
            "--max-time", str(timeout),
            "--compressed",
            "-A", random.choice(UA_POOL),
            "-H", f"Host: {host}",
            *extra,
            "-X", method.upper(),
            "-D", "-",
        ]
        if follow:
            cmd.insert(2, "-L")
        if data is not None:
            cmd += ["-d", data]
        cmd.append(full)
        env = os.environ.copy()
        env["LD_LIBRARY_PATH"] = f"{BIN_DIR}:{env.get('LD_LIBRARY_PATH', '')}"
        try:
            p = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=env,
            )
            out, _ = await asyncio.wait_for(p.communicate(), timeout=timeout + 5)
            return _parse_curl_dump(out.decode("utf-8", "replace"))
        except (TimeoutError, OSError):
            try:
                p.kill()
            except Exception:
                pass

    hdrs = {"User-Agent": random.choice(UA_POOL), "Host": host}
    if headers:
        hdrs.update(headers)
    try:
        async with httpx.AsyncClient(
            verify=False, follow_redirects=follow, timeout=timeout
        ) as c:
            r = await c.request(method.upper(), full, headers=hdrs, data=data)
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text
    except httpx.HTTPError:
        return 0, {}, ""

def curl_impersonate_available() -> bool:
    """True kalau binary + library ada di disk (tanpa unduh)."""
    return CURL_IMP.exists() and CURL_IMP_LIB.exists()


__all__ = [
    "BIN_DIR",
    "CURL_IMP",
    "CURL_IMP_LIB",
    "UA_POOL",
    "curl_impersonate_available",
    "ensure_curl_impersonate",
    "http_get",
]
