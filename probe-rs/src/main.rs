mod ja3;

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

#[derive(Deserialize)]
struct Req {
    url: String,
    paths: Vec<String>,
    concurrency: usize,
}

#[derive(Serialize, Clone)]
struct Hit {
    url: String,
    path: String,
    status: u16,
    size: usize,
    server: String,
    powered_by: String,
    title: String,
    tls: String,
    ja3: String,
}

/// Handshake TLS mentah: kirim ClientHello Chrome-like, ambil ServerHello + sertifikat.
/// Return (versi TLS yang dipilih server, JA3 hash yang kita pakai).
fn tls_fingerprint(host: &str, port: u16) -> (String, String) {
    let ja3_hash = ja3::ja3_hash();
    let addr = format!("{}:{}", host, port);
    let Ok(mut s) = TcpStream::connect_timeout(&addr.parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()), Duration::from_secs(6)) else {
        return ("connect-fail".into(), ja3_hash);
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = s.write_all(&ja3::build_client_hello(host));
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).unwrap_or(0);
    let version = if n < 9 { "no-response".into() }
        else if buf[0] != 0x16 { format!("non-tls:0x{:02x}", buf[0]) }
        else {
            let rv = u16::from_be_bytes([buf[1], buf[2]]);
            let nv = u16::from_be_bytes([buf[9], buf[10]]);
            format!("rec=0x{:04x} neg=0x{:04x}", rv, nv)
        };
    (version, ja3_hash)
}

async fn one(url: String, path: String, sem: Arc<Semaphore>) -> Option<Hit> {
    let _g = sem.acquire().await.ok()?;
    let full = format!("{}{}", url.trim_end_matches('/'), path);

    let (host, port, https) = {
        let stripped = url
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let (h, p) = stripped
            .split_once(':')
            .map(|(a, b)| (a.to_string(), b.parse::<u16>().unwrap_or(443)))
            .unwrap_or_else(|| {
                (
                    stripped.to_string(),
                    if url.starts_with("https") { 443 } else { 80 },
                )
            });
        (h, p, url.starts_with("https"))
    };

    let (tls, ja3) = if https {
        tokio::task::spawn_blocking(move || tls_fingerprint(&host, port))
            .await
            .unwrap_or((String::new(), String::new()))
    } else {
        ("plain-http".into(), String::new())
    };

    let bin = std::env::var("CURL_IMP_BIN").unwrap_or_else(|_| "curl_chrome124".into());
    let lib = std::env::var("BIN_DIR").unwrap_or_default();
    let out = tokio::process::Command::new(&bin)
        .args([
            "-sS",
            "-D", "-",
            "-o", "-",
            "-w", "\n@@META@@%{http_code}\n%{size_download}\n",
            &full,
        ])
        .env("LD_LIBRARY_PATH", &lib)
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();

    let (head, meta) = text
        .rsplit_once("@@META@@")
        .unwrap_or((text.as_str(), ""));
    let mut m = meta.lines();
    let status: u16 = m.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let size: usize = m.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);

    let mut server = String::new();
    let mut powered_by = String::new();
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("server:") {
            server = v.trim().to_string();
        } else if let Some(v) = lower.strip_prefix("x-powered-by:") {
            powered_by = v.trim().to_string();
        }
    }

    let body = match head.find("\r\n\r\n") {
        Some(i) => head[i + 4..].to_string(),
        None => head.to_string(),
    };
    let title = body
        .split("<title>")
        .nth(1)
        .and_then(|s| s.split("</title>").next())
        .unwrap_or("")
        .trim()
        .to_string();

    Some(Hit {
        url: url.clone(),
        path,
        status,
        size,
        server,
        powered_by,
        title,
        tls,
        ja3,
    })
}

#[tokio::main]
async fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).ok();
    let req: Req = serde_json::from_str(&input).unwrap_or(Req {
        url: String::new(),
        paths: vec![],
        concurrency: 16,
    });

    let sem = Arc::new(Semaphore::new(req.concurrency.max(1)));
    let mut set = Vec::new();
    for p in &req.paths {
        set.push(tokio::spawn(one(req.url.clone(), p.clone(), sem.clone())));
    }

    let mut out = Vec::new();
    for j in set {
        if let Ok(Some(h)) = j.await {
            out.push(h);
        }
    }
    println!(
        "{}",
        serde_json::to_string(&out).unwrap_or_else(|_| "[]".into())
    );
}
