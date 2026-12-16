use std::{collections::HashMap, io::Read, net::TcpStream, sync::Arc, time::Duration};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

#[derive(Deserialize)]
struct Req { url: String, paths: Vec<String>, concurrency: usize }

#[derive(Serialize, Clone)]
struct Hit {
    url: String, path: String, status: u16, size: usize,
    server: String, powered_by: String, title: String, tls_sni: String,
}

fn tls_banner(host: &str, port: u16) -> (String, String) {
    // Baca sertifikat mentah via TLS handshake sederhana: cukup untuk SNI + versi
    use std::io::Write;
    let addr = format!("{}:{}", host, port);
    let Ok(mut s) = TcpStream::connect_timeout(&addr.parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()), Duration::from_secs(5)) else {
        return (String::new(), String::new());
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    // ClientHello minimal (TLS 1.2) — cukup memancing ServerHello
    let mut hello: Vec<u8> = vec![0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]); // random
    hello.push(0x00); // session id len
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher
    hello.extend_from_slice(&[0x01, 0x00]); // compression
    let sni = host.as_bytes();
    let mut ext: Vec<u8> = vec![0x00, 0x00]; // SNI ext type
    let len = sni.len() + 5;
    ext.extend_from_slice(&[(len >> 8) as u8, len as u8, 0x00, 0x00, (sni.len() >> 8) as u8, sni.len() as u8]);
    ext.extend_from_slice(sni);
    hello.extend_from_slice(&[(ext.len() >> 8) as u8, ext.len() as u8]);
    hello.extend_from_slice(&ext);
    let _ = s.write_all(&hello);
    let mut buf = [0u8; 256];
    let n = s.read(&mut buf).unwrap_or(0);
    (format!("tls{}", if n > 10 { "ok" } else { "-" }), host.to_string())
}

async fn one(url: String, path: String, sem: Arc<Semaphore>) -> Option<Hit> {
    let _g = sem.acquire().await.ok()?;
    let full = format!("{}{}", url.trim_end_matches('/'), path);
    let (host, port, https) = {
        let u = url.trim_start_matches("http://").trim_start_matches("https://");
        let (h, p) = u.split_once(':').map(|(a, b)| (a.to_string(), b.parse::<u16>().unwrap_or(443))).unwrap_or((u.to_string(), if url.starts_with("https") { 443 } else { 80 }));
        (h, p, url.starts_with("https"))
    };
    let (tls_sni, _) = if https { tls_banner(&host, port) } else { (String::new(), String::new()) };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .danger_accept_invalid_certs(false)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
        .build().ok()?;
    let r = client.get(&full).send().await.ok()?;
    let status = r.status().as_u16();
    let headers: HashMap<String, String> = r.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = r.text().await.unwrap_or_default();
    let title = body.split("<title>").nth(1).and_then(|s| s.split("</title>").next()).unwrap_or("").trim().to_string();
    Some(Hit {
        url: url.clone(), path, status, size: body.len(),
        server: headers.get("server").cloned().unwrap_or_default(),
        powered_by: headers.get("x-powered-by").cloned().unwrap_or_default(),
        title, tls_sni,
    })
}

#[tokio::main]
async fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).ok();
    let req: Req = serde_json::from_str(&input).unwrap_or(Req { url: "".into(), paths: vec![], concurrency: 16 });
    let sem = Arc::new(Semaphore::new(req.concurrency.max(1)));
    let mut set = Vec::new();
    for p in &req.paths {
        set.push(tokio::spawn(one(req.url.clone(), p.clone(), sem.clone())));
    }
    let mut out = Vec::new();
    for j in set { if let Ok(Some(h)) = j.await { out.push(h); } }
    println!("{}", serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()));
}
