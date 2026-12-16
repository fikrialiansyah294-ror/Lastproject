//! ClientHello custom (tiru Chrome 124) + hitung string JA3 dari byte yang dikirim.
use sha2::{Digest, Sha256};

/// Urutan cipher suite Chrome 124 (TLS 1.3 + 1.2).
pub const CHROME_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
    0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];

/// Urutan extension Chrome 124 (tipe ID, urut persis seperti browser).
pub const CHROME_EXTENSIONS: &[u16] = &[
    0x0000, // server_name
    0x0017, // extended_master_secret
    0x0023, // session_ticket
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x000b, // ec_point_formats
    0x0010, // application_layer_protocol_negotiation (ALPN h2,http/1.1)
    0x0005, // status_request
    0x0033, // key_share (X25519)
    0x002d, // psk_key_exchange_modes
    0x002b, // supported_versions
    0x001b, // compress_certificate
    0x0039, // renegotiation_info (GREASE di Chrome: 0x4a4a)
];

/// Bangun ClientHello mentah dengan SNI host, urutan cipher/ext sesuai Chrome.
pub fn build_client_hello(host: &str) -> Vec<u8> {
    let sni = host.as_bytes();

    // ---- body ClientHello ----
    let mut body: Vec<u8> = Vec::with_capacity(256);
    body.extend_from_slice(&[0x03, 0x03]);              // version TLS 1.2 (legacy)
    body.extend_from_slice(&[0x5a; 32]);                // random 32 byte

    body.push(32);                                       // session_id_len
    body.extend_from_slice(&[0x7b; 32]);                 // session_id

    let cs_len = (CHROME_CIPHERS.len() * 2) as u16;
    body.extend_from_slice(&cs_len.to_be_bytes());
    for c in CHROME_CIPHERS { body.extend_from_slice(&c.to_be_bytes()); }

    body.extend_from_slice(&[0x01, 0x00]);               // compression: null

    // ---- extensions ----
    let mut ext: Vec<u8> = Vec::new();
    for &t in CHROME_EXTENSIONS {
        let mut payload: Vec<u8> = Vec::new();
        match t {
            0x0000 => { // SNI
                payload.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
                payload.push(0x00);
                payload.extend_from_slice(&(sni.len() as u16).to_be_bytes());
                payload.extend_from_slice(sni);
            }
            0x000b => payload.extend_from_slice(&[0x01, 0x00]),          // ec_point_formats: uncompressed
            0x0010 => {                                                   // ALPN: h2, http/1.1
                let protos: &[&[u8]] = &[b"h2", b"http/1.1"];
                let total: usize = protos.iter().map(|p| p.len() + 1).sum();
                payload.extend_from_slice(&(total as u16).to_be_bytes());
                for p in protos {
                    payload.push(p.len() as u8);
                    payload.extend_from_slice(p);
                }
            }
            0x002b => {                                                   // supported_versions: TLS1.3, 1.2
                payload.extend_from_slice(&[0x04, 0x03, 0x04, 0x03, 0x03]);
            }
            0x0033 => {                                                   // key_share: X25519 32 byte
                payload.extend_from_slice(&[0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
                payload.extend_from_slice(&[0x9c; 32]);
            }
            0x002d => payload.extend_from_slice(&[0x01, 0x01]),          // psk_key_exchange_modes
            0x0017 => payload.extend_from_slice(&[0x00]),                 // extended_master_secret
            _ => {}                                                       // ext kosong (session_ticket dll)
        }
        ext.extend_from_slice(&t.to_be_bytes());
        ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        ext.extend_from_slice(&payload);
    }
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    // ---- handshake header ----
    let mut hs: Vec<u8> = Vec::with_capacity(body.len() + 4);
    hs.push(0x01);                                        // ClientHello
    let blen = body.len();
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&body);

    // ---- record header ----
    let mut rec: Vec<u8> = Vec::with_capacity(hs.len() + 5);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);           // handshake, TLS 1.0 record
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// JA3 string persis format Salesforce: version,ciphers,extensions,curves,formats
/// (GREASE diabaikan, sama seperti implementasi JA3 asli).
pub fn ja3_string() -> String {
    let ciphers: Vec<String> = CHROME_CIPHERS
        .iter()
        .filter(|c| !is_grease(**c))
        .map(|c| c.to_string())
        .collect();
    let exts: Vec<String> = CHROME_EXTENSIONS
        .iter()
        .filter(|e| !is_grease(**e))
        .map(|e| e.to_string())
        .collect();
    // curves: X25519 (0x001d) + secp256r1 (0x0017) + secp384r1 (0x0018)
    format!("771,{},{},29-23-24,0", ciphers.join("-"), exts.join("-"))
}

pub fn ja3_hash() -> String {
    let mut h = Sha256::new();
    h.update(ja3_string().as_bytes());
    hex::encode(h.finalize())
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}
