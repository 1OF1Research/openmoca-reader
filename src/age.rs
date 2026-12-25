// age v1 decryption (C2SP age), the parts an envelope Reader needs:
// X25519 and scrypt recipient stanzas, the header MAC, and the
// ChaCha20-Poly1305 STREAM payload. X25519 and scrypt are implemented
// here from their public specifications; the AEAD, HKDF and HMAC come
// from the RustCrypto crates.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const E001: &str = "E001_ENCRYPTED_NO_KEY";
pub const E002: &str = "E002_DECRYPTION_FAILED";
pub const E003: &str = "E003_PAYLOAD_CORRUPT";
pub const E006: &str = "E006_AGE_HEADER_INVALID";

// ---------------------------------------------------------------------
// base64, unpadded (age uses the standard alphabet without padding)
// ---------------------------------------------------------------------

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let trimmed = s.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .ok()
}

// ---------------------------------------------------------------------
// bech32 (BIP-173), for AGE-SECRET-KEY-1... identities
// ---------------------------------------------------------------------

const BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    let gen: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
        for (i, g) in gen.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

pub fn bech32_decode(s: &str) -> Option<(String, Vec<u8>)> {
    if s.len() > 90 || s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if s != lower && s != s.to_ascii_uppercase() {
        return None; // mixed case
    }
    let pos = lower.rfind('1')?;
    if pos == 0 {
        return None;
    }
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    if data_part.len() < 6 {
        return None;
    }
    let mut values: Vec<u8> = Vec::new();
    for c in data_part.bytes() {
        values.push(BECH32_ALPHABET.iter().position(|&x| x == c)? as u8);
    }
    let mut check_input: Vec<u8> = Vec::new();
    for c in hrp.bytes() {
        check_input.push(c >> 5);
    }
    check_input.push(0);
    for c in hrp.bytes() {
        check_input.push(c & 31);
    }
    check_input.extend_from_slice(&values);
    if bech32_polymod(&check_input) != 1 {
        return None;
    }
    let payload = &values[..values.len() - 6];
    // Convert 5-bit groups to bytes, no padding allowed.
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out: Vec<u8> = Vec::new();
    for v in payload {
        acc = (acc << 5) | (*v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return None;
    }
    Some((hrp.to_string(), out))
}

/// Parse an AGE-SECRET-KEY-1... identity string into its 32 secret bytes.
pub fn parse_identity(text: &str) -> Option<[u8; 32]> {
    let (hrp, data) = bech32_decode(text.trim())?;
    if hrp != "age-secret-key-" || data.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data);
    Some(out)
}

// ---------------------------------------------------------------------
// X25519 (RFC 7748), via curve25519-dalek's Montgomery arithmetic
// ---------------------------------------------------------------------

/// X25519 scalar multiplication (RFC 7748 section 5). The clamped
/// scalar is reduced mod l by dalek's Scalar; for points in the main
/// subgroup (every honestly generated share) that is the same result,
/// and an all-zero output still marks a low-order share.
pub fn x25519(secret: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    use curve25519_dalek::montgomery::MontgomeryPoint;
    use curve25519_dalek::scalar::Scalar;
    let mut k = *secret;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let scalar = Scalar::from_bytes_mod_order(k);
    let p = MontgomeryPoint(*point);
    (&p * &scalar).0
}

pub fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret, &base)
}

// ---------------------------------------------------------------------
// scrypt (RFC 7914) with Salsa20/8, r = 8, p = 1 as age uses
// ---------------------------------------------------------------------

fn salsa20_8(b: &mut [u8; 64]) {
    let mut x = [0u32; 16];
    for i in 0..16 {
        x[i] = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    let orig = x;
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
        x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
        x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
        x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
    }
    for _ in 0..4 {
        // column rounds then row rounds, 8 rounds total = 4 double rounds
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 5, 9, 13, 1);
        qr(&mut x, 10, 14, 2, 6);
        qr(&mut x, 15, 3, 7, 11);
        qr(&mut x, 0, 1, 2, 3);
        qr(&mut x, 5, 6, 7, 4);
        qr(&mut x, 10, 11, 8, 9);
        qr(&mut x, 15, 12, 13, 14);
    }
    for i in 0..16 {
        let v = x[i].wrapping_add(orig[i]).to_le_bytes();
        b[4 * i..4 * i + 4].copy_from_slice(&v);
    }
}

fn block_mix(input: &[u8], r: usize) -> Vec<u8> {
    let mut x = [0u8; 64];
    x.copy_from_slice(&input[(2 * r - 1) * 64..2 * r * 64]);
    let mut y = vec![0u8; input.len()];
    for i in 0..2 * r {
        for j in 0..64 {
            x[j] ^= input[i * 64 + j];
        }
        salsa20_8(&mut x);
        y[i * 64..(i + 1) * 64].copy_from_slice(&x);
    }
    let mut out = vec![0u8; input.len()];
    for i in 0..r {
        out[i * 64..(i + 1) * 64].copy_from_slice(&y[2 * i * 64..(2 * i + 1) * 64]);
        out[(r + i) * 64..(r + i + 1) * 64]
            .copy_from_slice(&y[(2 * i + 1) * 64..(2 * i + 2) * 64]);
    }
    out
}

fn ro_mix(block: &[u8], v: &mut Vec<Vec<u8>>, n: usize, r: usize) -> Vec<u8> {
    let mut x = block.to_vec();
    v.clear();
    for _ in 0..n {
        v.push(x.clone());
        x = block_mix(&x, r);
    }
    for _ in 0..n {
        let t = &x[(2 * r - 1) * 64..2 * r * 64];
        let mut last = [0u8; 8];
        last.copy_from_slice(&t[..8]);
        let j = (u64::from_le_bytes(last) % (n as u64)) as usize;
        for k in 0..x.len() {
            x[k] ^= v[j][k];
        }
        x = block_mix(&x, r);
    }
    x
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], dk: &mut [u8]) {
    // c = 1, as scrypt uses
    let mut idx: u32 = 1;
    let mut written = 0usize;
    while written < dk.len() {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).unwrap();
        mac.update(salt);
        mac.update(&idx.to_be_bytes());
        let u = mac.finalize().into_bytes();
        let take = 32.min(dk.len() - written);
        dk[written..written + take].copy_from_slice(&u[..take]);
        written += take;
        idx += 1;
    }
}

pub fn scrypt_age(passphrase: &str, salt: &[u8], log_n: u8) -> Vec<u8> {
    let n: usize = 1usize << log_n;
    let r: usize = 8;
    let p: usize = 1;
    let mut full_salt = b"age-encryption.org/v1/scrypt".to_vec();
    full_salt.extend_from_slice(salt);
    let mut b = vec![0u8; p * 128 * r];
    pbkdf2_sha256(passphrase.as_bytes(), &full_salt, &mut b);
    let mut v: Vec<Vec<u8>> = Vec::with_capacity(n);
    let mut out = Vec::with_capacity(b.len());
    for i in 0..p {
        let mixed = ro_mix(&b[i * 128 * r..(i + 1) * 128 * r], &mut v, n, r);
        out.extend_from_slice(&mixed);
    }
    let mut dk = vec![0u8; 32];
    pbkdf2_sha256(passphrase.as_bytes(), &out, &mut dk);
    dk
}

// ---------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------

pub struct Stanza {
    pub typ: String,
    pub args: Vec<String>,
    pub body: Vec<u8>,
}

pub struct Header {
    pub stanzas: Vec<Stanza>,
    /// The bytes the header MAC covers: everything up to (not
    /// including) the "---" of the footer line.
    pub mac_input: Vec<u8>,
    pub mac: Vec<u8>,
    /// The payload (nonce || ciphertext) after the footer's newline.
    pub payload_start: usize,
    pub scrypt_log_n: Option<u8>,
}

pub fn parse_header(data: &[u8]) -> Result<Header, &'static str> {
    // The header is text; the payload after it is binary. Work line by
    // line over the raw bytes so the payload is never decoded.
    let raw_lines: Vec<&[u8]> = data.split_inclusive(|b| *b == b'\n').collect();
    let mut lines = raw_lines.iter().map(|raw| {
        std::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|_| E006)
    });
    let first = lines.next().ok_or(E006)??;
    if first.trim_end_matches(['\n', '\r']) != "age-encryption.org/v1" {
        return Err(E006);
    }
    let mut stanzas: Vec<Stanza> = Vec::new();
    let mut current: Option<Stanza> = None;
    let mut body_text = String::new();
    let mut consumed = first.len();
    let mut mac: Option<Vec<u8>> = None;
    let mut mac_input_end = 0usize;
    let mut payload_start = 0usize;
    for line in &mut lines {
        let line = line?;
        let line_start = consumed;
        consumed += line.len();
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if let Some(rest) = trimmed.strip_prefix("---") {
            // Footer: the open stanza ends here.
            if let Some(mut done) = current.take() {
                done.body = b64_decode(&body_text).ok_or(E006)?;
                stanzas.push(done);
                body_text = String::new();
            }
            let rest = rest.strip_prefix(' ').ok_or(E006)?;
            mac = Some(b64_decode(rest).ok_or(E006)?);
            mac_input_end = line_start;
            payload_start = consumed;
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("-> ") {
            if let Some(mut done) = current.take() {
                done.body = b64_decode(&body_text).ok_or(E006)?;
                stanzas.push(done);
                body_text = String::new();
            }
            let parts: Vec<&str> = rest.split(' ').collect();
            if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
                return Err(E006);
            }
            current = Some(Stanza {
                typ: parts[0].to_string(),
                args: parts[1..].iter().map(|s| s.to_string()).collect(),
                body: Vec::new(),
            });
            continue;
        }
        // A stanza body line.
        if current.is_none() {
            return Err(E006);
        }
        if trimmed.is_empty() {
            return Err(E006);
        }
        body_text.push_str(trimmed);
    }
    if let Some(mut done) = current.take() {
        done.body = b64_decode(&body_text).ok_or(E006)?;
        stanzas.push(done);
    }
    let mac = mac.ok_or(E006)?;
    if mac.len() != 32 {
        return Err(E006);
    }
    if payload_start > 65_536 {
        return Err(E006);
    }
    if stanzas.is_empty() || stanzas.len() > 256 {
        return Err(E006);
    }
    // scrypt rules: alone, with a parseable work factor.
    let scrypts: Vec<&Stanza> = stanzas.iter().filter(|s| s.typ == "scrypt").collect();
    let mut scrypt_log_n = None;
    if !scrypts.is_empty() {
        if stanzas.len() != 1 || scrypts.len() != 1 {
            return Err(E006);
        }
        let s = scrypts[0];
        if s.args.len() != 2 {
            return Err(E006);
        }
        let log_n: u8 = s.args[1].parse().map_err(|_| E006)?;
        if b64_decode(&s.args[0]).map(|v| v.len()) != Some(16) {
            return Err(E006);
        }
        scrypt_log_n = Some(log_n);
    }
    // X25519 stanzas must carry one 32-byte share.
    for s in &stanzas {
        if s.typ == "X25519" {
            if s.args.len() != 1 || b64_decode(&s.args[0]).map(|v| v.len()) != Some(32) {
                return Err(E006);
            }
        }
    }
    Ok(Header {
        stanzas,
        mac_input: data[..mac_input_end].to_vec(),
        mac,
        payload_start,
        scrypt_log_n,
    })
}

// ---------------------------------------------------------------------
// Unwrapping and decryption
// ---------------------------------------------------------------------

fn hkdf_sha256(salt: &[u8], info: &[u8], ikm: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).unwrap();
}

fn chacha_open(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &[] })
        .ok()
}

pub fn header_mac_key(file_key: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    hkdf_sha256(&[], b"header", file_key, &mut key);
    key
}

pub fn verify_header_mac(file_key: &[u8; 16], header: &Header) -> bool {
    let key = header_mac_key(file_key);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).unwrap();
    mac.update(&header.mac_input);
    mac.update(b"---");
    mac.verify_slice(&header.mac).is_ok()
}

pub struct Provider {
    pub identities: Vec<[u8; 32]>,
    pub identity_invalid: bool,
    pub passphrase: Option<String>,
    pub file_key: Option<Vec<u8>>,
}

/// Try to unwrap a file key. Err carries the E code to report.
pub fn unwrap(
    header: &Header,
    provider: &Provider,
    max_scrypt_log_n: u8,
) -> Result<[u8; 16], &'static str> {
    let has_x = header.stanzas.iter().any(|s| s.typ == "X25519");
    let has_scrypt = header.scrypt_log_n.is_some();
    let mut attempted = provider.file_key.is_some();
    // Identities first.
    if !provider.identities.is_empty() && has_x {
        attempted = true;
        for stanza in header.stanzas.iter().filter(|s| s.typ == "X25519") {
            let share = b64_decode(&stanza.args[0]).unwrap();
            let mut share_arr = [0u8; 32];
            share_arr.copy_from_slice(&share);
            for secret in &provider.identities {
                let shared = x25519(secret, &share_arr);
                if shared.iter().all(|b| *b == 0) {
                    return Err(E006); // low-order share
                }
                let pub_key = x25519_base(secret);
                let mut salt = share.clone();
                salt.extend_from_slice(&pub_key);
                let mut wrap_key = [0u8; 32];
                hkdf_sha256(
                    &salt,
                    b"age-encryption.org/v1/X25519",
                    &shared,
                    &mut wrap_key,
                );
                if let Some(fk) = chacha_open(&wrap_key, &[0u8; 12], &stanza.body) {
                    if fk.len() == 16 {
                        let mut out = [0u8; 16];
                        out.copy_from_slice(&fk);
                        if verify_header_mac(&out, header) {
                            return Ok(out);
                        }
                    }
                }
            }
        }
    }
    if provider.identity_invalid {
        attempted = true;
    }
    // Then the passphrase.
    if let (Some(pass), Some(log_n)) = (&provider.passphrase, header.scrypt_log_n) {
        attempted = true;
        if log_n > max_scrypt_log_n {
            return Err(E006);
        }
        let stanza = header
            .stanzas
            .iter()
            .find(|s| s.typ == "scrypt")
            .unwrap();
        let salt = b64_decode(&stanza.args[0]).unwrap();
        let ikm = scrypt_age(pass, &salt, log_n);
        // The scrypt output is the wrapping key itself.
        let mut wrap_key = [0u8; 32];
        wrap_key.copy_from_slice(&ikm);
        if let Some(fk) = chacha_open(&wrap_key, &[0u8; 12], &stanza.body) {
            if fk.len() == 16 {
                let mut out = [0u8; 16];
                out.copy_from_slice(&fk);
                if verify_header_mac(&out, header) {
                    return Ok(out);
                }
            }
        }
    }
    // Then a file key the host unwrapped itself.
    if let Some(fk) = &provider.file_key {
        if fk.len() == 16 {
            let mut out = [0u8; 16];
            out.copy_from_slice(fk);
            if verify_header_mac(&out, header) {
                return Ok(out);
            }
        }
        return Err(E002);
    }
    if attempted || provider.identity_invalid {
        return Err(E002);
    }
    let _ = has_scrypt;
    Err(E001)
}

/// The plaintext length a payload will have, from its length alone.
pub fn payload_plaintext_len(payload: &[u8]) -> Option<u64> {
    if payload.len() < 16 {
        return None;
    }
    let ct = (payload.len() - 16) as u64;
    if ct == 0 {
        return None;
    }
    let full: u64 = 64 * 1024 + 16;
    let chunks = ct.div_ceil(full);
    let last = ct - (chunks - 1) * full;
    if last < 16 {
        return None;
    }
    Some((chunks - 1) * 64 * 1024 + (last - 16))
}

/// Decrypt the STREAM payload. Err(E003) on any failure.
pub fn decrypt_payload(file_key: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.len() < 16 {
        return Err(E006);
    }
    let mut stream_key = [0u8; 32];
    hkdf_sha256(&payload[..16], b"payload", file_key, &mut stream_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&stream_key));
    let ct = &payload[16..];
    let chunk_size = 64 * 1024 + 16;
    let mut out = Vec::new();
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut rest = ct;
    while rest.len() > chunk_size {
        let (head, tail) = rest.split_at(chunk_size);
        chunks.push(head);
        rest = tail;
    }
    if rest.is_empty() {
        return Err(E003);
    }
    chunks.push(rest);
    let total = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        let last = i == total - 1;
        let mut nonce = [0u8; 12];
        let counter = (i as u128).to_be_bytes();
        nonce[..11].copy_from_slice(&counter[5..]);
        nonce[11] = if last { 1 } else { 0 };
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: chunk,
                    aad: &[],
                },
            )
            .map_err(|_| E003)?;
        if !last && pt.len() != 64 * 1024 {
            return Err(E003);
        }
        out.extend_from_slice(&pt);
    }
    Ok(out)
}

/// Debug helper: try both scrypt wrapping-key derivations.
pub fn debug_scrypt_unwrap(header: &Header, passphrase: &str) -> Option<([u8; 16], &'static str)> {
    let stanza = header.stanzas.iter().find(|s| s.typ == "scrypt")?;
    let salt = b64_decode(&stanza.args[0])?;
    let log_n: u8 = stanza.args[1].parse().ok()?;
    let ikm = scrypt_age(passphrase, &salt, log_n);
    // Variant A: HKDF with the scrypt label.
    let mut wk_a = [0u8; 32];
    hkdf_sha256(&[], b"age-encryption.org/v1/scrypt", &ikm, &mut wk_a);
    if let Some(fk) = chacha_open(&wk_a, &[0u8; 12], &stanza.body) {
        if fk.len() == 16 {
            let mut out = [0u8; 16];
            out.copy_from_slice(&fk);
            return Some((out, "hkdf"));
        }
    }
    // Variant B: the scrypt output used directly.
    let mut wk_b = [0u8; 32];
    wk_b.copy_from_slice(&ikm);
    if let Some(fk) = chacha_open(&wk_b, &[0u8; 12], &stanza.body) {
        if fk.len() == 16 {
            let mut out = [0u8; 16];
            out.copy_from_slice(&fk);
            return Some((out, "direct"));
        }
    }
    None
}
