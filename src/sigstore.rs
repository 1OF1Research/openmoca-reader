// Sigstore bundle verification, offline, against the trust root's
// own material (attestations spec sections 6-7): the certificate
// chains to a listed authority, its SCT comes from a listed
// certificate-transparency log, the transparency-log entry binds
// this envelope and this certificate and verifies by its signed
// entry timestamp or its inclusion proof, the envelope signature
// verifies with the certificate's key, the certificate was valid at
// the verified time, and its issuer and subject equal a trust-root
// identity for the role — compared exactly, by this module.

use crate::attest::{b64_flexible, SigId};
use crate::x509;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct LogKey {
    pub key_id: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub point: Vec<u8>,
}

pub struct Material {
    pub tlogs: Vec<LogKey>,
    pub cas: Vec<Vec<u8>>,
    pub ctlogs: Vec<LogKey>,
}

fn spki_point(spki_der: &[u8]) -> Option<Vec<u8>> {
    let (outer, _) = x509::read_tlv(spki_der)?;
    let parts = x509::children(outer.content)?;
    if parts.len() != 2 || parts[1].content.is_empty() || parts[1].content[0] != 0 {
        return None;
    }
    Some(parts[1].content[1..].to_vec())
}

fn parse_log(v: &Value) -> Option<LogKey> {
    let key_id = v
        .get("logId")
        .and_then(|l| l.get("keyId"))
        .and_then(|k| k.as_str())
        .and_then(b64_flexible)?;
    let spki_der = v
        .get("publicKey")
        .and_then(|p| p.get("rawBytes"))
        .and_then(|r| r.as_str())
        .and_then(b64_flexible)?;
    let point = spki_point(&spki_der)?;
    Some(LogKey {
        key_id,
        spki_der,
        point,
    })
}

pub fn parse_material(tro: &Value) -> Option<Material> {
    let tlogs = tro
        .get("tlogs")?
        .as_array()?
        .iter()
        .filter_map(parse_log)
        .collect();
    let mut cas = Vec::new();
    for ca in tro.get("certificateAuthorities")?.as_array()? {
        // The chain hangs under certChain.certificates, as one base64
        // string or a list of strings / {rawBytes} objects.
        let certs = ca
            .get("certChain")
            .and_then(|c| c.get("certificates"))
            .or_else(|| ca.get("certificates"));
        match certs {
            Some(Value::String(s)) => {
                if let Some(der) = b64_flexible(s) {
                    cas.push(der);
                }
            }
            Some(Value::Array(arr)) => {
                for c in arr {
                    let der = match c {
                        Value::String(s) => b64_flexible(s),
                        other => other
                            .get("rawBytes")
                            .and_then(|r| r.as_str())
                            .and_then(b64_flexible),
                    };
                    if let Some(der) = der {
                        cas.push(der);
                    }
                }
            }
            _ => {}
        }
    }
    let ctlogs = tro
        .get("ctlogs")?
        .as_array()?
        .iter()
        .filter_map(parse_log)
        .collect();
    Some(Material {
        tlogs,
        cas,
        ctlogs,
    })
}

/// ECDSA P-256 / SHA-256 verification of a DER signature.
fn ecdsa_verify(point: &[u8], msg: &[u8], sig_der: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let key = match p256::ecdsa::VerifyingKey::from_sec1_bytes(point) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let sig = match p256::ecdsa::Signature::from_der(sig_der) {
        Ok(s) => s,
        Err(_) => return false,
    };
    key.verify(msg, &sig).is_ok()
}

/// Bundle JSON carries 64-bit integers as decimal strings (the
/// protobuf JSON form) as often as as numbers; read both.
fn as_num(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn sha256_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().to_vec()
}

/// JSON canonicalization (RFC 8785) for the values envelopes and
/// Rekor bodies carry: sorted keys, no whitespace, minimal escapes.
pub fn jcs(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => jcs_string(s),
        Value::Array(arr) => format!(
            "[{}]",
            arr.iter().map(jcs).collect::<Vec<_>>().join(",")
        ),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!("{}:{}", jcs_string(k), jcs(&map[*k])))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn jcs_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn pem_encode(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

const BUNDLE_MEDIA_TYPES: [&str; 4] = [
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
    "application/vnd.dev.sigstore.bundle.v0.3+json",
];

/// Verify the transparency-log entry: it must record this envelope
/// and this certificate, and verify by its signed entry timestamp or
/// by an inclusion proof. Returns the verified integrated time.
fn verify_tlog_entry(
    entry: &Value,
    material: &Material,
    envelope: &Value,
    payload: &[u8],
    cert_der: &[u8],
) -> Option<i64> {
    let key_id = entry
        .get("logId")
        .and_then(|l| l.get("keyId"))
        .and_then(|k| k.as_str())
        .and_then(b64_flexible)?;
    let log = material.tlogs.iter().find(|t| t.key_id == key_id)?;
    let body_bytes = entry
        .get("canonicalizedBody")
        .and_then(|b| b.as_str())
        .and_then(b64_flexible)?;
    let body: Value = serde_json::from_slice(&body_bytes).ok()?;
    let spec = body.get("spec")?;
    // The body records this envelope's hashes and signature, and the
    // signing certificate itself as the verifier.
    if spec.get("envelopeHash").and_then(|h| h.get("value")).and_then(|v| v.as_str())
        != Some(sha256_hex(jcs(envelope).as_bytes()).as_str())
    {
        return None;
    }
    if spec.get("payloadHash").and_then(|h| h.get("value")).and_then(|v| v.as_str())
        != Some(sha256_hex(payload).as_str())
    {
        return None;
    }
    let body_sig = spec
        .get("signatures")?
        .as_array()?
        .first()?
        .get("signature")?
        .as_str()?;
    let env_sig = envelope
        .get("signatures")?
        .as_array()?
        .first()?
        .get("sig")?
        .as_str()?;
    if b64_flexible(body_sig) != b64_flexible(env_sig) {
        return None;
    }
    let verifier = spec
        .get("signatures")?
        .as_array()?
        .first()?
        .get("verifier")?
        .as_str()?;
    // The verifier is the signing certificate as PEM text — in this
    // corpus carried base64-wrapped; accept either form.
    let pem = pem_encode(cert_der);
    let verifier_ok = verifier == pem
        || b64_flexible(verifier)
            .map(|b| b == pem.as_bytes())
            .unwrap_or(false);
    if !verifier_ok {
        return None;
    }
    let integrated = as_num(entry.get("integratedTime"))?;
    let log_index = as_num(entry.get("logIndex"))?;
    // Path 1: the signed entry timestamp.
    if let Some(set) = entry
        .get("inclusionPromise")
        .and_then(|p| p.get("signedEntryTimestamp"))
        .and_then(|s| s.as_str())
        .and_then(b64_flexible)
    {
        use base64::Engine;
        // The signed entry timestamp signs the canonical JSON of the
        // entry's body, integrated time, log index, and log id — the
        // log id in hex form, as the log's own API carries it.
        let log_id_hex: String = log.key_id.iter().map(|b| format!("{:02x}", b)).collect();
        let payload_text = format!(
            "{{\"body\":\"{}\",\"integratedTime\":{},\"logId\":\"{}\",\"logIndex\":{}}}",
            base64::engine::general_purpose::STANDARD.encode(&body_bytes),
            integrated,
            log_id_hex,
            log_index
        );
        if ecdsa_verify(&log.point, payload_text.as_bytes(), &set) {
            return Some(integrated);
        }
    }
    // Path 2: the inclusion proof to a signed checkpoint.
    if let Some(proof) = entry.get("inclusionProof") {
        let tree_size = as_num(proof.get("treeSize"))? as u64;
        let root_want = proof
            .get("rootHash")
            .and_then(|r| r.as_str())
            .and_then(b64_flexible)?;
        let mut node = sha256_bytes(&[&[0u8][..], &body_bytes[..]].concat());
        let mut idx = as_num(proof.get("logIndex"))? as u64;
        let mut last = tree_size - 1;
        if let Some(hashes) = proof.get("hashes").and_then(|h| h.as_array()) {
            for h in hashes {
                let sib = h.as_str().and_then(b64_flexible)?;
                if idx % 2 == 0 && idx == last {
                    break;
                }
                if idx % 2 == 0 {
                    node = sha256_bytes(&[&[1u8][..], &node[..], &sib[..]].concat());
                } else {
                    node = sha256_bytes(&[&[1u8][..], &sib[..], &node[..]].concat());
                }
                idx /= 2;
                last /= 2;
            }
        }
        if node == root_want && verify_checkpoint(proof, log, tree_size, &root_want) {
            return Some(integrated);
        }
    }
    None
}

/// A checkpoint is a signed note: the text (origin, tree size, root
/// hash) followed by signature lines. The log's key signs the text.
fn verify_checkpoint(proof: &Value, log: &LogKey, tree_size: u64, root: &[u8]) -> bool {
    use base64::Engine;
    let raw = match proof
        .get("checkpoint")
        .and_then(|c| c.get("envelope"))
        .and_then(|e| e.as_str())
    {
        Some(t) => t,
        None => return false,
    };
    // The envelope is the note text itself; some bundles wrap it in
    // base64 — take whichever form reads as text lines.
    let envelope_text = if raw.contains('\n') {
        raw.to_string()
    } else {
        match b64_flexible(raw).and_then(|b| String::from_utf8(b).ok()) {
            Some(t) => t,
            None => return false,
        }
    };
    let mut lines = envelope_text.split_inclusive('\n');
    let _origin = lines.next();
    let size_line = lines.next().unwrap_or("");
    let root_line = lines.next().unwrap_or("");
    if size_line.trim() != tree_size.to_string() {
        return false;
    }
    if base64::engine::general_purpose::STANDARD
        .decode(root_line.trim())
        .ok()
        .as_deref()
        != Some(root)
    {
        return false;
    }
    // The signed text is the note's lines, each newline-ended, up to
    // the blank line that separates the signature lines.
    let text_end = match envelope_text.find("\n\n") {
        Some(p) => p + 1,
        None => return false,
    };
    let text = &envelope_text[..text_end];
    for line in envelope_text[text_end..].lines() {
        let line = line.trim();
        let rest = match line.strip_prefix("— ") {
            Some(r) => r,
            None => continue,
        };
        let b64part = rest.split_whitespace().nth(1).unwrap_or("");
        if let Some(blob) = base64::engine::general_purpose::STANDARD
            .decode(b64part)
            .ok()
        {
            if blob.len() > 4 {
                let sig = &blob[4..];
                if ecdsa_verify(&log.point, text.as_bytes(), sig) {
                    return true;
                }
                // Ed25519 checkpoints carry a raw 64-byte signature.
                if sig.len() == 64 {
                    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                    if let Ok(vk) = VerifyingKey::from_bytes(
                        log.point[log.point.len().saturating_sub(32)..]
                            .try_into()
                            .unwrap_or(&[0u8; 32]),
                    ) {
                        if vk
                            .verify(text.as_bytes(), &Signature::from_bytes(sig.try_into().unwrap()))
                            .is_ok()
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

struct Sct {
    log_id: Vec<u8>,
    timestamp: u64,
    signature: Vec<u8>,
}

fn parse_scts(cert: &x509::Cert) -> Vec<Sct> {
    let mut out = Vec::new();
    let raw = match x509::extension(cert, "1.3.6.1.4.1.11129.2.4.2") {
        Some(v) => v,
        None => return out,
    };
    // The extension value wraps a DER octet string holding TLS data.
    let tls = match x509::read_tlv(raw) {
        Some((tlv, _)) if tlv.tag == 0x04 => tlv.content.to_vec(),
        _ => raw.to_vec(),
    };
    if tls.len() < 2 {
        return out;
    }
    let total = u16::from_be_bytes([tls[0], tls[1]]) as usize;
    let mut rest = &tls[2..2 + total.min(tls.len() - 2)];
    // Each SCT in the list carries its own two-byte length.
    while rest.len() >= 2 {
        let sct_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if rest.len() < 2 + sct_len || sct_len < 43 {
            break;
        }
        let sct = &rest[2..2 + sct_len];
        let log_id = sct[1..33].to_vec();
        let timestamp = u64::from_be_bytes(sct[33..41].try_into().unwrap());
        let ext_len = u16::from_be_bytes([sct[41], sct[42]]) as usize;
        if sct.len() < 43 + ext_len + 4 {
            break;
        }
        let sig_at = 43 + ext_len;
        let sig_len =
            u16::from_be_bytes([sct[sig_at + 2], sct[sig_at + 3]]) as usize;
        if sct.len() < sig_at + 4 + sig_len {
            break;
        }
        let signature = sct[sig_at + 4..sig_at + 4 + sig_len].to_vec();
        out.push(Sct {
            log_id,
            timestamp,
            signature,
        });
        rest = &rest[2 + sct_len..];
    }
    out
}

fn verify_sct(
    sct: &Sct,
    material: &Material,
    leaf: &x509::Cert,
    issuer: &x509::Cert,
    leaf_der: &[u8],
) -> bool {
    let log = match material
        .ctlogs
        .iter()
        .find(|l| sha256_bytes(&l.spki_der) == sct.log_id)
    {
        Some(l) => l,
        None => return false,
    };
    let issuer_hash = sha256_bytes(&issuer.spki_full);
    let tbs_plain = leaf.tbs_full.clone();
    let tbs_pre = x509::tbs_without_sct(leaf_der).unwrap_or_default();
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for entry_type in [0u16, 1u16] {
        for sig_type in [0u8, 2u8] {
            let mut data = vec![0u8, sig_type];
            data.extend_from_slice(&sct.timestamp.to_be_bytes());
            data.extend_from_slice(&entry_type.to_be_bytes());
            let body: &[u8] = if entry_type == 0 {
                &tbs_plain
            } else {
                data.extend_from_slice(&issuer_hash);
                &tbs_pre
            };
            let len = body.len();
            data.push((len >> 16) as u8);
            data.push((len >> 8) as u8);
            data.push(len as u8);
            data.extend_from_slice(body);
            data.extend_from_slice(&[0u8, 0u8]); // no SCT extensions
            candidates.push(data);
        }
    }
    candidates
        .iter()
        .any(|d| ecdsa_verify(&log.point, d, &sct.signature))
}

/// Verify one Sigstore bundle for `role`. On success returns the
/// index of the trust-root identity the certificate matched.
pub fn verify_bundle(
    bundle: &Value,
    envelope: &Value,
    material: &Material,
    identities: &[SigId],
    role: &str,
) -> Option<usize> {
    if !BUNDLE_MEDIA_TYPES.contains(
        &bundle
            .get("mediaType")
            .and_then(|m| m.as_str())
            .unwrap_or(""),
    ) {
        return None;
    }
    let vm = bundle.get("verificationMaterial")?;
    let cert_der = vm
        .get("certificate")?
        .get("rawBytes")?
        .as_str()
        .and_then(b64_flexible)?;
    let leaf = x509::parse_certificate(&cert_der)?;
    // Chain to a listed authority.
    let issuer = material
        .cas
        .iter()
        .filter_map(|der| x509::parse_certificate(der).map(|c| (der.clone(), c)))
        .find(|(_, c)| c.subject_name == leaf.issuer_name)?;
    if leaf.spki_alg != "1.2.840.10045.2.1" || issuer.1.spki_alg != "1.2.840.10045.2.1" {
        return None;
    }
    if !ecdsa_verify(&issuer.1.spki_key, &leaf.tbs_full, &leaf.sig_bytes) {
        return None;
    }
    // The envelope: exactly one signature, verifying with the leaf key.
    let sigs = envelope.get("signatures")?.as_array()?;
    if sigs.len() != 1 {
        return None;
    }
    let sig = sigs[0].get("sig")?.as_str().and_then(b64_flexible)?;
    let payload = envelope
        .get("payload")?
        .as_str()
        .and_then(b64_flexible)?;
    let payload_type = envelope.get("payloadType")?.as_str()?;
    if !ecdsa_verify(
        &leaf.spki_key,
        &pae(payload_type, &payload),
        &sig,
    ) {
        return None;
    }
    // Transparency log: at least one entry, every entry verifies.
    let entries = vm.get("tlogEntries")?.as_array()?;
    if entries.is_empty() {
        return None;
    }
    let mut times: Vec<i64> = Vec::new();
    for e in entries {
        match verify_tlog_entry(e, material, envelope, &payload, &cert_der) {
            Some(t) => times.push(t),
            None => return None,
        }
    }
    // The certificate was valid at every verified time.
    for t in &times {
        if *t < leaf.not_before || *t > leaf.not_after {
            return None;
        }
    }
    // At least one SCT from a listed CT log, verified.
    let scts = parse_scts(&leaf);
    if !scts
        .iter()
        .any(|s| verify_sct(s, material, &leaf, &issuer.1, &cert_der))
    {
        return None;
    }
    // Identity, compared exactly.
    let san = x509::cert_san(&leaf)?;
    let iss = x509::cert_fulcio_issuer(&leaf)?;
    identities.iter().position(|id| {
        id.roles.iter().any(|r| r == role) && id.issuer == iss && id.subject == san
    })
}
