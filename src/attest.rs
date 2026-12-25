// Attestation verification for the MOCA Reader, from the attestations
// specification: DSSE envelopes with Ed25519 keys (strict verification),
// trust roots, package / review / issued-copy statements, and the
// two-pass issued-copy flow. Sigstore bundles are reported unverifiable
// in this slice: this Reader does not yet implement Sigstore
// verification, which the specification names as the unverifiable
// outcome for such a Reader.

use crate::{parse_instant, parse_json_strict, Entry};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const PRED_PACKAGE: &str = "https://w3id.org/moca/attestation/package/v1";
pub const PRED_REVIEW: &str = "https://w3id.org/moca/attestation/review/v1";
pub const PRED_ISSUED: &str = "https://w3id.org/moca/attestation/issued-copy/v1";

#[derive(Clone)]
pub struct KeyEntry {
    pub keyid: String,
    pub key_bytes: Option<[u8; 32]>,
    pub identity: Option<String>,
    pub expires: Option<Option<i64>>, // None: no expiry; Some(None): unparseable
    pub roles: Vec<String>,
    pub ids: Option<Vec<String>>,
    pub reviewers: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct SigId {
    pub issuer: String,
    pub subject: String,
    pub roles: Vec<String>,
    pub ids: Option<Vec<String>>,
    pub reviewers: Option<Vec<String>>,
}

pub struct TrustRoot {
    pub keys: Vec<KeyEntry>,
    pub sigstore: Vec<SigId>,
    pub material: Option<crate::sigstore::Material>,
}

/// Decode a PEM SubjectPublicKeyInfo Ed25519 key to its 32 raw bytes.
/// Any other algorithm or shape yields None (verifies nothing).
pub fn pem_ed25519(pem: &str) -> Option<[u8; 32]> {
    let mut body = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----") || t.is_empty() {
            continue;
        }
        body.push_str(t);
    }
    let der = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    const SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if der.len() != SPKI_PREFIX.len() + 32 || !der.starts_with(SPKI_PREFIX) {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&der[SPKI_PREFIX.len()..]);
    Some(out)
}

fn load_trust_root(case: &Value, root: &Path) -> Option<TrustRoot> {
    let rel = case.get("options")?.get("trustRoot")?.as_str()?;
    let text = std::fs::read_to_string(root.join(rel)).ok()?;
    let doc: Value = serde_json::from_str(&text).ok()?;
    let mut keys = Vec::new();
    if let Some(arr) = doc.get("keys").and_then(|v| v.as_array()) {
        for k in arr {
            let keyid = k.get("keyid")?.as_str()?.to_string();
            let key_bytes = k
                .get("publicKey")
                .and_then(|v| v.as_str())
                .and_then(pem_ed25519);
            let expires = match k.get("expires") {
                None => None,
                Some(v) => Some(v.as_str().and_then(parse_instant)),
            };
            keys.push(KeyEntry {
                keyid,
                key_bytes,
                identity: k
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                expires,
                roles: k
                    .get("roles")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default(),
                ids: k.get("ids").and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                }),
                reviewers: k.get("reviewers").and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                }),
            });
        }
    }
    let mut sigstore = Vec::new();
    if let Some(ids) = doc
        .get("sigstore")
        .and_then(|v| v.get("identities"))
        .and_then(|v| v.as_array())
    {
        for i in ids {
            sigstore.push(SigId {
                issuer: i.get("issuer").and_then(|v| v.as_str()).unwrap_or("").into(),
                subject: i.get("subject").and_then(|v| v.as_str()).unwrap_or("").into(),
                roles: i
                    .get("roles")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default(),
                ids: i.get("ids").and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                }),
                reviewers: i.get("reviewers").and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                }),
            });
        }
    }
    let material = doc
        .get("sigstore")
        .and_then(|v| v.get("trustedRoot"))
        .and_then(crate::sigstore::parse_material);
    Some(TrustRoot {
        keys,
        sigstore,
        material,
    })
}

/// Base64 in either alphabet, padding optional. Any other character, or
/// a length no encoding can produce, is malformed.
pub fn b64_flexible(s: &str) -> Option<Vec<u8>> {
    let t: String = s.chars().filter(|c| *c != '=').collect();
    if t.len() % 4 == 1 {
        return None;
    }
    if !t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'-' || b == b'_')
    {
        return None;
    }
    let std_form: String = t
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let padded = match std_form.len() % 4 {
        0 => std_form,
        2 => format!("{}==", std_form),
        3 => format!("{}=", std_form),
        _ => return None,
    };
    base64::engine::general_purpose::STANDARD.decode(padded).ok()
}

pub fn ids_cover(ids: &[String], target: &str) -> bool {
    ids.iter().any(|e| {
        e == target
            || ((e.ends_with('/') || e.ends_with(':') || e.ends_with('#'))
                && target.starts_with(e.as_str()))
    })
}

fn key_usable(k: &KeyEntry, role: &str, now: i64) -> bool {
    if !k.roles.iter().any(|r| r == role) {
        return false;
    }
    match k.expires {
        None => true,
        Some(Some(exp)) => now < exp,
        Some(None) => false,
    }
}

/// Verify a DSSE envelope's signatures for one role. On success, the
/// trust-root key that verified.
fn dsse_verify<'t>(
    env: &Value,
    trust: &'t TrustRoot,
    role: &str,
    now: i64,
) -> Option<&'t KeyEntry> {
    let payload_b64 = env.get("payload")?.as_str()?;
    let payload_type = env.get("payloadType")?.as_str()?;
    let payload = b64_flexible(payload_b64)?;
    let sigs = env.get("signatures")?.as_array()?;
    if sigs.is_empty() {
        return None;
    }
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&payload);
    for entry in sigs {
        let (keyid, sig_s) = match (
            entry.get("keyid").and_then(|v| v.as_str()),
            entry.get("sig").and_then(|v| v.as_str()),
        ) {
            (Some(a), Some(b)) => (a, b),
            _ => continue,
        };
        let key = match trust.keys.iter().find(|k| k.keyid == keyid) {
            Some(k) if key_usable(k, role, now) => k,
            _ => continue,
        };
        let raw = match key.key_bytes {
            Some(b) => b,
            None => continue,
        };
        let vk = match VerifyingKey::from_bytes(&raw) {
            Ok(v) => v,
            Err(_) => continue,
        };
        // A key whose point carries a small-order component (a mixed-order
        // key) verifies nothing, however the arithmetic reads: the point
        // must be exactly a point of the prime-order group.
        if !prime_order_point(&raw) {
            continue;
        }
        let sig_bytes = match b64_flexible(sig_s) {
            Some(b) if b.len() == 64 => b,
            _ => continue,
        };
        // The same holds for the signature's R point.
        let r_bytes: [u8; 32] = sig_bytes[..32].try_into().unwrap();
        if !prime_order_point(&r_bytes) {
            continue;
        }
        let sig = Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        if vk.verify_strict(&pae, &sig).is_ok() {
            return Some(key);
        }
    }
    None
}

/// Is this compressed Edwards point exactly a non-identity point of the
/// prime-order subgroup (no small-order component)?
fn prime_order_point(bytes: &[u8; 32]) -> bool {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::traits::IsIdentity;
    match CompressedEdwardsY(*bytes).decompress() {
        Some(p) => p.is_torsion_free() && !p.is_identity(),
        None => false,
    }
}

struct ParsedAtt {
    path: String,
    is_sigstore: bool,
    statement: Value,
    predicate: String,
    envelope: Value,
    bundle: Value,
}

/// A verified signer, whichever kind attested: a trust-root key, or
/// the trust-root Sigstore identity the bundle's certificate matched.
enum Signer<'a> {
    Key(&'a KeyEntry),
    Sig(&'a SigId),
}

impl<'a> Signer<'a> {
    fn name(&self) -> String {
        match self {
            Signer::Key(k) => k.identity.clone().unwrap_or_else(|| k.keyid.clone()),
            Signer::Sig(s) => format!("{} {}", s.issuer, s.subject),
        }
    }
    fn ids(&self) -> &Option<Vec<String>> {
        match self {
            Signer::Key(k) => &k.ids,
            Signer::Sig(s) => &s.ids,
        }
    }
    fn reviewers(&self) -> &Option<Vec<String>> {
        match self {
            Signer::Key(k) => &k.reviewers,
            Signer::Sig(s) => &s.reviewers,
        }
    }
}

/// Verify one attestation's signature for a role. Ok is the signer;
/// Err is the diagnostic to report (A002 invalid, A003 unverifiable).
fn verify_signer<'a>(
    att: &ParsedAtt,
    trust: &'a TrustRoot,
    role: &str,
    now: i64,
) -> Result<Signer<'a>, &'static str> {
    if !att.is_sigstore {
        return match dsse_verify(&att.envelope, trust, role, now) {
            Some(k) => Ok(Signer::Key(k)),
            None => Err("A002_ATTESTATION_INVALID"),
        };
    }
    let material = match &trust.material {
        Some(m) if !trust.sigstore.is_empty() => m,
        _ => return Err("A003_ATTESTATION_UNVERIFIABLE"),
    };
    if !trust
        .sigstore
        .iter()
        .any(|id| id.roles.iter().any(|r| r == role))
    {
        return Err("A002_ATTESTATION_INVALID");
    }
    match crate::sigstore::verify_bundle(&att.bundle, &att.envelope, material, &trust.sigstore, role)
    {
        Some(idx) => Ok(Signer::Sig(&trust.sigstore[idx])),
        None => Err("A002_ATTESTATION_INVALID"),
    }
}

/// One verified review of one file, for citation records
/// (contract section 7): the latest from each signer is what a
/// record lists. `file_changed` marks a review of the
/// publisher's bytes of a file the issued copy changed; such a
/// review never counts toward the file's review status.
pub struct ReviewOut {
    pub file: String,
    pub reviewer: String,
    pub reviewed_at: String,
    pub outcome: String,
    pub signer: String,
    pub file_changed: bool,
}

pub struct Outcome {
    pub codes: Vec<&'static str>,
    pub signed: bool,
    pub reviewed: bool,
    pub issued_original: Option<String>,
    pub issued_issuers: Vec<String>,
    pub issued_changed: Vec<String>,
    pub pkg_signer_ids: Vec<Option<Vec<String>>>,
    pub pkg_signer_names: Vec<String>,
    pub reviews: Vec<ReviewOut>,
}

fn push(codes: &mut Vec<&'static str>, code: &'static str) {
    if !codes.contains(&code) {
        codes.push(code);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify(
    entries: &[Entry],
    pkg_id: &str,
    pkg_version: &str,
    own_digest_hex: &str,
    manifest: &Value,
    case: &Value,
    root: &Path,
    rebuild_digest: &dyn Fn(&BTreeMap<String, String>) -> String,
) -> Outcome {
    let mut out = Outcome {
        codes: Vec::new(),
        signed: false,
        reviewed: false,
        issued_original: None,
        issued_issuers: Vec::new(),
        issued_changed: Vec::new(),
        pkg_signer_ids: Vec::new(),
        pkg_signer_names: Vec::new(),
        reviews: Vec::new(),
    };
    let now = case
        .get("options")
        .and_then(|o| o.get("now"))
        .and_then(|v| v.as_str())
        .and_then(parse_instant)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
    let limits = case.get("options").and_then(|o| o.get("limits"));
    let max_atts = limits
        .and_then(|l| l.get("maxAttestations"))
        .and_then(|v| v.as_u64())
        .unwrap_or(256) as usize;
    let max_att_bytes = limits
        .and_then(|l| l.get("maxAttestationBytes"))
        .and_then(|v| v.as_u64())
        .unwrap_or(1024 * 1024);

    let mut files: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.path.starts_with("attestations/")
                && (e.path.ends_with(".dsse.json") || e.path.ends_with(".sigstore.json"))
        })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    if files.is_empty() {
        return out;
    }
    if files.len() > max_atts {
        push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
        return out;
    }
    let trust = load_trust_root(case, root);

    // Parse every file to its statement (steps 1-5).
    let mut parsed: Vec<ParsedAtt> = Vec::new();
    for f in &files {
        let is_sigstore = f.path.ends_with(".sigstore.json");
        if f.bytes.len() as u64 > max_att_bytes {
            push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
            continue;
        }
        let text = match std::str::from_utf8(&f.bytes) {
            Ok(t) => t,
            Err(_) => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        let doc = match parse_json_strict(text) {
            Ok(v) => v,
            Err(_) => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        let envelope = if is_sigstore {
            match doc.get("dsseEnvelope") {
                Some(e) => e.clone(),
                None => {
                    push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                    continue;
                }
            }
        } else {
            doc.clone()
        };
        let (payload_s, payload_type) = match (
            envelope.get("payload").and_then(|v| v.as_str()),
            envelope.get("payloadType").and_then(|v| v.as_str()),
        ) {
            (Some(p), Some(t)) => (p.to_string(), t.to_string()),
            _ => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        if let Some(sigs) = envelope.get("signatures") {
            if sigs.as_array().map(|a| a.len() > 16).unwrap_or(true) {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        }
        if payload_type != "application/vnd.in-toto+json" {
            push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
            continue;
        }
        let payload = match b64_flexible(&payload_s) {
            Some(b) => b,
            None => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        let stmt_text = match std::str::from_utf8(&payload) {
            Ok(t) => t,
            Err(_) => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        let stmt = match parse_json_strict(stmt_text) {
            Ok(v) => v,
            Err(_) => {
                push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
                continue;
            }
        };
        let shape_ok = stmt.get("_type").and_then(|v| v.as_str())
            == Some("https://in-toto.io/Statement/v1")
            && stmt.get("subject").map(|v| v.is_array()) == Some(true)
            && stmt.get("predicateType").map(|v| v.is_string()) == Some(true);
        if !shape_ok {
            push(&mut out.codes, "A001_ATTESTATION_MALFORMED");
            continue;
        }
        let predicate = stmt
            .get("predicateType")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if ![PRED_PACKAGE, PRED_REVIEW, PRED_ISSUED].contains(&predicate.as_str()) {
            continue; // unknown predicate: ignored, attests nothing
        }
        parsed.push(ParsedAtt {
            path: f.path.clone(),
            is_sigstore,
            statement: stmt,
            predicate,
            envelope,
            bundle: doc,
        });
    }

    // Pass 1: issued-copy attestations.
    let mut issued_pass: Vec<(String, BTreeMap<String, String>, String)> = Vec::new();
    let mut issued_any = false;
    for att in parsed.iter().filter(|a| a.predicate == PRED_ISSUED) {
        issued_any = true;
        let fail = |out: &mut Outcome| push(&mut out.codes, "A002_ATTESTATION_INVALID");
        let trust = match &trust {
            Some(t) => t,
            None => {
                push(&mut out.codes, "A003_ATTESTATION_UNVERIFIABLE");
                continue;
            }
        };
        let signer = match verify_signer(att, trust, "issued-copy", now) {
            Ok(s) => s,
            Err(code) => {
                push(&mut out.codes, code);
                continue;
            }
        };
        // Statement form (spec 3a) and pass-1 checks (7.1).
        let stmt = &att.statement;
        let subjects = stmt.get("subject").and_then(|v| v.as_array());
        let subj = subjects.and_then(|a| if a.len() == 1 { a.first() } else { None });
        let subj_ok = subj.map(|s| {
            s.get("name").and_then(|v| v.as_str())
                == Some(format!("{}@{}", pkg_id, pkg_version).as_str())
                && s.get("digest")
                    .and_then(|d| d.get("sha256"))
                    .and_then(|v| v.as_str())
                    == Some(own_digest_hex)
        }) == Some(true);
        let pred = stmt.get("predicate");
        let original = pred
            .and_then(|p| p.get("original"))
            .and_then(|o| o.get("sha256"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let hex64 = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        let changed = pred.and_then(|p| p.get("changedFiles")).and_then(|v| v.as_object());
        let mut overrides: BTreeMap<String, String> = BTreeMap::new();
        let mut form_ok = subj_ok && hex64(original) && original != own_digest_hex;
        if let Some(cf) = changed {
            if cf.is_empty() {
                form_ok = false;
            }
            for (path, val) in cf {
                let orig = val.get("original").and_then(|v| v.as_str()).unwrap_or("");
                let entry = entries.iter().find(|e| &e.path == path);
                let path_ok = (path.starts_with("content/") || path.starts_with("media/"))
                    && !path.split('/').any(|seg| seg.starts_with('.'));
                let cur_hash = entry.map(|e| {
                    let mut h = Sha256::new();
                    h.update(&e.bytes);
                    format!("{:x}", h.finalize())
                });
                if !path_ok || !hex64(orig) || cur_hash.as_deref() == Some(orig) || entry.is_none()
                {
                    form_ok = false;
                }
                overrides.insert(path.clone(), orig.to_string());
            }
        } else {
            form_ok = false;
        }
        // Signer ids must cover the package; the manifest must consent
        // and list this issuer; changed files must be allowed paths.
        let ids_ok = signer
            .ids()
            .as_ref()
            .map(|ids| ids_cover(ids, pkg_id))
            .unwrap_or(false);
        let consent = manifest.get("issuedCopies");
        let issuer_listed = consent
            .and_then(|c| c.get("issuers"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter().any(|i| match &signer {
                    Signer::Key(k) => {
                        i.get("publicKey")
                            .and_then(|v| v.as_str())
                            .and_then(pem_ed25519)
                            == k.key_bytes
                            && k.key_bytes.is_some()
                    }
                    Signer::Sig(s) => {
                        i.get("sigstore")
                            .map(|g| {
                                g.get("issuer").and_then(|v| v.as_str())
                                    == Some(s.issuer.as_str())
                                    && g.get("subject").and_then(|v| v.as_str())
                                        == Some(s.subject.as_str())
                            })
                            == Some(true)
                    }
                })
            })
            .unwrap_or(false);
        let paths_ok = consent
            .and_then(|c| c.get("paths"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                overrides.keys().all(|p| {
                    arr.iter().any(|a| {
                        a.as_str().map(|entry| {
                            entry == p.as_str()
                                || (entry.ends_with('/') && p.starts_with(entry))
                        }) == Some(true)
                    })
                })
            })
            .unwrap_or(false);
        if !form_ok || !ids_ok || !issuer_listed || !paths_ok {
            fail(&mut out);
            continue;
        }
        let rebuilt = rebuild_digest(&overrides);
        if rebuilt != format!("sha256:{}", original) {
            fail(&mut out);
            continue;
        }
        issued_pass.push((original.to_string(), overrides, signer.name()));
    }
    let mut issued_overrides: BTreeMap<String, String> = BTreeMap::new();
    if issued_any && !issued_pass.is_empty() {
        let first = &issued_pass[0];
        if issued_pass
            .iter()
            .all(|(o, cf, _)| o == &first.0 && cf == &first.1)
        {
            out.issued_original = Some(format!("sha256:{}", first.0));
            out.issued_changed = first.1.keys().cloned().collect();
            issued_overrides = first.1.clone();
            let mut issuers: Vec<String> = issued_pass
                .iter()
                .map(|(_, _, n)| n.clone())
                .collect();
            issuers.sort();
            issuers.dedup();
            out.issued_issuers = issuers;
        } else {
            push(&mut out.codes, "A002_ATTESTATION_INVALID");
            issued_pass.clear();
        }
    }
    let effective_hex = out
        .issued_original
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .unwrap_or(own_digest_hex)
        .to_string();

    // Pass 2 / ordinary: package and review attestations.
    struct Review {
        file: String,
        signer: String,
        outcome: String,
        at: i64,
        counts: bool,
    }
    let mut reviews: Vec<Review> = Vec::new();
    let mut any_review_counts = false;
    let mut issued_review_blocked = false;
    for att in parsed.iter().filter(|a| a.predicate != PRED_ISSUED) {
        let trust = match &trust {
            Some(t) => t,
            None => {
                push(&mut out.codes, "A003_ATTESTATION_UNVERIFIABLE");
                continue;
            }
        };
        let role = if att.predicate == PRED_PACKAGE {
            "package"
        } else {
            "review"
        };
        let signer = match verify_signer(att, trust, role, now) {
            Ok(s) => s,
            Err(code) => {
                push(&mut out.codes, code);
                continue;
            }
        };
        if att.predicate == PRED_PACKAGE {
            let subjects = att.statement.get("subject").and_then(|v| v.as_array());
            let subj = subjects.and_then(|a| if a.len() == 1 { a.first() } else { None });
            let name_ok = subj.and_then(|s| s.get("name")).and_then(|v| v.as_str())
                == Some(format!("{}@{}", pkg_id, pkg_version).as_str());
            let digest_ok = subj
                .and_then(|s| s.get("digest"))
                .and_then(|d| d.get("sha256"))
                .and_then(|v| v.as_str())
                == Some(effective_hex.as_str());
            if !name_ok {
                push(&mut out.codes, "A002_ATTESTATION_INVALID");
                continue;
            }
            if !digest_ok {
                push(&mut out.codes, "A008_PACKAGE_DIGEST_MISMATCH");
                continue;
            }
            if let Some(ids) = signer.ids() {
                if !ids_cover(ids, pkg_id) {
                    push(&mut out.codes, "A010_SIGNER_NOT_FOR_PACKAGE");
                    continue;
                }
            }
            out.signed = true;
            out.pkg_signer_ids.push(signer.ids().clone());
            out.pkg_signer_names.push(signer.name());
        } else {
            // Review attestation.
            let pred = att.statement.get("predicate");
            let pred_ok = pred.map(|p| {
                p.get("package").and_then(|v| v.as_str()) == Some(pkg_id)
                    && p.get("reviewer")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.is_empty())
                        == Some(true)
                    && p.get("reviewedAt")
                        .and_then(|v| v.as_str())
                        .map(|s| parse_instant(s).is_some())
                        == Some(true)
                    && matches!(
                        p.get("outcome").and_then(|v| v.as_str()),
                        Some("accurate" | "needs-change" | "inaccurate")
                    )
            }) == Some(true);
            let subjects = att.statement.get("subject").and_then(|v| v.as_array());
            let subjects_ok = subjects.map(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|s| {
                        s.get("name").and_then(|v| v.as_str()).is_some()
                            && s.get("digest")
                                .and_then(|d| d.get("sha256"))
                                .and_then(|v| v.as_str())
                                .is_some()
                    })
            }) == Some(true);
            if !pred_ok || !subjects_ok {
                push(&mut out.codes, "A002_ATTESTATION_INVALID");
                continue;
            }
            let pred = pred.unwrap();
            let reviewer = pred.get("reviewer").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(allowed) = signer.reviewers() {
                if !allowed.iter().any(|r| r == reviewer) {
                    push(&mut out.codes, "A002_ATTESTATION_INVALID");
                    continue;
                }
            }
            let at = pred
                .get("reviewedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_instant)
                .unwrap_or(0);
            let outcome_s = pred
                .get("outcome")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let signer = signer.name();
            if at > now {
                push(&mut out.codes, "A007_REVIEW_DATE_FUTURE");
                continue;
            }
            for s in subjects.unwrap() {
                let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let want = s
                    .get("digest")
                    .and_then(|d| d.get("sha256"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let entry = entries.iter().find(|e| &e.path == name);
                let cur = entry.map(|e| {
                    let mut h = Sha256::new();
                    h.update(&e.bytes);
                    format!("{:x}", h.finalize())
                });
                let mut counts = false;
                let mut file_changed = false;
                if let Some(orig) = issued_overrides.get(name) {
                    if want == orig {
                        // A review of the publisher's bytes for a changed
                        // file never counts, and is not outdated.
                        issued_review_blocked = true;
                        file_changed = true;
                    } else if cur.as_deref() == Some(want) {
                        counts = true;
                    } else {
                        push(&mut out.codes, "A006_REVIEW_OUTDATED");
                    }
                } else if cur.as_deref() == Some(want) {
                    counts = true;
                } else {
                    push(&mut out.codes, "A006_REVIEW_OUTDATED");
                }
                if counts {
                    any_review_counts = true;
                }
                reviews.push(Review {
                    file: name.to_string(),
                    signer: signer.clone(),
                    outcome: outcome_s.clone(),
                    at,
                    counts,
                });
                if counts || file_changed {
                    out.reviews.push(ReviewOut {
                        file: name.to_string(),
                        reviewer: reviewer.to_string(),
                        reviewed_at: pred
                            .get("reviewedAt")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        outcome: outcome_s.clone(),
                        signer: signer.clone(),
                        file_changed,
                    });
                }
            }
        }
    }
    // Reviewed: signed, at least one counting review, and every reviewed
    // file approved by its latest review per signer.
    if out.signed && any_review_counts && !issued_review_blocked {
        let mut files: Vec<String> = reviews
            .iter()
            .filter(|r| r.counts)
            .map(|r| r.file.clone())
            .collect();
        files.sort();
        files.dedup();
        let mut all_approved = true;
        for f in &files {
            let mut latest: BTreeMap<&str, &Review> = BTreeMap::new();
            for r in reviews.iter().filter(|r| r.counts && &r.file == f) {
                let e = latest.entry(r.signer.as_str()).or_insert(r);
                if r.at > e.at {
                    *e = r;
                }
            }
            let mut any_accurate = false;
            let mut any_against = false;
            for r in latest.values() {
                if r.outcome == "accurate" {
                    any_accurate = true;
                } else {
                    any_against = true;
                }
            }
            if !any_accurate || any_against {
                all_approved = false;
            }
        }
        out.reviewed = all_approved;
    }
    let _ = issued_any;
    out
}
