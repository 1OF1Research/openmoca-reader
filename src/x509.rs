// A minimal X.509 reader: just the fields Sigstore verification
// needs, read with a small DER walker. Signatures are checked by the
// caller with the p256 crate; this module only locates the bytes.

pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub full: &'a [u8],
}

/// Read one TLV at the start of `bytes`. Single-byte tags, short- and
/// long-form lengths; that covers everything a certificate carries.
pub fn read_tlv(bytes: &[u8]) -> Option<(Tlv<'_>, usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let tag = bytes[0];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tag: not used in certificates here
    }
    let (len, hdr) = if bytes[1] & 0x80 == 0 {
        (bytes[1] as usize, 2usize)
    } else {
        let n = (bytes[1] & 0x7f) as usize;
        if n == 0 || n > 3 || bytes.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | bytes[2 + i] as usize;
        }
        (l, 2 + n)
    };
    if bytes.len() < hdr + len {
        return None;
    }
    Some((
        Tlv {
            tag,
            content: &bytes[hdr..hdr + len],
            full: &bytes[..hdr + len],
        },
        hdr + len,
    ))
}

/// Split a constructed value's content into its TLV children.
pub fn children(content: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (tlv, used) = read_tlv(rest)?;
        rest = &rest[used..];
        out.push(tlv);
    }
    Some(out)
}

pub fn oid_string(content: &[u8]) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    let first = content[0] as u64;
    let mut parts = vec![first / 40, first % 40];
    let mut val: u64 = 0;
    for &b in &content[1..] {
        val = (val << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(val);
            val = 0;
        }
    }
    Some(
        parts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse a UTCTime (0x17) or GeneralizedTime (0x18) value to a Unix
/// timestamp. Only the Zulu form certificates use.
pub fn parse_time(tag: u8, content: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(content).ok()?;
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    let (year, rest) = match tag {
        0x17 => {
            if digits.len() < 10 {
                return None;
            }
            let yy: i64 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        0x18 => {
            if digits.len() < 12 {
                return None;
            }
            (digits[..4].parse().ok()?, &digits[4..])
        }
        _ => return None,
    };
    if rest.len() < 10 {
        return None;
    }
    let mo: i64 = rest[0..2].parse().ok()?;
    let d: i64 = rest[2..4].parse().ok()?;
    let h: i64 = rest[4..6].parse().ok()?;
    let mi: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    Some(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + sec)
}

pub struct Cert {
    pub tbs_full: Vec<u8>,
    pub sig_alg: String,
    pub sig_bytes: Vec<u8>,
    pub issuer_name: Vec<u8>,
    pub subject_name: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_full: Vec<u8>,
    /// The subject public key bits (an EC point for P-256 keys).
    pub spki_key: Vec<u8>,
    pub spki_alg: String,
    /// (OID, extnValue contents) pairs.
    pub extensions: Vec<(String, Vec<u8>)>,
}

pub fn parse_certificate(der: &[u8]) -> Option<Cert> {
    let (outer, _) = read_tlv(der)?;
    if outer.tag != 0x30 {
        return None;
    }
    let parts = children(outer.content)?;
    if parts.len() != 3 {
        return None;
    }
    let tbs = &parts[0];
    let sig_alg = oid_string(children(parts[1].content)?.first()?.content)?;
    let sig_bits = parts[2].content;
    if sig_bits.is_empty() || sig_bits[0] != 0 {
        return None;
    }
    let tbs_parts = children(tbs.content)?;
    let mut idx = 0usize;
    if tbs_parts.first().map(|t| t.tag) == Some(0xa0) {
        idx = 1;
    }
    // serial, signature, issuer, validity, subject, spki
    if tbs_parts.len() < idx + 6 {
        return None;
    }
    let issuer_name = tbs_parts[idx + 2].full.to_vec();
    let validity = children(tbs_parts[idx + 3].content)?;
    if validity.len() != 2 {
        return None;
    }
    let not_before = parse_time(validity[0].tag, validity[0].content)?;
    let not_after = parse_time(validity[1].tag, validity[1].content)?;
    let subject_name = tbs_parts[idx + 4].full.to_vec();
    let spki = &tbs_parts[idx + 5];
    let spki_parts = children(spki.content)?;
    if spki_parts.len() != 2 || spki_parts[1].content.is_empty() || spki_parts[1].content[0] != 0 {
        return None;
    }
    let spki_alg = oid_string(children(spki_parts[0].content)?.first()?.content)?;
    let mut extensions = Vec::new();
    for extra in &tbs_parts[idx + 6..] {
        if extra.tag != 0xa3 {
            continue;
        }
        let seq = children(extra.content)?.into_iter().next()?;
        for ext in children(seq.content)? {
            let ep = children(ext.content)?;
            if ep.len() < 2 {
                continue;
            }
            let oid = match oid_string(ep[0].content) {
                Some(o) => o,
                None => continue,
            };
            let value = &ep[ep.len() - 1];
            if value.tag != 0x04 {
                continue;
            }
            extensions.push((oid, value.content.to_vec()));
        }
    }
    Some(Cert {
        tbs_full: tbs.full.to_vec(),
        sig_alg,
        sig_bytes: sig_bits[1..].to_vec(),
        issuer_name,
        subject_name,
        not_before,
        not_after,
        spki_full: spki.full.to_vec(),
        spki_key: spki_parts[1].content[1..].to_vec(),
        spki_alg,
        extensions,
    })
}

pub fn extension<'a>(cert: &'a Cert, oid: &str) -> Option<&'a [u8]> {
    cert.extensions
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, v)| v.as_slice())
}

/// The subject alternative name's first URI or email value.
pub fn cert_san(cert: &Cert) -> Option<String> {
    let value = extension(cert, "2.5.29.17")?;
    let seq = children(value)?.into_iter().next()?;
    for name in children(seq.content)? {
        if name.tag == 0x86 || name.tag == 0x81 {
            return String::from_utf8(name.content.to_vec()).ok();
        }
    }
    None
}

/// A Fulcio identity extension (OIDC issuer): the value is a string,
/// sometimes wrapped in one DER string layer.
pub fn cert_fulcio_issuer(cert: &Cert) -> Option<String> {
    for oid in ["1.3.6.1.4.1.57264.1.8", "1.3.6.1.4.1.57264.1.1"] {
        if let Some(value) = extension(cert, oid) {
            if let Some((inner, _)) = read_tlv(value) {
                if matches!(inner.tag, 0x0c | 0x16 | 0x13 | 0x14 | 0x1a | 0x04)
                    && inner.full.len() == value.len()
                {
                    if let Ok(s) = String::from_utf8(inner.content.to_vec()) {
                        return Some(s);
                    }
                }
            }
            if let Ok(s) = String::from_utf8(value.to_vec()) {
                return Some(s);
            }
        }
    }
    None
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// The TBS certificate with the SCT extension removed — the
/// precertificate form a CT log signed for an embedded SCT.
pub fn tbs_without_sct(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (outer, _) = read_tlv(cert_der)?;
    let parts = children(outer.content)?;
    let tbs = &parts[0];
    let tbs_parts = children(tbs.content)?;
    let mut rebuilt: Vec<u8> = Vec::new();
    for part in &tbs_parts {
        if part.tag == 0xa3 {
            let seq = children(part.content)?.into_iter().next()?;
            let mut kept: Vec<u8> = Vec::new();
            for ext in children(seq.content)? {
                let ep = children(ext.content)?;
                if ep.first().and_then(|o| oid_string(o.content)).as_deref()
                    == Some("1.3.6.1.4.1.11129.2.4.2")
                {
                    continue;
                }
                kept.extend_from_slice(ext.full);
            }
            if kept.is_empty() {
                continue; // no extensions element at all
            }
            let seq_tlv = der_wrap(0x30, &kept);
            rebuilt.extend_from_slice(&der_wrap(0xa3, &seq_tlv));
        } else {
            rebuilt.extend_from_slice(part.full);
        }
    }
    Some(der_wrap(0x30, &rebuilt))
}
