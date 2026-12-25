// Evidence checking (Reader contract section 7) and media descriptions
// (package spec section 5.7): text normalisation per source type, quote
// and time-range selectors against the files inside the package,
// alternates and their sync stretches, and the mapTime operation.

use crate::yaml::YVal;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Media descriptions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct MediaDesc {
    pub source: String,
    pub media_type: String,
    pub digest: Option<String>,
    pub duration: Option<f64>,
    pub transcript: Option<String>,
    pub alternate_of: Option<String>,
    pub sync: Vec<(f64, Option<f64>)>, // (at, offset); offset None = absent stretch
}

fn ys(v: &YVal) -> Option<&str> {
    v.as_str()
}

fn media_type_ok(s: &str) -> bool {
    let tok = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
    };
    let mut parts = s.split(';');
    let main = parts.next().unwrap_or("").trim();
    let (a, b) = match main.split_once('/') {
        Some(t) => t,
        None => return false,
    };
    if !tok(a.trim()) || !tok(b.trim()) {
        return false;
    }
    for p in parts {
        let p = p.trim();
        let (k, v) = match p.split_once('=') {
            Some(t) => t,
            None => return false,
        };
        if !tok(k.trim()) || v.trim().is_empty() {
            return false;
        }
    }
    true
}

fn digest_ok(s: &str) -> bool {
    match s.strip_prefix("sha256:") {
        Some(h) => {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

/// Validate a node's `moca.media` list against its sources. Returns the
/// descriptions that stand (with dropped parts removed) and the codes.
pub fn validate_media(
    sources: &[(String, Option<String>)],
    items: &[YVal],
    node_path: &str,
) -> (Vec<MediaDesc>, Vec<&'static str>) {
    let mut codes: Vec<&'static str> = Vec::new();
    let mut push = |c: &'static str| {
        if !codes.contains(&c) {
            codes.push(c);
        }
    };
    let resource_of = |id: &str| -> Option<&Option<String>> {
        sources.iter().find(|(s, _)| s == id).map(|(_, r)| r)
    };
    let mut descs: Vec<MediaDesc> = Vec::new();
    for item in items {
        if item.as_map().is_none() {
            push("C005_FIELD_INVALID");
            continue;
        }
        let source = match item.get("source").and_then(ys) {
            Some(s) => s.to_string(),
            None => {
                push("C005_FIELD_INVALID");
                continue;
            }
        };
        if resource_of(&source).is_none() {
            push("C006_EVIDENCE_SOURCE_UNKNOWN");
            continue;
        }
        if descs.iter().any(|d: &MediaDesc| d.source == source) {
            push("C005_FIELD_INVALID");
            continue;
        }
        let mtype = match item.get("type").and_then(ys) {
            Some(t) if media_type_ok(t) => t.to_string(),
            _ => {
                push("C005_FIELD_INVALID");
                continue;
            }
        };
        let _ = mtype;
        let mut duration = None;
        if let Some(d) = item.get("duration") {
            match d {
                YVal::Num(n) if n.is_finite() && *n >= 0.0 => duration = Some(*n),
                _ => {
                    push("C005_FIELD_INVALID");
                    continue;
                }
            }
        }
        if let Some(dg) = item.get("digest") {
            if dg.as_str().map(digest_ok) != Some(true) {
                push("C005_FIELD_INVALID");
                continue;
            }
        }
        // Transcript: dropped (with a code) when it cannot name a WebVTT
        // file under sources/ or media/; the description stands.
        let mut transcript = None;
        if let Some(t) = item.get("transcript") {
            match t.as_str() {
                Some(tid) => {
                    if resource_of(tid).is_none() {
                        push("C006_EVIDENCE_SOURCE_UNKNOWN");
                    } else {
                        let res = resource_of(tid).and_then(|r| r.as_deref());
                        let ok = res
                            .and_then(|r| crate::resolve_ref(node_path, r).ok())
                            .map(|p| {
                                (p.starts_with("sources/") || p.starts_with("media/"))
                                    && p.to_ascii_lowercase().ends_with(".vtt")
                            })
                            .unwrap_or(false);
                        if ok {
                            transcript = Some(tid.to_string());
                        } else {
                            push("C005_FIELD_INVALID");
                        }
                    }
                }
                None => push("C005_FIELD_INVALID"),
            }
        }
        let alternate_of = item.get("alternateOf").and_then(ys).map(|s| s.to_string());
        if item.get("alternateOf").is_some() && alternate_of.is_none() {
            push("C005_FIELD_INVALID");
        }
        // Sync: only with alternateOf; parsed now, judged with the group.
        let mut sync: Vec<(f64, Option<f64>)> = Vec::new();
        let mut sync_bad = false;
        if let Some(sy) = item.get("sync") {
            if alternate_of.is_none() {
                push("C005_FIELD_INVALID");
            } else {
                match sy.as_array() {
                    Some(arr) => {
                        let mut last_at: Option<f64> = None;
                        for e in arr {
                            let at = e.get("at");
                            let off = e.get("offset");
                            let at_ok = match at {
                                Some(YVal::Num(n)) if n.is_finite() && *n >= 0.0 => Some(*n),
                                _ => None,
                            };
                            let off_ok = match off {
                                Some(YVal::Null) => Some(None),
                                Some(YVal::Num(n)) if n.is_finite() => Some(Some(*n)),
                                _ => None,
                            };
                            match (at_ok, off_ok, e.as_map()) {
                                (Some(a), Some(o), Some(_)) => {
                                    if last_at.map(|l| a <= l) == Some(true) {
                                        sync_bad = true;
                                    }
                                    last_at = Some(a);
                                    sync.push((a, o));
                                }
                                _ => sync_bad = true,
                            }
                        }
                    }
                    None => sync_bad = true,
                }
                if sync_bad {
                    push("C005_FIELD_INVALID");
                }
            }
        }
        descs.push(MediaDesc {
            source,
            media_type: mtype.clone(),
            digest: item.get("digest").and_then(ys).map(|s| s.to_string()),
            duration,
            transcript,
            alternate_of,
            sync,
        });
        if sync_bad {
            // A malformed sync loses the alternate standing below.
            let d = descs.last_mut().unwrap();
            d.alternate_of = None;
            d.sync = Vec::new();
        }
    }
    // Alternate standing: the reference must be a valid description in
    // the same node, not the description itself, and itself a reference
    // (no alternateOf of its own); offset stretches must not overlap on
    // the alternate's timeline.
    let snapshot: Vec<(String, Option<String>)> = descs
        .iter()
        .map(|d| (d.source.clone(), d.alternate_of.clone()))
        .collect();
    for i in 0..descs.len() {
        let alt = match &snapshot[i].1 {
            Some(a) => a.clone(),
            None => continue,
        };
        let mut ok = alt != snapshot[i].0;
        if ok {
            ok = snapshot
                .iter()
                .any(|(s, a)| *s == alt && a.is_none());
        }
        if ok {
            let sy = &descs[i].sync;
            'pairs: for a in 0..sy.len() {
                for b in (a + 1)..sy.len() {
                    if let (Some(oa), Some(ob)) = (sy[a].1, sy[b].1) {
                        let a_end = if a + 1 < sy.len() {
                            sy[a + 1].0 + oa
                        } else {
                            f64::INFINITY
                        };
                        let b_end = if b + 1 < sy.len() {
                            sy[b + 1].0 + ob
                        } else {
                            f64::INFINITY
                        };
                        if sy[a].0 + oa < b_end && sy[b].0 + ob < a_end {
                            ok = false;
                            break 'pairs;
                        }
                    }
                }
            }
        }
        if !ok {
            push("C005_FIELD_INVALID");
            descs[i].alternate_of = None;
            descs[i].sync = Vec::new();
        } else if descs[i].sync.is_empty() {
            descs[i].sync = vec![(0.0, Some(0.0))];
        }
    }
    (descs, codes)
}

// ---------------------------------------------------------------------------
// Alternates: mapping moments and ranges between timelines
// ---------------------------------------------------------------------------

/// Map a moment from the reference to the alternate `desc`.
fn map_ref_to_alt(desc: &MediaDesc, t: f64) -> Option<f64> {
    for (i, (at, off)) in desc.sync.iter().enumerate() {
        let next = desc.sync.get(i + 1).map(|s| s.0);
        let holds = t >= *at && next.map(|n| t < n).unwrap_or(true);
        if holds {
            let off = (*off)?;
            let r = t + off;
            if r < 0.0 {
                return None;
            }
            if let Some(d) = desc.duration {
                if r > d {
                    return None;
                }
            }
            return Some(r);
        }
    }
    None
}

/// Map a moment from the alternate `desc` back to its reference.
fn map_alt_to_ref(desc: &MediaDesc, t: f64) -> Option<f64> {
    for (i, (at, off)) in desc.sync.iter().enumerate() {
        let off = match off {
            Some(o) => *o,
            None => continue,
        };
        let a0 = at + off;
        let a1 = desc
            .sync
            .get(i + 1)
            .map(|s| s.0 + off)
            .unwrap_or(f64::INFINITY);
        if t >= a0 && t < a1 {
            let r = t - off;
            if r < 0.0 {
                return None;
            }
            return Some(r);
        }
    }
    None
}

/// Map a time range from the alternate `desc` to its reference; returns
/// (start, end, offset) on the reference timeline.
pub fn map_range_alt_to_ref(
    desc: &MediaDesc,
    start: f64,
    end: Option<f64>,
) -> Option<(f64, Option<f64>, f64)> {
    for (i, (at, off)) in desc.sync.iter().enumerate() {
        let off = match off {
            Some(o) => *o,
            None => continue,
        };
        let a0 = at + off;
        let a1 = desc
            .sync
            .get(i + 1)
            .map(|s| s.0 + off)
            .unwrap_or(f64::INFINITY);
        if start < a0 || start >= a1 {
            continue;
        }
        let mapped_end = match end {
            Some(e) => {
                if e < a0 || e > a1 {
                    return None;
                }
                Some(e - off)
            }
            None => {
                // Runs to the end of this stretch on the reference, which
                // has no end only for the last stretch.
                desc.sync.get(i + 1).map(|s| s.0)
            }
        };
        return Some((start - off, mapped_end, off));
    }
    None
}

/// The mapTime operation (Reader interface section 4).
pub fn map_moment(descs: &[MediaDesc], from: &str, to: &str, t: f64) -> Option<f64> {
    let fd = descs.iter().find(|d| d.source == from)?;
    let td = descs.iter().find(|d| d.source == to)?;
    if t < 0.0 {
        return None;
    }
    if let Some(d) = fd.duration {
        if t > d {
            return None;
        }
    }
    if from == to {
        return Some(t);
    }
    // Reference and alternate, whichever side each is on.
    if fd.alternate_of.is_none() && td.alternate_of.as_deref() == Some(from) {
        return map_ref_to_alt(td, t)
            .filter(|r| td.duration.map(|d| *r <= d).unwrap_or(true) && *r >= 0.0);
    }
    if td.alternate_of.is_none() && fd.alternate_of.as_deref() == Some(to) {
        let r = map_alt_to_ref(fd, t)?;
        if let Some(d) = td.duration {
            if r > d {
                return None;
            }
        }
        return Some(r);
    }
    // Two alternates of one reference: through the reference.
    if let (Some(r1), Some(r2)) = (&fd.alternate_of, &td.alternate_of) {
        if r1 == r2 {
            let mid = map_alt_to_ref(fd, t)?;
            let rd = descs.iter().find(|d| &d.source == r1)?;
            if let Some(d) = rd.duration {
                if mid > d {
                    return None;
                }
            }
            return map_ref_to_alt(td, mid);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Source text normalisation (contract section 7)
// ---------------------------------------------------------------------------

pub fn decode_char_refs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == '&' {
            let semi = (i + 1..(i + 14).min(bytes.len())).find(|&j| bytes[j] == ';');
            if let Some(j) = semi {
                let body: String = bytes[i + 1..j].iter().collect();
                let decoded = match body.as_str() {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{a0}'),
                    _ => {
                        if let Some(hex) = body.strip_prefix("#x").or(body.strip_prefix("#X")) {
                            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                        } else if let Some(dec) = body.strip_prefix('#') {
                            dec.parse::<u32>().ok().and_then(char::from_u32)
                        } else {
                            None
                        }
                    }
                };
                if let Some(c) = decoded {
                    out.push(c);
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ => {
                if !in_tag {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub fn normalise_html(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut kept = String::with_capacity(s.len());
    let mut rest = s;
    let mut rest_lower = lower.as_str();
    loop {
        let script = rest_lower.find("<script");
        let style = rest_lower.find("<style");
        let (idx, close) = match (script, style) {
            (Some(a), Some(b)) => {
                if a <= b {
                    (a, "</script>")
                } else {
                    (b, "</style>")
                }
            }
            (Some(a), None) => (a, "</script>"),
            (None, Some(b)) => (b, "</style>"),
            (None, None) => break,
        };
        kept.push_str(&rest[..idx]);
        let after = &rest_lower[idx..];
        match after.find(close) {
            Some(end) => {
                let cut = idx + end + close.len();
                rest = &rest[cut..];
                rest_lower = &rest_lower[cut..];
            }
            None => {
                rest = "";
                rest_lower = "";
            }
        }
    }
    kept.push_str(rest);
    decode_char_refs(&strip_tags(&kept))
}

pub fn normalise_md(s: &str) -> String {
    // Step 1: images and links keep their text.
    let chars: Vec<char> = s.chars().collect();
    let mut step1 = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let is_img = chars[i] == '!' && i + 1 < chars.len() && chars[i + 1] == '[';
        if chars[i] == '[' || is_img {
            let open = if is_img { i + 1 } else { i };
            // Find "](" then the closing ")".
            let mut j = open + 1;
            let mut close = None;
            while j + 1 < chars.len() {
                if chars[j] == ']' && chars[j + 1] == '(' {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(j) = close {
                let mut k = j + 2;
                let mut end = None;
                while k < chars.len() {
                    if chars[k] == ')' {
                        end = Some(k);
                        break;
                    }
                    k += 1;
                }
                if let Some(k) = end {
                    for c in &chars[open + 1..j] {
                        step1.push(*c);
                    }
                    i = k + 1;
                    continue;
                }
            }
        }
        step1.push(chars[i]);
        i += 1;
    }
    // Step 2: heading and list markers, one per line.
    let mut step2 = String::with_capacity(step1.len());
    for line in step1.split('\n') {
        let t = line.trim_start_matches([' ', '\t']);
        let mut stripped = t;
        let bytes = t.as_bytes();
        let mut hashes = 0;
        while hashes < bytes.len() && bytes[hashes] == b'#' {
            hashes += 1;
        }
        if (1..=6).contains(&hashes)
            && (hashes == bytes.len() || bytes[hashes] == b' ' || bytes[hashes] == b'\t')
        {
            stripped = t[hashes..].trim_start_matches([' ', '\t']);
        } else if (t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ "))
            || (t.starts_with('-') && t.len() == 1)
        {
            stripped = t[1..].trim_start_matches([' ', '\t']);
        } else {
            // Digits then '.' or ')' then whitespace.
            let mut d = 0;
            while d < bytes.len() && bytes[d].is_ascii_digit() {
                d += 1;
            }
            if d > 0
                && d < bytes.len()
                && (bytes[d] == b'.' || bytes[d] == b')')
                && (d + 1 == bytes.len() || bytes[d + 1] == b' ' || bytes[d + 1] == b'\t')
            {
                stripped = t[d + 1..].trim_start_matches([' ', '\t']);
            }
        }
        step2.push_str(stripped);
        step2.push('\n');
    }
    let step2 = step2.strip_suffix('\n').unwrap_or(&step2).to_string();
    // Step 3: emphasis characters are removed.
    step2
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .collect()
}

// ---------------------------------------------------------------------------
// WebVTT
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Cue {
    pub start: f64,
    pub end: f64,
    pub text: String,
}

pub fn parse_vtt_time(s: &str) -> Option<f64> {
    let s = s.trim();
    let parts: Vec<&str> = s.split(':').collect();
    let num = |t: &str| -> Option<f64> {
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return None;
        }
        t.parse::<f64>().ok()
    };
    match parts.len() {
        1 => num(parts[0]),
        2 => Some(num(parts[0])? * 60.0 + num(parts[1])?),
        3 => Some(num(parts[0])? * 3600.0 + num(parts[1])? * 60.0 + num(parts[2])?),
        _ => None,
    }
}

pub fn parse_vtt(bytes: &[u8]) -> Vec<Cue> {
    let raw = String::from_utf8_lossy(bytes);
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let text = text.replace("\r\n", "\n");
    let mut cues = Vec::new();
    for block in text.split("\n\n") {
        let lines: Vec<&str> = block.split('\n').collect();
        let timing = lines.iter().position(|l| l.contains(" --> "));
        let ti = match timing {
            Some(i) => i,
            None => continue,
        };
        let line = lines[ti];
        let (a, b) = match line.split_once(" --> ") {
            Some(t) => t,
            None => continue,
        };
        let start = match parse_vtt_time(a) {
            Some(v) => v,
            None => continue,
        };
        let end_tok = b.split_whitespace().next().unwrap_or("");
        let end = match parse_vtt_time(end_tok) {
            Some(v) => v,
            None => continue,
        };
        let payload: Vec<String> = lines[ti + 1..]
            .iter()
            .map(|l| decode_char_refs(&strip_tags(l)))
            .collect();
        cues.push(Cue {
            start,
            end,
            text: payload.join("\n"),
        });
    }
    cues
}

fn ext_of(path: &str) -> String {
    path.rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// The normalised text of a source file, by its extension; None when the
/// type is not one a Reader checks quotes against.
pub fn normalised_source(path: &str, bytes: &[u8]) -> Option<String> {
    let raw = String::from_utf8_lossy(bytes);
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    match ext_of(path).as_str() {
        "txt" | "text" => Some(text.to_string()),
        "md" | "markdown" => Some(normalise_md(text)),
        "html" | "htm" => Some(normalise_html(text)),
        "vtt" => Some(
            parse_vtt(bytes)
                .iter()
                .map(|c| c.text.clone())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => None,
    }
}

fn quote_matches(
    path: &str,
    norm_text: &str,
    exact: &str,
    prefix: &str,
    suffix: &str,
) -> bool {
    if exact.is_empty() {
        return false;
    }
    let (e, p, s) = match ext_of(path).as_str() {
        "md" | "markdown" => (
            normalise_md(exact),
            normalise_md(prefix),
            normalise_md(suffix),
        ),
        "html" | "htm" => (
            normalise_html(exact),
            normalise_html(prefix),
            normalise_html(suffix),
        ),
        _ => (exact.to_string(), prefix.to_string(), suffix.to_string()),
    };
    if e.is_empty() {
        return false;
    }
    let needle = format!("{}{}{}", p, e, s);
    norm_text.contains(&needle)
}

// ---------------------------------------------------------------------------
// Time ranges
// ---------------------------------------------------------------------------

/// Parse a Media Fragments temporal value: `t=start[,end]`, seconds or
/// clock forms, an optional `npt:` prefix, an empty start meaning 0.
pub fn parse_time_range(value: &str, conforms_to: Option<&str>) -> Option<(f64, Option<f64>)> {
    if conforms_to != Some("http://www.w3.org/TR/media-frags/") {
        return None;
    }
    let v = value.strip_prefix("t=")?;
    let (a, b) = match v.split_once(',') {
        Some((a, b)) => (a, Some(b)),
        None => (v, None),
    };
    let parse = |t: &str| -> Option<f64> {
        let t = t.trim().strip_prefix("npt:").unwrap_or(t.trim());
        if t.is_empty() {
            return Some(0.0);
        }
        parse_vtt_time(t)
    };
    let start = parse(a)?;
    let end = match b {
        Some(e) if !e.trim().is_empty() => Some(parse(e)?),
        _ => None,
    };
    Some((start, end))
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for c in s.chars() {
        if matches!(c, '\t' | '\n' | '\u{c}' | '\r' | ' ') {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    out
}

/// Check a time range against a cue list, with an optional refining
/// quote. Returns (matched, located).
pub fn check_range(
    cues: &[Cue],
    start: f64,
    end: Option<f64>,
    duration: Option<f64>,
    refined: Option<&YVal>,
) -> (bool, Option<(f64, f64)>) {
    let end_or_inf = end.unwrap_or(f64::INFINITY);
    let overlaps = cues
        .iter()
        .any(|c| c.start < end_or_inf && start < c.end);
    let latest_end = cues.iter().map(|c| c.end).fold(0.0f64, f64::max);
    let bound = match duration {
        Some(d) => latest_end.max(d),
        None => latest_end,
    };
    let within = end.map(|e| e <= bound).unwrap_or(true);
    if !overlaps || !within {
        return (false, None);
    }
    let refined = match refined {
        Some(r) => r,
        None => return (true, None),
    };
    if refined.get("type").and_then(ys) != Some("TextQuoteSelector") {
        return (true, None);
    }
    // Covered text: the payloads of the overlapped cues, in file order,
    // with each character's cue kept beside it.
    let covered: Vec<usize> = cues
        .iter()
        .enumerate()
        .filter(|(_, c)| c.start < end_or_inf && start < c.end)
        .map(|(i, _)| i)
        .collect();
    let mut raw = String::new();
    let mut raw_cue: Vec<usize> = Vec::new();
    for (k, ci) in covered.iter().enumerate() {
        if k > 0 {
            raw.push('\n');
            raw_cue.push(usize::MAX);
        }
        for ch in cues[*ci].text.chars() {
            raw.push(ch);
            raw_cue.push(*ci);
        }
    }
    // Collapse whitespace runs to one space, in the text and the quote.
    let mut text = String::new();
    let mut text_cue: Vec<usize> = Vec::new();
    let mut in_ws = false;
    for (ch, ci) in raw.chars().zip(raw_cue.iter()) {
        if matches!(ch, '\t' | '\n' | '\u{c}' | '\r' | ' ') {
            if !in_ws {
                text.push(' ');
                text_cue.push(*ci);
                in_ws = true;
            }
        } else {
            text.push(ch);
            text_cue.push(*ci);
            in_ws = false;
        }
    }
    let exact = collapse_ws(refined.get("exact").and_then(ys).unwrap_or(""));
    let prefix = collapse_ws(refined.get("prefix").and_then(ys).unwrap_or(""));
    let suffix = collapse_ws(refined.get("suffix").and_then(ys).unwrap_or(""));
    if exact.trim().is_empty() {
        return (false, None);
    }
    let needle = format!("{}{}{}", prefix, exact, suffix);
    let hay: Vec<char> = text.chars().collect();
    let ndl: Vec<char> = needle.chars().collect();
    if ndl.is_empty() || ndl.len() > hay.len() {
        return (false, None);
    }
    let mut best2: Option<(f64, f64, f64, usize)> = None; // (span, lo, hi, pos)
    let mut pos = 0usize;
    while pos + ndl.len() <= hay.len() {
        if hay[pos..pos + ndl.len()] == ndl[..] {
            let e_start = pos + prefix.chars().count();
            let e_end = e_start + exact.chars().count();
            let mut lo = f64::INFINITY;
            let mut hi = f64::NEG_INFINITY;
            let mut touched = false;
            for k in e_start..e_end.min(hay.len()) {
                if hay[k] != ' ' && text_cue[k] != usize::MAX {
                    let cue = &cues[text_cue[k]];
                    lo = lo.min(cue.start);
                    hi = hi.max(cue.end);
                    touched = true;
                }
            }
            if touched {
                let span = hi - lo;
                let better = match &best2 {
                    None => true,
                    Some((bs, _, _, bp)) => span < *bs || (span == *bs && pos < *bp),
                };
                if better {
                    best2 = Some((span, lo, hi, pos));
                }
            }
        }
        pos += 1;
    }
    match best2 {
        Some((_, lo, hi, _)) => (true, Some((lo, hi))),
        None => (false, None),
    }
}

// ---------------------------------------------------------------------------
// Checking a node's evidence entries
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct EvOutcome {
    pub matched: Option<bool>,
    pub located: Option<(f64, f64)>,
}

#[derive(Default)]
pub struct Budget {
    pub checks: usize,
    pub bytes: u64,
}

const MAX_EVIDENCE_PER_NODE: usize = 256;
const MAX_SOURCE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CHECKS: usize = 10_000;
const MAX_BYTES: u64 = 256 * 1024 * 1024;

fn has_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return false;
    }
    for &c in b.iter() {
        if c == b':' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

/// Check every evidence entry of one node. Returns the outcomes and
/// whether every entry is checkable inside the package (section 11's
/// self-contained test).
#[allow(clippy::too_many_arguments)]
pub fn check_entries(
    node_path: &str,
    sources: &[(String, Option<String>)],
    media: &[MediaDesc],
    items: &[YVal],
    files: &BTreeMap<String, &[u8]>,
    budget: &mut Budget,
) -> (Vec<EvOutcome>, bool) {
    let mut outcomes = Vec::new();
    let mut all_checkable = true;
    let mut spend = |budget: &mut Budget, len: usize| -> bool {
        if len as u64 > MAX_SOURCE_BYTES {
            return false;
        }
        if budget.checks >= MAX_CHECKS || budget.bytes + len as u64 > MAX_BYTES {
            return false;
        }
        budget.checks += 1;
        budget.bytes += len as u64;
        true
    };
    for (idx, item) in items.iter().enumerate() {
        let mut out = EvOutcome::default();
        let over_node_budget = idx >= MAX_EVIDENCE_PER_NODE;
        let sid = item.get("source").and_then(ys).unwrap_or("");
        let resource = sources
            .iter()
            .find(|(s, _)| s == sid)
            .and_then(|(_, r)| r.clone());
        let resource = match resource {
            Some(r) => r,
            None => {
                all_checkable = false;
                outcomes.push(out);
                continue;
            }
        };
        // Resolve the cited source inside the package, when it is a
        // package-relative reference at all.
        let resolved: Option<String> = if has_scheme(&resource) {
            None
        } else {
            crate::resolve_ref(node_path, &resource).ok()
        };
        let in_pkg_path = resolved.as_deref().map(|p| {
            (p.starts_with("sources/") || p.starts_with("media/")) && files.contains_key(p)
        });
        let selector = item.get("selector");
        let stype = selector
            .and_then(|s| s.get("type"))
            .and_then(ys)
            .unwrap_or("");
        match stype {
            "TextQuoteSelector" => {
                if in_pkg_path != Some(true) {
                    all_checkable = false;
                } else if !over_node_budget {
                    let path = resolved.clone().unwrap();
                    if let Some(bytes) = files.get(path.as_str()) {
                        if let Some(norm) = normalised_source(&path, bytes) {
                            if spend(budget, bytes.len()) {
                                let sel = selector.unwrap();
                                out.matched = Some(quote_matches(
                                    &path,
                                    &norm,
                                    sel.get("exact").and_then(ys).unwrap_or(""),
                                    sel.get("prefix").and_then(ys).unwrap_or(""),
                                    sel.get("suffix").and_then(ys).unwrap_or(""),
                                ));
                            }
                        }
                    }
                }
            }
            "TextPositionSelector" => {
                if in_pkg_path != Some(true) {
                    all_checkable = false;
                }
            }
            "FragmentSelector" => {
                let sel = selector.unwrap();
                let range = parse_time_range(
                    sel.get("value").and_then(ys).unwrap_or(""),
                    sel.get("conformsTo").and_then(ys),
                );
                match range {
                    None => {
                        if in_pkg_path != Some(true) {
                            all_checkable = false;
                        }
                    }
                    Some((start, end)) => {
                        let refined = sel.get("refinedBy");
                        // Case A: the cited source is itself a WebVTT file.
                        let cited_is_vtt = resolved
                            .as_deref()
                            .map(|p| ext_of(p) == "vtt" && files.contains_key(p))
                            .unwrap_or(false);
                        if cited_is_vtt {
                            if in_pkg_path != Some(true) {
                                all_checkable = false;
                            } else if !over_node_budget {
                                let path = resolved.clone().unwrap();
                                let bytes = files[path.as_str()];
                                if spend(budget, bytes.len()) {
                                    let cues = parse_vtt(bytes);
                                    let duration = media
                                        .iter()
                                        .find(|d| d.transcript.as_deref() == Some(sid))
                                        .and_then(|d| d.duration);
                                    let (m, loc) =
                                        check_range(&cues, start, end, duration, refined);
                                    out.matched = Some(m);
                                    out.located = loc;
                                }
                            }
                        } else {
                            // Case B: a media description for the cited
                            // source, its transcript, or its reference's.
                            let desc = media.iter().find(|d| d.source == sid);
                            match desc {
                                Some(d) if d.transcript.is_some() => {
                                    let tid = d.transcript.clone().unwrap();
                                    let tres = sources
                                        .iter()
                                        .find(|(s, _)| s == &tid)
                                        .and_then(|(_, r)| r.clone());
                                    let tpath = tres.and_then(|r| {
                                        if has_scheme(&r) {
                                            None
                                        } else {
                                            crate::resolve_ref(node_path, &r).ok()
                                        }
                                    });
                                    if let Some(tp) = tpath {
                                        if let Some(bytes) = files.get(tp.as_str()) {
                                            if !over_node_budget && spend(budget, bytes.len()) {
                                                let cues = parse_vtt(bytes);
                                                let (m, loc) = check_range(
                                                    &cues,
                                                    start,
                                                    end,
                                                    d.duration,
                                                    refined,
                                                );
                                                out.matched = Some(m);
                                                out.located = loc;
                                            }
                                        }
                                    }
                                }
                                Some(d) if d.alternate_of.is_some() => {
                                    // Through the reference's transcript.
                                    let rid = d.alternate_of.clone().unwrap();
                                    let rdesc =
                                        media.iter().find(|x| x.source == rid).cloned();
                                    match rdesc {
                                        Some(rd) if rd.transcript.is_some() => {
                                            let tid = rd.transcript.clone().unwrap();
                                            let tres = sources
                                                .iter()
                                                .find(|(s, _)| s == &tid)
                                                .and_then(|(_, r)| r.clone());
                                            let tpath = tres.and_then(|r| {
                                                if has_scheme(&r) {
                                                    None
                                                } else {
                                                    crate::resolve_ref(node_path, &r).ok()
                                                }
                                            });
                                            match tpath.and_then(|tp| {
                                                files.get(tp.as_str()).map(|b| (tp, b))
                                            }) {
                                                Some((_, bytes)) => {
                                                    if !over_node_budget {
                                                        match map_range_alt_to_ref(
                                                            d, start, end,
                                                        ) {
                                                            Some((ms, me, off)) => {
                                                                let past_own = match (
                                                                    d.duration, end,
                                                                ) {
                                                                    (Some(dur), Some(e)) => {
                                                                        e > dur
                                                                    }
                                                                    _ => false,
                                                                };
                                                                if past_own {
                                                                    out.matched = Some(false);
                                                                } else if spend(
                                                                    budget,
                                                                    bytes.len(),
                                                                ) {
                                                                    let cues =
                                                                        parse_vtt(bytes);
                                                                    let (m, loc) =
                                                                        check_range(
                                                                            &cues,
                                                                            ms,
                                                                            me,
                                                                            rd.duration,
                                                                            refined,
                                                                        );
                                                                    out.matched = Some(m);
                                                                    out.located = loc.map(
                                                                        |(a, b)| {
                                                                            (a + off, b + off)
                                                                        },
                                                                    );
                                                                }
                                                            }
                                                            None => {
                                                                out.matched = Some(false)
                                                            }
                                                        }
                                                    }
                                                }
                                                None => {
                                                    all_checkable = false;
                                                }
                                            }
                                        }
                                        _ => {
                                            all_checkable = false;
                                        }
                                    }
                                }
                                _ => {
                                    // A time range that cannot be checked:
                                    // not checkable inside the package.
                                    all_checkable = false;
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                if in_pkg_path != Some(true) {
                    all_checkable = false;
                }
            }
        }
        outcomes.push(out);
    }
    (outcomes, all_checkable)
}
