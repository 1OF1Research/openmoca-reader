// Sidecar indexes (sidecar index spec sections 3-5): a sidecar is
// usable only when its index.json validates (S001), it is bound to
// this package's id and version (S002), its digest matches the
// package's computed digest — or the verified original digest of an
// issued copy (S003) — its payload format is moca-jsonl-v1 (S005),
// and every payload item is valid and points at a real passage of
// the package (S004). For an issued copy, the items of changed files
// are dropped and replaced (S009).

use crate::Entry;
use serde_json::Value;

#[derive(Clone, Debug)]
pub struct Item {
    pub path: String,
    pub locale: Option<String>,
    pub start: usize,
    pub end: usize,
    /// The representation file inside the package (content/...).
    pub file: String,
}

pub struct SidecarOut {
    pub code: Option<&'static str>,
    pub usable: bool,
    pub replaced_files: usize,
    pub items: Vec<Item>,
}

fn fail(code: &'static str) -> SidecarOut {
    SidecarOut {
        code: Some(code),
        usable: false,
        replaced_files: 0,
        items: Vec::new(),
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn semver_ok(s: &str) -> bool {
    let core = s.split('+').next().unwrap_or("");
    let core = core.split('-').next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn body_start(bytes: &[u8]) -> usize {
    // Byte offset just after the frontmatter's closing line; 0 when
    // there is no closed frontmatter.
    let mut off = 0usize;
    let mut first = true;
    for chunk in bytes.split_inclusive(|b| *b == b'\n') {
        let line = &bytes[off..off + chunk.len()];
        let text = String::from_utf8_lossy(line);
        let text = text.trim_end();
        off += chunk.len();
        if first {
            first = false;
            if text != "---" {
                return 0;
            }
            continue;
        }
        if text == "---" {
            return off;
        }
    }
    0
}

fn rep_file(path: &str, locale: &Option<String>) -> String {
    match locale {
        None => format!("content/{}", path),
        Some(l) => {
            if let Some((dir, file)) = path.rsplit_once('/') {
                if let Some((stem, ext)) = file.rsplit_once('.') {
                    return format!("content/{}/{}.{}.{}/", dir, stem, l, ext)
                        .trim_end_matches('/')
                        .to_string();
                }
                return format!("content/{}/{}.{}", dir, file, l);
            }
            if let Some((stem, ext)) = path.rsplit_once('.') {
                return format!("content/{}.{}.{}", stem, l, ext);
            }
            format!("content/{}.{}", path, l)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn check_sidecar(
    sc_entries: &[Entry],
    pkg_entries: &[Entry],
    pkg_id: &str,
    pkg_version: &str,
    own_digest: &str,
    issued_original: Option<&str>,
    issued_changed: &[String],
) -> SidecarOut {
    // 1. index.json validates.
    let index_entry = match sc_entries.iter().find(|e| e.path == "index.json") {
        Some(e) => e,
        None => return fail("S001_SIDECAR_INVALID"),
    };
    let index_text = match std::str::from_utf8(&index_entry.bytes) {
        Ok(t) => t,
        Err(_) => return fail("S001_SIDECAR_INVALID"),
    };
    let index = match crate::parse_json_strict(index_text) {
        Ok(v) => v,
        Err(_) => return fail("S001_SIDECAR_INVALID"),
    };
    let obj = match index.as_object() {
        Some(o) => o,
        None => return fail("S001_SIDECAR_INVALID"),
    };
    let known = [
        "indexVersion",
        "target",
        "indexType",
        "model",
        "chunking",
        "storage",
        "createdBy",
    ];
    if obj.keys().any(|k| !known.contains(&k.as_str())) {
        return fail("S001_SIDECAR_INVALID");
    }
    if index.get("indexVersion").and_then(|v| v.as_u64()) != Some(1) {
        return fail("S001_SIDECAR_INVALID");
    }
    let target = match index.get("target") {
        Some(t) if t.as_object().is_some() => t,
        _ => return fail("S001_SIDECAR_INVALID"),
    };
    let tobj = target.as_object().unwrap();
    if tobj
        .keys()
        .any(|k| !["id", "version", "digest"].contains(&k.as_str()))
    {
        return fail("S001_SIDECAR_INVALID");
    }
    let (tid, tver, tdigest) = match (
        target.get("id").and_then(|v| v.as_str()),
        target.get("version").and_then(|v| v.as_str()),
        target.get("digest").and_then(|v| v.as_str()),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return fail("S001_SIDECAR_INVALID"),
    };
    if tid.chars().any(|c| c.is_whitespace())
        || !tid.contains(':')
        || !semver_ok(tver)
        || tdigest.strip_prefix("sha256:").map(hex64) != Some(true)
    {
        return fail("S001_SIDECAR_INVALID");
    }
    let index_type = match index.get("indexType").and_then(|v| v.as_str()) {
        Some(t) if !t.is_empty() => t,
        _ => return fail("S001_SIDECAR_INVALID"),
    };
    let model = index.get("model");
    if (index_type == "dense" || index_type == "hybrid") && model.is_none() {
        return fail("S001_SIDECAR_INVALID");
    }
    let mut model_dimensions: Option<u64> = None;
    if let Some(m) = model {
        let mo = match m.as_object() {
            Some(o) => o,
            None => return fail("S001_SIDECAR_INVALID"),
        };
        match mo.get("name").and_then(|v| v.as_str()) {
            Some(n) if !n.is_empty() => {}
            _ => return fail("S001_SIDECAR_INVALID"),
        }
        if let Some(v) = mo.get("version") {
            if !v.is_string() {
                return fail("S001_SIDECAR_INVALID");
            }
        }
        if let Some(d) = mo.get("dimensions") {
            match d.as_u64() {
                Some(n) if n >= 1 => model_dimensions = Some(n),
                _ => return fail("S001_SIDECAR_INVALID"),
            }
        }
        if let Some(d) = mo.get("distance") {
            match d.as_str() {
                Some("cosine" | "dot" | "euclidean") => {}
                _ => return fail("S001_SIDECAR_INVALID"),
            }
        }
        for k in ["queryPrefix", "documentPrefix"] {
            if let Some(v) = mo.get(k) {
                if !v.is_string() {
                    return fail("S001_SIDECAR_INVALID");
                }
            }
        }
    }
    if let Some(c) = index.get("chunking") {
        if !c.is_object() {
            return fail("S001_SIDECAR_INVALID");
        }
    }
    if let Some(c) = index.get("createdBy") {
        if !c.is_string() {
            return fail("S001_SIDECAR_INVALID");
        }
    }
    let storage = match index.get("storage") {
        Some(s) if s.as_object().is_some() => s,
        _ => return fail("S001_SIDECAR_INVALID"),
    };
    let sobj = storage.as_object().unwrap();
    if sobj
        .keys()
        .any(|k| !["format", "file", "vectors"].contains(&k.as_str()))
    {
        return fail("S001_SIDECAR_INVALID");
    }
    let (format, payload_file) = match (
        storage.get("format").and_then(|v| v.as_str()),
        storage.get("file").and_then(|v| v.as_str()),
    ) {
        (Some(f), Some(p)) if !f.is_empty() && !p.is_empty() => (f, p),
        _ => return fail("S001_SIDECAR_INVALID"),
    };
    let mut vectors: Option<(String, u64)> = None;
    if let Some(v) = storage.get("vectors") {
        let vo = match v.as_object() {
            Some(o) => o,
            None => return fail("S001_SIDECAR_INVALID"),
        };
        if vo
            .keys()
            .any(|k| !["file", "dtype", "dimensions"].contains(&k.as_str()))
        {
            return fail("S001_SIDECAR_INVALID");
        }
        match (
            vo.get("file").and_then(|x| x.as_str()),
            vo.get("dtype").and_then(|x| x.as_str()),
            vo.get("dimensions").and_then(|x| x.as_u64()),
        ) {
            (Some(f), Some("float32"), Some(d)) if !f.is_empty() && d >= 1 => {
                vectors = Some((f.to_string(), d));
            }
            _ => return fail("S001_SIDECAR_INVALID"),
        }
    }

    // 2. Bound to this package.
    if tid != pkg_id || tver != pkg_version {
        return fail("S002_SIDECAR_TARGET_MISMATCH");
    }
    // 3. Digest: the package's own, or the verified original of an
    // issued copy.
    let bound_to_original = issued_original == Some(tdigest);
    if !bound_to_original && tdigest != own_digest {
        return fail("S003_SIDECAR_STALE");
    }
    // 4. A format this Reader supports.
    if format != "moca-jsonl-v1" {
        return fail("S005_SIDECAR_FORMAT_UNKNOWN");
    }
    // Issued copies: drop the changed files' items before item checks.
    let changed: Vec<String> = if bound_to_original {
        issued_changed.to_vec()
    } else {
        Vec::new()
    };
    // 5. Every item valid, pointing at a real passage.
    let payload = match sc_entries.iter().find(|e| e.path == payload_file) {
        Some(e) => e,
        None => return fail("S004_SIDECAR_ITEM_INVALID"),
    };
    let payload_text = match std::str::from_utf8(&payload.bytes) {
        Ok(t) => t,
        Err(_) => return fail("S004_SIDECAR_ITEM_INVALID"),
    };
    let mut items: Vec<Item> = Vec::new();
    let mut payload_items = 0usize;
    let mut groups: std::collections::BTreeMap<String, Vec<(u64, u64)>> =
        Default::default();
    for line in payload_text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let item = match crate::parse_json_strict(line) {
            Ok(v) => v,
            Err(_) => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        let path = match item.get("path").and_then(|v| v.as_str()) {
            Some(p) if !p.is_empty() && !p.starts_with('/') => p.to_string(),
            _ => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        if path.split('/').any(|s| s == ".." || s.starts_with('.')) {
            return fail("S004_SIDECAR_ITEM_INVALID");
        }
        let locale = match item.get("locale") {
            Some(l) => match l.as_str() {
                Some(s) => Some(s.to_string()),
                None => return fail("S004_SIDECAR_ITEM_INVALID"),
            },
            None => None,
        };
        let (ci, cc) = match (
            item.get("chunkIndex").and_then(|v| v.as_u64()),
            item.get("chunkCount").and_then(|v| v.as_u64()),
        ) {
            (Some(a), Some(b)) if b >= 1 && a < b => (a, b),
            _ => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        let (start, end) = match (
            item.get("start").and_then(|v| v.as_u64()),
            item.get("end").and_then(|v| v.as_u64()),
        ) {
            (Some(a), Some(b)) => (a as usize, b as usize),
            _ => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        if let Some(vec) = item.get("vector") {
            match (vec.as_array(), model_dimensions) {
                (Some(a), Some(d)) if a.len() as u64 == d => {
                    if !a.iter().all(|n| n.is_number()) {
                        return fail("S004_SIDECAR_ITEM_INVALID");
                    }
                }
                (Some(_), Some(_)) => return fail("S004_SIDECAR_ITEM_INVALID"),
                (Some(a), None) => {
                    if !a.iter().all(|n| n.is_number()) {
                        return fail("S004_SIDECAR_ITEM_INVALID");
                    }
                }
                _ => return fail("S004_SIDECAR_ITEM_INVALID"),
            }
        }
        payload_items += 1;
        let file = rep_file(&path, &locale);
        if changed.contains(&file) {
            continue; // dropped; replaced by a whole-body chunk
        }
        let entry = match pkg_entries.iter().find(|e| e.path == file) {
            Some(e) => e,
            None => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        let bs = body_start(&entry.bytes);
        if start < bs || end > entry.bytes.len() || start > end {
            return fail("S004_SIDECAR_ITEM_INVALID");
        }
        if let Some(text) = item.get("text") {
            match text.as_str() {
                Some(t) => {
                    if entry.bytes[start..end] != *t.as_bytes() {
                        return fail("S004_SIDECAR_ITEM_INVALID");
                    }
                }
                None => return fail("S004_SIDECAR_ITEM_INVALID"),
            }
        }
        groups.entry(file.clone()).or_default().push((ci, cc));
        items.push(Item {
            path,
            locale,
            start,
            end,
            file,
        });
    }
    // Every index from 0 to chunkCount-1, exactly once, per representation.
    for (_, mut idxs) in groups {
        let count = idxs[0].1;
        if idxs.iter().any(|(_, c)| *c != count) {
            return fail("S004_SIDECAR_ITEM_INVALID");
        }
        idxs.sort();
        let want: Vec<(u64, u64)> = (0..count).map(|i| (i, count)).collect();
        if idxs != want {
            return fail("S004_SIDECAR_ITEM_INVALID");
        }
    }
    // The vectors file: exactly one row per payload item
    // (sidecar spec 4.1), including the rows of items an
    // issued copy drops.
    if let Some((vfile, dims)) = &vectors {
        let entry = match sc_entries.iter().find(|e| e.path == *vfile) {
            Some(e) => e,
            None => return fail("S004_SIDECAR_ITEM_INVALID"),
        };
        if entry.bytes.len() as u64 != payload_items as u64 * dims * 4 {
            return fail("S004_SIDECAR_ITEM_INVALID");
        }
        if let Some(md) = model_dimensions {
            if md != *dims {
                return fail("S004_SIDECAR_ITEM_INVALID");
            }
        }
    }
    let replaced = if bound_to_original {
        changed
            .iter()
            .filter(|f| pkg_entries.iter().any(|e| &e.path == *f))
            .count()
    } else {
        0
    };
    SidecarOut {
        code: if replaced > 0 {
            Some("S009_SIDECAR_ITEMS_REPLACED")
        } else {
            None
        },
        usable: true,
        replaced_files: replaced,
        items,
    }
}
