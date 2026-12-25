//! The search kind (Reader contract sections 7, 8, 9): load the
//! case's packages into one library, run the built-in lexical
//! backend (or the conformance `all` backend), resolve hits to
//! citation records, and apply the gate last, in the contract's
//! order. Slice 13, tranche (a): node enumeration, the record
//! build, the lexical stage, the default retrieval policy,
//! audiences, and locale selection. Terms, concepts/scope,
//! upTo, sidecars and the dense/store/hybrid backends are
//! later tranches; a case naming a backend this tranche does
//! not run gets the unjudged shape, exactly as before.

use crate::attest;
use crate::evidence;
use crate::yaml::{self, YVal};
use crate::{
    case_limits, frontmatter_block, package_digest, package_digest_with, parse_instant,
    read_archive, read_directory, simple_lowercase, spec_lines, Entry,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

fn ys(v: &YVal) -> Option<&str> {
    v.as_str()
}

fn yval_json(v: &YVal) -> Value {
    match v {
        YVal::Null => Value::Null,
        YVal::Bool(b) => json!(*b),
        YVal::Num(n) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        YVal::Str(s) => json!(s),
        YVal::Arr(a) => Value::Array(a.iter().map(yval_json).collect()),
        YVal::Map(m) => {
            let mut o = Map::new();
            for (k, x) in m {
                o.insert(k.clone(), yval_json(x));
            }
            Value::Object(o)
        }
    }
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("sha256:{:x}", h.finalize())
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

struct Rep {
    /// Entry path in the package ("content/hello.fr.md").
    entry_path: String,
    /// The representation's own path ("hello.fr.md").
    node_path: String,
    /// The node's path, without any locale suffix ("hello.md"):
    /// records name the node by this path, with node.locale
    /// carrying the representation.
    node_key: String,
    /// The representation's tag, when it is a locale representation.
    tag: Option<String>,
    fm: Option<YVal>,
    title: String,
    body: String,
    digest: String,
}

struct Pkg {
    id: String,
    version: String,
    digest: String,
    manifest: Value,
    att: attest::Outcome,
    reps: Vec<Rep>,
    /// Node key (node_path without the locale suffix) -> rep indices.
    nodes: BTreeMap<String, Vec<usize>>,
    /// Entry bytes by path, for image checks.
    files: BTreeMap<String, Vec<u8>>,
    /// The paths of the manifest terms problems (terms.rs),
    /// for the citation record's skip rules.
    terms_problems: Vec<String>,
    /// The package's structure layer, for the concepts,
    /// scope and upTo steps.
    structure: StructInfo,
}

/// One package's structure layer (package spec 5.6): the
/// declared concepts, the descendant edges (narrower and
/// hasPart, inverses folded in), and the resolved reading
/// order's member list.
#[derive(Default)]
struct StructInfo {
    concepts: std::collections::BTreeSet<String>,
    children: BTreeMap<String, Vec<String>>,
    parents: BTreeMap<String, Vec<String>>,
    reading_order: Option<Vec<String>>,
    /// Concept labels (preferred and alternative), for the
    /// default ingress hook's matching.
    labels: BTreeMap<String, Vec<String>>,
    /// dcterms:requires edges, for the default ingress
    /// hook's required concepts.
    requires: BTreeMap<String, Vec<String>>,
}

fn build_struct_info(manifest: &Value, files: &BTreeMap<String, Vec<u8>>) -> StructInfo {
    use crate::turtle::{parse_turtle, Term};
    let mut info = StructInfo::default();
    let bytes = match files.get("structure.ttl") {
        Some(b) => b,
        None => return info,
    };
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => return info,
    };
    let triples = match parse_turtle(text) {
        Ok(t) => t,
        Err(_) => return info,
    };
    let iri = |t: &Term| -> Option<String> {
        match t {
            Term::Iri(s) => Some(s.clone()),
            _ => None,
        }
    };
    let skos = |n: &str| format!("{}{}", crate::turtle::SKOS, n);
    let dct = |n: &str| format!("{}{}", crate::turtle::DCT, n);
    let mut member_lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // RDF list cells: node -> (first, rest).
    let mut firsts: BTreeMap<String, String> = BTreeMap::new();
    let mut rests: BTreeMap<String, String> = BTreeMap::new();
    let key = |t: &Term| -> Option<String> {
        match t {
            Term::Iri(s) => Some(s.clone()),
            Term::BNode(n) => Some(format!("_:{}", n)),
            _ => None,
        }
    };
    for (s, p, o) in &triples {
        let pv = match iri(p) {
            Some(b) => b,
            None => continue,
        };
        // List cells have blank-node subjects: handle the
        // first/rest members before the IRI-subject facts.
        if pv == crate::turtle::RDF_FIRST {
            if let (Some(k), Some(v)) = (key(s), iri(o)) {
                firsts.insert(k, v);
            }
            continue;
        }
        if pv == crate::turtle::RDF_REST {
            if let (Some(k), Some(v)) = (key(s), key(o)) {
                rests.insert(k, v);
            }
            continue;
        }
        let sv = match iri(s) {
            Some(a) => a,
            None => continue,
        };
        if pv == crate::turtle::RDF_TYPE {
            if iri(o).as_deref() == Some(skos("Concept").as_str()) {
                info.concepts.insert(sv.clone());
            }
            continue;
        }
        if pv == skos("narrower") {
            if let Some(ov) = iri(o) {
                info.children.entry(sv.clone()).or_default().push(ov.clone());
                info.parents.entry(ov).or_default().push(sv.clone());
            }
        } else if pv == skos("broader") {
            if let Some(ov) = iri(o) {
                info.children.entry(ov.clone()).or_default().push(sv.clone());
                info.parents.entry(sv).or_default().push(ov);
            }
        } else if pv == skos("prefLabel") || pv == skos("altLabel") {
            if let Term::Lit { value, .. } = o {
                info.labels.entry(sv.clone()).or_default().push(value.clone());
            }
        } else if pv == dct("requires") {
            if let Some(ov) = iri(o) {
                info.requires.entry(sv.clone()).or_default().push(ov);
            }
        } else if pv == dct("hasPart") {
            if let Some(ov) = iri(o) {
                info.children.entry(sv.clone()).or_default().push(ov.clone());
                info.parents.entry(ov).or_default().push(sv.clone());
            }
        } else if pv == dct("isPartOf") {
            if let Some(ov) = iri(o) {
                info.children.entry(ov.clone()).or_default().push(sv.clone());
                info.parents.entry(sv).or_default().push(ov);
            }
        } else if pv == skos("memberList") {
            if let Some(head) = key(o) {
                member_lists.insert(sv.clone(), vec![head]);
            }
        }
    }
    // Walk each member list.
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (coll, heads) in &member_lists {
        let mut items = Vec::new();
        let mut cur = heads.first().cloned();
        let mut guard = 0;
        while let Some(cell) = cur {
            guard += 1;
            if guard > 100_000 {
                break;
            }
            if cell == crate::turtle::RDF_NIL {
                break;
            }
            if let Some(f) = firsts.get(&cell) {
                items.push(f.clone());
            } else {
                break;
            }
            cur = rests.get(&cell).cloned();
        }
        lists.insert(coll.clone(), items);
    }
    if let Some(ro) = manifest.get("readingOrder").and_then(|v| v.as_str()) {
        if let Some(items) = lists.get(ro) {
            info.reading_order = Some(items.clone());
        }
    }
    info
}

/// The descendants of a concept in one package's structure
/// (by narrower and hasPart), the concept itself excluded.
fn descendants(info: &StructInfo, concept: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut stack = vec![concept.to_string()];
    while let Some(c) = stack.pop() {
        if let Some(kids) = info.children.get(&c) {
            for k in kids {
                if out.insert(k.clone()) {
                    stack.push(k.clone());
                }
            }
        }
    }
    out
}

/// The ancestors of a concept in one package's structure.
fn ancestors(info: &StructInfo, concept: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut stack = vec![concept.to_string()];
    while let Some(c) = stack.pop() {
        if let Some(ps) = info.parents.get(&c) {
            for p in ps {
                if out.insert(p.clone()) {
                    stack.push(p.clone());
                }
            }
        }
    }
    out
}

/// Transitive member indices of a package, by manifest
/// members ids resolved against the loaded library.
fn transitive_members(pkgs: &[Pkg], top: usize) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let mut stack = vec![top];
    while let Some(cur) = stack.pop() {
        if let Some(members) = pkgs[cur].manifest.get("members").and_then(|m| m.as_array()) {
            for m in members {
                if let Some(id) = m.get("id").and_then(|v| v.as_str()) {
                    for (pi, p) in pkgs.iter().enumerate() {
                        if p.id == id && !out.contains(&pi) && pi != top {
                            out.push(pi);
                            stack.push(pi);
                        }
                    }
                }
            }
        }
    }
    out
}

fn load_package(path: &Path, case: &Value, root: &Path) -> Option<Pkg> {
    let limits = case_limits(case);
    let entries: Vec<Entry> = if path.is_dir() {
        read_directory(path).ok()?
    } else {
        let bytes = std::fs::read(path).ok()?;
        read_archive(&bytes, &limits).ok()?
    };
    let manifest_entry = entries.iter().find(|e| e.path == "moca.json")?;
    let manifest_text = std::str::from_utf8(&manifest_entry.bytes).ok()?;
    let manifest = crate::parse_json_strict(manifest_text).ok()?;
    let id = manifest.get("id")?.as_str()?.to_string();
    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let digest = package_digest(&entries);
    let hex = digest.strip_prefix("sha256:").unwrap_or("").to_string();
    let att = attest::verify(
        &entries,
        &id,
        &version,
        &hex,
        &manifest,
        case,
        root,
        &|overrides| package_digest_with(&entries, overrides),
    );
    let locales: Vec<String> = manifest
        .get("locales")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let mut reps: Vec<Rep> = Vec::new();
    let mut nodes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for e in &entries {
        if !e.path.starts_with("content/") {
            continue;
        }
        let base = e.path.rsplit('/').next().unwrap_or("");
        let lower = base.to_ascii_lowercase();
        if !lower.ends_with(".md") || lower == "log.md" {
            continue;
        }
        let node_path = e.path["content/".len()..].to_string();
        // A locale representation is <name>.<tag>.md for a declared tag.
        let mut tag: Option<String> = None;
        let mut node_key = node_path.clone();
        for t in &locales {
            let suffix = format!(".{}.md", t.to_ascii_lowercase());
            if lower.ends_with(&suffix) {
                tag = Some(t.clone());
                node_key = format!(
                    "{}.md",
                    &node_path[..node_path.len() - suffix.len()]
                );
                break;
            }
        }
        let text = String::from_utf8_lossy(&e.bytes).into_owned();
        let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        let fm = frontmatter_block(stripped)
            .and_then(|b| yaml::parse_yaml(&b).ok());
        let title = fm
            .as_ref()
            .and_then(|f| f.get("title"))
            .and_then(ys)
            .unwrap_or("")
            .to_string();
        let body = body_of(stripped);
        let idx = reps.len();
        nodes.entry(node_key.clone()).or_default().push(idx);
        reps.push(Rep {
            entry_path: e.path.clone(),
            node_path,
            node_key,
            tag,
            fm,
            title,
            body,
            digest: sha256_prefixed(&e.bytes),
        });
    }
    let files = entries
        .iter()
        .map(|e| (e.path.clone(), e.bytes.clone()))
        .collect();
    let terms_problems = match manifest.get("terms") {
        Some(t) => {
            let out = crate::terms::check_terms(
                t,
                manifest.get("license").is_some(),
            );
            out.problems
                .iter()
                .filter_map(|p| {
                    p.get("path").and_then(|v| v.as_str()).map(|s| s.to_string())
                })
                .collect()
        }
        None => Vec::new(),
    };
    let structure = build_struct_info(&manifest, &files);
    Some(Pkg {
        id,
        version,
        digest,
        manifest,
        att,
        reps,
        nodes,
        files,
        terms_problems,
        structure,
    })
}

/// The file's text after the closing frontmatter delimiter.
fn body_of(text: &str) -> String {
    let lines = spec_lines(text);
    let is_marker = |l: &str| l.trim_end_matches([' ', '\t']) == "---";
    if lines.is_empty() || !is_marker(&lines[0]) {
        return text.to_string();
    }
    for (i, l) in lines.iter().enumerate().skip(1) {
        if is_marker(l) {
            return lines[i + 1..].join("\n");
        }
    }
    text.to_string()
}

// ---------------------------------------------------------------------------
// Frontmatter facts
// ---------------------------------------------------------------------------

fn fm_get<'a>(fm: &'a YVal, key: &str) -> Option<&'a YVal> {
    fm.get(key)
}

fn moca_get<'a>(fm: &'a YVal, key: &str) -> Option<&'a YVal> {
    fm.get("moca").and_then(|m| m.get(key))
}

/// One window bound: (governing string as written, instant).
fn bound(v: Option<&str>) -> Option<(String, i64)> {
    v.and_then(|s| parse_instant(s).map(|i| (s.to_string(), i)))
}

/// The node's effective window (package spec 4.4): each source
/// window with an inverted range is ignored; the intersection
/// of the survivors governs. Returns (from, until) as written.
fn effective_window(
    pkg_from: Option<(String, i64)>,
    pkg_until: Option<(String, i64)>,
    node_from: Option<(String, i64)>,
    node_until: Option<(String, i64)>,
) -> (Option<(String, i64)>, Option<(String, i64)>) {
    let pkg_ok = match (&pkg_from, &pkg_until) {
        (Some((_, f)), Some((_, u))) => u > f,
        _ => true,
    };
    let node_ok = match (&node_from, &node_until) {
        (Some((_, f)), Some((_, u))) => u > f,
        _ => true,
    };
    let (pf, pu) = if pkg_ok {
        (pkg_from, pkg_until)
    } else {
        (None, None)
    };
    let (nf, nu) = if node_ok {
        (node_from, node_until)
    } else {
        (None, None)
    };
    let from = match (pf, nf) {
        (Some(a), Some(b)) => Some(if b.1 >= a.1 { b } else { a }),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    let until = match (pu, nu) {
        (Some(a), Some(b)) => Some(if b.1 <= a.1 { b } else { a }),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    (from, until)
}

// ---------------------------------------------------------------------------
// Tokenisation and the lexical backend (contract 9.1)
// ---------------------------------------------------------------------------

fn space_less(c: char) -> bool {
    matches!(c as u32,
        0x0E00..=0x0E7F | 0x0E80..=0x0EFF | 0x1000..=0x109F | 0x1780..=0x17FF
        | 0x3040..=0x309F | 0x30A0..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF)
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || unicode_normalization::char::canonical_combining_class(c) != 0
}

/// Tokenise as the built-in lexical backend does: NFKC, the
/// package spec's simple lowercase, words of letters, digits
/// and combining marks; space-less scripts split to single
/// characters (with their marks) and neighbour pairs.
fn tokenise(text: &str) -> Vec<String> {
    let norm: String = text.nfkc().collect();
    let lowered = simple_lowercase(&norm);
    let mut out: Vec<String> = Vec::new();
    let mut word: Vec<char> = Vec::new();
    let flush = |word: &mut Vec<char>, out: &mut Vec<String>| {
        if word.is_empty() {
            return;
        }
        if word.iter().any(|c| space_less(*c)) {
            // Units: a base char with its combining marks.
            let mut units: Vec<String> = Vec::new();
            for c in word.drain(..) {
                if unicode_normalization::char::canonical_combining_class(c) != 0
                    && !units.is_empty()
                {
                    units.last_mut().unwrap().push(c);
                } else {
                    units.push(c.to_string());
                }
            }
            for u in &units {
                out.push(u.clone());
            }
            for w in units.windows(2) {
                out.push(format!("{}{}", w[0], w[1]));
            }
        } else {
            out.push(word.drain(..).collect());
        }
    };
    for c in lowered.chars() {
        if is_word_char(c) {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
        }
    }
    flush(&mut word, &mut out);
    out
}

// ---------------------------------------------------------------------------
// The search case
// ---------------------------------------------------------------------------



/// Whether a candidate member is admitted by a pin: the
/// pin names its id, and the digest it is compared by — its
/// verified issued-original digest when it has one, else its
/// own package digest (package spec 7.1) — equals the pin's.
fn member_admitted(pkgs: &[Pkg], cand: &Pkg) -> bool {
    for q in pkgs {
        if let Some(members) = q.manifest.get("members").and_then(|m| m.as_array()) {
            for m in members {
                if m.get("id").and_then(|v| v.as_str()) != Some(cand.id.as_str()) {
                    continue;
                }
                if let Some(v) = m.get("version").and_then(|v| v.as_str()) {
                    if v != cand.version {
                        continue;
                    }
                }
                let compared = cand
                    .att
                    .issued_original
                    .clone()
                    .unwrap_or_else(|| cand.digest.clone());
                match m.get("digest").and_then(|v| v.as_str()) {
                    Some(pin) => {
                        if compared == pin {
                            return true;
                        }
                    }
                    None => return true,
                }
            }
        }
    }
    false
}


/// Admit member candidates into the library the way the
/// package judge resolves members (package spec 7.1): depth
/// first in members-list order, a shared resolved count
/// under maxMembers, depth under maxMemberDepth, the digest
/// pin compared against the verified issued-original digest
/// or the package's own, and the member itself valid — an
/// invalid member is neither loaded nor bound. Returns the
/// identity codes raised on the way.
fn admit_members(
    pkgs: &mut Vec<Pkg>,
    candidates: Vec<(PathBuf, Pkg)>,
    case: &Value,
    root: &Path,
) -> Vec<String> {
    let lim = case
        .get("options")
        .and_then(|o| o.get("limits"))
        .cloned()
        .unwrap_or(Value::Null);
    let max_members = lim
        .get("maxMembers")
        .and_then(|v| v.as_u64())
        .unwrap_or(4096) as usize;
    let max_depth = lim
        .get("maxMemberDepth")
        .and_then(|v| v.as_u64())
        .unwrap_or(8) as usize;
    let mut codes: Vec<String> = Vec::new();
    let mut pending: Vec<(PathBuf, Pkg)> = candidates;
    let mut resolved = 0usize;
    fn visit(
        pkgs: &mut Vec<Pkg>,
        pending: &mut Vec<(PathBuf, Pkg)>,
        resolved: &mut usize,
        codes: &mut Vec<String>,
        composer: usize,
        depth: usize,
        max_members: usize,
        max_depth: usize,
        case: &Value,
        root: &Path,
    ) {
        let members = match pkgs[composer]
            .manifest
            .get("members")
            .and_then(|m| m.as_array())
        {
            Some(m) => m.clone(),
            None => return,
        };
        for m in &members {
            let mid = match m.get("id").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => continue,
            };
            let mver = m.get("version").and_then(|v| v.as_str());
            let matches = |q: &Pkg| {
                q.id == mid && mver.map(|v| v == q.version).unwrap_or(true)
            };
            if pkgs.iter().any(|q| matches(q)) {
                continue;
            }
            let pos = match pending.iter().position(|(_, q)| matches(q)) {
                Some(p) => p,
                None => continue,
            };
            if depth + 1 > max_depth {
                continue;
            }
            if *resolved >= max_members {
                continue;
            }
            let (cpath, cand) = &pending[pos];
            let compared = cand
                .att
                .issued_original
                .clone()
                .unwrap_or_else(|| cand.digest.clone());
            if let Some(pin) = m.get("digest").and_then(|v| v.as_str()) {
                if compared != pin {
                    continue;
                }
            }
            // The member must itself be valid: judge it as a
            // package target in its own right.
            let rel_str = cpath
                .strip_prefix(root)
                .unwrap_or(cpath)
                .to_string_lossy()
                .into_owned();
            let mut sub = case.clone();
            if let Some(o) = sub.as_object_mut() {
                o.insert("target".into(), json!(rel_str));
                o.remove("kind");
                o.remove("packages");
                o.remove("search");
            }
            let input = json!({
                "root": root.to_string_lossy(),
                "case": sub,
            });
            let valid = crate::handle(&input)
                .get("valid")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !valid {
                continue;
            }
            let (_, cand) = pending.remove(pos);
            *resolved += 1;
            if let Some(first) = pkgs
                .iter()
                .find(|q| q.id == cand.id && q.version == cand.version)
            {
                if first.digest != cand.digest {
                    let both_issued = first.att.issued_original.is_some()
                        && first.att.issued_original == cand.att.issued_original;
                    let code = if both_issued {
                        "L002_ISSUED_COPY_DUPLICATE"
                    } else {
                        "L001_IDENTITY_CONFLICT"
                    };
                    if !codes.iter().any(|c| c == code) {
                        codes.push(code.to_string());
                    }
                }
                continue;
            }
            pkgs.push(cand);
            let ni = pkgs.len() - 1;
            visit(
                pkgs, pending, resolved, codes, ni, depth + 1, max_members,
                max_depth, case, root,
            );
        }
    }
    let top: Vec<usize> = (0..pkgs.len()).collect();
    for i in top {
        visit(
            pkgs,
            &mut pending,
            &mut resolved,
            &mut codes,
            i,
            0,
            max_members,
            max_depth,
            case,
            root,
        );
    }
    codes
}

/// Expand one named package path: a directory holding a
/// moca.json is one package; a directory without one is a
/// container whose immediate subdirectories are packages
/// (options.members names containers in the corpus).
fn expand_package_path(path: &Path) -> Vec<PathBuf> {
    if path.join("moca.json").exists() || !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let mut subs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(path) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                subs.push(p);
            }
        }
    }
    subs.sort();
    subs
}

pub fn run_search_case(case: &Value, root: &Path) -> Value {
    let backend = case
        .get("options")
        .and_then(|o| o.get("backend"))
        .and_then(|v| v.as_str())
        .unwrap_or("lexical");
    let hooks = case
        .get("options")
        .and_then(|o| o.get("hooks"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !matches!(backend, "lexical" | "all" | "dense" | "hybrid" | "store")
        || !matches!(hooks, "" | "ontology-guided" | "hostile-ingress" | "hostile")
    {
        return json!({
            "codes": [],
            "readerNote": "case kind not implemented in slice 1"
        });
    }
    let options = case.get("options").cloned().unwrap_or(Value::Null);
    let now = options
        .get("now")
        .and_then(|v| v.as_str())
        .and_then(parse_instant)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
    let search = case.get("search").cloned().unwrap_or(Value::Null);
    let query = search.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let limit = search.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
    let include_all = search
        .get("includeAll")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let allow_unsigned = options
        .get("allowUnsignedRelations")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Load the library; identity first (contract 7): the first
    // package with an id+version is kept, a second with a
    // different digest refused (L001), unless both are issued
    // copies of one original (L002).
    let mut pkgs: Vec<Pkg> = Vec::new();
    let mut codes: Vec<String> = Vec::new();
    // The library is the case's packages plus any members the
    // host names alongside (options.members).
    let mut pkg_paths: Vec<PathBuf> = Vec::new();
    let load_list: Vec<String> = if backend == "store" {
        let mut v: Vec<String> = Vec::new();
        for key in ["allow", "structure"] {
            if let Some(list) = options.get(key).and_then(|x| x.as_array()) {
                for p in list {
                    if let Some(s) = p.as_str() {
                        v.push(s.to_string());
                    }
                }
            }
        }
        v
    } else {
        case.get("packages")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    for s in &load_list {
        pkg_paths.extend(expand_package_path(&root.join(s)));
    }
    let mut member_paths: Vec<PathBuf> = Vec::new();
    if let Some(list) = options.get("members").and_then(|v| v.as_array()) {
        for p in list {
            if let Some(s) = p.as_str() {
                member_paths.extend(expand_package_path(&root.join(s)));
            }
        }
    }
    {
        // Phase 1: the case's own packages load as named,
        // identity first (contract 7).
        for rel in &pkg_paths {
            if let Some(pkg) = load_package(rel, case, root) {
                if let Some(first) = pkgs
                    .iter()
                    .find(|q| q.id == pkg.id && q.version == pkg.version)
                {
                    if first.digest != pkg.digest {
                        let both_issued = first.att.issued_original.is_some()
                            && first.att.issued_original == pkg.att.issued_original;
                        let code = if both_issued {
                            "L002_ISSUED_COPY_DUPLICATE"
                        } else {
                            "L001_IDENTITY_CONFLICT"
                        };
                        if !codes.iter().any(|c| c == code) {
                            codes.push(code.to_string());
                        }
                    }
                    continue;
                }
                pkgs.push(pkg);
            }
        }
        // Phase 2: members are admitted by resolution.
        let mut candidates: Vec<(PathBuf, Pkg)> = Vec::new();
        for rel in &member_paths {
            if let Some(pkg) = load_package(rel, case, root) {
                candidates.push((rel.clone(), pkg));
            }
        }
        codes.extend(admit_members(&mut pkgs, candidates, case, root));
    }

    // Relations among the loaded packages (package spec 7.2):
    // for each package, the authorised supersedes and
    // conflictsWith declarations that name it.
    let mut superseded_by: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut contested_with: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (qi, q) in pkgs.iter().enumerate() {
        let rels = match q.manifest.get("relations").and_then(|v| v.as_array()) {
            Some(r) => r.clone(),
            None => continue,
        };
        for r in &rels {
            let ty = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ty != "supersedes" && ty != "conflictsWith" {
                continue;
            }
            let target = r.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let authorised = allow_unsigned
                || q.att
                    .pkg_signer_ids
                    .iter()
                    .any(|ids| ids.as_ref().map(|l| attest::ids_cover(l, target)).unwrap_or(false));
            if !authorised {
                continue;
            }
            for (pi, p) in pkgs.iter().enumerate() {
                if pi == qi || p.id != target {
                    continue;
                }
                if let Some(v) = r.get("version").and_then(|v| v.as_str()) {
                    if v != p.version {
                        continue;
                    }
                }
                let name = format!("{}@{}", q.id, q.version);
                if ty == "supersedes" {
                    superseded_by.entry(pi).or_default().push(name);
                } else {
                    contested_with.entry(pi).or_default().push(name.clone());
                    contested_with.entry(qi).or_default().push(format!(
                        "{}@{}",
                        p.id, p.version
                    ));
                }
            }
        }
    }

    // Sidecar preparation (sidecar spec 5, contract 9.3):
    // bind the named sidecar to each package, compare the
    // host embedder with its model, and hold its vectors.
    struct ScInfo {
        usable: bool,
        items: Vec<crate::sidecar::Item>,
        replaced_files: usize,
        vectors: Vec<Option<Vec<f32>>>,
        has_vectors: bool,
        model_mismatch: bool,
        distance: String,
    }
    let mut sc_infos: Vec<Option<ScInfo>> = Vec::new();
    let embedder = options.get("embedder").cloned().unwrap_or(Value::Null);
    if let Some(sc_rel) = options.get("sidecar").and_then(|v| v.as_str()) {
        let sc_entries = read_directory(&root.join(sc_rel)).unwrap_or_default();
        let index = sc_entries
            .iter()
            .find(|e| e.path == "index.json")
            .and_then(|e| std::str::from_utf8(&e.bytes).ok())
            .and_then(|t| crate::parse_json_strict(t).ok())
            .unwrap_or(Value::Null);
        for pkg in &pkgs {
            let pkg_entries: Vec<Entry> = pkg
                .files
                .iter()
                .map(|(p, b)| Entry {
                    path: p.clone(),
                    bytes: b.clone(),
                    method: 0,
                })
                .collect();
            let out = crate::sidecar::check_sidecar(
                &sc_entries,
                &pkg_entries,
                &pkg.id,
                &pkg.version,
                &pkg.digest,
                pkg.att.issued_original.as_deref(),
                &pkg.att.issued_changed,
            );
            if let Some(c) = out.code {
                if !codes.iter().any(|x| x == c) {
                    codes.push(c.to_string());
                }
            }
            if !out.usable {
                sc_infos.push(None);
                continue;
            }
            // Vectors, aligned with the kept items in payload
            // order: an item's own deprecated vector, or its
            // row of the vectors file.
            let storage = index.get("storage").cloned().unwrap_or(Value::Null);
            let payload_file = storage
                .get("file")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let (vfile, vdims) = match storage.get("vectors") {
                Some(v) => (
                    v.get("file").and_then(|x| x.as_str()).map(|s| s.to_string()),
                    v.get("dimensions").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
                ),
                None => (None, 0),
            };
            let vbytes: Vec<u8> = vfile
                .as_ref()
                .and_then(|f| sc_entries.iter().find(|e| &e.path == f))
                .map(|e| e.bytes.clone())
                .unwrap_or_default();
            let payload_text = sc_entries
                .iter()
                .find(|e| e.path == payload_file)
                .and_then(|e| std::str::from_utf8(&e.bytes).ok())
                .unwrap_or("")
                .to_string();
            let mut vectors: Vec<Option<Vec<f32>>> = Vec::new();
            let mut kept = 0usize;
            let mut payload_idx = 0usize;
            for line in payload_text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.trim().is_empty() {
                    continue;
                }
                let item = match crate::parse_json_strict(line) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let (ip, il, istart, iend) = (
                    item.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                    item.get("locale").and_then(|v| v.as_str()),
                    item.get("start").and_then(|v| v.as_u64()).unwrap_or(0),
                    item.get("end").and_then(|v| v.as_u64()).unwrap_or(0),
                );
                let is_kept = out.items.get(kept).map(|ki| {
                    ki.path == ip
                        && ki.locale.as_deref() == il
                        && ki.start as u64 == istart
                        && ki.end as u64 == iend
                }) == Some(true);
                let this_payload = payload_idx;
                payload_idx += 1;
                if !is_kept {
                    continue;
                }
                let vec = if let Some(a) = item.get("vector").and_then(|v| v.as_array()) {
                    Some(
                        a.iter()
                            .filter_map(|n| n.as_f64().map(|x| x as f32))
                            .collect::<Vec<f32>>(),
                    )
                } else if vdims > 0 {
                    // Rows are in payload order, the dropped
                    // items' rows included.
                    let off = this_payload * vdims * 4;
                    if off + vdims * 4 <= vbytes.len() {
                        Some(
                            (0..vdims)
                                .map(|i| {
                                    f32::from_le_bytes([
                                        vbytes[off + i * 4],
                                        vbytes[off + i * 4 + 1],
                                        vbytes[off + i * 4 + 2],
                                        vbytes[off + i * 4 + 3],
                                    ])
                                })
                                .collect(),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                vectors.push(vec);
                kept += 1;
            }
            let has_vectors = vectors.iter().any(|v| v.is_some());
            // The embedder comparison (contract 9.3).
            let model = index.get("model").cloned().unwrap_or(Value::Null);
            let vec_len = vectors.iter().flatten().next().map(|v| v.len());
            let dims_ok = match (
                embedder.get("dimensions").and_then(|v| v.as_u64()),
                model.get("dimensions").and_then(|v| v.as_u64()),
                vec_len,
            ) {
                (Some(e), Some(m), _) => e as usize == m as usize,
                (Some(e), None, Some(l)) => e as usize == l,
                (Some(_), None, None) => true,
                _ => false,
            };
            let str_eq = |a: Option<&str>, b: Option<&str>| a == b;
            let model_mismatch = (backend == "dense" || backend == "hybrid")
                && !(str_eq(
                    embedder.get("name").and_then(|v| v.as_str()),
                    model.get("name").and_then(|v| v.as_str()),
                ) && match (
                    embedder.get("version").and_then(|v| v.as_str()),
                    model.get("version").and_then(|v| v.as_str()),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                }
                    && dims_ok
                    && str_eq(
                        embedder.get("queryPrefix").and_then(|v| v.as_str()),
                        model.get("queryPrefix").and_then(|v| v.as_str()),
                    )
                    && str_eq(
                        embedder.get("documentPrefix").and_then(|v| v.as_str()),
                        model.get("documentPrefix").and_then(|v| v.as_str()),
                    ));
            if model_mismatch && !codes.iter().any(|x| x == "S006_MODEL_MISMATCH") {
                codes.push("S006_MODEL_MISMATCH".to_string());
            }
            sc_infos.push(Some(ScInfo {
                usable: true,
                items: out.items,
                replaced_files: out.replaced_files,
                vectors,
                has_vectors,
                model_mismatch,
                distance: model
                    .get("distance")
                    .and_then(|v| v.as_str())
                    .unwrap_or("cosine")
                    .to_string(),
            }));
        }
        // S007: a dense or hybrid backend reports each loaded
        // package it has no vectors for (a package whose own
        // sidecar mismatched the embedder is reported by S006
        // instead).
        if backend == "dense" || backend == "hybrid" {
            // S007 for a package with no vectors to search: no
            // sidecar bound, an unusable one, or one without
            // vectors. A package whose vectors exist but whose
            // model mismatched is reported by S006 instead.
            let plain_lack = sc_infos.iter().any(|si| match si {
                Some(info) => !info.has_vectors,
                None => true,
            });
            if plain_lack && !codes.iter().any(|x| x == "S007_NO_VECTORS") {
                codes.push("S007_NO_VECTORS".to_string());
            }
        }
    } else if backend == "dense" || backend == "hybrid" {
        if !codes.iter().any(|x| x == "S007_NO_VECTORS") {
            codes.push("S007_NO_VECTORS".to_string());
        }
    }

    // The store backend's ingest totals, when the host gave
    // an ingest terms request.
    let mut store_ingest_te: Option<Value> = None;

    // Backend hits: (package index, rep index, score).
    let mut hits: Vec<(usize, usize, f64)> = Vec::new();
    if backend == "store" {
        // Ingest (contract 9.4): every named package goes
        // through a Reader search of its own library, with
        // the host's ingest terms request when one is given;
        // the records that survive are the store. Hits
        // resolve from those records against the states (the
        // allow library loaded above), and the gate then
        // applies as for any backend.
        let mut stored: Vec<(String, String, String, Option<String>)> = Vec::new();
        let (mut ing_units, mut ing_removed, mut ing_pkgs) = (0u64, 0u64, 0u64);
        let ingest_terms = options.get("ingestTerms").cloned();
        if let Some(list) = case.get("packages").and_then(|v| v.as_array()) {
            for p in list {
                let p = match p.as_str() {
                    Some(s) => s,
                    None => continue,
                };
                let mut sub_options = options.clone();
                if let Some(o) = sub_options.as_object_mut() {
                    o.insert("backend".into(), json!("all"));
                    o.remove("allow");
                    o.remove("ingestTerms");
                    o.remove("structure");
                    o.remove("hooks");
                }
                let mut sub_search =
                    json!({"query": "anything", "includeAll": true, "limit": 100000});
                if let Some(it) = &ingest_terms {
                    sub_search["terms"] = json!({ "ai": it });
                }
                let sub_case = json!({
                    "kind": "search",
                    "packages": [p],
                    "options": sub_options,
                    "search": sub_search,
                });
                let res = run_search_case(&sub_case, root);
                if let Some(cs) = res.get("codes").and_then(|v| v.as_array()) {
                    for c in cs {
                        if c.as_str() == Some("U004_TERMS_EXCLUDED")
                            && !codes.iter().any(|x| x == "U004_TERMS_EXCLUDED")
                        {
                            codes.push("U004_TERMS_EXCLUDED".to_string());
                        }
                    }
                }
                if let Some(te) = res.get("termsExcluded") {
                    ing_units += te.get("units").and_then(|v| v.as_u64()).unwrap_or(0);
                    ing_removed +=
                        te.get("removedUnits").and_then(|v| v.as_u64()).unwrap_or(0);
                    ing_pkgs += te.get("packages").and_then(|v| v.as_u64()).unwrap_or(0);
                }
                if let Some(recs) = res.get("records").and_then(|v| v.as_array()) {
                    for rec in recs {
                        let node = rec.get("node").cloned().unwrap_or(Value::Null);
                        let pkgj = rec.get("package").cloned().unwrap_or(Value::Null);
                        let key = (
                            pkgj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            pkgj.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            node.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            node.get("locale").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        );
                        if !stored.contains(&key) {
                            stored.push(key);
                        }
                    }
                }
            }
        }
        if ingest_terms.is_some() {
            store_ingest_te = Some(json!({
                "units": ing_units,
                "removedUnits": ing_removed,
                "packages": ing_pkgs,
            }));
        }
        // The query stage: the same lexical scoring over the
        // stored records' texts, read from the states.
        let qtokens = tokenise(query);
        let mut docs: Vec<(usize, usize, Vec<String>)> = Vec::new();
        for (pid, pver, nkey, loc) in &stored {
            let pi = match pkgs.iter().position(|q| &q.id == pid && &q.version == pver) {
                Some(i) => i,
                None => continue,
            };
            let pkg = &pkgs[pi];
            let lang = pkg
                .manifest
                .get("language")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let ri = match pkg.reps.iter().position(|r| {
                &r.node_key == nkey
                    && (r.tag.clone().or_else(|| lang.clone())) == *loc
            }) {
                Some(i) => i,
                None => continue,
            };
            let rep = &pkg.reps[ri];
            let mut text = rep.title.clone();
            text.push('\n');
            text.push_str(&rep.body);
            docs.push((pi, ri, tokenise(&text)));
        }
        let n = docs.len() as f64;
        let avgdl = if docs.is_empty() {
            0.0
        } else {
            docs.iter().map(|d| d.2.len() as f64).sum::<f64>() / n
        };
        let mut df: BTreeMap<&str, usize> = BTreeMap::new();
        for d in &docs {
            let mut seen: Vec<&str> = d.2.iter().map(|s| s.as_str()).collect();
            seen.sort();
            seen.dedup();
            for t in seen {
                *df.entry(t).or_default() += 1;
            }
        }
        for d in &docs {
            let mut tf: BTreeMap<&str, usize> = BTreeMap::new();
            for t in &d.2 {
                *tf.entry(t.as_str()).or_default() += 1;
            }
            let mut score = 0.0f64;
            let mut matched = false;
            for qt in &qtokens {
                if let Some(&f) = tf.get(qt.as_str()) {
                    matched = true;
                    let dfi = *df.get(qt.as_str()).unwrap_or(&0) as f64;
                    let idf = (1.0 + (n - dfi + 0.5) / (dfi + 0.5)).ln();
                    let dl = d.2.len() as f64;
                    let denom = f as f64 + 1.2 * (1.0 - 0.75 + 0.75 * dl / avgdl);
                    score += idf * (f as f64 * 2.2) / denom;
                }
            }
            if matched {
                hits.push((d.0, d.1, score));
            }
        }
        hits.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    } else if backend == "all" {
        for (pi, p) in pkgs.iter().enumerate() {
            for ri in 0..p.reps.len() {
                hits.push((pi, ri, 1.0));
            }
        }
    } else {
        // Lexical scores over each representation's text:
        // a bound sidecar's chunk spans where it is usable,
        // the whole node otherwise.
        let mut lex_scores: BTreeMap<(usize, usize), f64> = BTreeMap::new();
        if backend == "lexical" || backend == "hybrid" {
            let qtokens = tokenise(query);
            let mut docs: Vec<(usize, usize, Vec<String>)> = Vec::new();
            for (pi, p) in pkgs.iter().enumerate() {
                let sc = sc_infos.get(pi).and_then(|o| o.as_ref());
                for (ri, rep) in p.reps.iter().enumerate() {
                    let text = match sc {
                        Some(info) if info.usable => {
                            if info.replaced_files > 0
                                && p.att.issued_changed.iter().any(|f| f == &rep.entry_path)
                            {
                                let mut t = rep.title.clone();
                                t.push('\n');
                                t.push_str(&rep.body);
                                t
                            } else {
                                let bytes = p.files.get(&rep.entry_path);
                                let mut t = String::new();
                                let mut any = false;
                                for item in &info.items {
                                    if item.file == rep.entry_path {
                                        if let Some(b) = bytes {
                                            if item.end <= b.len() {
                                                t.push_str(&String::from_utf8_lossy(
                                                    &b[item.start..item.end],
                                                ));
                                                t.push('\n');
                                                any = true;
                                            }
                                        }
                                    }
                                }
                                if !any {
                                    continue;
                                }
                                t
                            }
                        }
                        _ => {
                            let mut t = rep.title.clone();
                            t.push('\n');
                            t.push_str(&rep.body);
                            t
                        }
                    };
                    docs.push((pi, ri, tokenise(&text)));
                }
            }
            let n = docs.len() as f64;
            let avgdl = if docs.is_empty() {
                0.0
            } else {
                docs.iter().map(|d| d.2.len() as f64).sum::<f64>() / n
            };
            let mut df: BTreeMap<&str, usize> = BTreeMap::new();
            for d in &docs {
                let mut seen: Vec<&str> = d.2.iter().map(|s| s.as_str()).collect();
                seen.sort();
                seen.dedup();
                for t in seen {
                    *df.entry(t).or_default() += 1;
                }
            }
            for d in &docs {
                let mut tf: BTreeMap<&str, usize> = BTreeMap::new();
                for t in &d.2 {
                    *tf.entry(t.as_str()).or_default() += 1;
                }
                let mut score = 0.0f64;
                let mut matched = false;
                for qt in &qtokens {
                    if let Some(&f) = tf.get(qt.as_str()) {
                        matched = true;
                        let dfi = *df.get(qt.as_str()).unwrap_or(&0) as f64;
                        let idf = (1.0 + (n - dfi + 0.5) / (dfi + 0.5)).ln();
                        let dl = d.2.len() as f64;
                        let denom = f as f64 + 1.2 * (1.0 - 0.75 + 0.75 * dl / avgdl);
                        score += idf * (f as f64 * 2.2) / denom;
                    }
                }
                if matched {
                    lex_scores.insert((d.0, d.1), score);
                }
            }
        }
        // Dense scores: the conformance embedder returns
        // [1, 0, ..., 0]; each item scores by the index's
        // distance, and a representation takes its best item.
        let mut dense_scores: BTreeMap<(usize, usize), f64> = BTreeMap::new();
        if backend == "dense" || backend == "hybrid" {
            let qdims = embedder
                .get("dimensions")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if qdims > 0 {
                for (pi, p) in pkgs.iter().enumerate() {
                    let info = match sc_infos.get(pi).and_then(|o| o.as_ref()) {
                        Some(i) if i.usable && i.has_vectors && !i.model_mismatch => i,
                        _ => continue,
                    };
                    for (item, vec) in info.items.iter().zip(info.vectors.iter()) {
                        let v = match vec {
                            Some(v) if v.len() == qdims => v,
                            _ => continue,
                        };
                        let score = match info.distance.as_str() {
                            "dot" => v[0] as f64,
                            "euclidean" => {
                                let mut sum = (v[0] - 1.0) as f64 * (v[0] - 1.0) as f64;
                                for x in &v[1..] {
                                    sum += (*x as f64) * (*x as f64);
                                }
                                -sum.sqrt()
                            }
                            _ => {
                                let norm = v.iter().map(|x| (*x as f64) * (*x as f64)).sum::<f64>().sqrt();
                                if norm == 0.0 {
                                    0.0
                                } else {
                                    (v[0] as f64) / norm
                                }
                            }
                        };
                        if let Some(ri) = p.reps.iter().position(|r| r.entry_path == item.file) {
                            let e = dense_scores.entry((pi, ri)).or_insert(f64::MIN);
                            if score > *e {
                                *e = score;
                            }
                        }
                    }
                }
            }
        }
        match backend {
            "lexical" => {
                hits = lex_scores.into_iter().map(|((pi, ri), s)| (pi, ri, s)).collect();
            }
            "dense" => {
                hits = dense_scores.into_iter().map(|((pi, ri), s)| (pi, ri, s)).collect();
            }
            _ => {
                // In a hybrid backend the lexical side speaks
                // for nodes, not representations: keep each
                // node's best lexical score, the default
                // representation ahead on a tie.
                let mut by_node: BTreeMap<(usize, String), (usize, f64)> =
                    BTreeMap::new();
                for ((pi, ri), sc) in &lex_scores {
                    let pkg = &pkgs[*pi];
                    let key = (*pi, pkg.reps[*ri].node_key.clone());
                    let is_default = pkg.reps[*ri].entry_path
                        == format!("content/{}", pkg.reps[*ri].node_key);
                    let better = match by_node.get(&key) {
                        None => true,
                        Some((_, cur)) => *sc > *cur,
                    };
                    let tie_default = match by_node.get(&key) {
                        Some((cur_ri, cur)) => {
                            *sc == *cur
                                && is_default
                                && pkg.reps[*cur_ri].entry_path
                                    != format!("content/{}", pkg.reps[*ri].node_key)
                        }
                        None => false,
                    };
                    if better || tie_default {
                        by_node.insert(key, (*ri, *sc));
                    }
                }
                let lex_scores: BTreeMap<(usize, usize), f64> = by_node
                    .into_iter()
                    .map(|((pi, _), (ri, sc))| ((pi, ri), sc))
                    .collect();
                // Hybrid: the default fusion is the weighted
                // sum; a side with weight 0 contributes no hits.
                let (wl, wd) = match options.get("hybrid").and_then(|h| h.get("weights")) {
                    Some(w) => (
                        w.get("lexical").and_then(|v| v.as_f64()).unwrap_or(1.0),
                        w.get("dense").and_then(|v| v.as_f64()).unwrap_or(1.0),
                    ),
                    None => (1.0, 1.0),
                };
                let mut keys: Vec<(usize, usize)> = lex_scores.keys().cloned().collect();
                for k in dense_scores.keys() {
                    if !keys.contains(k) {
                        keys.push(*k);
                    }
                }
                for k in keys {
                    let in_lex = lex_scores.contains_key(&k);
                    let in_dense = dense_scores.contains_key(&k);
                    if (wl > 0.0 && in_lex) || (wd > 0.0 && in_dense) {
                        let s = wl * lex_scores.get(&k).cloned().unwrap_or(0.0)
                            + wd * dense_scores.get(&k).cloned().unwrap_or(0.0);
                        hits.push((k.0, k.1, s));
                    }
                }
            }
        }
        hits.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    }

    // Resolve hits to records, then the gate (contract 9.2).
    struct Cand {
        rec: Value,
        in_force: bool,
        superseded: bool,
        deprecated: bool,
        audience: Option<String>,
        audience_invalid: bool,
        node_key: String,
        pkg_idx: usize,
        rep_idx: usize,
    }
    let mut cands: Vec<Cand> = Vec::new();
    for (pi, ri, score) in &hits {
        let pkg = &pkgs[*pi];
        let (rec, in_force, superseded, deprecated, audience, audience_invalid) =
            build_record(pkg, *ri, *score, now, &superseded_by, &contested_with, *pi);
        let node_key = pkg
            .nodes
            .iter()
            .find(|(_, v)| v.contains(ri))
            .map(|(k, _)| k.clone())
            .unwrap_or_default();
        cands.push(Cand {
            rec,
            in_force,
            superseded,
            deprecated,
            audience,
            audience_invalid,
            node_key,
            pkg_idx: *pi,
            rep_idx: *ri,
        });
    }

    let member_sets: Vec<Vec<usize>> = (0..pkgs.len())
        .map(|i| transitive_members(&pkgs, i))
        .collect();
    let bindings = |pkgs: &[Pkg], pkg_idx: usize, rep: &Rep| -> Vec<(String, usize)> {
            let mut out: Vec<(String, usize)> = Vec::new();
            if let Some(fm) = &rep.fm {
                if let Some(cs) = moca_get(fm, "concepts").and_then(|v| v.as_array()) {
                    for c in cs {
                        // A concept entry is an IRI string or
                        // an object carrying one as `iri`.
                        let s = c.as_str().map(|s| s.to_string()).or_else(|| {
                            c.get("iri").and_then(|v| v.as_str()).map(|s| s.to_string())
                        });
                        if let Some(s) = s {
                            out.push((s, pkg_idx));
                        }
                    }
                }
            }
            let pkg = &pkgs[pkg_idx];
            let node_id = format!("{}#{}", pkg.id, rep.node_key);
            for (qi, q) in pkgs.iter().enumerate() {
                if qi == pkg_idx {
                    continue;
                }
                // Binding by composition reaches only a
                // resolved member of the composing package.
                if !transitive_members(pkgs, qi).contains(&pkg_idx) {
                    continue;
                }
                if q.structure.concepts.contains(&pkg.id) {
                    out.push((pkg.id.clone(), qi));
                }
                if q.structure.concepts.contains(&node_id) {
                    out.push((node_id.clone(), qi));
                }
            }
            out
        };
    // 5.1 The default ingress hook (reader interface 5.4):
    // a query that names a concept by a preferred or
    // alternative label narrows the hits to that concept
    // (and what it requires), and adds the required
    // concepts' nodes. The gate still applies after it.
    if hooks == "ontology-guided" {
        let qtoks = tokenise(query);
        let mut matched: Vec<(String, usize)> = Vec::new();
        for (pi, p) in pkgs.iter().enumerate() {
            for (concept, labels) in &p.structure.labels {
                for label in labels {
                    let ltoks = tokenise(label);
                    if !ltoks.is_empty()
                        && ltoks.len() <= qtoks.len()
                        && qtoks
                            .windows(ltoks.len())
                            .any(|w| w == ltoks.as_slice())
                        && !matched.contains(&(concept.clone(), pi))
                    {
                        matched.push((concept.clone(), pi));
                    }
                }
            }
        }
        if !matched.is_empty() {
            // Per graph, the concepts that survive the
            // narrowing: the matched concept, its
            // descendants, what it requires, and theirs.
            let mut keep: BTreeMap<usize, std::collections::BTreeSet<String>> =
                BTreeMap::new();
            for (concept, g) in &matched {
                let info = &pkgs[*g].structure;
                let mut set = keep.entry(*g).or_default();
                set.insert(concept.clone());
                for d in descendants(info, concept) {
                    set.insert(d);
                }
                if let Some(reqs) = info.requires.get(concept) {
                    for r in reqs {
                        set.insert(r.clone());
                        for d in descendants(info, r) {
                            set.insert(d);
                        }
                    }
                }
            }
            let survives = |bindings_list: &[(String, usize)]| -> bool {
                bindings_list.iter().any(|(c, g)| {
                    keep.get(g).map(|set| set.contains(c)).unwrap_or(false)
                })
            };
            // Add the required concepts' nodes that the
            // backend did not return.
            let mut have: Vec<(usize, usize)> =
                cands.iter().map(|c| (c.pkg_idx, c.rep_idx)).collect();
            for (pi, p) in pkgs.iter().enumerate() {
                for ri in 0..p.reps.len() {
                    if have.contains(&(pi, ri)) {
                        continue;
                    }
                    let bound = bindings(&pkgs, pi, &p.reps[ri]);
                    // Additions are only the required
                    // concepts' nodes, not every survivor.
                    let is_required = matched.iter().any(|(concept, g)| {
                        pkgs[*g]
                            .structure
                            .requires
                            .get(concept)
                            .map(|reqs| {
                                bound.iter().any(|(c, bg)| {
                                    bg == g
                                        && (reqs.contains(c)
                                            || reqs.iter().any(|r| {
                                                descendants(&pkgs[*g].structure, r)
                                                    .contains(c)
                                            }))
                                })
                            })
                            .unwrap_or(false)
                    });
                    if is_required {
                        let (rec, in_force, superseded, deprecated, audience, audience_invalid) =
                            build_record(p, ri, 0.0, now, &superseded_by, &contested_with, pi);
                        let node_key = p
                            .nodes
                            .iter()
                            .find(|(_, v)| v.contains(&ri))
                            .map(|(k, _)| k.clone())
                            .unwrap_or_default();
                        cands.push(Cand {
                            rec,
                            in_force,
                            superseded,
                            deprecated,
                            audience,
                            audience_invalid,
                            node_key,
                            pkg_idx: pi,
                            rep_idx: ri,
                        });
                        have.push((pi, ri));
                    }
                }
            }
            cands.retain(|c| {
                survives(&bindings(&pkgs, c.pkg_idx, &pkgs[c.pkg_idx].reps[c.rep_idx]))
            });
        }
    }
    // 5.2 The default retrieval policy (section 8).
    if !include_all {
        cands.retain(|c| c.in_force && !c.superseded && !c.deprecated);
    }
    // 5.3 Audiences, when the host supplied a set.
    if let Some(set) = options.get("audiences").and_then(|v| v.as_array()) {
        let allowed: Vec<&str> = set.iter().filter_map(|v| v.as_str()).collect();
        let allow_unlabelled = options
            .get("allowUnlabelled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        cands.retain(|c| {
            if c.audience_invalid {
                return false;
            }
            match &c.audience {
                Some(a) => allowed.iter().any(|x| *x == a),
                None => allow_unlabelled,
            }
        });
    }
    // 5.3 (second half) The terms gate, when the host made a
    // terms request (contract 15.4): records whose resolved
    // terms fail the ai or rating part are removed and counted
    // under U004; survivors carry their resolved terms, with
    // hidden packages' names left out of their relation lists.
    let mut terms_excluded = Value::Null;
    if let Some(req_v) = search.get("terms") {
        if let Some(req) = parse_terms_req(req_v) {
            // Package-level resolutions drive closed and hidden.
            let mut pkg_hidden: Vec<bool> = vec![false; pkgs.len()];
            for pi in 0..pkgs.len() {
                let res_pkg = resolve_package(&pkgs, pi, &options, allow_unsigned);
                pkg_hidden[pi] = match req.ai.as_ref() {
                    Some(ai_req) => {
                        !closed_by(&res_pkg, ai_req).is_empty() && !res_pkg.mention.0
                    }
                    None => false,
                };
            }
            let hidden_names: Vec<(String, String)> = pkgs
                .iter()
                .enumerate()
                .filter(|(pi, _)| pkg_hidden[*pi])
                .map(|(_, p)| (p.id.clone(), format!("{}@{}", p.id, p.version)))
                .collect();
            let mut excluded: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut hidden_count = 0usize;
            let mut kept: Vec<Cand> = Vec::new();
            for c in cands {
                let entry_path = pkgs[c.pkg_idx].reps[c.rep_idx].entry_path.clone();
                let res = resolve_node(
                    &pkgs,
                    c.pkg_idx,
                    Some(&entry_path),
                    &options,
                    allow_unsigned,
                );
                let rating = node_rating(&pkgs[c.pkg_idx], &entry_path);
                let mut reasons: Vec<&'static str> = Vec::new();
                if let Some(ai_req) = &req.ai {
                    reasons.extend(ai_removals(&res, ai_req));
                }
                if let Some(rating_req) = &req.rating {
                    if let Some(r) = rating_removal(&rating, rating_req) {
                        reasons.push(r);
                    }
                }
                if !reasons.is_empty() {
                    for r in reasons {
                        *excluded.entry(r).or_default() += 1;
                    }
                    if pkg_hidden[c.pkg_idx] {
                        hidden_count += 1;
                    }
                    continue;
                }
                let mut c = c;
                // Strip hidden packages from the relation lists.
                if !hidden_names.is_empty() {
                    if let Some(trust) = c.rec.get_mut("trust") {
                        for key in ["supersededBy", "contestedBy"] {
                            let emptied = match trust
                                .get_mut(key)
                                .and_then(|v| v.as_array_mut())
                            {
                                Some(arr) => {
                                    arr.retain(|e| {
                                        let s = e.as_str().unwrap_or("");
                                        !hidden_names.iter().any(|(id, idv)| {
                                            s == id
                                                || s == idv
                                                || s.starts_with(&format!("{}#", id))
                                                || s.starts_with(&format!("{}#", idv))
                                        })
                                    });
                                    arr.is_empty()
                                }
                                None => false,
                            };
                            // A list emptied by the strip
                            // leaves the record entirely.
                            if emptied {
                                if let Some(obj) = trust.as_object_mut() {
                                    obj.remove(key);
                                }
                            }
                        }
                    }
                }
                c.rec["terms"] = terms_record(&res, &rating, pkgs[c.pkg_idx].att.signed);
                kept.push(c);
            }
            cands = kept;
            if !excluded.is_empty() {
                let mut ex = Map::new();
                for (k, n) in &excluded {
                    ex.insert(k.to_string(), json!(n));
                }
                terms_excluded = json!({
                    "excluded": Value::Object(ex),
                    "hidden": hidden_count,
                });
                codes.push("U004_TERMS_EXCLUDED".to_string());
            }
        }
    }
    // 5.4 Locale selection (package spec 5.4).
    if let Some(want) = search.get("locale").and_then(|v| v.as_str()) {
        let mut keep: Vec<Cand> = Vec::new();
        let mut by_node: BTreeMap<(usize, String), Vec<Cand>> = BTreeMap::new();
        for c in cands {
            by_node
                .entry((c.pkg_idx, c.node_key.clone()))
                .or_default()
                .push(c);
        }
        for ((pi, _), group) in by_node {
            let pkg = &pkgs[pi];
            let idxs: Vec<usize> = group.iter().map(|c| c.rep_idx).collect();
            let chosen = select_rep(pkg, &idxs, want);
            keep.extend(group.into_iter().filter(|c| Some(c.rep_idx) == chosen));
        }
        cands = keep;
    }
    // 5.5 Concepts and scope; 5.6 upTo (contract 9). A
    // record's bindings are its node's own concepts plus the
    // concepts it is bound to by composition (package spec
    // 5.6), each binding read in its own package's structure.
    let want_concepts: Vec<String> = search
        .get("concepts")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let want_scope = search.get("scope").and_then(|v| v.as_str()).map(|s| s.to_string());
    let want_upto = search.get("upTo").and_then(|v| v.as_str()).map(|s| s.to_string());
        if !want_concepts.is_empty() {
            cands.retain(|c| {
                bindings(&pkgs, c.pkg_idx, &pkgs[c.pkg_idx].reps[c.rep_idx]).iter().any(
                    |(concept, g)| {
                        want_concepts.contains(concept)
                            || ancestors(&pkgs[*g].structure, concept)
                                .iter()
                                .any(|a| want_concepts.contains(a))
                    },
                )
            });
        }
        if let Some(scope) = &want_scope {
            cands.retain(|c| {
                bindings(&pkgs, c.pkg_idx, &pkgs[c.pkg_idx].reps[c.rep_idx]).iter().any(
                    |(concept, g)| {
                        concept == scope
                            || descendants(&pkgs[*g].structure, scope).contains(concept)
                    },
                )
            });
        }
        if let Some(upto) = &want_upto {
            // The packages whose reading order places the point.
            let mut limits: Vec<(usize, usize)> = Vec::new();
            for (qi, q) in pkgs.iter().enumerate() {
                if let Some(order) = &q.structure.reading_order {
                    let pos = order.iter().position(|m| {
                        m == upto || descendants(&q.structure, m).contains(upto.as_str())
                    });
                    if let Some(p) = pos {
                        limits.push((qi, p));
                    }
                }
            }
            if limits.is_empty() {
                if !codes.iter().any(|c| c == "S008_UPTO_UNRESOLVED") {
                    codes.push("S008_UPTO_UNRESOLVED".to_string());
                }
            } else {
                cands.retain(|c| {
                    let bound = bindings(&pkgs, c.pkg_idx, &pkgs[c.pkg_idx].reps[c.rep_idx]);
                    for (qi, pos_u) in &limits {
                        let qi = *qi;
                        let limits_this = c.pkg_idx == qi
                            || (member_sets[qi].contains(&c.pkg_idx)
                                && (allow_unsigned
                                    || pkgs[qi].att.pkg_signer_ids.iter().any(|ids| {
                                        ids.as_ref()
                                            .map(|l| {
                                                attest::ids_cover(l, &pkgs[c.pkg_idx].id)
                                            })
                                            .unwrap_or(false)
                                    })));
                        if !limits_this {
                            continue;
                        }
                        let order = match &pkgs[qi].structure.reading_order {
                            Some(o) => o,
                            None => continue,
                        };
                        // Positions on this order: the node's
                        // own concepts, and the concepts it is
                        // bound to by this package's structure.
                        let mut positions: Vec<usize> = Vec::new();
                        for (concept, g) in &bound {
                            if *g != qi && *g != c.pkg_idx {
                                continue;
                            }
                            if let Some(p) = order.iter().position(|m| {
                                m == concept
                                    || descendants(&pkgs[qi].structure, m)
                                        .contains(concept.as_str())
                            }) {
                                positions.push(p);
                            }
                        }
                        if positions.iter().any(|p| p > pos_u) {
                            return false;
                        }
                    }
                    true
                });
            }
        }
    // 5.7 One record per representation and span.
    let mut seen: Vec<(String, Option<String>)> = Vec::new();
    cands.retain(|c| {
        let refr = c
            .rec
            .get("node")
            .and_then(|n| n.get("ref"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let loc = c
            .rec
            .get("node")
            .and_then(|n| n.get("locale"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let key = (refr, loc);
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    // 5.8 The limit, last.
    cands.truncate(limit);

    let records: Vec<Value> = cands.into_iter().map(|c| c.rec).collect();
    json!({
        "codes": codes,
        "records": records,
        "termsExcluded": match &store_ingest_te {
            Some(te) => te.clone(),
            None => terms_excluded,
        },
    })
}

/// Locale selection (package spec 5.4): exact tag, the request
/// truncated one subtag at a time, a tag starting with the
/// request, then the default representation.
fn select_rep(pkg: &Pkg, rep_idxs: &[usize], want: &str) -> Option<usize> {
    let fold = |s: &str| s.to_ascii_lowercase();
    let mut req = want.to_string();
    loop {
        for &ri in rep_idxs {
            if let Some(t) = &pkg.reps[ri].tag {
                if fold(t) == fold(&req) {
                    return Some(ri);
                }
            }
        }
        match req.rfind('-') {
            Some(i) => req.truncate(i),
            None => break,
        }
    }
    let mut prefixed: Vec<usize> = rep_idxs
        .iter()
        .copied()
        .filter(|&ri| match &pkg.reps[ri].tag {
            Some(t) => fold(t).starts_with(&format!("{}-", fold(want))),
            None => false,
        })
        .collect();
    prefixed.sort_by_key(|&ri| pkg.reps[ri].tag.clone().unwrap_or_default());
    if let Some(first) = prefixed.into_iter().next() {
        return Some(first);
    }
    rep_idxs
        .iter()
        .copied()
        .find(|&ri| pkg.reps[ri].tag.is_none())
}

// ---------------------------------------------------------------------------
// The citation record (contract 7)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_record(
    pkg: &Pkg,
    rep_idx: usize,
    score: f64,
    now: i64,
    superseded_by: &BTreeMap<usize, Vec<String>>,
    contested_with: &BTreeMap<usize, Vec<String>>,
    pkg_idx: usize,
) -> (Value, bool, bool, bool, Option<String>, bool) {
    let rep = &pkg.reps[rep_idx];
    let fm = rep.fm.clone().unwrap_or(YVal::Null);
    let manifest = &pkg.manifest;

    // Node facts.
    let node_id = format!("{}#{}", pkg.id, rep.node_key);
    let node_ref = format!("{}@{}#{}", pkg.id, pkg.version, rep.node_key);
    let locale = match &rep.tag {
        Some(t) => Some(t.clone()),
        None => manifest
            .get("language")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    };
    let status_raw = fm_get(&fm, "status").and_then(ys).unwrap_or("");
    let status = if ["draft", "stable", "deprecated"].contains(&status_raw) {
        status_raw
    } else {
        "stable"
    };

    // Validity (package spec 4.4).
    let (eff_from, eff_until) = effective_window(
        bound(manifest.get("validFrom").and_then(|v| v.as_str())),
        bound(manifest.get("validUntil").and_then(|v| v.as_str())),
        bound(moca_get(&fm, "valid_from").and_then(ys)),
        bound(moca_get(&fm, "valid_until").and_then(ys)),
    );
    let in_force = eff_from.as_ref().map(|(_, f)| now >= *f).unwrap_or(true)
        && eff_until.as_ref().map(|(_, u)| now < *u).unwrap_or(true);
    let stale_after = fm_get(&fm, "stale_after").and_then(ys);
    let stale = stale_after
        .and_then(parse_instant)
        .map(|t| now >= t)
        .unwrap_or(false);

    // Relations.
    let sup_by = superseded_by.get(&pkg_idx).cloned().unwrap_or_default();
    let superseded = !sup_by.is_empty();
    let mut contested_by: Vec<String> = Vec::new();
    if let Some(arr) = moca_get(&fm, "contested_by").and_then(|v| v.as_array()) {
        for x in arr {
            if let Some(s) = x.as_str() {
                contested_by.push(s.to_string());
            }
        }
    }
    if let Some(list) = contested_with.get(&pkg_idx) {
        for name in list {
            if !contested_by.contains(name) {
                contested_by.push(name.clone());
            }
        }
    }
    let contested = !contested_by.is_empty();

    // Reviews (attestations section 4): the latest counting
    // review from each signer, plus issued-copy reviews of the
    // publisher's bytes, which are listed but never count.
    let mut latest: BTreeMap<String, &attest::ReviewOut> = BTreeMap::new();
    let mut changed: Vec<&attest::ReviewOut> = Vec::new();
    for r in pkg.att.reviews.iter().filter(|r| r.file == rep.entry_path) {
        if r.file_changed {
            changed.push(r);
        } else {
            let e = latest.entry(r.signer.clone()).or_insert(r);
            if r.reviewed_at.as_str() > e.reviewed_at.as_str() {
                *e = r;
            }
        }
    }
    let mut attested: Vec<Value> = Vec::new();
    for r in latest.values() {
        attested.push(json!({
            "reviewer": r.reviewer,
            "reviewedAt": r.reviewed_at,
            "outcome": r.outcome,
            "signer": r.signer,
            "packageVerified": pkg.att.signed,
        }));
    }
    let mut changed_latest: BTreeMap<String, &attest::ReviewOut> = BTreeMap::new();
    for r in changed {
        let e = changed_latest.entry(r.signer.clone()).or_insert(r);
        if r.reviewed_at.as_str() > e.reviewed_at.as_str() {
            *e = r;
        }
    }
    for r in changed_latest.values() {
        attested.push(json!({
            "reviewer": r.reviewer,
            "reviewedAt": r.reviewed_at,
            "outcome": r.outcome,
            "signer": r.signer,
            "packageVerified": pkg.att.signed,
            "fileChanged": true,
        }));
    }
    let review_status = if latest.is_empty() {
        "none"
    } else if !pkg.att.signed {
        "unverified"
    } else if latest.values().any(|r| r.outcome != "accurate") {
        "disputed"
    } else {
        "approved"
    };

    // Audience: the representation's own label, or the default
    // representation's for a translation with none of its own.
    let (audience, audience_invalid) = audience_of(pkg, rep_idx);

    // Assemble.
    let mut package = Map::new();
    package.insert("id".into(), json!(pkg.id));
    package.insert("version".into(), json!(pkg.version));
    package.insert("digest".into(), json!(pkg.digest));
    package.insert("signed".into(), json!(pkg.att.signed));
    if !pkg.att.pkg_signer_names.is_empty() {
        package.insert(
            "signers".into(),
            Value::Array(
                pkg.att
                    .pkg_signer_names
                    .iter()
                    .map(|s| json!(s))
                    .collect(),
            ),
        );
    }
    if let Some(d) = manifest.get("datePublished").and_then(|v| v.as_str()) {
        package.insert("datePublished".into(), json!(d));
    }
    if let Some(d) = manifest.get("datePackaged").and_then(|v| v.as_str()) {
        package.insert("datePackaged".into(), json!(d));
    }
    if let Some(p) = manifest.get("profiles").and_then(|v| v.as_object()) {
        if !p.is_empty() {
            package.insert(
                "profiles".into(),
                Value::Array(p.keys().map(|k| json!(k)).collect()),
            );
        }
    }
    if let Some(orig) = &pkg.att.issued_original {
        package.insert(
            "issuedCopy".into(),
            json!({
                "originalDigest": orig,
                "issuers": pkg.att.issued_issuers,
            }),
        );
    }

    let mut node = Map::new();
    node.insert("id".into(), json!(node_id));
    node.insert("ref".into(), json!(node_ref));
    node.insert("path".into(), json!(rep.node_key));
    if let Some(l) = &locale {
        node.insert("locale".into(), json!(l));
    }
    if let Some(t) = fm_get(&fm, "type").and_then(ys) {
        node.insert("type".into(), json!(t));
    }
    if !rep.title.is_empty() {
        node.insert("title".into(), json!(rep.title));
    }
    node.insert("digest".into(), json!(rep.digest));
    if let Some(d) = moca_get(&fm, "date_published").and_then(ys) {
        if parse_instant(d).is_some() {
            node.insert("datePublished".into(), json!(d));
        }
    }
    // Node license and copyright (contract 7): the node's
    // terms.nodes entry's rights, else the manifest's license
    // and the package terms' rights.copyright; a value with a
    // terms problem at its path is skipped.
    {
        let entry = node_entry_index(pkg, &rep.entry_path)
            .and_then(|i| pkg_terms_nodes(pkg).and_then(|a| a.get(i).cloned()));
        let mut license: Option<String> = None;
        let mut copyright: Option<Value> = None;
        if let Some(e) = &entry {
            let idx = node_entry_index(pkg, &rep.entry_path).unwrap_or(0);
            if let Some(r) = e.get("rights") {
                if let Some(l) = r.get("license").and_then(|v| v.as_str()) {
                    if !problem_under(pkg, &format!("nodes.{}.rights.license", idx))
                        && !problem_at(pkg, &format!("nodes.{}.rights", idx))
                        && !problem_at(pkg, &format!("nodes.{}", idx))
                    {
                        license = Some(l.to_string());
                    }
                }
                if let Some(c) = r.get("copyright") {
                    if c.is_object()
                        && !problem_under(pkg, &format!("nodes.{}.rights.copyright", idx))
                        && !problem_at(pkg, &format!("nodes.{}.rights", idx))
                        && !problem_at(pkg, &format!("nodes.{}", idx))
                    {
                        copyright = Some(c.clone());
                    }
                }
            }
        }
        if license.is_none() {
            license = manifest
                .get("license")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
        if copyright.is_none() {
            if let Some(c) = manifest
                .get("terms")
                .and_then(|t| t.get("rights"))
                .and_then(|r| r.get("copyright"))
            {
                if c.is_object()
                    && !problem_under(pkg, "rights.copyright")
                    && !problem_at(pkg, "rights")
                {
                    copyright = Some(c.clone());
                }
            }
        }
        if let Some(l) = license {
            node.insert("license".into(), json!(l));
        }
        if let Some(c) = copyright {
            node.insert("copyright".into(), c);
        }
    }
    if let Some(cs) = moca_get(&fm, "contributors").and_then(|v| v.as_array()) {
        if !cs.is_empty()
            && cs.len() <= 32
            && cs.iter().all(|c| crate::node_credit_shape(c))
        {
            // As written, less any image that failed its check
            // (missing from the package, oversize, or its bytes
            // do not match the declared type).
            let kept: Vec<Value> = cs
                .iter()
                .map(|c| {
                    let mut v = yval_json(c);
                    let bad = c
                        .get("image")
                        .map(|im| {
                            let src = im.get("src").and_then(ys).unwrap_or("");
                            let kind = im.get("type").and_then(ys).unwrap_or("");
                            match pkg.files.get(src) {
                                None => true,
                                Some(b) => {
                                    b.len() as u64 > 1024 * 1024
                                        || !crate::image_signature_ok(kind, b)
                                }
                            }
                        })
                        .unwrap_or(false);
                    if bad {
                        if let Some(o) = v.as_object_mut() {
                            o.remove("image");
                        }
                    }
                    v
                })
                .collect();
            node.insert("contributors".into(), Value::Array(kept));
        }
    }
    if let Some(media) = media_of(pkg, rep) {
        node.insert("media".into(), media);
    }
    if pkg.att.issued_changed.iter().any(|f| f == &rep.entry_path) {
        node.insert("issuedChange".into(), json!(true));
    }
    let concepts: Vec<String> = moca_get(&fm, "concepts")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str().map(|s| s.to_string()).or_else(|| {
                        x.get("iri").and_then(ys).map(|s| s.to_string())
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if !concepts.is_empty() {
        node.insert(
            "concepts".into(),
            Value::Array(concepts.iter().map(|c| json!(c)).collect()),
        );
    }

    let mut trust = Map::new();
    trust.insert("status".into(), json!(status));
    trust.insert("stale".into(), json!(stale));
    if let Some(s) = stale_after {
        trust.insert("staleAfter".into(), json!(s));
    }
    trust.insert("inForce".into(), json!(in_force));
    if let Some((s, _)) = &eff_from {
        trust.insert("validFrom".into(), json!(s));
    }
    if let Some((s, _)) = &eff_until {
        trust.insert("validUntil".into(), json!(s));
    }
    trust.insert("superseded".into(), json!(superseded));
    if superseded {
        trust.insert(
            "supersededBy".into(),
            Value::Array(sup_by.iter().map(|s| json!(s)).collect()),
        );
    }
    trust.insert("contested".into(), json!(contested));
    if contested {
        trust.insert(
            "contestedBy".into(),
            Value::Array(contested_by.iter().map(|s| json!(s)).collect()),
        );
    }
    if let Some(g) = fm_get(&fm, "generated") {
        if let Some(by) = g.get("by").and_then(ys) {
            if !by.is_empty() {
                let mut gen = Map::new();
                gen.insert("by".into(), json!(by));
                if let Some(at) = g.get("at").and_then(ys) {
                    gen.insert("at".into(), json!(at));
                }
                if let Some(m) = g.get("model").and_then(ys) {
                    gen.insert("model".into(), json!(m));
                }
                trust.insert("generated".into(), Value::Object(gen));
            }
        }
    }
    {
        // The list is part of every citation record: the
        // verified entries that carry a by, empty when the
        // node declares none.
        let kept: Vec<Value> = fm_get(&fm, "verified")
            .and_then(|v| v.as_array())
            .map(|v| {
                v.iter()
                    .filter(|e| {
                        e.get("by").and_then(ys).map(|s| !s.is_empty()) == Some(true)
                    })
                    .map(yval_json)
                    .collect()
            })
            .unwrap_or_default();
        trust.insert("declaredVerified".into(), Value::Array(kept));
    }
    trust.insert("attestedReviews".into(), Value::Array(attested));
    trust.insert("reviewStatus".into(), json!(review_status));

    let mut rec = Map::new();
    rec.insert("package".into(), Value::Object(package));
    rec.insert("node".into(), Value::Object(node));
    rec.insert("trust".into(), Value::Object(trust));
    if let Some(a) = &audience {
        rec.insert("audience".into(), json!(a));
    }
    if audience_invalid {
        rec.insert("audienceInvalid".into(), json!(true));
    }
    rec.insert("score".into(), json!(score));
    (
        Value::Object(rec),
        in_force,
        superseded,
        status == "deprecated",
        audience,
        audience_invalid,
    )
}

/// The representation's audience label and its validity
/// (package spec 5.4: a translation with none of its own takes
/// the default representation's).
fn audience_of(pkg: &Pkg, rep_idx: usize) -> (Option<String>, bool) {
    let rep = &pkg.reps[rep_idx];
    let own = rep.fm.as_ref().and_then(|f| moca_get(f, "audience").cloned());
    let value = match own {
        Some(v) => Some(v),
        None => {
            if rep.tag.is_some() {
                // The default representation of the same node.
                pkg.nodes
                    .values()
                    .find(|idxs| idxs.contains(&rep_idx))
                    .and_then(|idxs| {
                        idxs.iter()
                            .find(|&&i| pkg.reps[i].tag.is_none())
                            .and_then(|&i| pkg.reps[i].fm.as_ref())
                            .and_then(|f| moca_get(f, "audience").cloned())
                    })
            } else {
                None
            }
        }
    };
    match value {
        None => (None, false),
        Some(v) => match v.as_str() {
            Some(s) if !s.is_empty() => (Some(s.to_string()), false),
            _ => (None, true),
        },
    }
}

/// The node's valid media descriptions, in order (contract 7).
fn media_of(pkg: &Pkg, rep: &Rep) -> Option<Value> {
    let fm = rep.fm.as_ref()?;
    let moca = fm.get("moca")?;
    let arr = moca.get("media")?.as_array()?;
    let mut sources: Vec<(String, Option<String>)> = Vec::new();
    if let Some(sarr) = fm.get("sources").and_then(|v| v.as_array()) {
        for item in sarr {
            if let Some(id) = item.get("id").and_then(ys) {
                sources.push((
                    id.to_string(),
                    item.get("resource").and_then(ys).map(|s| s.to_string()),
                ));
            }
        }
    }
    let (descs, _) = evidence::validate_media(&sources, arr, &rep.entry_path);
    if descs.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for d in &descs {
        let mut o = Map::new();
        o.insert("source".into(), json!(d.source));
        if let Some((_, res)) = sources.iter().find(|(id, _)| *id == d.source) {
            if let Some(r) = res {
                o.insert("resource".into(), json!(r));
            }
        }
        o.insert("type".into(), json!(d.media_type));
        if let Some(dg) = &d.digest {
            o.insert("digest".into(), json!(dg));
        }
        if let Some(dur) = d.duration {
            o.insert(
                "duration".into(),
                serde_json::Number::from_f64(dur)
                    .map(Value::Number)
                    .unwrap_or(Value::Null),
            );
        }
        if let Some(t) = &d.transcript {
            o.insert("transcript".into(), json!(t));
        }
        if let Some(a) = &d.alternate_of {
            o.insert("alternateOf".into(), json!(a));
            let sync: Vec<Value> = if d.sync.is_empty() {
                vec![json!({"at": 0, "offset": 0})]
            } else {
                d.sync
                    .iter()
                    .map(|(at, off)| {
                        let mut e = Map::new();
                        e.insert(
                            "at".into(),
                            serde_json::Number::from_f64(*at)
                                .map(Value::Number)
                                .unwrap_or(Value::Null),
                        );
                        // An absent offset reads as null in
                        // the record (an absent stretch).
                        e.insert(
                            "offset".into(),
                            off.and_then(|o| serde_json::Number::from_f64(o))
                                .map(Value::Number)
                                .unwrap_or(Value::Null),
                        );
                        Value::Object(e)
                    })
                    .collect()
            };
            o.insert("sync".into(), Value::Array(sync));
        }
        out.push(Value::Object(o));
    }
    let _ = pkg;
    Some(Value::Array(out))
}

// ---------------------------------------------------------------------------
// Creators' terms (package spec 4.14, contract 15): resolution,
// the gate, and the catalogue. A malformed or unknown permission
// counts as the strictest value; resolution walks platform ->
// package -> node -> composite -> host, and a level replaces
// the standing value only when its own is stricter.
// ---------------------------------------------------------------------------

fn pkg_terms(pkg: &Pkg) -> Option<&Value> {
    pkg.manifest.get("terms")
}

fn pkg_terms_nodes(pkg: &Pkg) -> Option<&Vec<Value>> {
    pkg_terms(pkg)
        .and_then(|t| t.get("nodes"))
        .and_then(|n| n.as_array())
}

/// True when a terms problem sits exactly at the given path.
fn problem_at(pkg: &Pkg, path: &str) -> bool {
    pkg.terms_problems.iter().any(|p| p == path)
}

/// True when a terms problem sits at the given path or under
/// it (the value, or anything inside it, is not clean).
fn problem_under(pkg: &Pkg, path: &str) -> bool {
    pkg.terms_problems
        .iter()
        .any(|p| p == path || p.starts_with(&format!("{}.", path)))
}

/// A nodes entry is malformed in the section 15.3 sense when it
/// is not an object, or its paths is missing or not a list of
/// strings: such an entry counts for every node.
fn entry_shape_bad(e: &Value) -> bool {
    if !e.is_object() {
        return true;
    }
    match e.get("paths") {
        Some(p) => match p.as_array() {
            Some(a) => a.iter().any(|x| !x.is_string()),
            None => true,
        },
        None => true,
    }
}

/// Whether the package's terms carry an every-node malformed
/// entry (or a nodes value that is not a list at all).
fn nodes_malformed_all(pkg: &Pkg) -> bool {
    match pkg_terms(pkg).and_then(|t| t.get("nodes")) {
        None => false,
        Some(n) => match n.as_array() {
            None => true,
            Some(a) => a.iter().any(entry_shape_bad),
        },
    }
}

/// The index of the nodes entry that applies to a file: the
/// entry with the longest matching path (an exact file path,
/// or a directory prefix ending in '/').
fn node_entry_index(pkg: &Pkg, entry_path: &str) -> Option<usize> {
    let nodes = pkg_terms_nodes(pkg)?;
    let mut best: Option<(usize, usize)> = None;
    for (i, e) in nodes.iter().enumerate() {
        if entry_shape_bad(e) {
            continue;
        }
        let paths = e.get("paths").and_then(|p| p.as_array())?;
        for p in paths {
            let p = match p.as_str() {
                Some(s) => s,
                None => continue,
            };
            let matched = if p.ends_with('/') {
                entry_path.starts_with(p)
            } else {
                entry_path == p
            };
            if matched && best.map(|(_, l)| p.len() > l).unwrap_or(true) {
                best = Some((i, p.len()));
            }
        }
    }
    best.map(|(i, _)| i)
}

#[derive(Clone, Copy, PartialEq)]
enum Lvl {
    Platform,
    Package,
    Node,
    Composite,
    Host,
}

impl Lvl {
    fn name(self) -> &'static str {
        match self {
            Lvl::Platform => "platform",
            Lvl::Package => "package",
            Lvl::Node => "node",
            Lvl::Composite => "composite",
            Lvl::Host => "host",
        }
    }
}

#[derive(Clone, PartialEq)]
enum ProvReq {
    Unset,
    Set(Vec<String>),
    Unmeetable,
}

#[derive(Clone, Copy, PartialEq)]
enum ASrc {
    Work,
    Model,
}

/// One level's raw values: None means the level does not set
/// the field; a malformed value has already been read as the
/// strictest.
#[derive(Clone)]
struct LevelVals {
    device: Option<bool>,
    host: Option<bool>,
    provider: Option<bool>,
    training: Option<bool>,
    machine_translation: Option<bool>,
    mention: Option<bool>,
    prov_req: ProvReq,
    answer: Option<ASrc>,
    export: Option<bool>,
}

impl LevelVals {
    fn unset() -> Self {
        LevelVals {
            device: None,
            host: None,
            provider: None,
            training: None,
            machine_translation: None,
            mention: None,
            prov_req: ProvReq::Unset,
            answer: None,
            export: None,
        }
    }
    fn strictest() -> Self {
        LevelVals {
            device: Some(false),
            host: Some(false),
            provider: Some(false),
            training: Some(false),
            machine_translation: Some(false),
            mention: Some(false),
            prov_req: ProvReq::Unmeetable,
            answer: Some(ASrc::Work),
            export: Some(false),
        }
    }
}

/// A permission inside a container: absent stays absent, a
/// boolean is itself, anything else is the strictest (false).
fn perm_of(container: Option<&Value>, key: &str) -> Option<bool> {
    let v = container?.get(key)?;
    match v.as_bool() {
        Some(b) => Some(b),
        None => Some(false),
    }
}

fn prov_req_of(ai: Option<&Value>) -> ProvReq {
    let v = match ai.and_then(|a| a.get("providerRequires")) {
        None => return ProvReq::Unset,
        Some(v) => v,
    };
    match v.as_array() {
        Some(a) => {
            let mut out: Vec<String> = Vec::new();
            for x in a {
                match x.as_str() {
                    Some(s) => {
                        if !out.iter().any(|y| y == s) {
                            out.push(s.to_string());
                        }
                    }
                    None => return ProvReq::Unmeetable,
                }
            }
            ProvReq::Set(out)
        }
        None => ProvReq::Unmeetable,
    }
}

fn answer_of(ai: Option<&Value>) -> Option<ASrc> {
    match ai.and_then(|a| a.get("answerSources")) {
        None => None,
        Some(v) => match v.as_str() {
            Some("model") => Some(ASrc::Model),
            _ => Some(ASrc::Work),
        },
    }
}

/// The ai side of one terms object (a package's, or one nodes
/// entry's with mention suppressed).
fn ai_level(terms_obj: Option<&Value>, with_mention: bool) -> LevelVals {
    let t = match terms_obj {
        None => return LevelVals::unset(),
        Some(t) => t,
    };
    if !t.is_object() {
        let mut v = LevelVals::strictest();
        if !with_mention {
            v.mention = None;
        }
        return v;
    }
    let ai = t.get("ai");
    if let Some(a) = ai {
        if !a.is_object() {
            let mut v = LevelVals::strictest();
            v.export = None;
            if !with_mention {
                v.mention = None;
            }
            return v;
        }
    }
    let allowed = ai.and_then(|a| a.get("allowed"));
    if let Some(al) = allowed {
        if !al.is_object() {
            let mut v = LevelVals::strictest();
            v.export = None;
            if !with_mention {
                v.mention = None;
            }
            return v;
        }
    }
    LevelVals {
        device: perm_of(allowed, "device"),
        host: perm_of(allowed, "host"),
        provider: perm_of(allowed, "provider"),
        training: perm_of(allowed, "training"),
        machine_translation: perm_of(allowed, "machineTranslation"),
        mention: if with_mention {
            perm_of(allowed, "mention")
        } else {
            None
        },
        prov_req: prov_req_of(ai),
        answer: answer_of(ai),
        export: None,
    }
}

/// The export value of one terms object.
fn export_of(terms_obj: Option<&Value>) -> Option<bool> {
    let t = terms_obj?;
    if !t.is_object() {
        return Some(false);
    }
    let rights = t.get("rights")?;
    if !rights.is_object() {
        return Some(false);
    }
    let export = rights.get("export")?;
    if !export.is_object() {
        return Some(false);
    }
    perm_of(Some(export), "allowed")
}

fn package_level(pkg: &Pkg) -> LevelVals {
    let mut v = ai_level(pkg_terms(pkg), true);
    v.export = export_of(pkg_terms(pkg));
    v
}

fn node_level(pkg: &Pkg, entry_path: &str) -> LevelVals {
    if nodes_malformed_all(pkg) {
        let mut v = LevelVals::strictest();
        v.mention = None;
        v.export = None;
        return v;
    }
    let idx = match node_entry_index(pkg, entry_path) {
        Some(i) => i,
        None => return LevelVals::unset(),
    };
    let entry = match pkg_terms_nodes(pkg).and_then(|a| a.get(idx)) {
        Some(e) => e,
        None => return LevelVals::unset(),
    };
    // An entry's ai is read through a wrapper so the shared
    // reader sees the same shape; mention never applies here.
    let wrapper = json!({ "ai": entry.get("ai").cloned().unwrap_or(Value::Null) });
    let ai_present = entry.get("ai").is_some();
    let mut v = if ai_present {
        ai_level(Some(&wrapper), false)
    } else {
        LevelVals::unset()
    };
    v.export = None;
    v
}

/// The host's limits (options.termsLimits, an ai object):
/// floors that only tighten.
fn host_level(options: &Value) -> LevelVals {
    let mut v = LevelVals::unset();
    let lim = match options.get("termsLimits") {
        Some(l) if l.is_object() => l,
        _ => return v,
    };
    let allowed = lim.get("allowed");
    if let Some(al) = allowed {
        if al.is_object() {
            v.device = perm_of(Some(al), "device");
            v.host = perm_of(Some(al), "host");
            v.provider = perm_of(Some(al), "provider");
            v.training = perm_of(Some(al), "training");
            v.machine_translation = perm_of(Some(al), "machineTranslation");
            v.mention = perm_of(Some(al), "mention");
        }
    }
    v.prov_req = prov_req_of(Some(lim));
    v.answer = answer_of(Some(lim));
    v
}

struct Resolved {
    device: (bool, Lvl),
    host: (bool, Lvl),
    provider: (bool, Lvl),
    training: (bool, Lvl),
    machine_translation: (bool, Lvl),
    mention: (bool, Lvl),
    prov_req: (ProvReq, Lvl),
    answer: (ASrc, Lvl),
    export: (bool, Lvl),
}

fn apply_bool(cur: &mut (bool, Lvl), cand: Option<bool>, lvl: Lvl) {
    if let Some(c) = cand {
        if !c {
            // False is stricter: it takes the value and the
            // credit, whoever held it before.
            *cur = (false, lvl);
        } else if cur.0 {
            // True over true: the value stands, and the level
            // that stated it takes the credit.
            cur.1 = lvl;
        }
    }
}

fn apply_answer(cur: &mut (ASrc, Lvl), cand: Option<ASrc>, lvl: Lvl) {
    if let Some(c) = cand {
        if c == ASrc::Work {
            *cur = (ASrc::Work, lvl);
        } else if cur.0 == ASrc::Model {
            cur.1 = lvl;
        }
    }
}

fn apply_prov(cur: &mut (ProvReq, Lvl), cand: &ProvReq, lvl: Lvl) {
    match cand {
        ProvReq::Unset => {}
        ProvReq::Unmeetable => {
            *cur = (ProvReq::Unmeetable, lvl);
        }
        ProvReq::Set(s) => {
            if s.is_empty() {
                return;
            }
            match &cur.0 {
                ProvReq::Unmeetable => {}
                ProvReq::Unset => {
                    *cur = (ProvReq::Set(s.clone()), lvl);
                }
                ProvReq::Set(cur_set) => {
                    let mut grown = cur_set.clone();
                    for x in s {
                        if !grown.contains(x) {
                            grown.push(x.clone());
                        }
                    }
                    *cur = (ProvReq::Set(grown), lvl);
                }
            }
        }
    }
}

fn apply_level(res: &mut Resolved, v: &LevelVals, lvl: Lvl) {
    apply_bool(&mut res.device, v.device, lvl);
    apply_bool(&mut res.host, v.host, lvl);
    apply_bool(&mut res.provider, v.provider, lvl);
    apply_bool(&mut res.training, v.training, lvl);
    apply_bool(&mut res.machine_translation, v.machine_translation, lvl);
    apply_bool(&mut res.mention, v.mention, lvl);
    apply_prov(&mut res.prov_req, &v.prov_req, lvl);
    apply_answer(&mut res.answer, v.answer, lvl);
    apply_bool(&mut res.export, v.export, lvl);
}

fn platform_resolved() -> Resolved {
    Resolved {
        device: (true, Lvl::Platform),
        host: (true, Lvl::Platform),
        provider: (true, Lvl::Platform),
        training: (false, Lvl::Platform),
        machine_translation: (true, Lvl::Platform),
        mention: (true, Lvl::Platform),
        prov_req: (ProvReq::Set(Vec::new()), Lvl::Platform),
        answer: (ASrc::Model, Lvl::Platform),
        export: (true, Lvl::Platform),
    }
}

/// Which loaded packages compose a given package and speak
/// for it: their manifest members name it (digest-pinned when
/// the entry carries a digest), and their package attestations'
/// signer ids cover its id, or the host allows unsigned
/// relations.
fn speakers_for(
    pkgs: &[Pkg],
    target: usize,
    allow_unsigned: bool,
) -> Vec<usize> {
    let t = &pkgs[target];
    let mut out = Vec::new();
    for (qi, q) in pkgs.iter().enumerate() {
        if qi == target {
            continue;
        }
        let composes = q
            .manifest
            .get("members")
            .and_then(|m| m.as_array())
            .map(|a| {
                a.iter().any(|m| {
                    m.get("id").and_then(|v| v.as_str()) == Some(t.id.as_str())
                        && match m.get("digest").and_then(|v| v.as_str()) {
                            Some(d) => d == t.digest,
                            None => true,
                        }
                })
            })
            .unwrap_or(false);
        if !composes {
            continue;
        }
        let speaks = allow_unsigned
            || q.att
                .pkg_signer_ids
                .iter()
                .any(|ids| ids.as_ref().map(|l| attest::ids_cover(l, &t.id)).unwrap_or(false));
        if speaks {
            out.push(qi);
        }
    }
    out
}

/// Resolve the terms for one node of one package.
fn resolve_node(
    pkgs: &[Pkg],
    pkg_idx: usize,
    entry_path: Option<&str>,
    options: &Value,
    allow_unsigned: bool,
) -> Resolved {
    let pkg = &pkgs[pkg_idx];
    let mut res = platform_resolved();
    apply_level(&mut res, &package_level(pkg), Lvl::Package);
    if let Some(ep) = entry_path {
        let nl = node_level(pkg, ep);
        apply_level(&mut res, &nl, Lvl::Node);
    }
    for qi in speakers_for(pkgs, pkg_idx, allow_unsigned) {
        let mut cl = package_level(&pkgs[qi]);
        cl.mention = package_level(&pkgs[qi]).mention;
        apply_level(&mut res, &cl, Lvl::Composite);
    }
    apply_level(&mut res, &host_level(options), Lvl::Host);
    res
}

/// Resolve at package level only (no node level): what closed
/// and hidden are judged on.
fn resolve_package(
    pkgs: &[Pkg],
    pkg_idx: usize,
    options: &Value,
    allow_unsigned: bool,
) -> Resolved {
    resolve_node(pkgs, pkg_idx, None, options, allow_unsigned)
}

// ---------------------------------------------------------------------------
// Ratings
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Rating {
    Absent,
    Malformed,
    Present(Value),
}

fn rating_of_value(v: Option<&Value>) -> Rating {
    match v {
        None => Rating::Absent,
        Some(x) if x.is_object() => Rating::Present(x.clone()),
        Some(_) => Rating::Malformed,
    }
}

/// A node's effective rating: its entry's, else the package's;
/// an every-node malformed entry makes it malformed.
fn node_rating(pkg: &Pkg, entry_path: &str) -> Rating {
    if nodes_malformed_all(pkg) {
        return Rating::Malformed;
    }
    if let Some(i) = node_entry_index(pkg, entry_path) {
        if let Some(e) = pkg_terms_nodes(pkg).and_then(|a| a.get(i)) {
            if let Some(r) = e.get("rating") {
                return rating_of_value(Some(r));
            }
        }
    }
    rating_of_value(pkg_terms(pkg).and_then(|t| t.get("rating")))
}

fn package_rating(pkg: &Pkg) -> Rating {
    rating_of_value(pkg_terms(pkg).and_then(|t| t.get("rating")))
}

fn rating_json(r: &Rating) -> Option<Value> {
    match r {
        Rating::Absent => None,
        Rating::Malformed => Some(json!({ "explicit": true })),
        Rating::Present(v) => Some(v.clone()),
    }
}

// ---------------------------------------------------------------------------
// The terms request and the gate (contract 15.4)
// ---------------------------------------------------------------------------

struct AiReq {
    destination: String,
    conditions: Vec<String>,
    use_: String,
}

struct RatingReq {
    explicit: Option<bool>,
    schemes: Vec<(String, Option<Vec<String>>)>,
    allow_unrated: bool,
    accept_feed: bool,
    broken: bool,
}

struct TermsReq {
    ai: Option<AiReq>,
    rating: Option<RatingReq>,
}

fn parse_terms_req(v: &Value) -> Option<TermsReq> {
    let obj = v.as_object()?;
    let ai = obj.get("ai").and_then(|a| {
        let a = a.as_object()?;
        Some(AiReq {
            destination: a
                .get("destination")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            conditions: a
                .get("conditions")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            use_: a
                .get("use")
                .and_then(|x| x.as_str())
                .unwrap_or("answer")
                .to_string(),
        })
    });
    let rating = obj.get("rating").map(|r| {
        let mut rq = RatingReq {
            explicit: None,
            schemes: Vec::new(),
            allow_unrated: false,
            accept_feed: false,
            broken: false,
        };
        let ro = match r.as_object() {
            Some(o) => o,
            None => {
                rq.broken = true;
                return rq;
            }
        };
        for k in ro.keys() {
            if !["explicit", "schemes", "allowUnrated", "acceptFeedRatings"].contains(&k.as_str()) {
                rq.broken = true;
            }
        }
        rq.explicit = ro.get("explicit").and_then(|x| x.as_bool());
        if ro.contains_key("explicit") && rq.explicit.is_none() {
            rq.broken = true;
        }
        rq.allow_unrated = ro
            .get("allowUnrated")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        rq.accept_feed = ro
            .get("acceptFeedRatings")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        if let Some(s) = ro.get("schemes") {
            match s.as_object() {
                Some(so) => {
                    for (name, set) in so {
                        let allowed = set.as_array().map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|y| y.to_string()))
                                .collect::<Vec<String>>()
                        });
                        rq.schemes.push((name.clone(), allowed));
                    }
                }
                None => rq.broken = true,
            }
        }
        rq
    });
    Some(TermsReq { ai, rating })
}

/// The ai reasons a record is removed under a request.
fn ai_removals(res: &Resolved, req: &AiReq) -> Vec<&'static str> {
    let mut out = Vec::new();
    let dest_ok = match req.destination.as_str() {
        "device" => res.device.0,
        "host" => res.host.0,
        _ => res.provider.0,
    };
    if !dest_ok {
        out.push(match req.destination.as_str() {
            "device" => "ai.allowed.device",
            "host" => "ai.allowed.host",
            _ => "ai.allowed.provider",
        });
    }
    if req.destination == "provider" {
        let unmet = match &res.prov_req.0 {
            ProvReq::Unmeetable => true,
            ProvReq::Unset => false,
            ProvReq::Set(s) => s.iter().any(|c| !req.conditions.contains(c)),
        };
        if unmet {
            out.push("ai.providerRequires");
        }
    }
    if req.use_ == "train" && !res.training.0 {
        out.push("ai.allowed.training");
    }
    if req.use_ == "translate" && !res.machine_translation.0 {
        out.push("ai.allowed.machineTranslation");
    }
    out
}

/// The closed reasons for a package under a request's ai
/// part, judged on destination and conditions alone.
fn closed_by(res: &Resolved, req: &AiReq) -> Vec<&'static str> {
    let mut out = Vec::new();
    let dest_ok = match req.destination.as_str() {
        "device" => res.device.0,
        "host" => res.host.0,
        _ => res.provider.0,
    };
    if !dest_ok {
        out.push(match req.destination.as_str() {
            "device" => "ai.allowed.device",
            "host" => "ai.allowed.host",
            _ => "ai.allowed.provider",
        });
    }
    if req.destination == "provider" {
        let unmet = match &res.prov_req.0 {
            ProvReq::Unmeetable => true,
            ProvReq::Unset => false,
            ProvReq::Set(s) => s.iter().any(|c| !req.conditions.contains(c)),
        };
        if unmet {
            out.push("ai.providerRequires");
        }
    }
    out
}

/// The rating reason a record is removed under a request, if
/// it is removed.
fn rating_removal(rating: &Rating, req: &RatingReq) -> Option<&'static str> {
    if req.broken {
        return Some("rating.explicit");
    }
    // What counts as an explicit statement.
    let (explicit_counts, explicit_value, cr_malformed, entries) = match rating {
        Rating::Absent => (false, false, false, Vec::new()),
        Rating::Malformed => (true, true, false, Vec::new()),
        Rating::Present(v) => {
            let mut counts = false;
            let mut value = false;
            if let Some(e) = v.get("explicit") {
                match e.as_bool() {
                    Some(b) => {
                        let feed = v.get("declaredBy").and_then(|x| x.as_str()) == Some("feed");
                        if !(feed && !b && !req.accept_feed) {
                            counts = true;
                            value = b;
                        }
                    }
                    None => {
                        counts = true;
                        value = true;
                    }
                }
            }
            let mut cr_malformed = false;
            let mut entries: Vec<(String, String)> = Vec::new();
            if let Some(cr) = v.get("contentRating") {
                match cr.as_array() {
                    Some(a) => {
                        for e in a {
                            let ok = e.is_object()
                                && e.get("scheme").and_then(|x| x.as_str()).is_some()
                                && e.get("value").and_then(|x| x.as_str()).is_some();
                            if ok {
                                entries.push((
                                    e.get("scheme").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                    e.get("value").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                ));
                            } else {
                                cr_malformed = true;
                            }
                        }
                    }
                    None => cr_malformed = true,
                }
            }
            (counts, value, cr_malformed, entries)
        }
    };
    let has_listed = entries
        .iter()
        .any(|(s, _)| req.schemes.iter().any(|(n, _)| n == s));
    let rated = explicit_counts
        || has_listed
        || (cr_malformed && !req.schemes.is_empty());
    if !rated {
        return if req.allow_unrated {
            None
        } else {
            Some("rating.unrated")
        };
    }
    if req.explicit == Some(false) && explicit_counts && explicit_value {
        return Some("rating.explicit");
    }
    if cr_malformed && !req.schemes.is_empty() {
        return Some("rating.contentRating");
    }
    for (name, allowed) in &req.schemes {
        if let Some((_, value)) = entries.iter().find(|(s, _)| s == name) {
            let ok = allowed
                .as_ref()
                .map(|set| set.iter().any(|x| x == value))
                .unwrap_or(false);
            if !ok {
                return Some("rating.contentRating");
            }
        }
    }
    None
}

/// The record's terms object for a terms-request search.
fn terms_record(res: &Resolved, rating: &Rating, signed: bool) -> Value {
    let perm = |p: &(bool, Lvl)| json!({ "value": p.0, "decidedBy": p.1.name() });
    let mut ai = Map::new();
    let mut allowed = Map::new();
    allowed.insert("device".into(), perm(&res.device));
    allowed.insert("host".into(), perm(&res.host));
    allowed.insert("provider".into(), perm(&res.provider));
    allowed.insert("training".into(), perm(&res.training));
    allowed.insert("machineTranslation".into(), perm(&res.machine_translation));
    allowed.insert("mention".into(), perm(&res.mention));
    ai.insert("allowed".into(), Value::Object(allowed));
    let prov = match &res.prov_req.0 {
        ProvReq::Unmeetable => json!({ "value": Value::Null, "decidedBy": res.prov_req.1.name() }),
        ProvReq::Unset => json!({ "value": [], "decidedBy": res.prov_req.1.name() }),
        ProvReq::Set(s) => json!({ "value": s, "decidedBy": res.prov_req.1.name() }),
    };
    ai.insert("providerRequires".into(), prov);
    ai.insert(
        "answerSources".into(),
        json!({
            "value": if res.answer.0 == ASrc::Work { "work" } else { "model" },
            "decidedBy": res.answer.1.name(),
        }),
    );
    let mut out = Map::new();
    out.insert(
        "authority".into(),
        json!(if signed { "packager" } else { "unverified" }),
    );
    out.insert("ai".into(), Value::Object(ai));
    if let Some(r) = rating_json(rating) {
        out.insert("rating".into(), r);
    }
    let mut rights = Map::new();
    rights.insert("export".into(), perm(&res.export));
    out.insert("rights".into(), Value::Object(rights));
    Value::Object(out)
}

// ---------------------------------------------------------------------------
// The catalogue kind (contract 15.4, the catalogue rule)
// ---------------------------------------------------------------------------

pub fn run_catalogue_case(case: &Value, root: &Path) -> Value {
    let options = case.get("options").cloned().unwrap_or(Value::Null);
    let allow_unsigned = options
        .get("allowUnsignedRelations")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let include_all = options
        .get("includeAll")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || case
            .get("includeAll")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let req = case.get("terms").and_then(parse_terms_req);
    let mut pkgs: Vec<Pkg> = Vec::new();
    let mut pkg_paths: Vec<PathBuf> = Vec::new();
    if let Some(list) = case.get("packages").and_then(|v| v.as_array()) {
        for p in list {
            if let Some(s) = p.as_str() {
                pkg_paths.extend(expand_package_path(&root.join(s)));
            }
        }
    }
    let mut member_paths: Vec<PathBuf> = Vec::new();
    if let Some(list) = options.get("members").and_then(|v| v.as_array()) {
        for p in list {
            if let Some(s) = p.as_str() {
                member_paths.extend(expand_package_path(&root.join(s)));
            }
        }
    }
    {
        for rel in &pkg_paths {
            if let Some(pkg) = load_package(rel, case, root) {
                let dup = pkgs.iter().any(|q| {
                    q.id == pkg.id && q.version == pkg.version && q.digest != pkg.digest
                });
                if !dup
                    && !pkgs
                        .iter()
                        .any(|q| q.id == pkg.id && q.version == pkg.version)
                {
                    pkgs.push(pkg);
                }
            }
        }
        let mut candidates: Vec<(PathBuf, Pkg)> = Vec::new();
        for rel in &member_paths {
            if let Some(pkg) = load_package(rel, case, root) {
                candidates.push((rel.clone(), pkg));
            }
        }
        let _ = admit_members(&mut pkgs, candidates, case, root);
    }
    // Per-package facts over every representation.
    let now = options
        .get("now")
        .and_then(|v| v.as_str())
        .and_then(parse_instant)
        .unwrap_or(0);
    let audiences = options.get("audiences").and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect::<Vec<String>>()
    });
    let allow_unlabelled = options
        .get("allowUnlabelled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let empty_map: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut any_pass: Vec<bool> = vec![false; pkgs.len()];
    for (pi, pkg) in pkgs.iter().enumerate() {
        for ri in 0..pkg.reps.len() {
            let (_, in_force, superseded, deprecated, audience, audience_invalid) =
                build_record(pkg, ri, 0.0, now, &empty_map, &empty_map, pi);
            if !include_all && (!in_force || superseded || deprecated) {
                continue;
            }
            if audience_invalid {
                continue;
            }
            if let Some(set) = &audiences {
                match &audience {
                    Some(a) => {
                        if !set.contains(a) {
                            continue;
                        }
                    }
                    None => {
                        if !allow_unlabelled {
                            continue;
                        }
                    }
                }
            }
            any_pass[pi] = true;
            break;
        }
    }
    // Members at any depth carry their composite's rule-1 test.
    let member_of: Vec<Vec<usize>> = pkgs
        .iter()
        .map(|q| {
            pkgs.iter()
                .enumerate()
                .filter(|(_, p)| {
                    q.manifest
                        .get("members")
                        .and_then(|m| m.as_array())
                        .map(|a| {
                            a.iter().any(|m| {
                                m.get("id").and_then(|v| v.as_str()) == Some(p.id.as_str())
                            })
                        })
                        .unwrap_or(false)
                })
                .map(|(i, _)| i)
                .collect()
        })
        .collect();
    let mut pass_deep = any_pass.clone();
    loop {
        let mut changed = false;
        for i in 0..pkgs.len() {
            if !pass_deep[i] && member_of[i].iter().any(|&m| pass_deep[m]) {
                pass_deep[i] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Closed and hidden, and the entries.
    let mut entries: Vec<(String, String, Value)> = Vec::new();
    let mut has_entry: Vec<bool> = vec![false; pkgs.len()];
    let mut closed_reasons: Vec<Vec<&'static str>> = vec![Vec::new(); pkgs.len()];
    let mut hidden_flags: Vec<bool> = vec![false; pkgs.len()];
    for (pi, pkg) in pkgs.iter().enumerate() {
        let res_pkg = resolve_package(&pkgs, pi, &options, allow_unsigned);
        let (closed, hidden) = match req.as_ref().and_then(|r| r.ai.as_ref()) {
            Some(ai_req) => {
                let c = closed_by(&res_pkg, ai_req);
                let h = !c.is_empty() && !res_pkg.mention.0;
                (c, h)
            }
            None => (Vec::new(), false),
        };
        closed_reasons[pi] = closed;
        hidden_flags[pi] = hidden;
        if hidden {
            continue;
        }
        if !pass_deep[pi] {
            continue;
        }
        if let (Some(rq), Some(rr)) = (
            req.as_ref().and_then(|r| r.rating.as_ref()),
            Some(package_rating(pkg)),
        ) {
            if rating_removal(&rr, rq).is_some() {
                continue;
            }
        }
        has_entry[pi] = true;
    }
    for (pi, pkg) in pkgs.iter().enumerate() {
        if !has_entry[pi] {
            continue;
        }
        let m = &pkg.manifest;
        let publisher = m.get("publisher").and_then(|p| {
            if let Some(s) = p.as_str() {
                Some(s.to_string())
            } else {
                p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string())
            }
        });
        let mut e = Map::new();
        e.insert("id".into(), json!(pkg.id));
        e.insert("version".into(), json!(pkg.version));
        if let Some(t) = m.get("title").and_then(|v| v.as_str()) {
            e.insert("title".into(), json!(t));
        }
        if !closed_reasons[pi].is_empty() {
            if let Some(p) = publisher {
                e.insert("publisher".into(), json!(p));
            }
            e.insert("signed".into(), json!(pkg.att.signed));
            e.insert(
                "closedBy".into(),
                Value::Array(
                    closed_reasons[pi].iter().map(|r| json!(r)).collect(),
                ),
            );
        } else {
            if let Some(d) = m.get("description").and_then(|v| v.as_str()) {
                e.insert("description".into(), json!(d));
            }
            if let Some(p) = publisher {
                e.insert("publisher".into(), json!(p));
            }
            e.insert("signed".into(), json!(pkg.att.signed));
            if let Some(tags) = m.get("tags") {
                e.insert("tags".into(), tags.clone());
            }
            let members: Vec<String> = member_of[pi]
                .iter()
                .filter(|&&mi| has_entry[mi] && !hidden_flags[mi])
                .map(|&mi| pkgs[mi].id.clone())
                .collect();
            if !members.is_empty() {
                e.insert(
                    "members".into(),
                    Value::Array(members.iter().map(|s| json!(s)).collect()),
                );
            }
        }
        entries.push((pkg.id.clone(), pkg.version.clone(), Value::Object(e)));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    json!({
        "codes": [],
        "result": entries.into_iter().map(|(_, _, e)| e).collect::<Vec<_>>(),
    })
}
