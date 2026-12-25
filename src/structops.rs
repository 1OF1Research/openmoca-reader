// The structure graph and its operations (Reader contract section 10),
// over the merged structure of loaded packages and host overlays.
// Layers rank package < application < organisation: a fact stated by
// two layers is reported with the first that states it.

use crate::turtle::{parse_turtle, Term, Triple, DCT, OWL_DEPRECATED, RDF_FIRST, RDF_NIL, RDF_REST, RDF_TYPE, SKOS};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn layer_rank(layer: &str) -> u8 {
    match layer {
        "package" => 0,
        "application" => 1,
        _ => 2,
    }
}
pub fn layer_name(rank: u8) -> &'static str {
    match rank {
        0 => "package",
        1 => "application",
        _ => "organisation",
    }
}

#[derive(Default, Clone)]
pub struct Graph {
    pub triples: Vec<(Term, Term, Term, u8)>, // (s, p, o, layer rank)
}

fn iri(t: &Term) -> Option<&str> {
    match t {
        Term::Iri(s) => Some(s),
        _ => None,
    }
}

impl Graph {
    pub fn add(&mut self, triples: &[Triple], rank: u8) {
        for (s, p, o) in triples {
            self.triples.push((s.clone(), p.clone(), o.clone(), rank));
        }
    }

    pub fn declared(&self) -> BTreeMap<String, u8> {
        let mut out: BTreeMap<String, u8> = BTreeMap::new();
        for (s, p, o, rank) in &self.triples {
            if iri(p) == Some(RDF_TYPE) && iri(o) == Some(&format!("{}Concept", SKOS)) {
                if let Some(si) = iri(s) {
                    let e = out.entry(si.to_string()).or_insert(*rank);
                    if *rank < *e {
                        *e = *rank;
                    }
                }
            }
        }
        out
    }

    fn labels_of(&self, concept: &str, pred: &str) -> Vec<(String, String, u8)> {
        // (lang, value, layer) in read order; first layer wins per lang.
        let mut out: Vec<(String, String, u8)> = Vec::new();
        for (s, p, o, rank) in &self.triples {
            if iri(s) == Some(concept) && iri(p) == Some(pred) {
                if let Term::Lit { value, lang, .. } = o {
                    let lang = lang.clone().unwrap_or_default();
                    if let Some(slot) = out.iter_mut().find(|(l, _, _)| *l == lang) {
                        if *rank < slot.2 {
                            slot.1 = value.clone();
                            slot.2 = *rank;
                        }
                    } else {
                        out.push((lang, value.clone(), *rank));
                    }
                }
            }
        }
        out
    }

    pub fn preferred(&self, items: &[(String, String, u8)]) -> Option<String> {
        let pick = |lang: &str| {
            items
                .iter()
                .find(|(l, _, _)| l == lang)
                .map(|(_, v, _)| v.clone())
        };
        if let Some(v) = pick("") {
            return Some(v);
        }
        if let Some(v) = pick("en") {
            return Some(v);
        }
        let mut langs: Vec<&String> = items.iter().map(|(l, _, _)| l).collect();
        langs.sort();
        langs.dedup();
        langs.first().and_then(|l| pick(l))
    }

    pub fn pref_label(&self, concept: &str) -> Option<String> {
        self.preferred(&self.labels_of(concept, &format!("{}prefLabel", SKOS)))
    }

    fn item(&self, concept: &str, rank: u8) -> Value {
        let mut v = json!({ "iri": concept, "layer": layer_name(rank) });
        if let Some(l) = self.pref_label(concept) {
            v["label"] = json!(l);
        }
        v
    }

    /// Directed edges for one relation family, normalised through the
    /// inverse pair. Returns (target, stating layer) pairs.
    fn edges(&self, from: &str, direct: &str, inverse: &str) -> Vec<(String, u8)> {
        let mut out: Vec<(String, u8)> = Vec::new();
        for (s, p, o, rank) in &self.triples {
            let (a, b) = if iri(p) == Some(direct) {
                (iri(s), iri(o))
            } else if iri(p) == Some(inverse) {
                (iri(o), iri(s))
            } else {
                continue;
            };
            if let (Some(a), Some(b)) = (a, b) {
                if a == from {
                    if let Some(slot) = out.iter_mut().find(|(t, _)| t == b) {
                        if *rank < slot.1 {
                            slot.1 = *rank;
                        }
                    } else {
                        out.push((b.to_string(), *rank));
                    }
                }
            }
        }
        out
    }

    fn sorted_items(&self, edges: Vec<(String, u8)>) -> Value {
        let mut edges = edges;
        edges.sort_by(|a, b| a.0.cmp(&b.0));
        Value::Array(
            edges
                .iter()
                .map(|(t, r)| self.item(t, *r))
                .collect(),
        )
    }

    pub fn concept(&self, target: &str) -> Value {
        let declared = self.declared();
        let rank = match declared.get(target) {
            Some(r) => *r,
            None => return Value::Null,
        };
        let pref = self.labels_of(target, &format!("{}prefLabel", SKOS));
        let mut labels = json!({});
        for (lang, value, _) in &pref {
            labels[lang] = json!(value);
        }
        let mut alts = json!({});
        for (s, p, o, _) in &self.triples {
            if iri(s) == Some(target) && iri(p) == Some(&format!("{}altLabel", SKOS)) {
                if let Term::Lit { value, lang, .. } = o {
                    let lang = lang.clone().unwrap_or_default();
                    let arr = alts[&lang].as_array_mut();
                    match arr {
                        Some(a) => {
                            if !a.iter().any(|v| v.as_str() == Some(value.as_str())) {
                                a.push(json!(value));
                            }
                        }
                        None => {
                            alts[&lang] = json!([value]);
                        }
                    }
                }
            }
        }
        let deprecated = self.triples.iter().any(|(s, p, o, _)| {
            iri(s) == Some(target)
                && iri(p) == Some(OWL_DEPRECATED)
                && matches!(o, Term::Bool(true))
        });
        let mut replaced_by: Vec<String> = self
            .edges(target, &format!("{}isReplacedBy", DCT), &format!("{}replaces", DCT))
            .iter()
            .map(|(t, _)| t.clone())
            .collect();
        replaced_by.sort();
        let mut replaces: Vec<String> = self
            .edges(target, &format!("{}replaces", DCT), &format!("{}isReplacedBy", DCT))
            .iter()
            .map(|(t, _)| t.clone())
            .collect();
        replaces.sort();
        let mut v = json!({
            "iri": target,
            "labels": labels,
            "altLabels": alts,
            "deprecated": deprecated,
            "replacedBy": replaced_by,
            "replaces": replaces,
            "layer": layer_name(rank),
        });
        if let Some(l) = self.preferred(&pref) {
            v["label"] = json!(l);
        }
        let defs = self.labels_of(target, &format!("{}definition", SKOS));
        if let Some(d) = self.preferred(&defs) {
            v["definition"] = json!(d);
        }
        v
    }

    pub fn sequence(&self, target: &str) -> Value {
        let list_head = self.triples.iter().find_map(|(s, p, o, _)| {
            if iri(s) == Some(target) && iri(p) == Some(&format!("{}memberList", SKOS)) {
                Some(o.clone())
            } else {
                None
            }
        });
        let head = match list_head {
            Some(h) => h,
            None => return Value::Null,
        };
        let mut out = Vec::new();
        let mut cell = head;
        let mut guard = 0;
        while iri(&cell) != Some(RDF_NIL) {
            guard += 1;
            if guard > 100_000 {
                break;
            }
            let first = self.triples.iter().find_map(|(s, p, o, r)| {
                if *s == cell && iri(p) == Some(RDF_FIRST) {
                    Some((o.clone(), *r))
                } else {
                    None
                }
            });
            let (item_term, _rank) = match first {
                Some(f) => f,
                None => break,
            };
            if let Some(i) = iri(&item_term) {
                out.push(self.item(i, 0));
            }
            let rest = self.triples.iter().find_map(|(s, p, o, _)| {
                if *s == cell && iri(p) == Some(RDF_REST) {
                    Some(o.clone())
                } else {
                    None
                }
            });
            match rest {
                Some(r) => cell = r,
                None => break,
            }
        }
        Value::Array(out)
    }

    pub fn run_op(&self, op: &str, target: &str, args: &Value) -> Value {
        let req = format!("{}requires", DCT);
        let is_req_by = format!("{}isRequiredBy", DCT);
        let broader = format!("{}broader", SKOS);
        let narrower = format!("{}narrower", SKOS);
        let has_part = format!("{}hasPart", DCT);
        let is_part_of = format!("{}isPartOf", DCT);
        let related = format!("{}related", SKOS);
        match op {
            "concept" => self.concept(target),
            "requires" => {
                if args.get("transitive").and_then(|v| v.as_bool()) == Some(true) {
                    let mut out: Vec<(String, u8)> = Vec::new();
                    let mut visited: Vec<String> = vec![target.to_string()];
                    let mut path: Vec<String> = vec![target.to_string()];
                    self.requires_dfs(target, target, &mut visited, &mut path, &mut out);
                    Value::Array(out.iter().map(|(t, r)| self.item(t, *r)).collect())
                } else {
                    self.sorted_items(self.edges(target, &req, &is_req_by))
                }
            }
            "requiredBy" => {
                // Inverse: who requires target.
                let mut edges = self.edges(target, &is_req_by, &req);
                // edges() with direct=isRequiredBy gives (requirer) after
                // normalisation; verify direction: x isRequiredBy y means
                // y requires x, stored as edge x->y under requires
                // normal form. requiredBy(target) = all y with edge
                // target->y in that normal form.
                edges.sort_by(|a, b| a.0.cmp(&b.0));
                self.sorted_items(edges)
            }
            "parts" => self.sorted_items(self.edges(target, &has_part, &is_part_of)),
            "broader" => self.sorted_items(self.edges(target, &broader, &narrower)),
            "related" => {
                let mut a = self.edges(target, &related, &related);
                a.sort_by(|x, y| x.0.cmp(&y.0));
                self.sorted_items(a)
            }
            "narrower" => {
                let direct = self.edges(target, &narrower, &broader);
                if args.get("transitive").and_then(|v| v.as_bool()) == Some(true) {
                    let mut seen: Vec<String> = vec![target.to_string()];
                    let mut level = direct;
                    let mut out: Vec<(String, u8)> = Vec::new();
                    while !level.is_empty() {
                        level.sort_by(|a, b| a.0.cmp(&b.0));
                        let mut next: Vec<(String, u8)> = Vec::new();
                        for (t, r) in &level {
                            if !seen.contains(t) {
                                seen.push(t.clone());
                                out.push((t.clone(), *r));
                            }
                        }
                        for (t, _) in &level {
                            for e in self.edges(t, &narrower, &broader) {
                                if !seen.contains(&e.0) {
                                    next.push(e);
                                }
                            }
                        }
                        level = next;
                    }
                    Value::Array(out.iter().map(|(t, r)| self.item(t, *r)).collect())
                } else {
                    self.sorted_items(direct)
                }
            }
            "sequence" => self.sequence(target),
            _ => Value::Null,
        }
    }

    fn requires_dfs(
        &self,
        start: &str,
        node: &str,
        visited: &mut Vec<String>,
        path: &mut Vec<String>,
        out: &mut Vec<(String, u8)>,
    ) {
        let req = format!("{}requires", DCT);
        let is_req_by = format!("{}isRequiredBy", DCT);
        let mut edges = self.edges(node, &req, &is_req_by);
        edges.sort_by(|a, b| a.0.cmp(&b.0));
        for (t, r) in edges {
            if t == start || visited.contains(&t) || path.contains(&t) {
                continue;
            }
            path.push(t.clone());
            self.requires_dfs(start, &t, visited, path, out);
            path.pop();
            visited.push(t.clone());
            out.push((t, r));
        }
    }
}

/// Parse a Turtle file's bytes to triples; None when unparseable.
pub fn parse_structure(bytes: &[u8]) -> Option<Vec<Triple>> {
    let text = std::str::from_utf8(bytes).ok()?;
    parse_turtle(text).ok()
}

// ---- The structure case runner (contract section 10) ----

use crate::{frontmatter_concepts, read_directory};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

struct PkgInfo {
    id: String,
    version: String,
    dir: PathBuf,
    graph: Graph,
    nodes: Vec<(String, Vec<String>)>, // (content-relative path, concept IRIs)
    members: Vec<(String, String, String)>, // (id, version, digest) pins
}

fn load_pkg(dir: &Path) -> Option<PkgInfo> {
    let entries = read_directory(dir).ok()?;
    let manifest = entries.iter().find(|e| e.path == "moca.json")?;
    let doc: Value = serde_json::from_slice(&manifest.bytes).ok()?;
    let id = doc.get("id")?.as_str()?.to_string();
    let version = doc.get("version")?.as_str()?.to_string();
    let mut graph = Graph::default();
    if let Some(ttl) = entries.iter().find(|e| e.path == "structure.ttl") {
        if let Some(triples) = parse_structure(&ttl.bytes) {
            graph.add(&triples, 0);
        }
    }
    let mut nodes = Vec::new();
    for e in &entries {
        if e.path.starts_with("content/") && e.path.to_ascii_lowercase().ends_with(".md") {
            if let Ok(text) = std::str::from_utf8(&e.bytes) {
                let rel = e.path.strip_prefix("content/").unwrap_or(&e.path).to_string();
                nodes.push((rel, frontmatter_concepts(text)));
            }
        }
    }
    let members = doc
        .get("members")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|m| {
                    Some((
                        m.get("id")?.as_str()?.to_string(),
                        m.get("version")?.as_str()?.to_string(),
                        m.get("digest")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(PkgInfo {
        id,
        version,
        dir: dir.to_path_buf(),
        graph,
        nodes,
        members,
    })
}

pub fn run_structure_case(case: &Value, root: &Path) -> Value {
    let mut codes: Vec<&'static str> = Vec::new();
    // Terms filter (narrow form for these fixtures): a package whose
    // manifest terms refuse the request's ai destination is closed.
    let terms = case.get("options").and_then(|o| o.get("terms"));
    let destination = terms
        .and_then(|t| t.get("ai"))
        .and_then(|a| a.get("destination"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let closed_for = |dir: &Path| -> bool {
        if destination.is_empty() {
            return false;
        }
        let p = dir.join("moca.json");
        let doc: Value = match std::fs::read_to_string(p)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
        {
            Some(d) => d,
            None => return false,
        };
        doc.get("terms")
            .and_then(|t| t.get("ai"))
            .and_then(|a| a.get("allowed"))
            .and_then(|a| a.get(destination.as_str()))
            .and_then(|v| v.as_bool())
            == Some(false)
    };

    // Loaded packages and their composition trees.
    let member_roots: Vec<PathBuf> = case
        .get("options")
        .and_then(|o| o.get("members"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| root.join(s)))
                .collect()
        })
        .unwrap_or_default();
    let mut index: BTreeMap<(String, String), PathBuf> = BTreeMap::new();
    {
        let mut stack = member_roots.clone();
        while let Some(d) = stack.pop() {
            if d.join("moca.json").exists() {
                if let Some(info) = load_pkg(&d) {
                    index
                        .entry((info.id.clone(), info.version.clone()))
                        .or_insert(d.clone());
                }
                continue;
            }
            if let Ok(rd) = std::fs::read_dir(&d) {
                for ch in rd.flatten() {
                    if ch.path().is_dir() {
                        stack.push(ch.path());
                    }
                }
            }
        }
    }
    let mut pkgs: Vec<PkgInfo> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: Vec<PathBuf> = Vec::new();
    if let Some(list) = case.get("packages").and_then(|v| v.as_array()) {
        for p in list {
            if let Some(rel) = p.as_str() {
                queue.push(root.join(rel));
            }
        }
    }
    while let Some(dir) = queue.pop() {
        if closed_for(&dir) {
            continue;
        }
        if let Some(info) = load_pkg(&dir) {
            if !seen.insert((info.id.clone(), info.version.clone())) {
                continue;
            }
            for (mid, mver, _) in &info.members {
                if let Some(md) = index.get(&(mid.clone(), mver.clone())) {
                    if !closed_for(md) {
                        queue.push(md.clone());
                    }
                }
            }
            pkgs.push(info);
        }
    }

    // Merged graph: packages first, then overlays in listed order.
    let mut graph = Graph::default();
    for p in &pkgs {
        graph.triples.extend(p.graph.triples.iter().cloned());
    }
    if let Some(overlays) = case
        .get("options")
        .and_then(|o| o.get("overlays"))
        .and_then(|v| v.as_array())
    {
        for o in overlays {
            let layer = o.get("layer").and_then(|v| v.as_str()).unwrap_or("application");
            if let Some(path) = o.get("path").and_then(|v| v.as_str()) {
                match std::fs::read(root.join(path))
                    .ok()
                    .and_then(|b| parse_structure(&b))
                {
                    Some(triples) => graph.add(&triples, layer_rank(layer)),
                    None => {
                        if !codes.contains(&"O001_ONTOLOGY_UNPARSEABLE") {
                            codes.push("O001_ONTOLOGY_UNPARSEABLE");
                        }
                    }
                }
            }
        }
    }

    let op = case.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let iri = case.get("iri").and_then(|v| v.as_str()).unwrap_or("");
    let args = case.get("args").cloned().unwrap_or(Value::Null);
    let result = if op == "nodes" {
        nodes_op(&graph, &pkgs, iri, &args)
    } else {
        graph.run_op(op, iri, &args)
    };
    json!({ "codes": codes, "result": result })
}

fn ancestors_of(graph: &Graph, concept: &str) -> BTreeSet<String> {
    // Concepts that have `concept` as a descendant: upward closure over
    // broader (concept broader A) and hasPart (A hasPart concept).
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut frontier = vec![concept.to_string()];
    while let Some(cur) = frontier.pop() {
        for (s, p, o, _) in &graph.triples {
            let parent = if iri(p) == Some(&format!("{}broader", SKOS)) && iri(s) == Some(cur.as_str()) {
                iri(o)
            } else if iri(p) == Some(&format!("{}narrower", SKOS)) && iri(o) == Some(cur.as_str()) {
                iri(s)
            } else if iri(p) == Some(&format!("{}hasPart", DCT)) && iri(o) == Some(cur.as_str()) {
                iri(s)
            } else if iri(p) == Some(&format!("{}isPartOf", DCT)) && iri(s) == Some(cur.as_str()) {
                iri(o)
            } else {
                None
            };
            if let Some(par) = parent {
                if out.insert(par.to_string()) {
                    frontier.push(par.to_string());
                }
            }
        }
    }
    out
}

fn descendants_of(graph: &Graph, concept: &str, mode: &str) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut frontier = vec![concept.to_string()];
    while let Some(cur) = frontier.pop() {
        for (s, p, o, _) in &graph.triples {
            let child = match (mode, iri(p)) {
                ("narrower", Some(pr)) if pr == format!("{}narrower", SKOS) => {
                    if iri(s) == Some(cur.as_str()) { iri(o) } else { None }
                }
                ("narrower", Some(pr)) if pr == format!("{}broader", SKOS) => {
                    if iri(o) == Some(cur.as_str()) { iri(s) } else { None }
                }
                ("parts", Some(pr)) if pr == format!("{}hasPart", DCT) => {
                    if iri(s) == Some(cur.as_str()) { iri(o) } else { None }
                }
                ("parts", Some(pr)) if pr == format!("{}isPartOf", DCT) => {
                    if iri(o) == Some(cur.as_str()) { iri(s) } else { None }
                }
                ("both", Some(pr)) if pr == format!("{}narrower", SKOS) => {
                    if iri(s) == Some(cur.as_str()) { iri(o) } else { None }
                }
                ("both", Some(pr)) if pr == format!("{}broader", SKOS) => {
                    if iri(o) == Some(cur.as_str()) { iri(s) } else { None }
                }
                ("both", Some(pr)) if pr == format!("{}hasPart", DCT) => {
                    if iri(s) == Some(cur.as_str()) { iri(o) } else { None }
                }
                ("both", Some(pr)) if pr == format!("{}isPartOf", DCT) => {
                    if iri(o) == Some(cur.as_str()) { iri(s) } else { None }
                }
                _ => None,
            };
            if let Some(c) = child {
                if out.insert(c.to_string()) {
                    frontier.push(c.to_string());
                }
            }
        }
    }
    out
}

fn nodes_op(graph: &Graph, pkgs: &[PkgInfo], target: &str, args: &Value) -> Value {
    // Binding concepts per node: its own moca.concepts, plus composition
    // bindings from every package's structure in the tree.
    // node key: (pkg index, relpath) -> bound concept set
    let mut bound: BTreeMap<(usize, String), BTreeSet<String>> = BTreeMap::new();
    for (i, p) in pkgs.iter().enumerate() {
        for (rel, concepts) in &p.nodes {
            let set = bound.entry((i, rel.clone())).or_default();
            for c in concepts {
                set.insert(c.clone());
            }
        }
    }
    // Composition subtrees: for package C, the packages it composes at
    // any depth (following member pins through the loaded set).
    let by_key: BTreeMap<(String, String), usize> = pkgs
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.id.clone(), p.version.clone()), i))
        .collect();
    let subtree = |start: usize| -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(cur) = stack.pop() {
            for (mid, mver, _) in &pkgs[cur].members {
                if let Some(&mi) = by_key.get(&(mid.clone(), mver.clone())) {
                    if out.insert(mi) {
                        stack.push(mi);
                    }
                }
            }
        }
        out
    };
    for (ci, c) in pkgs.iter().enumerate() {
        let _ = ci;
        let subs = subtree(ci);
        if subs.is_empty() {
            continue;
        }
        let declared = c.graph.declared();
        for concept in declared.keys() {
            // A concept naming a member package, or one of its nodes.
            for &mi in &subs {
                let mp = &pkgs[mi];
                let mut hits: Vec<String> = Vec::new();
                if concept == &mp.id {
                    hits = mp.nodes.iter().map(|(rel, _)| rel.clone()).collect();
                } else if let Some(suffix) = concept.strip_prefix(&format!("{}#", mp.id)) {
                    if mp.nodes.iter().any(|(rel, _)| rel == suffix) {
                        hits = vec![suffix.to_string()];
                    }
                }
                if hits.is_empty() {
                    continue;
                }
                let mut bind_to: BTreeSet<String> = ancestors_of(&c.graph, concept);
                bind_to.insert(concept.clone());
                for rel in hits {
                    let set = bound.entry((mi, rel)).or_default();
                    set.extend(bind_to.iter().cloned());
                }
            }
        }
    }
    // Targets: the concept itself, plus descendants per include mode.
    let mut targets: BTreeSet<String> = BTreeSet::from([target.to_string()]);
    if let Some(inc) = args.get("include").and_then(|v| v.as_str()) {
        if inc == "narrower" || inc == "parts" || inc == "both" {
            targets.extend(descendants_of(graph, target, inc).into_iter());
        }
    }
    let mut refs: Vec<String> = Vec::new();
    for ((pi, rel), concepts) in &bound {
        if concepts.iter().any(|c| targets.contains(c)) {
            let p = &pkgs[*pi];
            refs.push(format!("{}@{}#{}", p.id, p.version, rel));
        }
    }
    refs.sort();
    Value::Array(refs.iter().map(|r| json!(r)).collect())
}
