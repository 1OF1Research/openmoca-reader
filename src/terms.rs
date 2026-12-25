// Creators' terms (package spec section 4.14, Reader contract
// section 15): the inside of the manifest's `terms` object is checked
// against the terms schema. Each problem is U001_TERMS_INVALID, or
// U003_TERMS_UNKNOWN_VALUE for a value this version does not know (a
// string where only listed strings are allowed, or a member name the
// schema does not list). A node's looser value is U002_TERMS_LOOSENED.
// Problems never make the package invalid.

use serde_json::{json, Value};

pub struct TermsOut {
    pub problems: Vec<Value>,
    pub codes: Vec<&'static str>,
}

struct W {
    problems: Vec<Value>,
    codes: Vec<&'static str>,
}

impl W {
    fn u001(&mut self, path: &str) {
        self.problems
            .push(json!({ "code": "U001_TERMS_INVALID", "path": path }));
        if !self.codes.contains(&"U001_TERMS_INVALID") {
            self.codes.push("U001_TERMS_INVALID");
        }
    }
    fn u003(&mut self, path: &str) {
        self.problems
            .push(json!({ "code": "U003_TERMS_UNKNOWN_VALUE", "path": path }));
        if !self.codes.contains(&"U003_TERMS_UNKNOWN_VALUE") {
            self.codes.push("U003_TERMS_UNKNOWN_VALUE");
        }
    }
    fn u002(&mut self) {
        if !self.codes.contains(&"U002_TERMS_LOOSENED") {
            self.codes.push("U002_TERMS_LOOSENED");
        }
    }
}

fn is_obj(v: &Value) -> bool {
    v.as_object().is_some()
}

fn no_control(s: &str, allow_tab_newline: bool) -> bool {
    s.chars().all(|c| {
        let n = c as u32;
        if allow_tab_newline {
            !(n < 0x09 || (0x0b..=0x1f).contains(&n) || n == 0x7f)
        } else {
            !(n <= 0x1f || n == 0x7f)
        }
    })
}

fn str_len_ok(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    n >= min && n <= max
}

/// An enum field: a string outside the list is U003; a non-string is U001.
fn enum_field(w: &mut W, v: &Value, allowed: &[&str], path: &str) {
    match v.as_str() {
        Some(s) => {
            if !allowed.contains(&s) {
                w.u003(path);
            }
        }
        None => w.u001(path),
    }
}

fn bool_field(w: &mut W, v: &Value, path: &str) {
    if !v.is_boolean() {
        w.u001(path);
    }
}

fn unknown_members(w: &mut W, v: &Value, known: &[&str], prefix: &str) {
    if let Some(obj) = v.as_object() {
        for k in obj.keys() {
            if !known.contains(&k.as_str()) {
                w.u003(&format!("{}.{}", prefix, k));
            }
        }
    }
}

const PERMISSIONS: [&str; 6] = [
    "device",
    "host",
    "provider",
    "training",
    "machineTranslation",
    "mention",
];

fn check_allowed(w: &mut W, v: &Value, prefix: &str, node_level: bool) {
    if !is_obj(v) {
        w.u001(prefix);
        return;
    }
    for k in PERMISSIONS {
        if node_level && k == "mention" {
            continue; // an unknown member here, reported below
        }
        if let Some(val) = v.get(k) {
            bool_field(w, val, &format!("{}.{}", prefix, k));
        }
    }
    let known: Vec<&str> = if node_level {
        PERMISSIONS
            .iter()
            .filter(|k| **k != "mention")
            .cloned()
            .collect()
    } else {
        PERMISSIONS.to_vec()
    };
    unknown_members(w, v, &known, prefix);
    if node_level && v.get("mention").is_some() {
        w.u003(&format!("{}.mention", prefix));
    }
}

fn check_provider_requires(w: &mut W, v: &Value, path: &str) {
    match v.as_array() {
        Some(arr) => {
            let mut seen: Vec<&str> = Vec::new();
            let mut bad = arr.len() > 2;
            for item in arr {
                match item.as_str() {
                    Some(s) if s == "noTraining" || s == "noRetention" => {
                        if seen.contains(&s) {
                            bad = true;
                        }
                        seen.push(s);
                    }
                    Some(_) => {
                        // A string this version does not know.
                        w.u003(path);
                        return;
                    }
                    None => {
                        bad = true;
                    }
                }
            }
            if bad {
                w.u001(path);
            }
        }
        None => w.u001(path),
    }
}

fn check_ai(w: &mut W, v: &Value, prefix: &str, node_level: bool) {
    if !is_obj(v) {
        w.u001(prefix);
        return;
    }
    // Flat fields first, then the allowed container (the order the
    // problems are reported in).
    if let Some(asrc) = v.get("answerSources") {
        enum_field(w, asrc, &["work", "model"], &format!("{}.answerSources", prefix));
    }
    if let Some(pr) = v.get("providerRequires") {
        check_provider_requires(w, pr, &format!("{}.providerRequires", prefix));
    }
    if let Some(al) = v.get("allowed") {
        check_allowed(w, al, &format!("{}.allowed", prefix), node_level);
    }
    unknown_members(w, v, &["allowed", "providerRequires", "answerSources"], prefix);
}

fn age_range_ok(s: &str) -> Option<bool> {
    // ^[0-9]{1,2}-([0-9]{1,2})?$
    let (lo, hi) = s.split_once('-')?;
    let digits = |t: &str| !t.is_empty() && t.len() <= 2 && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(lo) {
        return None;
    }
    if hi.is_empty() {
        return Some(true);
    }
    if !digits(hi) {
        return None;
    }
    Some(lo.parse::<u32>().ok()? <= hi.parse::<u32>().ok()?)
}

fn scheme_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn check_rating(w: &mut W, v: &Value, prefix: &str) {
    if !is_obj(v) {
        w.u001(prefix);
        return;
    }
    if let Some(t) = v.get("typicalAgeRange") {
        match t.as_str() {
            Some(s) if age_range_ok(s) == Some(true) => {}
            _ => w.u001(&format!("{}.typicalAgeRange", prefix)),
        }
    }
    if let Some(e) = v.get("explicit") {
        bool_field(w, e, &format!("{}.explicit", prefix));
    }
    if let Some(cr) = v.get("contentRating") {
        let path = format!("{}.contentRating", prefix);
        match cr.as_array() {
            Some(arr) => {
                let mut bad = arr.len() > 8;
                let mut schemes: Vec<String> = Vec::new();
                for entry in arr {
                    if !is_obj(entry) {
                        bad = true;
                        continue;
                    }
                    unknown_members(
                        w,
                        entry,
                        &["scheme", "value"],
                        &path,
                    );
                    match entry.get("scheme").and_then(|s| s.as_str()) {
                        Some(s) if scheme_ok(s) => {
                            if schemes.iter().any(|x| x == s) {
                                bad = true; // two entries for one scheme
                            }
                            schemes.push(s.to_string());
                        }
                        _ => bad = true,
                    }
                    match entry.get("value").and_then(|s| s.as_str()) {
                        Some(s) if str_len_ok(s, 1, 32) && no_control(s, false) => {}
                        _ => bad = true,
                    }
                }
                if bad {
                    w.u001(&path);
                }
            }
            None => w.u001(&path),
        }
    }
    if let Some(d) = v.get("declaredBy") {
        enum_field(w, d, &["signer", "feed"], &format!("{}.declaredBy", prefix));
    }
    unknown_members(
        w,
        v,
        &["explicit", "contentRating", "typicalAgeRange", "declaredBy"],
        prefix,
    );
}

fn year_ok(s: &str) -> Option<bool> {
    let year = |t: &str| t.len() == 4 && t.bytes().all(|b| b.is_ascii_digit());
    match s.split_once('-') {
        None => {
            if year(s) {
                Some(true)
            } else {
                None
            }
        }
        Some((a, b)) => {
            if year(a) && year(b) {
                Some(a <= b)
            } else {
                None
            }
        }
    }
}

fn check_copyright(w: &mut W, v: &Value, prefix: &str) {
    if !is_obj(v) {
        w.u001(prefix);
        return;
    }
    if let Some(y) = v.get("year") {
        match y.as_str() {
            Some(s) if year_ok(s) == Some(true) => {}
            _ => w.u001(&format!("{}.year", prefix)),
        }
    }
    if let Some(h) = v.get("holder") {
        let hp = format!("{}.holder", prefix);
        if !is_obj(h) {
            w.u001(&hp);
        } else {
            match h.get("name") {
                Some(n) => match n.as_str() {
                    Some(s) if str_len_ok(s, 1, 200) && no_control(s, false) => {}
                    _ => w.u001(&format!("{}.name", hp)),
                },
                None => w.u001(&hp),
            }
            if let Some(u) = h.get("url") {
                match u.as_str() {
                    Some(s) => {
                        if !(s.starts_with("http://") || s.starts_with("https://"))
                            || s.chars().count() > 2048
                        {
                            w.u001(&format!("{}.url", hp));
                        }
                    }
                    None => w.u001(&format!("{}.url", hp)),
                }
            }
            unknown_members(w, h, &["name", "url"], &hp);
        }
    }
    if let Some(n) = v.get("notice") {
        match n.as_str() {
            Some(s) if str_len_ok(s, 1, 300) && no_control(s, false) => {}
            _ => w.u001(&format!("{}.notice", prefix)),
        }
    }
    unknown_members(w, v, &["year", "holder", "notice"], prefix);
}

fn signer_ok(v: &Value) -> bool {
    if !is_obj(v) {
        return false;
    }
    let keys: Vec<&str> = v
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    match keys.as_slice() {
        ["publicKey"] => v
            .get("publicKey")
            .and_then(|s| s.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        ["sigstore"] => {
            let s = &v["sigstore"];
            is_obj(s)
                && s.get("issuer")
                    .and_then(|x| x.as_str())
                    .map(|x| !x.is_empty())
                    .unwrap_or(false)
                && s.get("subject")
                    .and_then(|x| x.as_str())
                    .map(|x| !x.is_empty())
                    .unwrap_or(false)
                && s.as_object()
                    .map(|o| o.keys().all(|k| k == "issuer" || k == "subject"))
                    .unwrap_or(false)
        }
        _ => false,
    }
}

fn check_rights(w: &mut W, v: &Value, prefix: &str, manifest_has_license: bool) {
    if !is_obj(v) {
        w.u001(prefix);
        return;
    }
    if let Some(h) = v.get("rightsHolder") {
        let hp = format!("{}.rightsHolder", prefix);
        if !is_obj(h) {
            w.u001(&hp);
        } else {
            match h.get("id") {
                Some(id) => match id.as_str() {
                    Some(s) => {
                        let ok = s.chars().count() <= 2048
                            && s.starts_with("https://")
                            && s[8..]
                                .split('/')
                                .next()
                                .map(|host| {
                                    !host.is_empty()
                                        && !host.contains(['?', '#'])
                                })
                                .unwrap_or(false)
                            && !s.contains(['?', '#']);
                        if !ok {
                            w.u001(&format!("{}.id", hp));
                        }
                    }
                    None => w.u001(&format!("{}.id", hp)),
                },
                None => w.u001(&hp),
            }
            if let Some(n) = h.get("name") {
                match n.as_str() {
                    Some(s) if str_len_ok(s, 1, 200) && no_control(s, false) => {}
                    _ => w.u001(&format!("{}.name", hp)),
                }
            }
            unknown_members(w, h, &["id", "name"], &hp);
        }
    }
    if let Some(b) = v.get("basis") {
        enum_field(w, b, &["own", "consent", "license"], &format!("{}.basis", prefix));
        if b.as_str() == Some("license") && !manifest_has_license {
            w.u001(&format!("{}.basis", prefix));
        }
    }
    if let Some(c) = v.get("contact") {
        match c.as_str() {
            Some(s) => {
                if !(s.starts_with("mailto:") || s.starts_with("https://"))
                    || s.chars().count() > 2048
                {
                    w.u001(&format!("{}.contact", prefix));
                }
            }
            None => w.u001(&format!("{}.contact", prefix)),
        }
    }
    if let Some(r) = v.get("repackage") {
        let rp = format!("{}.repackage", prefix);
        if !is_obj(r) {
            w.u001(&rp);
        } else {
            match r.get("allowed") {
                Some(a) => bool_field(w, a, &format!("{}.allowed", rp)),
                None => w.u001(&rp),
            }
            if let Some(p) = r.get("packagers") {
                match p.as_array() {
                    Some(arr) if arr.len() <= 32 && arr.iter().all(signer_ok) => {}
                    _ => w.u001(&format!("{}.packagers", rp)),
                }
            }
            unknown_members(w, r, &["allowed", "packagers"], &rp);
        }
    }
    if let Some(e) = v.get("export") {
        let ep = format!("{}.export", prefix);
        if !is_obj(e) {
            w.u001(&ep);
        } else {
            if let Some(a) = e.get("allowed") {
                bool_field(w, a, &format!("{}.allowed", ep));
            }
            unknown_members(w, e, &["allowed"], &ep);
        }
    }
    if let Some(c) = v.get("copyright") {
        check_copyright(w, c, &format!("{}.copyright", prefix));
    }
    if let Some(n) = v.get("notice") {
        match n.as_str() {
            Some(s) if str_len_ok(s, 1, 500) && no_control(s, true) => {}
            _ => w.u001(&format!("{}.notice", prefix)),
        }
    }
    unknown_members(
        w,
        v,
        &[
            "rightsHolder",
            "basis",
            "contact",
            "repackage",
            "export",
            "copyright",
            "notice",
        ],
        prefix,
    );
}

fn node_path_ok(s: &str) -> bool {
    if !s.starts_with("content/") {
        return false;
    }
    let rest = &s["content/".len()..];
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| !seg.starts_with('.'))
        && !rest.split('/').any(|seg| seg.is_empty() && seg != rest.split('/').last().unwrap_or(""))
        || rest.ends_with('/')
}

fn check_nodes(w: &mut W, v: &Value, prefix: &str) {
    let arr = match v.as_array() {
        Some(a) => a,
        None => {
            w.u001(prefix);
            return;
        }
    };
    if arr.len() > 256 {
        w.u001(prefix);
    }
    for (i, entry) in arr.iter().enumerate() {
        let ep = format!("{}.{}", prefix, i);
        if !is_obj(entry) {
            w.u001(&ep);
            continue;
        }
        match entry.get("paths") {
            Some(p) => match p.as_array() {
                Some(paths) => {
                    let mut bad = paths.is_empty() || paths.len() > 64;
                    let mut seen: Vec<String> = Vec::new();
                    for item in paths {
                        match item.as_str() {
                            Some(s) if node_path_ok(s) => {
                                if seen.iter().any(|x| x == s) {
                                    bad = true;
                                }
                                seen.push(s.to_string());
                            }
                            _ => bad = true,
                        }
                    }
                    if bad {
                        w.u001(&format!("{}.paths", ep));
                    }
                }
                None => w.u001(&format!("{}.paths", ep)),
            },
            None => w.u001(&ep),
        }
        if let Some(ai) = entry.get("ai") {
            check_ai(w, ai, &format!("{}.ai", ep), true);
        }
        if let Some(r) = entry.get("rating") {
            check_rating(w, r, &format!("{}.rating", ep));
        }
        if let Some(r) = entry.get("rights") {
            let rp = format!("{}.rights", ep);
            if !is_obj(r) {
                w.u001(&rp);
            } else {
                if let Some(l) = r.get("license") {
                    match l.as_str() {
                        Some(s) if str_len_ok(s, 1, 256) => {}
                        _ => w.u001(&format!("{}.license", rp)),
                    }
                }
                if let Some(c) = r.get("copyright") {
                    check_copyright(w, c, &format!("{}.copyright", rp));
                }
                unknown_members(w, r, &["license", "copyright"], &rp);
            }
        }
        unknown_members(w, entry, &["paths", "ai", "rating", "rights"], &ep);
    }
}

/// The effective boolean of a permission for the loosening comparison:
/// a malformed value counts as the strictest (false), an absent one as
/// the platform default.
fn eff_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(_) => false,
        None => default,
    }
}

fn check_loosening(w: &mut W, terms: &Value) {
    let pkg_ai = terms.get("ai");
    let pkg_allowed = pkg_ai.and_then(|a| a.get("allowed"));
    let defaults = [
        ("device", true),
        ("host", true),
        ("provider", true),
        ("training", false),
        ("machineTranslation", true),
    ];
    let pkg_requires: Option<Vec<String>> = pkg_ai
        .and_then(|a| a.get("providerRequires"))
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        });
    let pkg_sources = pkg_ai.and_then(|a| a.get("answerSources"));
    let nodes = match terms.get("nodes").and_then(|n| n.as_array()) {
        Some(n) => n,
        None => return,
    };
    for entry in nodes {
        let ai = match entry.get("ai") {
            Some(a) if is_obj(a) => a,
            _ => continue,
        };
        if let Some(al) = ai.get("allowed") {
            if is_obj(al) {
                for (k, dflt) in defaults {
                    if let Some(nv) = al.get(k) {
                        let node_v = eff_bool(Some(nv), dflt);
                        let pkg_v = eff_bool(pkg_allowed.and_then(|p| p.get(k)), dflt);
                        if node_v && !pkg_v {
                            w.u002();
                        }
                    }
                }
            } else {
                // A malformed container counts strictest: never looser.
            }
        }
        if let Some(nr) = ai.get("providerRequires") {
            if let (Some(narr), Some(parr)) = (nr.as_array(), &pkg_requires) {
                let nset: Vec<String> = narr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
                if nset.len() < parr.len()
                    && nset.iter().all(|x| parr.contains(x))
                {
                    w.u002();
                }
            }
        }
        if let Some(ns) = ai.get("answerSources") {
            let node_v = match ns.as_str() {
                Some("model") => true,  // looser
                Some("work") => false,  // stricter
                Some(_) => false,       // unknown counts strictest
                None => false,
            };
            let pkg_v = match pkg_sources.and_then(|s| s.as_str()) {
                Some("model") => true,
                Some("work") => false,
                Some(_) => false,
                None => true, // platform default is model
            };
            if node_v && !pkg_v {
                w.u002();
            }
        }
    }
}

/// Validate the manifest's `terms` object (already known to be an
/// object). Problems are reported in the check order above.
pub fn check_terms(terms: &Value, manifest_has_license: bool) -> TermsOut {
    let mut w = W {
        problems: Vec::new(),
        codes: Vec::new(),
    };
    if let Some(ai) = terms.get("ai") {
        check_ai(&mut w, ai, "ai", false);
    }
    if let Some(r) = terms.get("rating") {
        check_rating(&mut w, r, "rating");
    }
    if let Some(r) = terms.get("rights") {
        check_rights(&mut w, r, "rights", manifest_has_license);
    }
    if let Some(n) = terms.get("nodes") {
        check_nodes(&mut w, n, "nodes");
    }
    unknown_members(&mut w, terms, &["ai", "rating", "rights", "nodes"], "terms");
    // Unknown top-level members are reported without the prefix.
    for p in w.problems.iter_mut() {
        if let Some(path) = p.get("path").and_then(|x| x.as_str()) {
            if let Some(rest) = path.strip_prefix("terms.") {
                p["path"] = json!(rest);
            }
        }
    }
    check_loosening(&mut w, terms);
    TermsOut {
        problems: w.problems,
        codes: w.codes,
    }
}
