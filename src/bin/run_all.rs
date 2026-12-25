// Full-corpus harness: every case in cases.json, same comparison rules as run_family.
// pinned corpus through the adapter as a subprocess (one JSON object in, one
// JSON object out per case, the conformance adapter contract), compares the
// fields each case's expectation pins — valid, the exact code set, the exact
// capability set, digest (with SAME:<case id> resolved from an earlier
// case's result), distribution — and prints one line per case.
//
// Usage: run_family <conformance-dir> [results-out.txt]

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};


/// Deep equality with numeric tolerance: JSON numbers compare by
/// value, so a pinned integer 10 and a computed 10.0 are the same
/// moment. The corpus itself mixes both spellings in one array
/// (the map-time result pins [10, 49.5, ...]); every other shape
/// compares exactly.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(fx), Some(fy)) => fx == fy,
            _ => x == y,
        },
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| json_eq(x, y))
        }
        (Value::Object(xs), Value::Object(ys)) => {
            xs.len() == ys.len()
                && xs.iter().all(|(k, x)| ys.get(k).map(|y| json_eq(x, y)).unwrap_or(false))
        }
        _ => a == b,
    }
}

fn sorted_strings(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = args.get(1).expect("usage: run_family <conformance-dir>");
    let root_abs = std::fs::canonicalize(root).unwrap();
    let cases_text = std::fs::read_to_string(root_abs.join("cases.json")).unwrap();
    let cases_doc: Value = serde_json::from_str(&cases_text).unwrap();
    let cases = cases_doc.get("cases").unwrap().as_array().unwrap();

    let adapter = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("openmoca-reader");

    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut report = String::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    for case in cases {
        let id = case.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if false {
            continue;
        }
        let input = serde_json::json!({
            "root": root_abs.to_string_lossy(),
            "case": case,
        });
        let mut child = Command::new(&adapter)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn adapter");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let result: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
        if let Some(d) = result.get("digest").and_then(|v| v.as_str()) {
            digests.insert(id.to_string(), d.to_string());
        }

        let expect = case.get("expect").cloned().unwrap_or(Value::Null);
        let mut problems: Vec<String> = Vec::new();
        if let Some(ev) = expect.get("valid") {
            if result.get("valid") != Some(ev) {
                problems.push(format!(
                    "valid: expected {}, got {}",
                    ev,
                    result.get("valid").cloned().unwrap_or(Value::Null)
                ));
            }
        }
        if let Some(ec) = expect.get("codes") {
            let (e, g) = (sorted_strings(ec), sorted_strings(result.get("codes").unwrap_or(&Value::Null)));
            if e != g {
                problems.push(format!("codes: expected {:?}, got {:?}", e, g));
            }
        }
        if let Some(ec) = expect.get("capabilities") {
            let (e, g) = (
                sorted_strings(ec),
                sorted_strings(result.get("capabilities").unwrap_or(&Value::Null)),
            );
            if e != g {
                problems.push(format!("capabilities: expected {:?}, got {:?}", e, g));
            }
        }
        if let Some(ed) = expect.get("digest").and_then(|v| v.as_str()) {
            let want = if let Some(other) = ed.strip_prefix("SAME:") {
                digests.get(other).cloned().unwrap_or_default()
            } else {
                ed.to_string()
            };
            let got = result
                .get("digest")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if want != got {
                problems.push(format!("digest: expected {}, got {}", want, got));
            }
        }
        if let Some(ed) = expect.get("distribution") {
            if result.get("distribution") != Some(ed) {
                problems.push(format!(
                    "distribution: expected {}, got {}",
                    ed,
                    result.get("distribution").cloned().unwrap_or(Value::Null)
                ));
            }
        }
        // Slice 13 harness deepening: the fields the search and
        // catalogue expects pin. A search result carries citation
        // records; the runner derives every pinned field from
        // them (conformance README, "A search case"): include and
        // exclude speak about which node refs the records carry,
        // count is the record count, and reviewStatus, locales,
        // fields, issuedChange, fileChanged and contested are
        // read off each record by its ref. A result without
        // records (a package case) compares the fields directly.
        let records = result.get("records").and_then(|v| v.as_array());
        if let Some(recs) = records {
            let mut refs: Vec<String> = Vec::new();
            let mut by_ref: BTreeMap<String, &Value> = BTreeMap::new();
            for r in recs {
                let pkg = r.get("package").cloned().unwrap_or(Value::Null);
                let node = r.get("node").cloned().unwrap_or(Value::Null);
                let refr = format!(
                    "{}@{}#{}",
                    pkg.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    pkg.get("version").and_then(|v| v.as_str()).unwrap_or(""),
                    node.get("path").and_then(|v| v.as_str()).unwrap_or("")
                );
                refs.push(refr.clone());
                by_ref.insert(refr, r);
            }
            if let Some(ev) = expect.get("include") {
                for want in ev.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                    let w = want.as_str().unwrap_or("");
                    if !refs.iter().any(|x| x == w) {
                        problems.push(format!("include: {} not returned", w));
                    }
                }
            }
            if let Some(ev) = expect.get("exclude") {
                for bad in ev.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                    let b = bad.as_str().unwrap_or("");
                    if refs.iter().any(|x| x == b) {
                        problems.push(format!("exclude: {} was returned", b));
                    }
                }
            }
            if let Some(ev) = expect.get("count") {
                if ev.as_u64() != Some(recs.len() as u64) {
                    problems.push(format!(
                        "count: expected {}, got {}",
                        ev,
                        recs.len()
                    ));
                }
            }
            // Per-ref maps: reviewStatus, locales, issuedChange,
            // fileChanged, contested, and the dotted-path fields.
            let per_ref: Vec<(&str, Vec<&str>)> = vec![
                ("reviewStatus", vec!["trust", "reviewStatus"]),
                ("locales", vec!["node", "locale"]),
            ];
            for (key, path) in per_ref {
                if let Some(ev) = expect.get(key).and_then(|v| v.as_object()) {
                    for (refr, want) in ev {
                        let got = by_ref.get(refr).and_then(|r| {
                            let mut cur = *r;
                            for seg in &path {
                                cur = cur.get(seg)?;
                            }
                            Some(cur.clone())
                        });
                        if got.as_ref() != Some(want) {
                            problems.push(format!(
                                "{}: for {} expected {}, got {}",
                                key,
                                refr,
                                want,
                                got.unwrap_or(Value::Null)
                            ));
                        }
                    }
                }
            }
            for key in ["issuedChange", "fileChanged", "contested"] {
                if let Some(ev) = expect.get(key).and_then(|v| v.as_object()) {
                    for (refr, want) in ev {
                        let got = by_ref.get(refr).map(|r| match key {
                            "issuedChange" => r
                                .get("node")
                                .and_then(|n| n.get("issuedChange"))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            "fileChanged" => r
                                .get("trust")
                                .and_then(|t| t.get("attestedReviews"))
                                .and_then(|v| v.as_array())
                                .map(|arr| {
                                    arr.iter().any(|rv| {
                                        rv.get("fileChanged").and_then(|v| v.as_bool())
                                            == Some(true)
                                    })
                                })
                                .unwrap_or(false),
                            _ => r
                                .get("trust")
                                .and_then(|t| t.get("contested"))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                        });
                        if got != want.as_bool() {
                            problems.push(format!(
                                "{}: for {} expected {}, got {:?}",
                                key, refr, want, got
                            ));
                        }
                    }
                }
            }
            if let Some(ev) = expect.get("fields").and_then(|v| v.as_object()) {
                for (refr, fields) in ev {
                    if let Some(fobj) = fields.as_object() {
                        for (dotted, want) in fobj {
                            let got = by_ref.get(refr).and_then(|r| {
                                let mut cur = *r;
                                for seg in dotted.split('.') {
                                    cur = cur.get(seg)?;
                                }
                                Some(cur.clone())
                            });
                            let ok = match (&got, want) {
                                (Some(g), w) => json_eq(g, w),
                                (None, w) => w.is_null(),
                            };
                            if !ok {
                                problems.push(format!(
                                    "fields: for {} field {} expected {}, got {}",
                                    refr,
                                    dotted,
                                    want,
                                    got.unwrap_or(Value::Null)
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(ev) = expect.get("issuedCopy") {
                for r in recs {
                    let got = r
                        .get("package")
                        .and_then(|p| p.get("issuedCopy"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    if !json_eq(&got, ev) {
                        problems.push(format!(
                            "issuedCopy: expected {}, got {}",
                            ev, got
                        ));
                        break;
                    }
                }
            }
        }
        for key in ["include", "exclude"] {
            if records.is_some() {
                continue;
            }
            if let Some(ev) = expect.get(key) {
                let (e, g) = (
                    sorted_strings(ev),
                    sorted_strings(result.get(key).unwrap_or(&Value::Null)),
                );
                if e != g {
                    problems.push(format!("{}: expected {:?}, got {:?}", key, e, g));
                }
            }
        }
        for key in [
            "count",
            "fields",
            "reviewStatus",
            "locales",
            "termsExcluded",
            "issuedChange",
            "issuedCopy",
            "fileChanged",
            "contested",
            "result",
        ] {
            // With records present, the per-record derivation
            // above already graded these; only the top-level
            // termsExcluded and result compare here.
            if records.is_some() && key != "termsExcluded" && key != "result" {
                continue;
            }
            if let Some(ev) = expect.get(key) {
                let matches = match result.get(key) {
                    Some(gv) => json_eq(gv, ev),
                    None => false,
                };
                if !matches {
                    problems.push(format!(
                        "{}: expected {}, got {}",
                        key,
                        ev,
                        result.get(key).cloned().unwrap_or(Value::Null)
                    ));
                }
            }
        }

        if problems.is_empty() {
            passed += 1;
            report.push_str(&format!("PASS {}\n", id));
        } else {
            failed += 1;
            report.push_str(&format!("FAIL {} — {}\n", id, problems.join("; ")));
        }
    }

    report.push_str(&format!(
        "family: {} passed, {} failed, {} total\n",
        passed,
        failed,
        passed + failed
    ));
    print!("{}", report);
    if let Some(out_path) = args.get(2) {
        std::fs::write(out_path, &report).unwrap();
    }
    if failed > 0 {
        std::process::exit(1);
    }
}
