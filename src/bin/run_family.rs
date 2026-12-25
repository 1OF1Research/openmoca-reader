// Slice-1 family harness: feeds the named family of package cases from the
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

const FAMILY: &[&str] = &[
    "valid-minimal",
    "valid-hidden-entries",
    "log-heading-in-fence",
    "log-heading-cr",
    "log-heading-line-separator",
    "manifest-invalid-utf8",
    "manifest-duplicate-key",
    "attestations-as-file",
    "valid-archive",
    "archive-escaped-paths",
    "target-not-found",
    "target-no-manifest",
    "archive-name-not-utf8",
    "archive-empty-segment",
    "archive-dot-segment",
    "archive-nul-name",
    "archive-bzip2",
    "archive-stored-size",
    "archive-duplicate-entry",
    "archive-symlink",
    "valid-noncharacter-path",
    "path-collision-nfc",
    "path-collision-case",
    "path-collision-simple-lowercase",
    "valid-dotted-i",
];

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
        if !FAMILY.contains(&id) {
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
