// Adapter entry point: reads one JSON object on stdin
// ({ "root": ..., "case": { ... } }) and writes one JSON object to stdout,
// per the OpenMOCA conformance adapter contract.
use std::io::Read;

fn main() {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        std::process::exit(2);
    }
    let input: serde_json::Value = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(_) => std::process::exit(2),
    };
    let out = openmoca_reader::handle(&input);
    println!("{}", serde_json::to_string(&out).unwrap());
}
