# openmoca-reader

A clean-room Reader for OpenMOCA 0.7, written in Rust. It
opens MOCA packages and reaches the conclusions the
specification's Reader contract sets out: package validity
and diagnostics, attestation and review standing, search
across the lexical, dense, hybrid, store and all backends
with the full gate (policy, audience, creators' terms,
locale, concepts, scope and reading-order limits), package
structure, map-time and the catalogue.

Conformance: 488 of 488 cases in the public corpus
(v0.7.0) — see RESULTS.md. Run it yourself:

```sh
cargo build --release
./target/release/run_all <corpus>/conformance out.txt
./target/release/openmoca-reader < case.json
```

The reader binary takes one JSON request per run on stdin:
`{"root": <corpus dir>, "case": {…}}`, and answers with the
result JSON on stdout.
