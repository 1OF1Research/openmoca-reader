# Conformance result — openmoca-reader

Software: openmoca-reader (clean-room Rust implementation of
the MOCA Reader contract)
Specification: OpenMOCA 0.7
Suite: the conformance corpus at v0.7.0 (cases.json sha256
57f096ec…), run whole by the reader's own harness.

Result, 2026-12-25: **488 passed / 0 failed of 488 cases**
— package, search (lexical, dense, hybrid, store and all
backends), structure, map-time and catalogue kinds all
included. The full per-case survey is reproducible from
this repository: `cargo build --release`, then
`./target/release/run_all <corpus>/conformance out.txt`.

Standing claimed: Self-tested ("OpenMOCA 0.7 Conformant
Reader"). Verified standing is welcomed whenever the
project wishes to re-run the suite itself.
