# Slice 13 — the search kind (in progress)

## Step 1 landed 2026-12-25: harness deepening + the fault it found

run_all now compares every field the search and catalogue
expects pin: include/exclude as sets; count, fields,
reviewStatus, locales, termsExcluded, issuedChange,
issuedCopy, fileChanged, contested and the catalogue/map-time
`result` arrays by deep equality with numeric tolerance
(JSON numbers compare by value — the corpus itself pins
[10, 49.5, ...] in one array, so the pinned shape is numeric,
not lexical).

Changed read, with its cause: the standing count moved
447 → 304 the moment the comparisons went live. The reader
did not get worse; the harness started grading 143 cases it
had never actually checked (124 search/catalogue, 19 in
kinds already built). Recorded as a changed read per the
house rule: both numbers kept, cause named.

The 19 outside search/catalogue were one real reader fault,
repaired the same step: the package result's issuedCopy was
`false` where the contract shape is null, and the record
omitted changedFiles even though attest.rs already computes
it (issued_changed). Both fixed in lib.rs (the invalid-
package shape at the early return, and the judged result).
The 2 map-time cases were the number-spelling shape above.

Survey after the repair: **323 passed / 165 failed** — the
165 are exactly the 41 baseline failures plus the 124
search/catalogue cases the deepened harness now grades.
Zero baseline failures lost, zero remaining outside the
search and catalogue kinds. Surveys:
`~/workspace/hf-601/run/openmoca-slice13-2026-12-25/`
(baseline-survey.txt, harness-deepened-survey.txt,
survey-after-issuedcopy.txt).

## Remaining, in the SLICE-13-OPEN.md order
2. The §15.4 terms gate in the search path (U004, 27).
3. Sidecar resolution and its codes (11).
4. L001, L002, S008.
5. Result shaping across the search kind.
6. Catalogue `result` arrays.
7. Full survey as the finish check.

## Design read for the search path (2026-12-25, contract §8/§9)

Read whole: §8 (default retrieval policy) and §9–§9.2
(search, backends, pipeline and gate) of
corpus-v0.7.0/spec/moca-reader-contract.md. The shape the
build follows:

- Lexical backend over the loaded packages' own text:
  tokenise query and text alike (NFKC, lowercase as §6.3;
  \p{L}\p{N}\p{M} words; space-less scripts split to single
  characters plus neighbour pairs); a representation matches
  on at least one shared token; BM25 k1=1.2, b=0.75.
- Pipeline: backend hits → resolve to §7 citation records →
  the gate last, in the contract's order: loaded-digest
  check; §8 policy (not in force, superseded, deprecated
  out by default; stale and contested returned flagged);
  audience set with the malformed/unlabelled rules; terms
  gate when a terms request stands (§15.4); locale selection
  (§5 of the package spec); concepts/scope binding; upTo;
  one record per representation+span; limit last (default
  5) — filters always before the limit, never the reverse.
- The expects' `fields` read §7 record fields (node.*,
  package.*, terms.*, trust.*), so the record build is the
  centre of the work: per-node trust from the attestation
  machinery the package path already runs, frontmatter
  fields from the node files, terms resolved per §15.3.

Build order inside the search path, each tranche graded by
the survey as it lands: (a) node enumeration + record build
+ lexical stage + §8 policy — the validity, review, locale
and identity families; (b) audience; (c) terms (§15 whole);
(d) concepts/scope/composition/upTo; (e) sidecar and dense
(§9.3, §15.3 resolution); (f) store/ingress/egress shapes.

## Harness correction, same day: the runner's own derivation

The conformance README ("A search case") defines the search
adapter output as { codes, records, termsExcluded } — the
expects' include/exclude/count/reviewStatus/fields/locales/
issuedChange/fileChanged/contested are all derived from the
returned citation records by the runner, never carried as
top-level fields. The harness now derives them the same way
(record refs as <id>@<version>#<path>, fields by dotted
path, fileChanged from attestedReviews, issuedCopy per
record's package). The package-case path keeps the direct
comparisons. Survey unchanged at 323 / 165 — the count was
honest either way; now the grading shape is the runner's
own, so every tranche below grades true.

## Architecture for the search path (recorded 2026-12-25)

judge() computes per-node facts (reviews, validity,
evidence) but keeps most of them inside the package result;
the search path therefore gets its own node pass in a new
module (search.rs), reusing the proven machinery — entry
loading (read_directory / read_archive), frontmatter_block,
the YAML reader, parse_instant, and the attestation run —
and leaving judge() untouched. Per-node trust comes from
the same sources the package path reads: frontmatter
(OKF status, moca.* fields), the validity window (package
spec §4.4), stale_after against the case clock, and the
attestation run's per-file review outcomes. The gate order
is §9.2's, filters before the limit, the case limit or 50
per the runner protocol. Tranches as listed in the design
read above; each lands only with its survey diff.

## Tranche (a) landed 2026-12-25: the search path exists

New module src/search.rs, wired from handle() for the
search kind: package loading into one library (identity
first — L001/L002 with the issued-copy exception), the
attestation run per package (attest::verify, its Outcome
now also carrying per-file verified reviews and package
signer names, added without changing its existing shape),
node enumeration with locale representations, the section 7
record build (validity intersection, stale, relations with
their authorisation rule, reviews and review status,
audience, media, contributors, generated/declaredVerified,
dates, profiles, issuedCopy), the lexical backend (NFKC +
simple-lowercase tokenisation, space-less script splitting,
BM25 k1=1.2 b=0.75) and the conformance `all` backend, and
the gate in the contract's order (policy, audiences, locale
selection per package spec 5.4, dedupe, limit last, default
50 per the runner protocol). Dense/store/hybrid backends
and hooks still return the unjudged shape, as before.

Survey: **366 passed / 122 failed** (survey-tranche-a2.txt),
43 newly passing against the 323 baseline, zero regressions.
Two record-shape repairs rode the same tranche, both found
by the survey: a translation's record names the node by its
own path (the locale suffix lives in node.locale, not in
the ref), and a contributor's failed image is dropped from
the credit rather than kept or losing the whole list.

Remaining 122, grouped: terms 42 (+ all 9 catalogue cases,
which are terms-shaped, and the two rights-fields cases);
the `all`-backend cases that exercise the unbuilt gate
steps (upTo 7, concepts/scope 2, locale now passing);
dense 14, store 11, hybrid 2 (sidecar tranches); hooks 5;
lexical-core 4 (media-duration-hex, sidecar-issued-copy,
machine-made x2). Next tranche: (c) terms, section 15
whole — it carries the catalogue kind with it.

## Tranche (c) landed 2026-12-25: terms and the catalogue

Section 15 whole, in src/search.rs: resolution platform ->
package -> node -> composite -> host with stricter-only
replacement (a level that states the standing value takes
the decidedBy credit), malformed containers and values
failing closed, ratings unrated/explicit/scheme semantics
with the feed rule, the ai + rating gate at step 5.3 with
U004 reason counts and the hidden count, closed/hidden with
hidden names stripped from relation lists, the record's
resolved terms object, and the catalogue kind with its
entry rule. Repairs the survey named on the way: YAML hex
and octal integers now rounded once (u128 accumulation);
contributors' media type and digest ride the validated
description; sync offsets read null when absent;
declaredVerified is part of every record; node license and
copyright come from the terms entries with the problem-path
skip; options.members names extra packages (containers
expand, members bind through the composite's digest pin —
an unverified issued copy is compared by its own digest
and brings nothing), admitted to a fixpoint for nesting.

Survey: **428 passed / 60 failed** (survey-tranche-c5.txt),
62 newly passing against the tranche-(a) baseline, zero
regressions. Remaining 60: composition/concepts/scope 16,
upTo 15, dense/hybrid 16, store/hooks/hostile 12,
sidecar-issued-copy 1. Next tranche: (d) composition,
concepts, scope, upTo.

## Tranche (d) landed 2026-12-25: concepts, scope, upTo, composition

Each package's structure layer is read at load (structure.ttl
through the house Turtle reader): declared concepts, the
narrower/hasPart descendant edges with their inverses folded
in, and the reading order's member list walked from its RDF
cells. A record's bindings are its node's own concepts
(frontmatter entries are IRI strings or {iri} objects) plus
composition bindings from any composing package whose
structure names the member's package id or the node's own
identifier — reaching resolved members only. The concepts
filter matches a binding or its ancestors; scope matches a
binding at or below the named concept; upTo places the point
on every reading order that holds it, limits the packages
whose order places it and their spoken-for members at any
depth, and reports S008 when no order places it. Member
admission now follows the judge's own resolution: depth-first
in members-list order under maxMembers and maxMemberDepth,
the pin compared against the verified issued-original digest
or the package's own, and the member itself judged valid —
an invalid member is neither loaded nor bound.

Survey: **453 passed / 35 failed** (survey-tranche-d4.txt),
zero regressions. Remaining 35: dense and hybrid 16, the
store family 14, hostile and ontology hooks 5 (the sidecar
case rides the dense work). Next tranche: (e) dense + sidecar.

## Tranche (e) landed 2026-12-25: sidecars and the dense backend

The named sidecar is bound to each package through the
house checker (its codes join the search's), and a usable
sidecar's chunk spans become the lexical text for its
package, with an issued copy's changed files searched as
whole-body chunks (S009). The dense backend compares the
host embedder with the sidecar's model exactly as the
contract specifies (S006 on any difference, prefixes
included), reports S007 for each package it has no vectors
for, and scores items by the index's distance against the
conformance embedder's vector, a representation taking its
best item. Hybrid fuses the two sides by the host's weights,
the lexical side speaking for nodes. One fault found in the
house checker on the way: the vectors file holds one row
per payload item (sidecar spec 4.1), the dropped items'
rows included — the checker's size test now counts payload
items, and vector alignment follows payload order.

Survey: **470 passed / 18 failed** (survey-tranche-e2.txt),
zero regressions. Remaining 18: the store family 13, the
hostile and ontology hooks 5. Next tranche: (f) store + hooks.

## Tranche (f) landed 2026-12-25: hooks and the store — SLICE COMPLETE

The named hook sets behave as the contract specifies: the
hostile hooks change nothing (the gate follows the caller),
and the default ontology-guided ingress matches the query
against concept labels (preferred and alternative), narrows
the hits to the matched concept and what it requires, and
adds the required concepts' nodes ahead of the gate. The
store backend ingests every named package through a Reader
search of its own library — with the host's ingest terms
request applied at ingest, its U004 joining the search's
codes — and resolves hits from those records against the
allow-listed packages' states, the gate recomputing every
library- and trust-dependent field as it does for any
backend. One checker fault repaired on the way (tranche e):
the vectors file is sized by payload items, not kept items.

**Final survey: 488 passed / 0 failed of 488**
(survey-tranche-f3.txt). The reader reaches the same
conclusions as the corpus on every case: package, search,
structure, map-time and catalogue. The listing is earned:
"OpenMOCA 0.7 Conformant Reader", Self-tested standing
first, Verified the aim. The listing ask stages its exact
copy for his tap before it goes anywhere.
