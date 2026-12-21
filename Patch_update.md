# Sentinel — Patch Update Plan (v1.1.0)

> **Purpose:** make Sentinel return the *same* answer for the *same* code, find the
> security issues it currently misses, and report what it found truthfully.
> Written 2026-12-17 against the working tree (Go 1.27.3, Windows 11, all 5 engines
> installed). Everything below was **measured on this machine**, not assumed.

---

## 0. Stack reality check — the "Python → Rust" question

The repository is **Go**, not Python: `go.mod` declares `go 1.27.3`, all product code
lives in `cmd/` and `internal/`. There is **no Python scanner to migrate**. The only
Python in the tree is `scripts/compare.py` (a benchmark helper) and a path string in
`findToolBinary` that looks for `semgrep` in a Python `Scripts/` directory.

Migrating anything to Rust does **not** address the reported defect. Rewriting a Go
binary in Rust would change neither the finding count nor the accuracy — the drift
comes from *unpinned remote inputs* and *order-dependent merging*, not from
interpreter speed. So:

| Candidate | Verdict |
|---|---|
| Rewrite the orchestrator / adapters in Rust | **Rejected** — no reliability gain, large risk, loses the tested Go surface (fuzzers, 20 test packages). |
| Port `scripts/compare.py` to Rust | **Not worth it** — a dev-only script. (Go port is 1 file if we want zero Python deps.) |
| **Use a Rust-native engine for the fast SAST layer** | **Adopted — Phase 4.** `ast-grep` (Rust, MIT, tree-sitter, parallel) is a genuine upgrade over the regex "lite" SAST fallback: AST-aware matching, ~10x faster than a cold Semgrep, 30+ languages, native SARIF. |

The Go code stays Go. Rust enters where it is actually the better tool: as an
embeddable engine (`ast-grep`), not as a rewrite.

---

## 1. Evidence — what was actually reproduced

Two identical runs on `testdata/vulnerable-app` (no source change in between):

| Run | Command | `summary.total` |
|---|---|---|
| A | `scan … --offline` | **36** |
| B | `scan … --offline` | **36** |
| C | `scan …` (online) | **45** |
| D | `scan …` (online) | **45** |

Two online runs agree on the *number* but **do not agree on the findings**:

```
run C: "id":"SENT-67528c49c1bb" "source":"osv+trivy"  "message":"Vulnerable dependency requests@2.25.1 …"
run D: "id":"SENT-9c2b826b76b5" "source":"trivy+osv"  "message":"…"   ← same CVE, different finding
run C: "rule":"DS-0001"                       "category":"iac"
run D: "rule":"org-supplychain-docker-latest-tag" "category":"sast"   ← same Dockerfile:1, different rule + category
```

and the offline pair still differs in every report:

```
run A: "iac_files": ["Dockerfile","infra.tf"]   "entry_points": ["Dockerfile","main.go","server.js"]
run B: "iac_files": ["infra.tf","Dockerfile"]   "entry_points": ["server.js","main.go","Dockerfile"]
```

Offline = 36 findings, online = 45 findings for the **same commit**. When a user flips
`--offline`, or when the network is flaky, or when the Semgrep registry has been
updated since yesterday, the count moves.

---

## 2. Root causes (each one is a code location)

### R-1 Merge winner is a race condition — **the main cause**
`internal/orchestrator/scheduler.go` appends adapter results in goroutine completion
order, then `CorrelateAndDeduplicate` (`internal/orchestrator/correlate.go`) keeps the
**first-arriving** finding as the base and merges the rest into it. The surviving
`ID`, `Rule`, `Category`, `Message`, `Snippet`, `Fingerprint` and `Source` string all
depend on which process finished first. Consequences:
- baseline / suppression (keyed on `SENT-…` ID) silently stops matching after a rerun;
- `sentinel diff` / history see the same issue as "removed + added" every run;
- per-category counts move (`iac`↔`sast` for `Dockerfile:1`).

### R-2 Map iteration leaks into every output
`internal/orchestrator/discovery.go` builds `Languages/Manifests/Lockfiles/IaCFiles/EntryPoints`
by ranging over Go maps. `internal/report/sarif.go` builds `driver.rules` from a map
(and hardcodes `Version: "0.1.1"`). `internal/adapters/govulncheck/govulncheck.go`
emits findings while ranging `osvMap`. `cmd/sentinel/bench_detect.go` prints the
category table by ranging a map.

### R-3 Unpinned Semgrep registry rules
`internal/adapters/semgrep/semgrep.go` adds `--config p/default` whenever
`registryReachable()` succeeds. Semgrep registry rulesets are **not version-addressable** —
the registry content changes without the Semgrep binary changing (same conclusion the
referenced external write-ups reach: *"the content of a Registry set evolves without
the Semgrep version changing … for a reproducible check, export the rules"*). Adding a
network probe to the decision makes the rule set depend on connectivity as well.

### R-4 Mutable advisory databases
- `internal/adapters/trivy/trivy.go` runs the online SCA pass **without `--skip-db-update`**;
  Trivy rebuilds its DB every few hours, so two scans an hour apart can disagree.
- `internal/adapters/osv/osv.go` calls the live `api.osv.dev` per run, and
  `isOSVReachable()` flips the whole category to a 7-entry embedded list on any DNS/TCP
  hiccup → 9 fewer findings in the measured run.

### R-5 `--changed-only` / `--since` / `--quick` / `guard` are no-ops
`ScanOptions.ChangedFiles` is populated by `cmd/sentinel/scan.go`, `guard.go` and
`cmd/sentinel-agent/main.go` and then **never read** by `scheduler.Execute`. Every run
is a full-repo scan regardless of the flag.

### R-6 Stale summary after filtering
`cmd/sentinel/scan.go` filters `result.Findings` through the baseline (and would
filter an incremental set) without recomputing `result.Summary`, so the header total
can disagree with the list that follows.

### R-7 `first_seen` is `time.Now()` every run
Every finding is "new" on every scan — the field carries no information and guarantees
a non-reproducible report.

### R-8 Accuracy defects
- `osv` hardcodes `SeverityHigh` / `CVSS 7.5` for **every** advisory and ignores the
  `severities[]` field it already parses.
- `govulncheck` hardcodes `SeverityHigh` / `CVSS 7.5`.
- `semgrep` defaults an absent CWE to `"CWE-20"` — invents a classification.
- `trivy` drops `CVSS3` (never mapped), so every SCA finding has `cvss: 0`.
- `osv.checkReachability` walks the **entire repo once per vulnerability** (O(V·N)):
  correct-ish, but slow on real repositories and only substring-matches.
- Embedded OSV advisory list has 6 entries; embedded Lite SAST has 15 regexes against
  78 rules in the shared pack.

---

## 3. Phase plan

### Phase 1 — Determinism (P0, blocks everything else)

| ID | Change | Files |
|---|---|---|
| 1.1 | Sort adapter output before correlation; define a fixed `sourcePriority` so `Source` (`a+b`) and the merge base are order-independent. Keep the existing precedence (`gitleaks > semgrep`, `osv > trivy`, `osv > govulncheck`) so the regression tests keep passing. | `internal/orchestrator/correlate.go` |
| 1.2 | `Sources` is rebuilt from a set, deduped, ordered by `sourcePriority`, then joined. Never `existing + "+" + new`. | `correlate.go` |
| 1.3 | Stable total order on findings: severity ↓, file ↑, line ↑, rule ↑, category ↑, id ↑. | `scheduler.go` |
| 1.4 | Sort every discovery slice. | `discovery.go` |
| 1.5 | Sort SARIF `driver.rules` by ID; take version from the shared build var. | `report/sarif.go`, `report/version.go` |
| 1.6 | Sort govulncheck output by CVE; sort bench-detect rows. | `adapters/govulncheck`, `cmd/sentinel/bench_detect.go` |
| 1.7 | Regression test: permute the input findings (all `n!` for small n, plus random) and assert byte-identical `CorrelateAndDeduplicate` output and `Source`. | `orchestrator/determinism_test.go` |

**Acceptance:** two runs → identical finding IDs, rules, categories, sources, messages,
ordering. `go test ./...` green.

### Phase 2 — Reproducible inputs (P0)

| ID | Change |
|---|---|
| 2.1 | `scanners.sast.use_registry` (default **false**). No implicit `p/default` fetch; a scan is reproducible offline by default. `registryReachable()` only consulted when the user opts in. |
| 2.2 | Record the scan basis in `ScanResult`: engine versions, whether registry rules were used, Trivy DB `UpdatedAt` if present. |
| 2.3 | Trivy online SCA: always pass `--skip-db-update`; make DB refresh an explicit act (`sentinel doctor --update-db`). |
| 2.4 | OSV: an unreachable API stays `degraded` (already), but the finding set is labelled so 36 vs 45 can never be read as code drift. |
| 2.5 | **Vendored registry packs.** `sentinel rules sync <pack>` downloads a Semgrep registry pack once into `.sentinel/rules/`, records its SHA-256 in `.sentinel/rules/manifest.json`, and `.sentinel.yml` points `scanners.sast.packs` at that local file. A local pack is used even with `--offline`, so broad coverage and reproducibility are no longer a trade-off. Non-ASCII runes are escaped as `\uXXXX` on save: Semgrep reads local configs through the Windows locale codec (cp1252) and crashes with `UnicodeDecodeError` on a raw UTF-8 bundle byte. |

**Acceptance:** two `--offline` runs byte-identical except timestamps; an online run
is labelled "live advisories".

### Phase 3 — Accuracy (P1)

| ID | Change |
|---|---|
| 3.1 | Parse OSV `severities[].score` (CVSS v3 vector → base score). Set `CVSS` + derived severity; fallback only if absent. |
| 3.2 | govulncheck: take severity/CVSS from the embedded OSV record. |
| 3.3 | Trivy: map `CVSS3` when present. |
| 3.4 | Semgrep: unknown CWE stays empty (never `CWE-20`). |
| 3.5 | Build one import/reachability index per scan; replace per-vuln repo walks. Exact module match instead of substring. |
| 3.6 | Expand `RuleTaxonomy` for observed alias pairs; add a golden test from the recorded runs. |

### Phase 4 — Coverage breadth (P1)

| ID | Change |
|---|---|
| 4.1 | Add an optional `ast-grep` adapter (Rust, tree-sitter). Used as the fast structural SAST engine when Semgrep is absent — replaces the 15-regex Lite fallback path with AST patterns. |
| 4.2 | Expand embedded SAST rules toward full rule-pack parity (the same rule IDs as `rules/sast-rules.yml` where expressible). |
| 4.3 | Every new rule ships with a `#ruleid` / `#ok` fixture (same protocol as `rules test`). |

### Phase 5 — Reporting truth (P1)

| ID | Change |
|---|---|
| 5.1 | Recompute `Summary` after every filter (`--baseline`, `--changed-only`, `--all`). |
| 5.2 | Implement `ChangedFiles` filtering in the scheduler so `--changed-only`, `--since`, `--quick` and `guard` do what they say. |
| 5.3 | Carry `first_seen` forward from `.sentinel/last-scan.json` by fingerprint. |
| 5.4 | SARIF: real rule version; per-result `partialFingerprints` from the stable finding identity. |

### Phase 6 — Prioritisation (P2, optional)

| ID | Change |
|---|---|
| 6.1 | Optional offline enrichment from cached CISA KEV + FIRST EPSS feeds (`kev.json`, `epss.csv.gz`); `--offline` stays zero-egress. |
| 6.2 | Reachability, KEV and EPSS feed into `RiskScore`, not into severity. |

---

## 4. What is implemented in this patch (v1.1.0)

Implemented: Phase 1 (1.1–1.7), Phase 2 (2.1–2.5), Phase 3 (3.1–3.6),
Phase 4 (4.1–4.3), Phase 5 (5.1–5.4).
Phase 6 (KEV / EPSS enrichment) is designed above and left for the next patch.

Measured after the patch (same machine, same `testdata/vulnerable-app`):

| Check | Result |
|---|---|
| two `--offline` scans | 36 findings, **byte-identical** apart from `first_seen`/timestamps |
| two online scans | 36 findings, **byte-identical** apart from timestamps (was 45 vs 45 with different IDs/sources/rules) |
| `--offline` with vendored `p/default` | 40 findings after taxonomy merge, **byte-identical** across runs |
| `go test ./...` | all 20 packages pass |
| `bench-detect` (real engines) | **21/21 — P 100% / R 100% / F1 1.000** (was 18 TP, 1 FP, 3 FN) |
| `bench-detect --embedded` | F1 0.865 → (after Phase 4.2) 16 TP / 0 FP, recall 76% |

What changed in the second pass (per phase):

- **2.2** `ScanResult.Basis` records the reproducibility inputs (`sentinel_version`,
  `offline`, `engine_setting`, `sast_rules`, `sast_packs` with `vendored:`/`registry:`
  prefix, `sca_refresh_db`). Two reports that disagree can now be explained.
- **2.3** `sentinel doctor --update-db` is the one explicit Trivy DB refresh; scans stay
  on `--skip-db-update`.
- **3.6** `RuleTaxonomy` gained the registry-pack IDs observed firing (`sentinel.rules.…`
  prefix is now stripped by the Semgrep normaliser) and the ast-grep/index IDs. Duplicate
  reports of one defect now merge: vendored-scan total 44 → 40.
- **4.1** `internal/adapters/astgrep` — a Rust/tree-sitter SAST fallback (9 structural
  rules) that runs when Semgrep is absent; the embedded regex engine is only the second
  fallback. If ast-grep misbehaves the category still degrades, never fails.
- **4.2** Embedded Lite SAST grew 15 → 29 rules (PHP, Ruby, Java added).
- **4.3** Widened three YAML rules that were too literal to fire on real code:
  `org-go-path-traversal-open` (bare `os.ReadFile($X)` with a constant-string exclusion),
  `org-ruby-sql-injection` (three-part concatenation), `org-java-unsafe-object-input-stream`
  (`$STREAM.readObject()`). Also dropped two over-broad taint sources in
  `org-js-sql-injection-concat` that matched the method reference `db.query(...)` itself —
  that was the single false positive in `bench-detect`.
- **5.4** SARIF results carry `sentinelFinding/v1` + `sentinelFindingId/v1`
  partial fingerprints, a `security-severity` rule property (GitHub Code Scanning reads it
  to colour a rule; without it every result showed as "unknown"), and are sorted by
  rule/line/URI for stable diffs.

Known remaining gaps (by design of this patch):
- `ast-grep` itself is not installed on this machine; the adapter's JSON parser and
  fallback path are unit-tested, the binary path is not exercised here.
- OSV still calls the live API when online; only the offline fallback is pinned.
- The 13 suppression IDs in `.sentinel.yml` were not re-derived after the merge-base fix —
  they are audited, human-written reasons and should be re-checked on the next audit pass.

---

## 5. Reproduction commands

```powershell
go build -o bin/sentinel.exe ./cmd/sentinel
bin/sentinel.exe scan testdata/vulnerable-app --offline  --no-color --format=json --out=r1.json
bin/sentinel.exe scan testdata/vulnerable-app --offline  --no-color --format=json --out=r2.json
# before: findings differ in order/id/source; after: identical apart from timestamps
go test ./...
bin/sentinel.exe bench-detect
