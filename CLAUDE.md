# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

HelvetiScan scans, maps, and risk-scores the entire Swiss `.ch` domain namespace (HTTP, DNS, TLS, ports, SMTP,
WHOIS, CVEs). It is a single Rust CLI binary (`helvetiscan`) that writes everything into one SQLite database
(`data/domains.db`). A secondary Bun/JS pipeline (`web/`, `src/process/`) converts that data into Arrow/Parquet
for a force-graph dataviz frontend, and `website/` is a static marketing/report site deployed separately.

## Commands

### Rust CLI (main product)
```bash
cargo build --release            # release binary at target/release/helvetiscan
cargo test                       # unit tests + one live e2e test (sample_domains_e2e_scan, hits the network)
cargo test sanitize_domain       # run a single test by name (substring match)
cargo test --lib -- --skip e2e   # skip the network-dependent e2e test

cargo run -- init                          # populate domains.db from data/sorted_domains.txt
cargo run -- --domain example.ch           # run all scan modules against one domain
cargo run -- scan / dns / tls / ports / subdomains / smtp-check
cargo run -- full                          # full pipeline: parallel scans -> post-processing -> benchmark
cargo run -- show --domain example.ch      # dump every table's row for one domain
```
Every scan subcommand accepts `--db`, `--domain` (single-domain mode), `--concurrency`, and
`--retry-errors <kind>` (re-scan rows whose `error_kind` matches, e.g. `timeout`).

### Bun/JS dataviz pipeline
```bash
bun run convert   # src/process/csv-to-arrow.js — CSV -> Arrow for the frontend
bun run serve     # web/serve.js — static file server (serves .arrow/.parquet as raw bytes)
```

## Architecture

### The CLI: one crate, one binary, per-module files
`src/main.rs` defines the `clap` CLI and dispatches to sibling modules — one file per scan type
(`http_scan.rs`, `dns_scan.rs`, `tls_scan.rs`, `ports_scan.rs`, `smtp_check.rs`, `subdomains.rs`,
`email_security.rs`, `cve.rs`, `classify.rs`, `sovereignty.rs`, `benchmark.rs`, `geocode.rs`). `ports_scan.rs`
runs a non-intrusive SSH `none`-auth probe (`ssh_probe.rs`, via `russh`) on open OpenSSH port-22 hosts to record
`ssh_password_auth`/`ssh_fingerprint` (for *sshole / CVE-2026-123158; it never attempts auth). `shared.rs` holds
common row structs, the `ErrorKind`/`ScanStatus` enums, the async DNS resolver, SQL escaping helpers, and the
progress-bar/reporter machinery. `schema.rs` owns all `CREATE TABLE`/`CREATE VIEW` DDL and runs on every DB open.

Every scan module follows the same shape:
```rust
pub(crate) async fn cmd_xxx(
    args: XxxArgs,
    cancel_rx: Option<watch::Receiver<bool>>,   // cooperative cancellation (used by `full`)
    progress: Option<Arc<Progress>>,             // shared counters (used by `full`'s live reporter)
) -> Result<()>
```
It loads domains missing the corresponding `_at`/status column, fans out over `tokio` with a bounded
`--concurrency`, and flushes results back to SQLite in batches. The reader/dispatcher/shutdown half is shared:
`feed` + `dispatch` + `finish_stage` in `shared.rs`. Rules it enforces, model-checked in `specs/tla/`: every task
has a wall-clock cap, an interrupted stage returns `Err` (exit 0 makes `monthly.sh` mark it `.done`; exception: `ports`/`subdomains` items that hit the cap are
reported on stderr and stay pending, without failing the stage), and a
"scanned at" marker commits in the same transaction (`shared::atomic`) as the rows it vouches for. When `cmd_xxx` is invoked standalone it
creates its own `Progress`/cancellation defaults; `full` wires in shared ones so all modules report through
one multi-line progress display and one error-rate supervisor.

`full` skips a Phase-1 module that fails or the supervisor cancels, and a Phase-2/3 step that fails,
and finishes the rest (exit 0, so `monthly.sh` carries on); the skipped step's domains stay pending
for its own next run. A global shutdown is the exception — it ends `full` with an error or a forced
exit, so an interrupted run is never taken for a complete one.

### `full` pipeline phases (`cmd_full_pipeline` in main.rs)
1. **Phase 1 — parallel network scans**: http, dns, tls, ports, subdomains run concurrently as a
   `JoinSet`, each with its own cancellation channel. An `error_rate_supervisor` cancels a module early if its
   *transport-error* rate (timeouts/refused/reset — not non-resolving or HTTPS-less domains, which are zone
   facts, so a namespace full of dead domains can't trip it) stays above `--error-threshold` for several
   consecutive 2s windows, once past the `--min-samples` warm-up gate. SIGTERM, or Ctrl-C twice,
   triggers a global shutdown that fans out to every module's cancel channel and skips Phases 2-3; one more
   signal after that forces an immediate exit.
2. **Phase 2 — sequential post-processing**: smtp-check, update-cves, classify, sovereignty (each depends on
   Phase 1 data being present).
3. **Phase 3 — benchmark**: reads everything through the `risk_score` SQL view.

### Data model
Single SQLite DB (`data/domains.db`, WAL mode, opened via `shared::open_db`) with one row per domain per table:
`domains` (core status/HTTP result), `dns_info`, `tls_info`, `ports_info`, `subdomains`,
`http_headers`, `email_security`, `smtp_tls_check`, `domain_classification`, `cve_catalog`/`cve_matches`. The
`risk_score` view aggregates across tables into a per-domain score; `domain_percentile` and `ns_concentration`
are derived views used by `benchmark`/`sovereignty`. **`docs/SCHEMA.md` is the source-of-truth ER diagram for
these tables — update it whenever a table or column changes.**

Domains move through the pipeline via nullable "scanned at" timestamp columns: each module's `load_pending_*`
query selects domains missing that module's timestamp (or matching `--retry-errors`), so modules are safe to
re-run repeatedly and pick up only unfinished work.

### CVE correlation (`cve.rs`)
Pulls the CISA KEV feed plus built-in seed entries into `cve_catalog`, then matches detected software/versions
(from HTTP `Server`/`X-Powered-By` headers and port banners) against `affected_from`/`affected_to` ranges into
`cve_matches`. `feeds.rs` (`fetch-feeds --all`) adds NVD/OSV/GHSA version ranges on top of KEV, then runs the
matching pass; `update-cves --skip-matching` refreshes the catalog without matching so `monthly.sh` runs that
multi-hour pass once (in `fetch-feeds`), not twice. Known gaps: banner version extraction is incomplete for most
services, and there is no plugin/JS-library CVE matching.

### Export/import (`src/processing/`)
`export_as_parquet.rs`/`import_from_parquet.rs` round-trip every table (or a subset via `--exclude`) between
SQLite and per-table `.parquet` files in a directory, used to move scan results to the Arrow/Parquet-based
dataviz pipeline without shipping the raw SQLite file.

### Dataviz frontend (`web/`, `src/process/`)
`src/process/csv-to-arrow.js` converts exported CSVs to Arrow IPC files (`nodes.arrow`/`edges.arrow`) consumed
by a Cosmograph force-graph frontend served statically from `web/` (`web/serve.js` is a plain Bun HTTP server;
binary formats like `.arrow`/`.parquet` are served as raw bytes, not text, since they'd otherwise get mangled
by UTF-8 decoding).

### `website/`
Static site, deployed to GitHub Pages by `.github/workflows/deploy-website.yml` on any push to `main` that
touches `website/**`.

### Releases
Pushing a `v*` tag runs `.github/workflows/release.yml`, cross-compiling the CLI for `aarch64-apple-darwin` and
`x86_64-unknown-linux-musl` (via `cross`, statically linked) and attaching both binaries to a GitHub Release.
