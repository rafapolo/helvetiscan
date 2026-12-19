# Database Schema

`helvetiscan` writes into eleven SQLite tables and exposes one computed view.

## ER Diagram

```mermaid
erDiagram
    domains {
        VARCHAR   domain PK
        VARCHAR   status
        VARCHAR   final_url
        INTEGER   status_code
        VARCHAR   title
        VARCHAR   body_hash
        VARCHAR   error_kind
        BIGINT    elapsed_ms
        VARCHAR   ip
        VARCHAR   server
        VARCHAR   powered_by
        VARCHAR[] redirect_chain
        VARCHAR   cms
        INTEGER   sovereignty_score
        VARCHAR   country_code
        TIMESTAMP updated_at
        TIMESTAMP ports_scanned_at
        TIMESTAMP ports_targeted_at
    }
    dns_info {
        VARCHAR   domain PK
        VARCHAR   status
        VARCHAR   error_kind
        VARCHAR[] ns
        VARCHAR[] mx
        VARCHAR   cname
        VARCHAR[] a
        VARCHAR[] aaaa
        VARCHAR   txt_spf
        VARCHAR   txt_dmarc
        VARCHAR[] txt_all
        INTEGER   ttl
        VARCHAR   ptr
        BOOLEAN   dnssec_signed
        BOOLEAN   dnssec_valid
        VARCHAR[] caa
        BOOLEAN   wildcard
        TIMESTAMP resolved_at
    }
    tls_info {
        VARCHAR   domain PK
        VARCHAR   status
        VARCHAR   error_kind
        VARCHAR   cert_issuer
        VARCHAR   cert_subject
        DATE      valid_from
        DATE      valid_to
        INTEGER   days_remaining
        BOOLEAN   expired
        BOOLEAN   self_signed
        VARCHAR   tls_version
        VARCHAR   cipher
        VARCHAR[] san
        VARCHAR   key_algorithm
        INTEGER   key_size
        VARCHAR   signature_algorithm
        VARCHAR   cert_fingerprint
        BOOLEAN   ct_logged
        BOOLEAN   ocsp_must_staple
        TIMESTAMP scanned_at
    }
    ports_info {
        VARCHAR   domain PK
        INTEGER   port PK
        VARCHAR   service
        BOOLEAN   open
        VARCHAR   banner
        VARCHAR   ip
        TIMESTAMP scanned_at
        INTEGER   ssh_password_auth
        VARCHAR   ssh_fingerprint
    }
    subdomains {
        VARCHAR   domain PK
        VARCHAR   subdomain PK
        VARCHAR   source
        TIMESTAMP discovered_at
    }
    http_headers {
        VARCHAR   domain PK
        VARCHAR   hsts
        VARCHAR   csp
        VARCHAR   x_frame_options
        VARCHAR   x_content_type_options
        VARCHAR   cors_origin
        VARCHAR   referrer_policy
        VARCHAR   permissions_policy
        TIMESTAMP scanned_at
    }
    cve_catalog {
        VARCHAR   cve_id PK
        VARCHAR   technology
        VARCHAR   affected_from
        VARCHAR   affected_to
        VARCHAR   severity
        DOUBLE    cvss_score
        BOOLEAN   in_kev
        VARCHAR   summary
        DATE      published_at
        DOUBLE    epss_score
        DOUBLE    epss_percentile
    }
    software_detections {
        VARCHAR   domain PK
        VARCHAR   kind PK
        VARCHAR   name PK
        VARCHAR   version
        TIMESTAMP detected_at
    }
    cve_matches {
        VARCHAR   domain PK
        VARCHAR   cve_id PK
        VARCHAR   technology
        VARCHAR   version
        VARCHAR   severity
        DOUBLE    cvss_score
        BOOLEAN   in_kev
        DATE      published_at
        TIMESTAMP matched_at
    }
    email_security {
        VARCHAR   domain PK
        BOOLEAN   spf_present
        VARCHAR   spf_policy
        BOOLEAN   spf_too_permissive
        INTEGER   spf_dns_lookups
        BOOLEAN   spf_over_limit
        BOOLEAN   dmarc_present
        VARCHAR   dmarc_policy
        VARCHAR   dmarc_subdomain_policy
        BOOLEAN   dmarc_has_reporting
        INTEGER   dmarc_pct
        BOOLEAN   dkim_default
        BOOLEAN   dkim_google
        BOOLEAN   dkim_found
        TIMESTAMP scanned_at
    }
    domain_classification {
        VARCHAR   domain PK
        VARCHAR   sector
        VARCHAR   subsector
        VARCHAR   source
        DOUBLE    confidence
        TIMESTAMP classified_at
    }
    sector_benchmarks {
        VARCHAR   sector PK
        VARCHAR   metric PK
        INTEGER   domain_count
        DOUBLE    mean_value
        DOUBLE    median_value
        DOUBLE    p25_value
        DOUBLE    p75_value
        DOUBLE    min_value
        DOUBLE    max_value
        TIMESTAMP computed_at
    }

    domains ||--o| dns_info               : "domain"
    domains ||--o| tls_info               : "domain"
    domains ||--o{ ports_info             : "domain"
    domains ||--o{ subdomains             : "domain"
    domains ||--o| http_headers           : "domain"
    domains ||--o{ cve_matches            : "domain"
    domains ||--o{ software_detections    : "domain"
    domains ||--o| email_security         : "domain"
    domains ||--o| domain_classification  : "domain"
    domain_classification ||--o{ sector_benchmarks : "sector"
    domains ||--o{ ns_staging             : "domain"
    ns_staging }o--|| ns_operators        : "operator"
```

## Table Reference

### `domains`

Populated by `helvetiscan scan`. One row per input domain.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | Canonical form, e.g. `example.ch` |
| `status` | VARCHAR | `ok` or `error` |
| `final_url` | VARCHAR | URL after redirect chain |
| `status_code` | INTEGER | Final HTTP status |
| `title` | VARCHAR | Extracted `<title>` text |
| `body_hash` | VARCHAR | MD5 of the truncated response body |
| `error_kind` | VARCHAR | See error kinds below |
| `elapsed_ms` | BIGINT | Total request time in ms |
| `ip` | VARCHAR | Resolved IP used for the request |
| `server` | VARCHAR | `Server:` response header |
| `powered_by` | VARCHAR | `X-Powered-By:` response header |
| `redirect_chain` | VARCHAR[] | Starting URL(s) when a redirect occurred |
| `cms` | VARCHAR | Detected CMS (WordPress, Drupal, Joomla, TYPO3, Wix) |
| `sovereignty_score` | INTEGER | DNS sovereignty tier: 0=CH, 1=EU, 2=non-EU foreign, 3=US |
| `country_code` | VARCHAR | ISO 3166-1 alpha-2 hosting country from GeoLite2 (e.g. `CH`, `US`, `DE`) |
| `updated_at` | TIMESTAMP | Last scan time |

### `dns_info`

Populated by `helvetiscan dns`. Parallel A/AAAA/NS/MX/CNAME/TXT/CAA/DMARC/DNSKEY/DS/PTR lookups via Cloudflare.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `status` | VARCHAR | `ok` or `error` |
| `error_kind` | VARCHAR | See error kinds below |
| `ns` | VARCHAR[] | Nameserver hostnames |
| `mx` | VARCHAR[] | Mail exchanger hostnames |
| `cname` | VARCHAR | First CNAME target, if any |
| `a` | VARCHAR[] | IPv4 addresses |
| `aaaa` | VARCHAR[] | IPv6 addresses |
| `txt_spf` | VARCHAR | First TXT record starting with `v=spf1` |
| `txt_dmarc` | VARCHAR | First TXT record from `_dmarc.<domain>` |
| `txt_all` | VARCHAR[] | All TXT records (unfiltered) |
| `ttl` | INTEGER | Not yet populated (reserved) |
| `ptr` | VARCHAR | Reverse DNS of first resolved IP |
| `dnssec_signed` | BOOLEAN | True if DNSKEY or DS records exist |
| `dnssec_valid` | BOOLEAN | Reserved — chain validation not yet implemented |
| `caa` | VARCHAR[] | CAA records, e.g. `0 issue letsencrypt.org` |
| `wildcard` | BOOLEAN | True if `*.domain` A lookup resolves |
| `resolved_at` | TIMESTAMP | |

### `tls_info`

Populated by `helvetiscan tls`. Raw TLS handshake via `tokio-rustls`; cert parsed by `x509-parser`.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `status` | VARCHAR | `ok` or `error` |
| `error_kind` | VARCHAR | See error kinds below |
| `cert_issuer` | VARCHAR | Issuer DN |
| `cert_subject` | VARCHAR | Subject DN |
| `valid_from` | DATE | |
| `valid_to` | DATE | |
| `days_remaining` | INTEGER | Computed at scan time |
| `expired` | BOOLEAN | |
| `self_signed` | BOOLEAN | Issuer == Subject |
| `tls_version` | VARCHAR | e.g. `TLSv1.3` |
| `cipher` | VARCHAR | Negotiated cipher suite |
| `san` | VARCHAR[] | Subject Alternative Names (DNS names + IPs) |
| `key_algorithm` | VARCHAR | `RSA`, `P-256`, `Ed25519`, etc. |
| `key_size` | INTEGER | Key size in bits |
| `signature_algorithm` | VARCHAR | e.g. `SHA256withRSA`, `SHA256withECDSA` |
| `cert_fingerprint` | VARCHAR | SHA-256 hex fingerprint of the DER cert |
| `ct_logged` | BOOLEAN | True if SCT list extension (OID 1.3.6.1.4.1.11129.2.4.2) present |
| `ocsp_must_staple` | BOOLEAN | True if TLS Feature extension requests status_request (feature 5) |
| `scanned_at` | TIMESTAMP | |

### `ports_info`

Populated by `helvetiscan ports`. Normalized: one row per `(domain, port)`. Primary key is `(domain, port)`.

Ports probed (TCP): **80, 443, 22, 21, 25, 587, 3306, 5432, 6379, 8080, 8443, 23, 445, 3389, 5900, 9200, 27017, 11211, 2375, 6443, 389, 636, 1433**

Ports probed (UDP): **161**

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `port` | INTEGER PK | Port number (TCP unless noted) |
| `service` | VARCHAR | Human name: `ssh`, `http`, `mysql`, `ldap`, `mssql`, `snmp`, etc. |
| `open` | BOOLEAN | True = TCP connect succeeded (or UDP probe responded for port 161) |
| `banner` | VARCHAR | Service banner or version string (ports 22, 23, 25, 587, 389, 1433, 3306, 6379, 9200, 11211, 27017, 2375, 6443; sysDescr for SNMP 161/UDP) |
| `ip` | VARCHAR | Resolved IP (same for all ports of a domain) |
| `scanned_at` | TIMESTAMP | |
| `ssh_password_auth` | INTEGER | Port 22 only. `1` = server offers `password`/`keyboard-interactive`, `0` = offers neither, `NULL` = not probed. From the non-intrusive `none`-auth probe (`src/ssh_probe.rs`); never attempts a credential. Used to gate *sshole / CVE-2026-123158. |
| `ssh_fingerprint` | VARCHAR | Port 22 only. Observed host-key algorithm (e.g. `ssh-ed25519`). Honest raw signal, **not** a distro label — Alpine/musl is not determinable from the network. |

### `subdomains`

Populated by `helvetiscan subdomains`. Composite primary key on `(domain, subdomain)`.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | Parent domain |
| `subdomain` | VARCHAR PK | Discovered FQDN |
| `source` | VARCHAR | `ct` (certificate transparency), `axfr` (zone transfer), or `mx_ns` (NS/MX record harvest) |
| `discovered_at` | TIMESTAMP | |

### `http_headers`

Populated by `helvetiscan scan` — extracted from the same HTTP response, zero extra requests.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `hsts` | VARCHAR | `Strict-Transport-Security` header value |
| `csp` | VARCHAR | `Content-Security-Policy` header value |
| `x_frame_options` | VARCHAR | `X-Frame-Options` header value |
| `x_content_type_options` | VARCHAR | `X-Content-Type-Options` header value |
| `cors_origin` | VARCHAR | `Access-Control-Allow-Origin` header value |
| `referrer_policy` | VARCHAR | `Referrer-Policy` header value |
| `permissions_policy` | VARCHAR | `Permissions-Policy` header value |
| `scanned_at` | TIMESTAMP | |

### `cve_catalog`

Populated by `helvetiscan update-cves`. Local CVE database seeded from the CISA Known Exploited Vulnerabilities (KEV) feed. One row per CVE entry per technology.

| Column | Type | Notes |
|---|---|---|
| `cve_id` | VARCHAR PK | e.g. `CVE-2023-1234` |
| `technology` | VARCHAR | Normalised name: `wordpress`, `drupal`, `joomla`, `typo3`, `apache`, `nginx`, `php`, `openssl` |
| `affected_from` | VARCHAR | Version range start (inclusive) |
| `affected_to` | VARCHAR | Version range end (inclusive) |
| `severity` | VARCHAR | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `cvss_score` | DOUBLE | CVSS v3 base score |
| `in_kev` | BOOLEAN | True if listed in CISA KEV catalog |
| `summary` | VARCHAR | Short description |
| `published_at` | DATE | NVD publication date |
| `epss_score` | DOUBLE | FIRST EPSS probability of exploitation in the next 30 days (0–1) |
| `epss_percentile` | DOUBLE | EPSS percentile rank among all CVEs (0–1) |

Enriched by `helvetiscan update-cves` (seeds + CISA KEV + EPSS scores) and, optionally, by
`helvetiscan fetch-feeds --nvd --osv --ghsa`, which adds CPE/package version ranges from the
NVD API, OSV.dev, and the GitHub Advisory Database.

### `software_detections`

Populated by `helvetiscan scan`, from the homepage body (first 256 KB) and headers it already
fetched: each scanned domain's rows are replaced, so a domain whose fetch failed loses last
month's detections. `helvetiscan detect` is the standalone backfill — it re-fetches domains that
have no rows here.
Passive fingerprints of client- and server-side software found in a page's HTML and headers,
matched against `cve_catalog` by `name = technology`. Composite primary key `(domain, kind, name)`.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `kind` | VARCHAR PK | `js_lib`, `framework`, or `wp_plugin` |
| `name` | VARCHAR PK | e.g. `jquery`, `laravel`, `contact-form-7` |
| `version` | VARCHAR | Detected version, when present in the asset URL |
| `detected_at` | TIMESTAMP | Time of detection |

### `cve_matches`

Populated after each `scan` run via a SQL JOIN between `domains` and `cve_catalog`. Composite primary key on `(domain, cve_id)`.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `cve_id` | VARCHAR PK | |
| `technology` | VARCHAR | Matched technology name |
| `version` | VARCHAR | Version string detected on the domain |
| `severity` | VARCHAR | From `cve_catalog` |
| `cvss_score` | DOUBLE | From `cve_catalog` |
| `in_kev` | BOOLEAN | True if in CISA KEV catalog |
| `published_at` | DATE | From `cve_catalog` |
| `matched_at` | TIMESTAMP | Time of match |

```sql
-- Domains running software with critical KEV-listed CVEs
SELECT domain, technology, version, cve_id, cvss_score
FROM cve_matches
WHERE in_kev = true AND severity = 'CRITICAL'
ORDER BY cvss_score DESC;
```

### `cve_verifications`

Populated by `helvetiscan verify-cves` (or as part of the `full` pipeline after `update-cves`). Probes each
domain-CVE match from `cve_matches` to confirm whether the vulnerability is actually reachable. Port-banner
services get a protocol-level probe; HTTP-detected software (web servers, CMSes, plugins) gets a real HTTP(S)
request and is **never** confirmed from a bare port-80 probe. Where a live version can be read it is re-checked
against the CVE's affected range, so a probe can *refute* a stale match. One probe runs per `(domain, technology)`
and is evaluated against every CVE in that group. Re-verification is time-based (`--max-age-days`, default 30;
`--retry` forces a re-probe). Intrusive active checks (ProFTPD mod_copy, vsftpd backdoor trigger) run only under
`--aggressive` and are off in the `full` pipeline.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `cve_id` | VARCHAR PK | |
| `verified` | INTEGER | `0` = unchecked (schema default), `1` = confirmed (version matches affected range or presence confirmed), `2` = refuted (reachable but wrong service/out of range), `3` = unreachable, `4` = exploited (active PoC demonstrated vulnerable behavior — e.g. Docker API access, triggered backdoor, mod_copy CPFR/CPTO, etc.) |
| `checked_at` | TIMESTAMP | Time of the last probe |
| `check_method` | VARCHAR | Probe type, e.g. `http_server_header`, `http_body_fingerprint`, `docker_api_probe`, `redis_info`, `mysql_handshake`, `ssh_banner`, `pg_ssl_request`, `vnc_banner`, `proftpd_site_cpfr`, `vsftpd_backdoor`, `rdp_probe`, `tcp_probe` |
| `proof` | VARCHAR | Evidence text returned by the probe (banner, response, version verdict, or error) |

```sql
-- Domains with confirmed (verified) critical CVEs
SELECT v.domain, v.cve_id, c.cvss_score, v.proof
FROM cve_verifications v
JOIN cve_catalog c ON c.cve_id = v.cve_id
WHERE v.verified = 1 AND c.severity = 'CRITICAL'
ORDER BY c.cvss_score DESC;
```

### `email_security`

Populated by `helvetiscan dns` — parsed from the SPF/DMARC records already collected, plus DKIM selector probes. Zero extra network passes beyond the DNS scan.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `spf_present` | BOOLEAN | True if a `v=spf1` TXT record exists |
| `spf_policy` | VARCHAR | The `all` mechanism qualifier: `+all`, `~all`, `-all`, `?all` |
| `spf_too_permissive` | BOOLEAN | True if qualifier is `+` or `?` |
| `spf_dns_lookups` | INTEGER | Count of DNS-consuming mechanisms (`include:`, `a`, `mx`, `redirect=`, `exists:`) |
| `spf_over_limit` | BOOLEAN | True if `spf_dns_lookups > 10` (RFC 7208 §4.6.4) |
| `dmarc_present` | BOOLEAN | True if a `_dmarc.` TXT record exists |
| `dmarc_policy` | VARCHAR | `p=` tag value: `none`, `quarantine`, `reject` |
| `dmarc_subdomain_policy` | VARCHAR | `sp=` tag value, if set |
| `dmarc_has_reporting` | BOOLEAN | True if `rua=` tag present |
| `dmarc_pct` | INTEGER | `pct=` value (default 100 if absent) |
| `dkim_default` | BOOLEAN | True if `default._domainkey.<domain>` resolves with a `v=DKIM1` record |
| `dkim_google` | BOOLEAN | True if `google._domainkey.<domain>` resolves |
| `dkim_found` | BOOLEAN | True if any DKIM selector was found |
| `scanned_at` | TIMESTAMP | |

```sql
-- Domains that allow anyone to send email on their behalf
SELECT domain, spf_policy FROM email_security WHERE spf_too_permissive = true;

-- DMARC with no enforcement
SELECT domain, dmarc_policy FROM email_security WHERE dmarc_policy = 'none' OR NOT dmarc_present;

-- SPF over DNS lookup limit
SELECT domain, spf_dns_lookups FROM email_security WHERE spf_over_limit = true;
```

### `domain_classification`

Populated by `helvetiscan classify`. Assigns each domain to an industry sector using keyword heuristics against the domain name and page title.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `sector` | VARCHAR | e.g. `finance`, `healthcare`, `government`, `education`, `legal`, `retail`, `media`, `pharma` |
| `subsector` | VARCHAR | Optional sub-category, e.g. `banking`, `insurance` |
| `source` | VARCHAR | Classification method: `keyword` |
| `confidence` | DOUBLE | Heuristic confidence score 0.0–1.0 |
| `classified_at` | TIMESTAMP | |

```sql
-- Sector breakdown
SELECT sector, COUNT(*) AS domains FROM domain_classification GROUP BY sector ORDER BY domains DESC;
```

### `sector_benchmarks`

Populated by `helvetiscan benchmark`. Stores aggregate statistics for each sector × metric combination.

| Column | Type | Notes |
|---|---|---|
| `sector` | VARCHAR PK | Industry sector from `domain_classification` |
| `metric` | VARCHAR PK | `risk_score`, `hsts_adoption`, `dnssec_adoption`, `dmarc_weak_pct` |
| `domain_count` | INTEGER | Number of domains in this sector |
| `mean_value` | DOUBLE | Mean value of the metric |
| `median_value` | DOUBLE | Median (P50) value |
| `p25_value` | DOUBLE | 25th percentile |
| `p75_value` | DOUBLE | 75th percentile |
| `min_value` | DOUBLE | Minimum value |
| `max_value` | DOUBLE | Maximum value |
| `computed_at` | TIMESTAMP | Last computation time |

```sql
-- Compare risk scores across sectors
SELECT sector, domain_count, median_value AS median_risk
FROM sector_benchmarks WHERE metric = 'risk_score'
ORDER BY median_value ASC;
```

## `risk_score` View

Computed on demand — no storage, always reflects the latest data. JOINs all tables.

```sql
SELECT * FROM risk_score LIMIT 10;
```

| Column | Type | Logic |
|---|---|---|
| `domain` | VARCHAR | |
| `missing_hsts` | BOOLEAN | HSTS header absent on HTTP 200 responses |
| `missing_csp` | BOOLEAN | CSP header absent on HTTP 200 responses |
| `missing_caa` | BOOLEAN | No CAA records |
| `weak_tls` | BOOLEAN | TLSv1.0/1.1 or expired cert |
| `cert_expired` | BOOLEAN | Certificate past `valid_to` |
| `cert_expiring` | BOOLEAN | `days_remaining` between 0 and 29 |
| `no_dnssec` | BOOLEAN | No DNSKEY/DS records |
| `exposed_db_port` | BOOLEAN | Open port in (3306, 5432, 6379, 9200, 27017, 11211) |
| `exposed_risky_port` | BOOLEAN | Open port in (445, 23, 3389, 5900) |
| `exposed_ftp` | BOOLEAN | Port 21 open — plaintext file transfer reachable from internet |
| `exposed_docker_api` | BOOLEAN | Port 2375 open — unauthenticated Docker socket, full host compromise vector |
| `has_critical_cve` | BOOLEAN | At least one `CRITICAL` CVE match in `cve_matches` |
| `spf_permissive` | BOOLEAN | SPF `+all` or `?all` — anyone can send email as this domain |
| `dmarc_weak` | BOOLEAN | DMARC `p=none` or absent |
| `no_dkim` | BOOLEAN | No DKIM selector found |
| `sovereignty_score` | INTEGER | Copied from `domains.sovereignty_score` |
| `sovereignty_penalty` | INTEGER | Score deduction from sovereignty tier (0, −1, −3, or −5) |
| `score` | INTEGER | 0–100; starts at 100, deducted per flag |

Score deductions: missing_hsts −10, missing_csp −10, missing_caa −8, weak_tls −10, cert_expired −20, cert_expiring −15, no_dnssec −5, no_dmarc −7, exposed_db_port −10, exposed_risky_port −10, exposed_ftp −10, exposed_docker_api −10, has_critical_cve −15, spf_permissive −7, dmarc_weak −7 (replaces no_dmarc when email_security exists), no_dkim −5, sovereignty EU −1 / non-EU −3 / US −5.


## `domain_percentile` View

Computed on demand. Ranks each domain's risk score within its industry sector.

```sql
SELECT * FROM domain_percentile WHERE sector = 'finance' ORDER BY percentile_in_sector;
```

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR | |
| `score` | INTEGER | Raw risk score from `risk_score` view |
| `sector` | VARCHAR | From `domain_classification` |
| `sector_median` | DOUBLE | Median risk score for this sector (from `sector_benchmarks`) |
| `percentile_in_sector` | DOUBLE | 0.0–1.0 rank within the sector (PERCENT_RANK) |

Requires both `domain_classification` and `sector_benchmarks` to be populated.

## `ns_concentration` View

Computed on demand. Shows which nameserver operators control what share of .ch domains, ordered by domain count descending.

```sql
SELECT * FROM ns_concentration LIMIT 20;
```

| Column | Type | Notes |
|---|---|---|
| `ns_operator` | TEXT | Operator name (from `ns_staging.operator`) |
| `domain_count` | INTEGER | Number of distinct domains using this operator |
| `pct_of_ch` | REAL | Percentage of all successfully scanned domains |

Requires the `ns_staging` table to be populated via the `sovereignty` command. Useful for DNS concentration and hub resilience analysis — e.g., which single provider failure would affect the most .ch domains.

```sql
-- Domains where a single NS operator controls >10% of .ch
SELECT ns_operator, domain_count, pct_of_ch FROM ns_concentration WHERE pct_of_ch > 10;
```

## `sshole_candidates` View

Candidate set for *sshole (CVE-2026-123158), the OpenSSH password-auth bypass on musl/Alpine
builds without PAM. Joins `cve_matches` (which encodes the OpenSSH `<= 10.6` version gate via the
catalog) with the port-22 SSH auth-probe signals.

```sql
-- Exploitable population: OpenSSH <= 10.6 with password auth actually enabled
SELECT COUNT(*) FROM sshole_candidates WHERE ssh_password_auth = 1;
```

| Column | Type | Notes |
|---|---|---|
| `domain` | TEXT | |
| `ip` | TEXT | |
| `banner` | TEXT | Port-22 SSH banner |
| `ssh_password_auth` | INTEGER | `1` = password/keyboard-interactive offered (exploitable population), `0` = not, `NULL` = not yet probed |
| `ssh_fingerprint` | TEXT | Observed host-key algorithm |

**Caveats, by design:**
- The `musl`/Alpine condition is **not** confirmable from the network (the banner strips the OS tag
  on Alpine/RHEL/CentOS alike; KEXINIT ordering reflects the OpenSSH version and crypto backend, not
  libc). So this view yields the **exploitable upper bound among password-auth hosts**, not a
  confirmed-Alpine count. `ssh_fingerprint` is provided for inspection only.
- `extract_version` strips the OpenSSH `pN` suffix, so the fixed `10.6p2` cannot be told apart from
  the vulnerable `10.6p1`; `affected_to = "10.6"` keeps `10.6p0/p1` at the cost of also flagging an
  already-patched `10.6p2`.
- `ssh_password_auth` is populated only after a port-22 (re-)scan that runs the probe; rows scanned
  before that are `NULL`.

### `ns_staging`

Populated by `helvetiscan sovereignty`. Staging table mapping each domain to its NS operator(s). Rebuilt on every `sovereignty` run.

| Column | Type | Notes |
|---|---|---|
| `domain` | VARCHAR PK | |
| `operator` | VARCHAR PK | Normalised operator name, e.g. `Cloudflare`, `Infomaniak` |

### `ns_operators`

Populated by `helvetiscan sovereignty`. One row per distinct NS operator, enriched with ASN and jurisdiction data from GeoLite2 mmdb files.

| Column | Type | Notes |
|---|---|---|
| `operator` | VARCHAR PK | Normalised operator name |
| `sample_ns` | VARCHAR | Representative NS hostname used for IP resolution |
| `resolved_ip` | VARCHAR | Resolved IPv4/IPv6 of `sample_ns` |
| `asn` | VARCHAR | AS number string, e.g. `AS13335` |
| `asn_org` | VARCHAR | ASN organisation name |
| `country_code` | VARCHAR | ISO 3166-1 alpha-2, e.g. `CH`, `US`, `DE` |
| `jurisdiction` | VARCHAR | `CH`, `EU`, `US`, or `OTHER` |
| `updated_at` | TIMESTAMP | |

```sql
-- Which NS operators control the most .ch domains?
SELECT operator, jurisdiction, COUNT(DISTINCT ns.domain) AS domains
FROM ns_staging ns
JOIN ns_operators o ON ns.operator = o.operator
GROUP BY operator, jurisdiction
ORDER BY domains DESC
LIMIT 20;

-- What share of .ch domains depends on non-Swiss DNS?
SELECT jurisdiction, COUNT(DISTINCT ns.domain) AS domains,
       ROUND(100.0 * COUNT(DISTINCT ns.domain) / (SELECT COUNT(*) FROM domains), 1) AS pct
FROM ns_staging ns
JOIN ns_operators o ON ns.operator = o.operator
GROUP BY jurisdiction ORDER BY domains DESC;
```

## Snapshots

### `snapshot_runs`

Populated by `helvetiscan snapshot`. One row per calendar month, tracking a monthly export of
the tables below to hive-partitioned Parquet (`data/snapshots/month=YYYY-MM/*.parquet`) for
trend analysis outside SQLite — see `scripts/snapshot_trend.py` and
tasks/done/task_23_monthly_snapshots.md. Not domain-keyed, so it has no FK relationship to the
rest of the schema; omitted from the ER diagram below for that reason.

| Column | Type | Notes |
|---|---|---|
| `snapshot_month` | VARCHAR PK | `'YYYY-MM'` |
| `started_at` | TIMESTAMP | |
| `finished_at` | TIMESTAMP | NULL while `status = 'running'` |
| `output_dir` | VARCHAR | `data/snapshots/month=YYYY-MM` |
| `status` | VARCHAR | `running` \| `ok` \| `failed` — a snapshot is exported to a sibling temp dir and atomically renamed into place, so a reader never sees a partial month; this column is the DB-side record of whether that succeeded |
| `error` | VARCHAR | Error message when `status = 'failed'` |
| `tables_json` | VARCHAR | JSON array of table/view names exported |
| `row_counts_json` | VARCHAR | JSON object `{table: row_count}` |
| `columns_json` | VARCHAR | JSON object `{table: [col, ...]}` — lets a reader detect schema drift across months without opening every file |
| `coverage_json` | VARCHAR | JSON object `{module: {scanned, total, coverage_pct, errors, freshest_at, stalest_at}}` — per-module scan coverage at snapshot time (`--min-coverage <pct>` can refuse the run below a threshold) |

Each month's directory also carries a self-contained `manifest.json` (table list, row counts,
columns, per-file SHA-256 checksum, tool version, and this same coverage block) — a mirror of
this row's data readable without opening SQLite at all. `helvetiscan snapshot --verify --month
YYYY-MM` recomputes each file's checksum against it.

A second, flat file — `data/snapshots/snapshot_YYYY-MM.json` (note: no `month=` directory, one
level up) — is also written on every successful run: this row's `row_counts`/`coverage` plus a
`metrics` block of headline dataset numbers computed off the `risk_score` view (missing-HSTS %,
weak-TLS %, cert-expiring %, CVE/KEV counts, top CMS/sectors, etc.) so month-over-month trend
reading (`data/snapshots/snapshot_*.json`) doesn't require opening Parquet — see
`docs/SNAPSHOTS.md#snapshot_monthjson--the-flat-cross-month-history`.

```sql
-- Snapshot history
SELECT snapshot_month, status, started_at, finished_at FROM snapshot_runs ORDER BY snapshot_month;
```

## Error Kinds

| Value | Meaning |
|---|---|
| `dns` | DNS resolution failed |
| `refused` | Connection refused |
| `tls_failed` | TLS handshake error |
| `timeout` | Connect or request timed out |
| `not_found` | No records / 404 |
| `parse_failed` | Could not parse response |
| `http_status` | Unexpected HTTP status |
| `other` | Uncategorised error |
