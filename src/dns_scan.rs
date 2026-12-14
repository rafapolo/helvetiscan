use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{anyhow, Context, Result};
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

use crate::shared::{
    build_default_resolver, classify_dns_error, dedupe_sorted, progress_reporter,
    sanitize_domain, sql_bool, sql_bool_opt, sql_int_opt, sql_string, sql_string_list,
    sql_string_opt, DnsRow, ErrorKind, Progress, ScanStatus,
    DISPATCH_BATCH_SIZE, DISPATCH_BATCH_SLEEP,
};
use crate::email_security::{analyze_email_security, flush_email_security_batch, EmailSecurityRow};
use crate::DnsArgs;

pub(crate) fn load_scan_targets(
    conn: &rusqlite::Connection,
    domain: Option<&str>,
    table: &str,
    timestamp_col: &str,
    retry_errors: Option<&str>,
) -> Result<Vec<String>> {
    if let Some(domain) = domain {
        return Ok(vec![sanitize_domain(domain).ok_or_else(|| anyhow!("invalid domain: {domain}"))?]);
    }
    if let Some(kind) = retry_errors {
        let sql = format!("SELECT domain FROM {table} WHERE error_kind = ? ORDER BY domain");
        let mut stmt = conn.prepare(&sql)?;
        let domains: Vec<String> = stmt
            .query_map([kind], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        return Ok(domains);
    }
    let sql = format!(
        "SELECT d.domain
         FROM domains d
         LEFT JOIN {table} t ON t.domain = d.domain
         WHERE t.domain IS NULL OR t.{timestamp_col} IS NULL
         ORDER BY d.domain"
    );
    let mut stmt = conn.prepare(&sql)?;
    let domains: Vec<String> = stmt
        .query_map([], |row| row.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(domains)
}

pub(crate) async fn cmd_dns(
    args: DnsArgs,
    ext_shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ext_progress: Option<std::sync::Arc<Progress>>,
) -> Result<()> {
    if args.concurrency == 0 {
        return Err(anyhow!("--concurrency must be > 0"));
    }
    let conn =
        crate::shared::open_db(&args.db).with_context(|| format!("open db {:?}", args.db))?;
    let pending = load_scan_targets(&conn, args.domain.as_deref(), "dns_info", "resolved_at", args.retry_errors.as_deref())?;
    drop(conn);

    if pending.is_empty() {
        eprintln!("Nothing to do.");
        return Ok(());
    }

    let resolver = build_default_resolver();
    let (progress, own_progress) = match ext_progress {
        Some(p) => {
            p.total.store(pending.len() as u64, std::sync::atomic::Ordering::Relaxed);
            (p, false)
        }
        None => (Arc::new(Progress::new(pending.len() as u64, "resolved", "errors")), true),
    };
    let work_buf = (args.concurrency * 2).clamp(1_000, 100_000);
    let result_buf = (args.concurrency * 2).clamp(1_000, 100_000);

    let (work_tx, work_rx) = mpsc::channel::<String>(work_buf);
    let (result_tx, result_rx) = mpsc::channel::<DnsRow>(result_buf);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let writer_handle = tokio::task::spawn_blocking({
        let db_path = args.db.clone();
        let batch_size = 500_usize;
        let progress = progress.clone();
        move || writer_loop_dns(db_path, result_rx, progress, done_tx, batch_size)
    });

    let mut shutdown_rx = match ext_shutdown_rx {
        Some(rx) => rx,
        None => {
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                crate::shared::wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            shutdown_rx
        }
    };

    let dispatcher_cancel_rx = shutdown_rx.clone();
    let reader_handle = tokio::spawn({
        let progress = progress.clone();
        async move {
            for domain in pending {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    result = work_tx.send(domain) => {
                        if result.is_err() { break; }
                        progress.enqueued.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        }
    });

    let progress_handle = if args.quiet || !own_progress {
        drop(done_rx);
        None
    } else {
        Some(tokio::spawn(progress_reporter(
            progress.clone(),
            std::time::Duration::from_secs(1),
            done_rx,
        )))
    };

    let dispatcher_handle = tokio::spawn(dispatcher_loop_dns(
        work_rx,
        result_tx,
        Semaphore::new(args.concurrency),
        resolver,
        args.concurrency,
        dispatcher_cancel_rx,
    ));

    reader_handle
        .await
        .context("dns reader task panicked")?
        .context("dns reader failed")?;
    dispatcher_handle
        .await
        .context("dns dispatcher task panicked")?
        .context("dns dispatcher failed")?;
    writer_handle
        .await
        .context("dns writer task panicked")?
        .context("dns writer failed")?;

    if let Some(h) = progress_handle {
        h.abort();
        let _ = h.await;
    }

    Ok(())
}

pub(crate) async fn dispatcher_loop_dns(
    mut work_rx: mpsc::Receiver<String>,
    result_tx: mpsc::Sender<DnsRow>,
    sem: Semaphore,
    resolver: TokioResolver,
    max_concurrency: usize,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let sem = Arc::new(sem);
    let resolver = Arc::new(resolver);
    let mut joinset = JoinSet::<()>::new();
    let mut batch = Vec::with_capacity(DISPATCH_BATCH_SIZE);
    let mut cancelled = false;

    loop {
        let domain = tokio::select! {
            biased;
            _ = cancel_rx.changed() => { cancelled = true; break; }
            maybe = work_rx.recv() => match maybe { Some(d) => d, None => break },
        };
        if result_tx.is_closed() { break; }
        batch.push(domain);
        if batch.len() < DISPATCH_BATCH_SIZE {
            continue;
        }

        for domain in batch.drain(..) {
            let permit = sem.clone().acquire_owned().await.context("semaphore closed")?;
            let resolver = resolver.clone();
            let tx = result_tx.clone();

            joinset.spawn(async move {
                let _permit = permit;
                let row = match tokio::time::timeout(
                    DNS_DOMAIN_TIMEOUT,
                    fetch_dns_info(&resolver, domain.clone()),
                )
                .await
                {
                    Ok(row) => row,
                    Err(_) => dns_timeout_row(domain),
                };
                let _ = tx.send(row).await;
            });

            while joinset.len() >= max_concurrency {
                if joinset.join_next().await.is_none() {
                    break;
                }
            }
        }

        tokio::time::sleep(DISPATCH_BATCH_SLEEP).await;
    }

    if !cancelled {
        for domain in batch.drain(..) {
            let permit = sem.clone().acquire_owned().await.context("semaphore closed")?;
            let resolver = resolver.clone();
            let tx = result_tx.clone();

            joinset.spawn(async move {
                let _permit = permit;
                let row = match tokio::time::timeout(
                    DNS_DOMAIN_TIMEOUT,
                    fetch_dns_info(&resolver, domain.clone()),
                )
                .await
                {
                    Ok(row) => row,
                    Err(_) => dns_timeout_row(domain),
                };
                let _ = tx.send(row).await;
            });

            while joinset.len() >= max_concurrency {
                if joinset.join_next().await.is_none() {
                    break;
                }
            }
        }

        while joinset.join_next().await.is_some() {}
    }

    drop(result_tx);
    Ok(())
}

/// Teto de relógio para resolver um domínio. `fetch_dns_info` dispara ~9 lookups de registros mais
/// DNSSEC, PTR e a sondagem de e-mail; o timeout por consulta do hickory não impediu o travamento de
/// 2026-12 (conexões TCP meio-fechadas do Cloudflare acumularam em CLOSE-WAIT e tarefas ficaram
/// penduradas para sempre, segurando suas permissões do semáforo até o estágio inteiro emperrar).
/// Este timeout externo garante que toda tarefa termina, então o estágio nunca mais trava; um
/// domínio que estoura o teto vira uma linha de erro `timeout`, reescaneável depois com
/// `--retry-errors timeout`.
const DNS_DOMAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

/// Linha de erro mínima para um domínio que estourou `DNS_DOMAIN_TIMEOUT`.
fn dns_timeout_row(domain: String) -> DnsRow {
    DnsRow {
        domain,
        status: ScanStatus::Error,
        error_kind: Some(ErrorKind::Timeout),
        ns: Vec::new(),
        mx: Vec::new(),
        cname: None,
        a: Vec::new(),
        aaaa: Vec::new(),
        txt_spf: None,
        txt_dmarc: None,
        ttl: None,
        ptr: None,
        dnssec_signed: None,
        dnssec_valid: None,
        caa: Vec::new(),
        wildcard: false,
        txt_all: Vec::new(),
        email_security: None,
    }
}

pub(crate) async fn fetch_dns_info(resolver: &TokioResolver, domain: String) -> DnsRow {
    let dmarc_host = format!("_dmarc.{domain}");
    let wildcard_host = format!("*.{domain}");
    let (
        a_result, aaaa_result, ns_result, mx_result, cname_result,
        txt_result, dmarc_result, caa_result, wildcard_result,
    ) = tokio::join!(
        collect_ip_strings(resolver, &domain, RecordType::A),
        collect_ip_strings(resolver, &domain, RecordType::AAAA),
        collect_lookup_strings(resolver, &domain, RecordType::NS),
        collect_lookup_strings(resolver, &domain, RecordType::MX),
        collect_lookup_strings(resolver, &domain, RecordType::CNAME),
        collect_txt_records(resolver, &domain),
        collect_txt_records(resolver, &dmarc_host),
        collect_caa_records(resolver, &domain),
        resolver.lookup_ip(wildcard_host.as_str()),
    );

    let mut status = ScanStatus::Ok;
    let mut error_kind = None;
    let primary_errors = [
        a_result.as_ref().err(),
        aaaa_result.as_ref().err(),
        ns_result.as_ref().err(),
        mx_result.as_ref().err(),
    ];
    if primary_errors.iter().all(|err| err.is_some()) {
        status = ScanStatus::Error;
        error_kind = primary_errors
            .into_iter()
            .flatten()
            .map(classify_dns_error)
            .next()
            .or(Some(ErrorKind::Dns));
    }

    let a = a_result.unwrap_or_default();
    let aaaa = aaaa_result.unwrap_or_default();
    let ns = ns_result.unwrap_or_default();
    let mx = mx_result.unwrap_or_default();
    let cname = cname_result.unwrap_or_default().into_iter().next();
    let txt_all = txt_result.unwrap_or_default();
    let txt_spf = txt_all
        .iter()
        .find(|txt| txt.to_ascii_lowercase().starts_with("v=spf1"))
        .cloned();
    let txt_dmarc = dmarc_result.unwrap_or_default().into_iter().next();
    let dnssec_signed = Some(has_dnssec_material(resolver, &domain).await);
    let ptr = first_ptr_record(resolver, &a, &aaaa).await;
    let caa = caa_result.unwrap_or_default();
    let wildcard = wildcard_result.is_ok();

    let email_security = Some(analyze_email_security(&domain, txt_spf.as_deref(), txt_dmarc.as_deref(), resolver).await);

    DnsRow {
        domain,
        status,
        error_kind,
        ns,
        mx,
        cname,
        a,
        aaaa,
        txt_spf,
        txt_dmarc,
        ttl: None,
        ptr,
        dnssec_signed,
        dnssec_valid: None,
        caa,
        wildcard,
        txt_all,
        email_security,
    }
}

pub(crate) async fn collect_lookup_strings(
    resolver: &TokioResolver,
    domain: &str,
    record_type: RecordType,
) -> std::result::Result<Vec<String>, NetError> {
    let lookup = resolver.lookup(domain, record_type).await?;

    let values = lookup
        .answers()
        .iter()
        .map(|record| match &record.data {
            RData::NS(v) => v.to_utf8(),
            RData::CNAME(v) => v.to_utf8(),
            RData::MX(v) => v.exchange.to_utf8(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>();
    Ok(dedupe_sorted(values))
}

pub(crate) async fn collect_ip_strings(
    resolver: &TokioResolver,
    domain: &str,
    record_type: RecordType,
) -> std::result::Result<Vec<String>, NetError> {
    let lookup = resolver.lookup(domain, record_type).await?;

    let mut values = Vec::new();
    for record in lookup.answers() {
        match &record.data {
            RData::A(v) => values.push(v.0.to_string()),
            RData::AAAA(v) => values.push(v.0.to_string()),
            _ => {}
        }
    }
    Ok(dedupe_sorted(values))
}

async fn collect_txt_records(
    resolver: &TokioResolver,
    domain: &str,
) -> std::result::Result<Vec<String>, NetError> {
    let lookup = resolver.lookup(domain, RecordType::TXT).await?;

    let mut values = Vec::new();
    for record in lookup.answers() {
        if let RData::TXT(txt) = &record.data {
            let joined = txt
                .txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).to_string())
                .collect::<String>();
            if !joined.is_empty() {
                values.push(joined);
            }
        }
    }
    Ok(dedupe_sorted(values))
}

async fn collect_caa_records(
    resolver: &TokioResolver,
    domain: &str,
) -> std::result::Result<Vec<String>, NetError> {
    let lookup = resolver.lookup(domain, RecordType::CAA).await?;
    let values = lookup
        .answers()
        .iter()
        .filter_map(|record| {
            if let RData::CAA(caa) = &record.data {
                let value = String::from_utf8_lossy(&caa.value).to_string();
                Some(format!("{} {} {}", caa.issuer_critical as u8, caa.tag, value))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    Ok(values)
}

async fn has_dnssec_material(resolver: &TokioResolver, domain: &str) -> bool {
    let (dnskey, ds) = tokio::join!(
        resolver.lookup(domain, RecordType::DNSKEY),
        resolver.lookup(domain, RecordType::DS),
    );
    dnskey.is_ok() || ds.is_ok()
}

async fn first_ptr_record(
    resolver: &TokioResolver,
    ipv4: &[String],
    ipv6: &[String],
) -> Option<String> {
    for candidate in ipv4.iter().chain(ipv6.iter()) {
        let Ok(ip) = candidate.parse::<IpAddr>() else {
            continue;
        };
        let Ok(lookup) = resolver.reverse_lookup(ip).await else {
            continue;
        };
        if let Some(RData::PTR(name)) = lookup.answers().first().map(|record| &record.data) {
            return Some(name.to_utf8());
        }
    }
    None
}

pub(crate) async fn resolve_first_ip(resolver: &TokioResolver, domain: &str) -> std::result::Result<IpAddr, ErrorKind> {
    let lookup = resolver.lookup_ip(domain).await.map_err(|e| classify_dns_error(&e))?;
    lookup.iter().next().ok_or(ErrorKind::NotFound)
}

fn writer_loop_dns(
    db_path: PathBuf,
    mut result_rx: mpsc::Receiver<DnsRow>,
    progress: Arc<Progress>,
    done_tx: tokio::sync::oneshot::Sender<()>,
    batch_size: usize,
) -> Result<()> {
    let conn = crate::shared::open_db(&db_path)
        .with_context(|| format!("dns writer: open db {:?}", db_path))?;

    let mut batch = Vec::with_capacity(batch_size);
    while let Some(row) = result_rx.blocking_recv() {
        if row.error_kind.is_none() {
            progress.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            progress.record_error(row.error_kind);
        }
        batch.push(row);
        progress.completed.fetch_add(1, Ordering::Relaxed);
        if batch.len() >= batch_size {
            if let Err(e) = flush_dns_and_email_batch(&conn, &mut batch) {
                crate::shared::append_error_log(&db_path, &format!("dns flush_batch: {e:#}"));
                return Err(e);
            }
        }
    }
    if !batch.is_empty() {
        if let Err(e) = flush_dns_and_email_batch(&conn, &mut batch) {
            crate::shared::append_error_log(&db_path, &format!("dns flush_batch (final): {e:#}"));
            return Err(e);
        }
    }
    let _ = done_tx.send(());
    Ok(())
}

fn flush_dns_and_email_batch(conn: &rusqlite::Connection, batch: &mut Vec<DnsRow>) -> Result<()> {
    // Extract email security rows before mutating batch
    let mut es_batch: Vec<EmailSecurityRow> = batch
        .iter()
        .filter_map(|r| r.email_security.clone())
        .collect();
    flush_dns_batch(conn, batch)?;
    if !es_batch.is_empty() {
        flush_email_security_batch(conn, &mut es_batch)?;
    }
    Ok(())
}

fn flush_dns_batch(conn: &rusqlite::Connection, batch: &mut Vec<DnsRow>) -> Result<()> {
    let mut sql = String::from("BEGIN;\n");
    for row in batch.iter() {
        sql.push_str(&format!(
            "INSERT INTO dns_info (
                domain, status, error_kind, ns, mx, cname, a, aaaa,
                txt_spf, txt_dmarc, ttl, ptr,
                dnssec, dnssec_signed, dnssec_valid, caa, wildcard, txt_all,
                resolved_at
             ) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {},
                       {}, {}, {}, {}, {}, {},
                       datetime('now'))
             ON CONFLICT(domain) DO UPDATE SET
                status        = excluded.status,
                error_kind    = excluded.error_kind,
                ns            = excluded.ns,
                mx            = excluded.mx,
                cname         = excluded.cname,
                a             = excluded.a,
                aaaa          = excluded.aaaa,
                txt_spf       = excluded.txt_spf,
                txt_dmarc     = excluded.txt_dmarc,
                ttl           = excluded.ttl,
                ptr           = excluded.ptr,
                dnssec        = excluded.dnssec,
                dnssec_signed = excluded.dnssec_signed,
                dnssec_valid  = excluded.dnssec_valid,
                caa           = excluded.caa,
                wildcard      = excluded.wildcard,
                txt_all       = excluded.txt_all,
                resolved_at   = datetime('now');\n",
            sql_string(row.domain.as_str()),
            sql_string(row.status.as_str()),
            sql_string_opt(row.error_kind.map(|v| v.as_str())),
            sql_string_list(&row.ns),
            sql_string_list(&row.mx),
            sql_string_opt(row.cname.as_deref()),
            sql_string_list(&row.a),
            sql_string_list(&row.aaaa),
            sql_string_opt(row.txt_spf.as_deref()),
            sql_string_opt(row.txt_dmarc.as_deref()),
            sql_int_opt(row.ttl),
            sql_string_opt(row.ptr.as_deref()),
            sql_bool_opt(row.dnssec_signed), // write to legacy 'dnssec' col too
            sql_bool_opt(row.dnssec_signed),
            sql_bool_opt(row.dnssec_valid),
            sql_string_list(&row.caa),
            sql_bool(row.wildcard),
            sql_string_list(&row.txt_all),
        ));
    }
    sql.push_str("COMMIT;");
    conn.execute_batch(&sql)?;
    batch.clear();
    Ok(())
}
