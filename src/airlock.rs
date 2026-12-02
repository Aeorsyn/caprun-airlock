use reqwest::Url;
use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BRAND_TARGETS: &[(&str, &[&str])] = &[
    ("USPS", &["usps.com"]),
    ("UPS", &["ups.com"]),
    ("FedEx", &["fedex.com"]),
    ("DHL", &["dhl.com"]),
    ("Chase", &["chase.com"]),
    ("Bank of America", &["bankofamerica.com"]),
    ("Wells Fargo", &["wellsfargo.com"]),
    ("PayPal", &["paypal.com"]),
    ("Apple", &["apple.com", "icloud.com"]),
    ("Microsoft", &["microsoft.com", "live.com", "office.com", "microsoftonline.com"]),
    ("Amazon", &["amazon.com", "amzn.to"]),
    ("IRS", &["irs.gov"]),
    ("Venmo", &["venmo.com"]),
    ("Cash App", &["cash.app"]),
    ("Netflix", &["netflix.com"]),
];

const SHORTENER_HOSTS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "shorturl.at",
    "ow.ly", "buff.ly", "rebrand.ly", "tiny.cc", "qrco.de", "qrfy.io",
];

const RISKY_TLDS: &[&str] = &[
    "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "buzz", "work", "loan", "icu",
];

#[derive(Clone, Debug, Serialize)]
pub struct VerdictReport {
    pub kind: String,        // "LINK" | "QR" | "FILE"
    pub level: String,       // "GREEN" | "YELLOW" | "RED"
    pub headline: String,    // Plain-English 1-liner
    pub advice: String,      // Plain-English action
    pub score: i32,          // 0 (safe) .. 100 (high danger)
    pub target: String,
    pub final_url: String,
    pub domain_age_days: Option<i64>,
    pub registered_date: Option<String>,
    pub route_used: String,
    pub reasons: Vec<String>,
    pub ai_summary: Option<String>,
    pub safe_preview: String,
    pub technical: serde_json::Value,
    pub ts: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct HistoryItem {
    pub id: i64,
    pub ts: u64,
    pub kind: String,
    pub level: String,
    pub target: String,
    pub headline: String,
    pub score: i32,
}

#[derive(Clone)]
pub struct AirlockEngine {
    _data_dir: PathBuf,
    ioc_path: PathBuf,
    iocs: Arc<RwLock<HashSet<String>>>,
    db: Arc<Mutex<Connection>>,
}

impl AirlockEngine {
    pub fn open_default() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let data_dir = PathBuf::from(home).join(".local/share/caprun-airlock");
        let _ = fs::create_dir_all(&data_dir);
        let ioc_path = data_dir.join("scam_iocs.txt");
        let db_path = data_dir.join("history.db");

        let mut ioc_set = HashSet::new();
        if let Ok(raw) = fs::read_to_string(&ioc_path) {
            for line in raw.lines() {
                let s = line.trim().to_ascii_lowercase();
                if !s.is_empty() {
                    ioc_set.insert(s);
                }
            }
        }

        let conn = Connection::open(&db_path)
            .unwrap_or_else(|_| Connection::open_in_memory().expect("in-memory sqlite"));
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=4000;
             CREATE TABLE IF NOT EXISTS checks (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 level TEXT NOT NULL,
                 target TEXT NOT NULL,
                 headline TEXT NOT NULL,
                 score INTEGER NOT NULL
             );",
        );

        Self {
            _data_dir: data_dir,
            ioc_path,
            iocs: Arc::new(RwLock::new(ioc_set)),
            db: Arc::new(Mutex::new(conn)),
        }
    }

    pub fn ioc_count(&self) -> usize {
        self.iocs.read().unwrap().len()
    }

    pub fn recent_history(&self, limit: usize) -> Vec<HistoryItem> {
        let Ok(conn) = self.db.lock() else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, ts, kind, level, target, headline, score FROM checks ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![limit.clamp(1, 50) as i64], |r| {
            Ok(HistoryItem {
                id: r.get(0)?,
                ts: r.get::<_, i64>(1)? as u64,
                kind: r.get(2)?,
                level: r.get(3)?,
                target: r.get(4)?,
                headline: r.get(5)?,
                score: r.get(6)?,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    fn save_history(&self, r: &VerdictReport) {
        if let Ok(conn) = self.db.lock() {
            let _ = conn.execute(
                "INSERT INTO checks (ts, kind, level, target, headline, score) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![r.ts as i64, r.kind, r.level, r.target, r.headline, r.score],
            );
        }
    }

    // ==================== SCAM BLOCKLIST SYNC (ABUSE.CH) ====================

    pub async fn sync_scam_lists(&self) -> Result<(usize, usize), String> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .user_agent("caprun-airlock/0.1")
            .build()
            .map_err(|e| e.to_string())?;

        let feeds = [
            "https://urlhaus.abuse.ch/downloads/text_online/",
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        ];

        let mut added = 0usize;
        for url in feeds {
            if let Ok(resp) = client.get(url).send().await {
                if resp.status().is_success() {
                    if let Ok(body) = resp.text().await {
                        let mut set = self.iocs.write().unwrap();
                        for line in body.lines() {
                            let l = line.trim();
                            if l.is_empty() || l.starts_with('#') {
                                continue;
                            }
                            if let Some(host) = extract_host_norm(l) {
                                if set.insert(host) {
                                    added += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        let all: Vec<String> = self.iocs.read().unwrap().iter().take(40000).cloned().collect();
        let total = all.len();
        let _ = fs::write(&self.ioc_path, all.join("\n"));
        Ok((added, total))
    }

    fn is_blocked_host(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        let set = self.iocs.read().unwrap();
        if set.contains(&h) {
            return true;
        }
        let mut cur = h.as_str();
        while let Some((_, rest)) = cur.split_once('.') {
            if set.contains(rest) {
                return true;
            }
            cur = rest;
        }
        false
    }

    // ==================== 1. LINK AIRLOCK (ZERO-JS + RDAP + AI) ====================

    pub async fn inspect_link(&self, raw_url: &str, use_tor: bool, ask_ai: bool) -> VerdictReport {
        let normalized = normalize_url(raw_url);
        let Ok(parsed) = Url::parse(&normalized) else {
            return make_error_report("LINK", raw_url, "That doesn't look like a valid web link.");
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return make_error_report(
                "LINK",
                raw_url,
                &format!("Blocked unusual link type ({}://). Only standard web links are allowed.", parsed.scheme()),
            );
        }

        let mut score: i32 = 0;
        let mut reasons: Vec<String> = Vec::new();
        let orig_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();

        if parsed.scheme() == "http" {
            score += 15;
            reasons.push("This link is not encrypted (uses http:// instead of https://).".into());
        }
        if orig_host.parse::<std::net::IpAddr>().is_ok() {
            score += 35;
            reasons.push("This link points to a raw IP address instead of a real website name—very common in scams.".into());
        }
        if orig_host.contains("xn--") {
            score += 30;
            reasons.push("This link uses look-alike international characters (punycode) often used to spoof real brands.".into());
        }
        if SHORTENER_HOSTS.iter().any(|s| orig_host == *s || orig_host.ends_with(&format!(".{s}"))) {
            score += 15;
            reasons.push("Uses a link shortener to hide where it actually leads.".into());
        }
        if let Some(tld) = orig_host.rsplit('.').next() {
            if RISKY_TLDS.iter().any(|t| *t == tld) {
                score += 20;
                reasons.push(format!("Uses a high-risk domain ending (.{tld}) heavily abused by scam campaigns."));
            }
        }
        if self.is_blocked_host(&orig_host) {
            score += 80;
            reasons.push("BLOCKLIST MATCH: This website is on an active global scam/malware blocklist (Abuse.ch).".into());
        }

        // Zero-JS Safe Fetch (follows up to 6 redirects without executing any JavaScript)
        let (route_used, fetch_res) = safe_fetch_zero_js(parsed.as_str(), use_tor).await;

        let mut final_url = parsed.to_string();
        let mut final_host = orig_host.clone();
        let mut http_status = 0u16;
        let mut scripts_stripped = 0usize;
        let mut has_password_form = false;
        let mut has_card_form = false;
        let mut safe_preview = String::new();
        let mut yara_hits: Vec<String> = Vec::new();
        let mut title = String::new();

        match fetch_res {
            Ok((status, f_url, ct, body)) => {
                http_status = status;
                final_url = f_url.clone();
                if let Ok(fu) = Url::parse(&f_url) {
                    final_host = fu.host_str().unwrap_or("").to_ascii_lowercase();
                }

                if base_domain(&orig_host) != base_domain(&final_host) {
                    score += 18;
                    reasons.push(format!("Redirects you away from {orig_host} to a completely different site: {final_host}."));
                }
                if self.is_blocked_host(&final_host) && final_host != orig_host {
                    score += 80;
                    reasons.push(format!("BLOCKLIST MATCH: The redirect destination ({final_host}) is a known malware/scam site."));
                }

                // Scan raw response bytes for malicious scripts / droppers
                yara_hits = scan_payload_patterns(&body);
                if !yara_hits.is_empty() {
                    score += 45;
                    reasons.push(format!("Suspicious code patterns detected in the page ({}).", yara_hits.join(", ")));
                }

                let ct_low = ct.to_ascii_lowercase();
                if ct_low.contains("text/html") || ct_low.contains("xhtml") {
                    let html = String::from_utf8_lossy(&body);
                    let html_low = html.to_ascii_lowercase();
                    title = extract_html_title(&html);
                    scripts_stripped = html_low.matches("<script").count();
                    has_password_form = html_low.contains("type=\"password\"") || html_low.contains("type='password'");
                    has_card_form = html_low.contains("cardnumber")
                        || html_low.contains("credit card")
                        || html_low.contains("cvv")
                        || html_low.contains("routing number")
                        || html_low.contains("social security");

                    safe_preview = extract_visible_text(&html);
                } else {
                    safe_preview = format!("Non-HTML download ({ct}, {} bytes).", body.len());
                    if ct_low.contains("application/x-msdownload")
                        || ct_low.contains("application/vnd.android.package-archive")
                        || ct_low.contains("application/octet-stream")
                    {
                        score += 50;
                        reasons.push(format!("This link directly downloads an executable or binary file ({ct})."));
                    }
                }
            }
            Err(e) => {
                reasons.push(format!("Could not safely fetch page preview ({e}). Checking domain reputation only."));
            }
        }

        // RDAP Domain Age Check on final destination domain
        let reg_domain = base_domain(&final_host);
        let (registered_date, domain_age_days) = if !reg_domain.is_empty() && final_host.parse::<std::net::IpAddr>().is_err() {
            lookup_rdap_age(&reg_domain).await
        } else {
            (None, None)
        };

        if let Some(days) = domain_age_days {
            if days <= 14 {
                score += 50;
                reasons.push(format!("BRAND-NEW WEBSITE: '{reg_domain}' was created only {days} day(s) ago—classic scammer behavior."));
            } else if days <= 60 {
                score += 25;
                reasons.push(format!("Very new website: '{reg_domain}' is only {days} days old."));
            }
        }

        // Brand Impersonation Check (mentions trusted brand + asks for password/card, but domain doesn't match)
        let combined_text = format!("{} {} {}", title, safe_preview, final_url).to_ascii_lowercase();
        for (brand, official_domains) in BRAND_TARGETS {
            let b_low = brand.to_ascii_lowercase();
            let on_official = official_domains
                .iter()
                .any(|d| final_host == *d || final_host.ends_with(&format!(".{d}")));
            if !on_official && combined_text.contains(&b_low) {
                if has_password_form || has_card_form || domain_age_days.unwrap_or(999) < 60 {
                    score += 55;
                    reasons.push(format!(
                        "LIKELY IMPERSONATION: Mentions {brand}, but the real website is '{final_host}' (not {}).",
                        official_domains[0]
                    ));
                    break;
                }
            }
        }

        if has_password_form && score >= 25 {
            score += 25;
            reasons.push("This page contains a password login box—do NOT enter your password here.".into());
        }
        if has_card_form && score >= 20 {
            score += 30;
            reasons.push("This page asks for payment, credit card, or sensitive personal info.".into());
        }

        score = score.clamp(0, 100);
        let (level, headline, advice) = build_traffic_light(score, &reasons, &final_host, domain_age_days);

        let ai_summary = if ask_ai {
            query_local_llm_plain_english(
                "LINK",
                &final_url,
                &level,
                score,
                &reasons,
                &safe_preview,
                domain_age_days,
            )
            .await
        } else {
            None
        };

        let report = VerdictReport {
            kind: "LINK".into(),
            level,
            headline,
            advice,
            score,
            target: raw_url.trim().to_string(),
            final_url,
            domain_age_days,
            registered_date,
            route_used,
            reasons,
            ai_summary,
            safe_preview: safe_preview.chars().take(600).collect(),
            technical: serde_json::json!({
                "http_status": http_status,
                "original_host": orig_host,
                "final_host": final_host,
                "base_domain": reg_domain,
                "title": title,
                "scripts_stripped": scripts_stripped,
                "has_password_form": has_password_form,
                "has_card_form": has_card_form,
                "yara_hits": yara_hits,
            }),
            ts: now_s(),
        };
        self.save_history(&report);
        report
    }

    // ==================== 2. QR CODE AIRLOCK (PURE-RUST RQRR) ====================

    pub async fn inspect_qr_image(
        &self,
        filename: &str,
        bytes: &[u8],
        use_tor: bool,
        ask_ai: bool,
    ) -> VerdictReport {
        let Ok(dyn_img) = image::load_from_memory(bytes) else {
            return make_error_report(
                "QR",
                filename,
                "Could not read that image. Please upload a PNG, JPG, or WEBP screenshot/photo.",
            );
        };
        let luma = dyn_img.to_luma8();
        let (w, h) = (luma.width() as usize, luma.height() as usize);
        let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
            luma.get_pixel(x as u32, y as u32).0[0]
        });

        let mut decoded: Vec<String> = Vec::new();
        for grid in prepared.detect_grids() {
            if let Ok((_meta, content)) = grid.decode() {
                let c = content.trim().to_string();
                if !c.is_empty() && !decoded.contains(&c) {
                    decoded.push(c);
                }
            }
        }

        if decoded.is_empty() {
            return make_error_report(
                "QR",
                filename,
                "No QR code was found in that image. Try cropping closer or taking a clearer photo.",
            );
        }

        let primary = decoded[0].clone();
        let low = primary.to_ascii_lowercase();

        // If QR code points to a web URL, automatically run full Link Airlock inspection
        if low.starts_with("http://") || low.starts_with("https://") || low.starts_with("www.") {
            let mut rep = self.inspect_link(&primary, use_tor, ask_ai).await;
            rep.kind = "QR".into();
            rep.reasons.insert(0, format!("Decoded QR code link: {primary}"));
            if let Some(obj) = rep.technical.as_object_mut() {
                obj.insert("qr_payloads".into(), serde_json::json!(decoded));
                obj.insert("source_image".into(), serde_json::json!(filename));
            }
            return rep;
        }

        // Non-URL QR code (Wi-Fi, payment, SMS, phone, raw text)
        let mut score = 10i32;
        let mut reasons = vec![format!("QR code contains non-web text: {primary}")];
        if low.starts_with("wifi:") {
            score = 35;
            reasons.push("This QR code tries to connect your phone to a Wi-Fi network. Only trust Wi-Fi QR codes from places you recognize.".into());
        } else if low.starts_with("smsto:") || low.starts_with("tel:") || low.starts_with("mailto:") {
            score = 30;
            reasons.push("This QR code opens a pre-filled text message, phone call, or email.".into());
        } else if low.starts_with("bitcoin:") || low.starts_with("ethereum:") || low.contains("pay?") {
            score = 60;
            reasons.push("This QR code initiates a direct crypto or payment transfer—verify the recipient before paying.".into());
        }

        let (level, headline, advice) = build_traffic_light(score, &reasons, "QR payload", None);
        let report = VerdictReport {
            kind: "QR".into(),
            level,
            headline,
            advice,
            score,
            target: primary.clone(),
            final_url: primary.clone(),
            domain_age_days: None,
            registered_date: None,
            route_used: "local-qr".into(),
            reasons,
            ai_summary: None,
            safe_preview: primary,
            technical: serde_json::json!({ "qr_payloads": decoded, "source_image": filename }),
            ts: now_s(),
        };
        self.save_history(&report);
        report
    }

    // ==================== 3. FILE / PDF AIRLOCK ====================

    pub async fn inspect_file(&self, filename: &str, bytes: &[u8], ask_ai: bool) -> VerdictReport {
        let sha256 = sha256_hex(bytes);
        let ext = filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        let mut score: i32 = 0;
        let mut reasons: Vec<String> = Vec::new();
        let magic = detect_file_magic(bytes);

        // 1. Disguised executable / double-extension checks
        let name_low = filename.to_ascii_lowercase();
        let exec_exts = ["exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "msi", "apk", "sh", "hta", "lnk"];
        if exec_exts.iter().any(|e| *e == ext) {
            score += 55;
            reasons.push(format!("This is an executable program or script (.{ext}). Never run programs sent by strangers."));
        }
        if matches!(magic, "Windows Executable (PE/MZ)" | "Linux Executable (ELF)" | "macOS Executable (Mach-O)") {
            score += 65;
            reasons.push(format!("File contents are an actual compiled program ({magic})."));
            if !exec_exts.iter().any(|e| *e == ext) {
                score += 30;
                reasons.push(format!("DISGUISED FILE: Named '{filename}', but internally it is a {magic}!"));
            }
        }
        if name_low.contains(".pdf.") || name_low.contains(".doc.") || name_low.contains(".jpg.") {
            score += 45;
            reasons.push("Double file extension detected (a classic trick to hide a malicious program as a document).".into());
        }

        // 2. PDF Active Content Inspection
        let text_lossy = String::from_utf8_lossy(&bytes[..bytes.len().min(2 * 1024 * 1024)]);
        let mut pdf_flags: Vec<&str> = Vec::new();
        if magic == "PDF Document" || ext == "pdf" {
            for (marker, label) in [
                ("/JavaScript", "Embedded JavaScript"),
                ("/JS", "Embedded JS Trigger"),
                ("/OpenAction", "Auto-Run on Open"),
                ("/AA", "Automatic Action"),
                ("/Launch", "External Program Launch"),
                ("/EmbeddedFile", "Hidden Embedded File"),
                ("/RichMedia", "Embedded Rich Media"),
            ] {
                if text_lossy.contains(marker) {
                    pdf_flags.push(label);
                }
            }
            if !pdf_flags.is_empty() {
                score += (pdf_flags.len() as i32 * 22).min(70);
                reasons.push(format!(
                    "Poisoned PDF indicators found: {}. Normal receipts and bills do not run scripts when opened.",
                    pdf_flags.join(", ")
                ));
            }
        }

        // 3. YARA-Style Malware / Script Pattern Scan
        let yara_hits = scan_payload_patterns(bytes);
        if !yara_hits.is_empty() {
            score += 60;
            reasons.push(format!("Malware or dangerous script patterns detected: {}.", yara_hits.join(", ")));
        }

        // 4. Extract embedded URLs and check against Scam Blocklist
        let embedded_urls = extract_urls_from_text(&text_lossy);
        let mut bad_urls = Vec::new();
        for u in &embedded_urls {
            if let Some(h) = extract_host_norm(u) {
                if self.is_blocked_host(&h) {
                    bad_urls.push(u.clone());
                }
            }
        }
        if !bad_urls.is_empty() {
            score += 70;
            reasons.push(format!("Contains link(s) to known scam/malware websites: {}", bad_urls.join(", ")));
        }

        score = score.clamp(0, 100);
        if reasons.is_empty() {
            reasons.push(format!("File type matches ({magic}) with no hidden scripts, macros, or known malware signatures."));
        }

        let (level, headline, advice) = build_traffic_light(score, &reasons, filename, None);
        let preview = format!(
            "File: {} ({} bytes, {})\nSHA-256: {}\nEmbedded URLs: {}",
            filename,
            bytes.len(),
            magic,
            sha256,
            if embedded_urls.is_empty() { "None".into() } else { embedded_urls.iter().take(5).cloned().collect::<Vec<_>>().join(", ") }
        );

        let ai_summary = if ask_ai {
            query_local_llm_plain_english("FILE", filename, &level, score, &reasons, &preview, None).await
        } else {
            None
        };

        let report = VerdictReport {
            kind: "FILE".into(),
            level,
            headline,
            advice,
            score,
            target: filename.to_string(),
            final_url: String::new(),
            domain_age_days: None,
            registered_date: None,
            route_used: "local-airlock".into(),
            reasons,
            ai_summary,
            safe_preview: preview,
            technical: serde_json::json!({
                "filename": filename,
                "bytes": bytes.len(),
                "magic": magic,
                "sha256": sha256,
                "pdf_flags": pdf_flags,
                "yara_hits": yara_hits,
                "embedded_urls": embedded_urls.iter().take(15).collect::<Vec<_>>(),
            }),
            ts: now_s(),
        };
        self.save_history(&report);
        report
    }
}

// ==================== HELPERS: ZERO-JS FETCH, RDAP, YARA & LLM ====================

async fn safe_fetch_zero_js(
    url: &str,
    use_tor: bool,
) -> (String, Result<(u16, String, String, Vec<u8>), String>) {
    let build = |tor_port: Option<u16>| -> Result<reqwest::Client, String> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::limited(6))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0");
        if let Some(p) = tor_port {
            let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}"))
                .map_err(|e| e.to_string())?;
            b = b.proxy(proxy);
        }
        b.build().map_err(|e| e.to_string())
    };

    if use_tor {
        for port in [9150u16, 9050u16] {
            if let Ok(c) = build(Some(port)) {
                if let Ok(resp) = c.get(url).send().await {
                    let st = resp.status().as_u16();
                    let fu = resp.url().to_string();
                    let ct = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    if let Ok(bytes) = resp.bytes().await {
                        return (format!("tor:{port}"), Ok((st, fu, ct, bytes.to_vec())));
                    }
                }
            }
        }
        return (
            "tor-offline".into(),
            Err("Tor Privacy Shield is not running on :9150/:9050 — turn off Tor Shield or start Tor".into()),
        );
    }

    match build(None) {
        Ok(c) => match c.get(url).send().await {
            Ok(resp) => {
                let st = resp.status().as_u16();
                let fu = resp.url().to_string();
                let ct = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/octet-stream")
                    .to_string();
                match resp.bytes().await {
                    Ok(bytes) => ("direct-zero-js".into(), Ok((st, fu, ct, bytes.to_vec()))),
                    Err(e) => ("direct-zero-js".into(), Err(e.to_string())),
                }
            }
            Err(e) => ("direct-zero-js".into(), Err(e.to_string())),
        },
        Err(e) => ("direct-zero-js".into(), Err(e)),
    }
}

async fn lookup_rdap_age(domain: &str) -> (Option<String>, Option<i64>) {
    let Ok(client) = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .user_agent("caprun-airlock/0.1")
        .build()
    else {
        return (None, None);
    };

    let url = format!("https://rdap.org/domain/{domain}");
    let Ok(resp) = client.get(&url).send().await else {
        return (None, None);
    };
    if !resp.status().is_success() {
        return (None, None);
    }
    let Ok(v) = resp.json::<serde_json::Value>().await else {
        return (None, None);
    };
    let Some(events) = v.get("events").and_then(|e| e.as_array()) else {
        return (None, None);
    };
    for ev in events {
        let action = ev.get("eventAction").and_then(|a| a.as_str()).unwrap_or("");
        if action.eq_ignore_ascii_case("registration") {
            if let Some(date_str) = ev.get("eventDate").and_then(|d| d.as_str()) {
                let ymd = date_str.get(0..10).unwrap_or(date_str).to_string();
                let age = days_since_ymd(&ymd);
                return (Some(ymd), age);
            }
        }
    }
    (None, None)
}

fn days_since_ymd(ymd: &str) -> Option<i64> {
    let mut parts = ymd.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    let reg_days = civil_to_epoch_days(y, m, d);
    let now_days = (now_s() / 86400) as i64;
    Some((now_days - reg_days).max(0))
}

// Howard Hinnant civil-from-days algorithm (UTC epoch days)
fn civil_to_epoch_days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

async fn query_local_llm_plain_english(
    kind: &str,
    target: &str,
    level: &str,
    score: i32,
    reasons: &[String],
    preview: &str,
    age_days: Option<i64>,
) -> Option<String> {
    let base = std::env::var("CAPRUN_LLM_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(30))
        .build()
        .ok()?;

    let body = serde_json::json!({
        "model": "local",
        "stream": false,
        "temperature": 0.1,
        "max_tokens": 220,
        "chat_template_kwargs": { "enable_thinking": false },
        "messages": [
            {
                "role": "system",
                "content": "You are a friendly personal safety advisor explaining whether a link, QR code, or file is a scam to a non-technical everyday person. Write exactly 3 short plain-English bullet points: what this is, why it is safe or risky, and what the user should do next. Avoid technical jargon."
            },
            {
                "role": "user",
                "content": format!(
                    "Type: {kind}\nTarget: {target}\nTraffic Light: {level} (risk {score}/100)\nDomain Age (days): {:?}\nFindings:\n- {}\n\nSafe Preview:\n{}",
                    age_days,
                    reasons.join("\n- "),
                    preview.chars().take(1200).collect::<String>()
                )
            }
        ]
    });

    let resp = client
        .post(format!("{}/v1/chat/completions", base.trim_end_matches('/')))
        .json(&body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: serde_json::Value = resp.json().await.ok()?;
    let raw = v["choices"][0]["message"]["content"].as_str()?.trim();
    let cleaned = raw.rfind("</think>").map(|i| raw[i + 8..].trim()).unwrap_or(raw);
    if cleaned.is_empty() { None } else { Some(cleaned.to_string()) }
}

fn build_traffic_light(
    score: i32,
    reasons: &[String],
    target: &str,
    age_days: Option<i64>,
) -> (String, String, String) {
    if score >= 55 {
        let age_note = age_days
            .filter(|d| *d <= 14)
            .map(|d| format!(" (website is only {d} days old)"))
            .unwrap_or_default();
        (
            "RED".into(),
            format!("Danger — High Scam or Malware Risk{age_note}"),
            "Do NOT open this on your phone, do NOT type any passwords or card numbers, and delete the message.".into(),
        )
    } else if score >= 25 {
        (
            "YELLOW".into(),
            format!("Be Careful — Unverified or Suspicious ({target})"),
            "Double-check who sent this before trusting it. If it claims to be your bank or a delivery, open their official app directly instead.".into(),
        )
    } else {
        let mut msg = "No scam, malware, or impersonation red flags were found.".to_string();
        if let Some(d) = age_days {
            if d > 365 {
                msg = format!("Established website ({} years old) with no scam or malware red flags.", d / 365);
            }
        }
        let _ = reasons;
        (
            "GREEN".into(),
            "Looks Safe to Open".into(),
            msg,
        )
    }
}

fn make_error_report(kind: &str, target: &str, msg: &str) -> VerdictReport {
    VerdictReport {
        kind: kind.into(),
        level: "YELLOW".into(),
        headline: "Could Not Complete Check".into(),
        advice: msg.into(),
        score: 30,
        target: target.into(),
        final_url: String::new(),
        domain_age_days: None,
        registered_date: None,
        route_used: "local".into(),
        reasons: vec![msg.into()],
        ai_summary: None,
        safe_preview: String::new(),
        technical: serde_json::json!({}),
        ts: now_s(),
    }
}

fn scan_payload_patterns(data: &[u8]) -> Vec<String> {
    let slice = &data[..data.len().min(2 * 1024 * 1024)];
    let low = String::from_utf8_lossy(slice).to_ascii_lowercase();
    let checks: &[(&str, &[&str])] = &[
        ("ReverseShell", &["/dev/tcp/", "bash -i >&", "mkfifo /tmp/"]),
        ("PowerShell_Dropper", &["-encodedcommand", "invoke-expression", "downloadstring("]),
        ("Obfuscated_JS", &["eval(atob(", "function(atob(", "fromcharcode("]),
        ("WebShell", &["eval($_post", "system($_get", "shell_exec($_"]),
        ("CryptoMiner", &["stratum+tcp://", "mining.subscribe", "xmrig"]),
        ("Office_Macro_AutoExec", &["autoopen", "document_open", "wscript.shell"]),
    ];
    let mut hits = Vec::new();
    for (name, needles) in checks {
        if needles.iter().any(|n| low.contains(n)) {
            hits.push((*name).to_string());
        }
    }
    hits
}

fn detect_file_magic(b: &[u8]) -> &'static str {
    if b.starts_with(b"%PDF-") {
        "PDF Document"
    } else if b.starts_with(b"MZ") {
        "Windows Executable (PE/MZ)"
    } else if b.starts_with(&[0x7F, b'E', b'L', b'F']) {
        "Linux Executable (ELF)"
    } else if b.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]) || b.starts_with(&[0xFE, 0xED, 0xFA, 0xCF]) {
        "macOS Executable (Mach-O)"
    } else if b.starts_with(b"PK\x03\x04") {
        "ZIP / Office Document / APK Archive"
    } else if b.starts_with(&[0x89, b'P', b'N', b'G']) {
        "PNG Image"
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG Image"
    } else {
        "Text / Generic File"
    }
}

fn extract_html_title(html: &str) -> String {
    let low = html.to_ascii_lowercase();
    if let Some(a) = low.find("<title") {
        if let Some(gt) = low[a..].find('>') {
            let start = a + gt + 1;
            if let Some(end) = low[start..].find("</title>") {
                return html[start..start + end].trim().chars().take(120).collect();
            }
        }
    }
    String::new()
}

fn extract_visible_text(html: &str) -> String {
    let mut out = String::with_capacity(1024);
    let mut in_tag = false;
    let mut in_skip = false;
    let low = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 3000 {
        if bytes[i] == b'<' {
            in_tag = true;
            if low[i..].starts_with("<script") || low[i..].starts_with("<style") {
                in_skip = true;
            } else if low[i..].starts_with("</script") || low[i..].starts_with("</style") {
                in_skip = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'>' {
            in_tag = false;
            out.push(' ');
            i += 1;
            continue;
        }
        if !in_tag && !in_skip {
            if let Some(ch) = html[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
        }
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')) {
        if (tok.starts_with("http://") || tok.starts_with("https://")) && tok.len() > 10 {
            let clean = tok.trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ')'));
            if !urls.iter().any(|u| u == clean) {
                urls.push(clean.to_string());
                if urls.len() >= 25 {
                    break;
                }
            }
        }
    }
    urls
}

fn normalize_url(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with("http://") || s.starts_with("https://") {
        s.to_string()
    } else {
        format!("https://{s}")
    }
}

fn extract_host_norm(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(u) = Url::parse(&normalize_url(&s)) {
        return u.host_str().map(|h| h.to_ascii_lowercase());
    }
    None
}

fn base_domain(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() <= 2 {
        return h;
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if matches!(last2.as_str(), "co.uk" | "com.au" | "co.jp" | "com.br" | "org.uk") && parts.len() >= 3 {
        format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        last2
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
