# caprun Airlock — "Is This Safe?"

A single-binary, zero-JavaScript scam, QR-code, and file airlock for everyday use. Check sketchy text links, QR codes, or unknown PDFs safely before opening them on your phone or computer—no cybersecurity background or `sudo` required.

## What It Catches
* **Sketchy Links & Fake Logins:** Opens links without running a single line of attacker JavaScript, follows redirects, checks **Abuse.ch URLhaus/Feodo** scam blocklists, and queries **RDAP** (`rdap.org`) to flag brand-new scam domains impersonating banks, USPS, UPS, PayPal, or Amazon.
* **QR-Code Phishing ("Quishing"):** Pure-Rust QR decoder (`rqrr`) scans uploaded screenshots or phone camera photos and inspects the destination automatically.
* **Poisoned PDFs & Disguised Files:** Inspects real file magic bytes (catching `.pdf.exe` disguises), flags active PDF triggers (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`), scans for malicious script patterns, and checks embedded URLs.
* **Plain-English Traffic-Light Verdict:** Gives a clear **GREEN / YELLOW / RED** verdict, optionally summarized in 3 plain-English bullets by a local `llama-server` (`:8080`), with a full rule-based fallback offline.

## Quickstart

```bash
cargo build --release
./target/release/caprun-airlock
```

* **Web UI (HTTP):** `http://<YOUR_LAN_IP>:8096`
* **Mobile Camera / LAN HTTPS:** `https://<YOUR_LAN_IP>:8444` (download & trust `/api/https/ca.crt` on your phone for seamless camera QR scanning)
* **Optional Tor Shield:** Toggle Tor routing in the UI if a local Tor SOCKS5 proxy is running on `:9150` or `:9050`.
* **Local Data:** `~/.local/share/caprun-airlock/` (SQLite WAL check history, synced scam list, local CA certs).
