mod airlock;
mod tls_ca;

use airlock::AirlockEngine;
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, State},
    http::{header, StatusCode},
    response::{Html, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;
use tls_ca::TlsBundle;

const UI_HTML: &str = include_str!("ui.html");

struct AppState {
    airlock: AirlockEngine,
    tls: Option<TlsBundle>,
}

#[derive(Deserialize)]
struct LinkReq {
    url: String,
    #[serde(default)]
    use_tor: bool,
    #[serde(default = "default_true")]
    ask_ai: bool,
}
fn default_true() -> bool { true }

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let state = Arc::new(AppState {
        airlock: AirlockEngine::open_default(),
        tls: TlsBundle::load_or_generate(8444).ok(),
    });

    let app = Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route("/api/status", get(api_status))
        .route("/api/sync", post(api_sync))
        .route("/api/check/link", post(api_check_link))
        .route("/api/check/qr", post(api_check_qr))
        .route("/api/check/file", post(api_check_file))
        .route("/api/https/ca.crt", get(api_ca_crt))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024))
        .with_state(state.clone());

    if let Some(bundle) = state.tls.clone() {
        let https_app = app.clone();
        tokio::spawn(async move {
            match bundle.rustls_config().await {
                Ok(cfg) => {
                    let addr: std::net::SocketAddr =
                        format!("0.0.0.0:{}", bundle.https_port).parse().unwrap();
                    eprintln!(
                        "[caprun-airlock] HTTPS listening on https://{}:{} (CA: /api/https/ca.crt)",
                        bundle.lan_ip, bundle.https_port
                    );
                    if let Err(e) = axum_server::bind_rustls(addr, cfg)
                        .serve(https_app.into_make_service())
                        .await
                    {
                        eprintln!("[caprun-airlock] HTTPS error: {e}");
                    }
                }
                Err(e) => eprintln!("[caprun-airlock] rustls init error: {e}"),
            }
        });
    }

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8096")
        .await
        .expect("Failed to bind 0.0.0.0:8096");
    eprintln!("[caprun-airlock] HTTP listening on http://0.0.0.0:8096");
    axum::serve(listener, app).await.unwrap();
}

async fn api_status(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "ioc_count": st.airlock.ioc_count(),
        "history": st.airlock.recent_history(15),
    }))
}

async fn api_sync(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    match st.airlock.sync_scam_lists().await {
        Ok((added, total)) => Json(serde_json::json!({ "ok": true, "added": added, "total": total })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_check_link(
    State(st): State<Arc<AppState>>,
    Json(req): Json<LinkReq>,
) -> Json<airlock::VerdictReport> {
    Json(st.airlock.inspect_link(&req.url, req.use_tor, req.ask_ai).await)
}

async fn api_check_qr(
    State(st): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Json<airlock::VerdictReport> {
    let mut filename = "qr-upload.png".to_string();
    let mut bytes = Vec::new();
    let mut use_tor = false;
    let mut ask_ai = true;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            if let Some(fnm) = field.file_name() {
                filename = fnm.to_string();
            }
            if let Ok(b) = field.bytes().await {
                bytes = b.to_vec();
            }
        } else if name == "use_tor" {
            use_tor = field.text().await.unwrap_or_default() == "1";
        } else if name == "ask_ai" {
            ask_ai = field.text().await.unwrap_or_else(|_| "1".into()) != "0";
        }
    }
    Json(st.airlock.inspect_qr_image(&filename, &bytes, use_tor, ask_ai).await)
}

async fn api_check_file(
    State(st): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Json<airlock::VerdictReport> {
    let mut filename = "upload.bin".to_string();
    let mut bytes = Vec::new();
    let mut ask_ai = true;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            if let Some(fnm) = field.file_name() {
                filename = fnm.to_string();
            }
            if let Ok(b) = field.bytes().await {
                bytes = b.to_vec();
            }
        } else if name == "ask_ai" {
            ask_ai = field.text().await.unwrap_or_else(|_| "1".into()) != "0";
        }
    }
    Json(st.airlock.inspect_file(&filename, &bytes, ask_ai).await)
}

async fn api_ca_crt(State(st): State<Arc<AppState>>) -> Response {
    let Some(b) = &st.tls else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("CA not initialized"))
            .unwrap();
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-x509-ca-cert")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"caprun-airlock-ca.crt\"")
        .body(Body::from(b.ca_pem.clone()))
        .unwrap()
}
