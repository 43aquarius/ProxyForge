use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pf_converter::{Base64Converter, ClashConverter, SingBoxConverter};
use pf_core::config::OutputProfile;
use pf_core::{CheckedNode, Converter, CoreError, CoreResult};
use pf_engine::Engine;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

#[derive(RustEmbed)]
#[folder = "web/"]
struct WebAssets;

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub latest_nodes: Arc<RwLock<Vec<CheckedNode>>>,
    pub running: Arc<RwLock<bool>>,
    /// R8: 订阅拉取统计（format -> 累计次数）与最近拉取时间
    pub sub_hits: Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>,
    pub last_sub_fetch: Arc<std::sync::Mutex<Option<String>>>,
}

#[derive(Deserialize)]
struct SubQuery {
    token: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct StatsResponse {
    node_count: usize,
    is_running: bool,
    bind: String,
    cron: Option<String>,
    /// R8: 各格式订阅累计拉取次数
    sub_hits: std::collections::BTreeMap<String, u64>,
    /// R8: 最近一次订阅拉取时间（RFC3339）
    last_sub_fetch: Option<String>,
}

/// 启动 Axum HTTP 订阅分发服务、WebSocket 实时进度流与内嵌 Web 控制台
pub async fn serve(engine: Arc<Engine>, run_on_start: bool) -> CoreResult<()> {
    let initial_nodes = match engine.store() {
        Some(store) => store.load_top_nodes(500).await.unwrap_or_default(),
        None => Vec::new(),
    };

    let state = AppState {
        engine: Arc::clone(&engine),
        latest_nodes: Arc::new(RwLock::new(initial_nodes)),
        running: Arc::new(RwLock::new(false)),
        sub_hits: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        last_sub_fetch: Arc::new(std::sync::Mutex::new(None)),
    };

    if run_on_start {
        let bg = state.clone();
        tokio::spawn(async move {
            *bg.running.write().await = true;
            match bg.engine.run_once().await {
                Ok((report, nodes)) => {
                    *bg.latest_nodes.write().await = nodes;
                    info!(alive = report.alive_nodes, "startup run completed");
                }
                Err(e) => error!(error = %e, "startup run failed"),
            }
            *bg.running.write().await = false;
        });
    }

    let app = Router::new()
        .route("/sub/:format", get(handle_subscription))
        .route("/api/stats", get(handle_stats))
        .route("/api/nodes", get(handle_nodes))
        .route("/api/history", get(handle_history))
        .route("/api/trigger", post(handle_trigger))
        .route("/ws/progress", get(handle_ws_progress))
        .route("/metrics", get(handle_metrics))
        .fallback(handle_static_asset)
        .layer(CorsLayer::permissive())
        .with_state(state);

    let bind = engine.config().server.bind.clone();
    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| CoreError::Config(format!("invalid server bind '{bind}': {e}")))?;

    // N5: 绑定非环回地址（如 0.0.0.0）时强制要求配置 auth_token，避免公网裸奔
    let has_token = engine
        .config()
        .server
        .auth_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    if !addr.ip().is_loopback() && !has_token {
        return Err(CoreError::Config(format!(
            "refusing to bind non-loopback address '{}' without server.auth_token; set auth_token in config.toml or bind 127.0.0.1:8080",
            addr
        )));
    }

    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(address = %addr, "ProxyForge HTTP server listening");

    axum::serve(listener, app)
        .await
        .map_err(|e| CoreError::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;
    Ok(())
}

fn check_auth(engine: &Engine, headers: &HeaderMap, query_token: Option<&str>) -> bool {
    let Some(expected) = &engine.config().server.auth_token else {
        return true;
    };
    if let Some(t) = query_token {
        if t == expected {
            return true;
        }
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            return bearer == expected;
        }
    }
    false
}

async fn handle_subscription(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<SubQuery>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state.engine, &headers, query.token.as_deref()) {
        return (StatusCode::UNAUTHORIZED, "Invalid or missing token").into_response();
    }

    // R8: 记录订阅拉取统计
    {
        let fmt = format.to_lowercase();
        if let Ok(mut hits) = state.sub_hits.lock() {
            *hits.entry(fmt).or_insert(0) += 1;
        }
        if let Ok(mut last) = state.last_sub_fetch.lock() {
            *last = Some(chrono::Utc::now().to_rfc3339());
        }
    }

    let nodes = state.latest_nodes.read().await;
    let profile = OutputProfile {
        name: format.clone(),
        format: format.clone(),
        filename: format!("sub.{format}"),
        rename_template: Some("{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}".into()),
        max_nodes: query.limit,
        focus_countries: None,
    };

    let (converter, content_type): (Box<dyn Converter>, &'static str) = match format.as_str() {
        "clash" | "yaml" => (Box::new(ClashConverter), "text/yaml; charset=utf-8"),
        "singbox" | "sing-box" | "json" => (
            Box::new(SingBoxConverter),
            "application/json; charset=utf-8",
        ),
        "base64" | "sub" | "uri" => (Box::new(Base64Converter), "text/plain; charset=utf-8"),
        _ => return (StatusCode::BAD_REQUEST, "Unsupported format: use clash, singbox, or base64").into_response(),
    };

    match converter.convert(&nodes, &profile) {
        Ok(body) => ([(header::CONTENT_TYPE, content_type)], body).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_stats(State(state): State<AppState>) -> Json<StatsResponse> {
    let count = state.latest_nodes.read().await.len();
    let is_running = *state.running.read().await;
    let sub_hits = state
        .sub_hits
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default();
    let last_sub_fetch = state
        .last_sub_fetch
        .lock()
        .ok()
        .and_then(|g| g.clone());
    Json(StatsResponse {
        node_count: count,
        is_running,
        bind: state.engine.config().server.bind.clone(),
        cron: state.engine.config().server.cron.clone(),
        sub_hits,
        last_sub_fetch,
    })
}

async fn handle_nodes(State(state): State<AppState>) -> Json<Vec<CheckedNode>> {
    let nodes = state.latest_nodes.read().await.clone();
    Json(nodes)
}

async fn handle_history(State(state): State<AppState>) -> Response {
    match state.engine.store() {
        Some(store) => match store.recent_runs(20).await {
            Ok(list) => Json(list).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
        None => Json(Vec::<serde_json::Value>::new()).into_response(),
    }
}

async fn handle_trigger(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !check_auth(&state.engine, &headers, None) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let mut flag = state.running.write().await;
    if *flag {
        return (StatusCode::CONFLICT, "A check task is already running").into_response();
    }
    *flag = true;
    drop(flag);

    let bg_state = state.clone();
    tokio::spawn(async move {
        match bg_state.engine.run_once().await {
            Ok((report, nodes)) => {
                *bg_state.latest_nodes.write().await = nodes;
                info!(alive = report.alive_nodes, "manual trigger completed");
            }
            Err(e) => error!(error = %e, "manual trigger failed"),
        }
        *bg_state.running.write().await = false;
    });

    (StatusCode::ACCEPTED, "Pipeline run triggered").into_response()
}

async fn handle_ws_progress(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| stream_progress(socket, state))
}

async fn stream_progress(mut socket: WebSocket, state: AppState) {
    let mut rx = state.engine.subscribe_progress();
    while let Ok(progress) = rx.recv().await {
        if let Ok(text) = serde_json::to_string(&progress) {
            if socket.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    }
}

async fn handle_metrics(State(state): State<AppState>) -> Response {
    let count = state.latest_nodes.read().await.len();
    let running = if *state.running.read().await { 1 } else { 0 };
    let mut body = format!(
        "# HELP proxyforge_alive_nodes Current number of healthy proxy nodes\n\
         # TYPE proxyforge_alive_nodes gauge\n\
         proxyforge_alive_nodes {count}\n\
         # HELP proxyforge_pipeline_running Whether a check pipeline is currently active\n\
         # TYPE proxyforge_pipeline_running gauge\n\
         proxyforge_pipeline_running {running}\n"
    );
    // R8: 订阅拉取计数器（按格式分维度）
    if let Ok(hits) = state.sub_hits.lock() {
        body.push_str(
            "# HELP proxyforge_sub_fetch_total Subscription fetches per format\n\
             # TYPE proxyforge_sub_fetch_total counter\n",
        );
        for (fmt, cnt) in hits.iter() {
            body.push_str(&format!("proxyforge_sub_fetch_total{{format=\"{fmt}\"}} {cnt}\n"));
        }
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

async fn handle_static_asset(uri: axum::http::Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let target = if path.is_empty() { "index.html" } else { path };

    match WebAssets::get(target) {
        Some(content) => {
            let mime = mime_guess::from_path(target).first_or_octet_stream();
            ([(header::CONTENT_TYPE, mime.as_ref())], content.data.into_owned()).into_response()
        }
        None => match WebAssets::get("index.html") {
            Some(index) => ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], index.data.into_owned()).into_response(),
            None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
        },
    }
}
