use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use pf_converter::share::share_uris;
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

/// U2: /api/qr 查询参数（text 必填；scale 控制二维码尺寸；token 同订阅鉴权）
#[derive(Deserialize)]
struct QrQuery {
    text: String,
    scale: Option<usize>,
    token: Option<String>,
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

/// 启动 Axum HTTP 订阅分发服务、WebSocket 实时进度流与内嵌 Web 控制台。
/// U1: `open_browser` = 启动后自动用系统默认浏览器打开控制台（双击即用；
/// `serve --no-open` 与无头环境优雅降级为告警并打印 URL）。
pub async fn serve(engine: Arc<Engine>, run_on_start: bool, open_browser: bool) -> CoreResult<()> {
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
            pf_core::memory::reclaim_memory("server_after_startup_run");
        });
    }

    let app = Router::new()
        .route("/sub/:format", get(handle_subscription))
        .route("/api/stats", get(handle_stats))
        .route("/api/nodes", get(handle_nodes))
        .route("/api/share-links", get(handle_share_links))
        .route("/api/qr", get(handle_qr))
        .route("/api/history", get(handle_history))
        .route("/api/trigger", post(handle_trigger))
        .route("/api/clients", get(handle_clients))
        .route("/api/import-client", post(handle_import_client))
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

    // U1: 双击即用——服务就绪后自动打开浏览器控制台
    if open_browser {
        open_web_console(&engine.config().server.bind);
    }

    axum::serve(listener, app)
        .await
        .map_err(|e| CoreError::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;
    Ok(())
}

/// 用系统默认浏览器打开控制台；无桌面环境时仅告警并打印 URL。
fn open_web_console(bind: &str) {
    // 0.0.0.0 / :: 等通配地址对浏览器不可直接访问，换回环
    let url = format!("http://{bind}/").replace("0.0.0.0:", "127.0.0.1:");
    info!(console = %url, "opening web console in default browser (disable with --no-open)");
    let launched = if cfg!(target_os = "windows") {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(&url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(&url).spawn()
    };
    if let Err(e) = launched {
        tracing::warn!(
            error = %e,
            "cannot open browser automatically (headless environment?); open {} manually",
            url
        );
    }
}

/// U2: 与 /api/nodes 同序的 v2ray 系分享链接（vmess/vless/ss/trojan/hysteria2/tuic）
async fn handle_share_links(State(state): State<AppState>) -> Response {
    let nodes = state.latest_nodes.read().await;
    let links: Vec<String> = share_uris(&nodes)
        .into_iter()
        .map(|l| l.unwrap_or_default())
        .collect();
    Json(links).into_response()
}

/// U2: 生成二维码 SVG（节点分享链接 / 订阅 URL 通用）
async fn handle_qr(
    State(state): State<AppState>,
    Query(query): Query<QrQuery>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&state.engine, &headers, query.token.as_deref()) {
        return (StatusCode::UNAUTHORIZED, "Invalid or missing token").into_response();
    }
    if query.text.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "missing text parameter").into_response();
    }
    let code = match qrcode::QrCode::new(query.text.as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "cannot encode text as QR code").into_response()
        }
    };
    // 控制台深色主题适配：前景用卡片色，背景纯白（扫描对比度最佳）；
    // scale 钳制在 4..32（过小扫不清，过大撑爆弹窗）
    let scale = query.scale.unwrap_or(8).clamp(4, 32) as u32;
    let mut render = code.render::<qrcode::render::svg::Color>();
    render.min_dimensions(scale * 33, scale * 33);
    render.dark_color(qrcode::render::svg::Color("#1e293b"));
    render.light_color(qrcode::render::svg::Color("#ffffff"));
    let svg = render.build();
    (
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        svg,
    )
        .into_response()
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

/// v0.8.0：订阅响应头——客户端可显示流量/到期/更新时间（对齐 subs-check-pro subscription-userinfo）
fn next_cron_timestamp(cron_expr: Option<&str>) -> Option<i64> {
    let expr = cron_expr?.trim();
    if expr.is_empty() {
        return None;
    }
    let schedule: cron::Schedule = expr.parse().ok()?;
    schedule
        .upcoming(chrono::Utc)
        .next()
        .map(|dt| dt.timestamp())
}

/// 由 cron 表达式推导订阅自动更新间隔（小时），用于 `profile-update-interval` 响应头
fn cron_interval_hours(cron_expr: Option<&str>) -> Option<u64> {
    let expr = cron_expr?.trim();
    if expr.is_empty() {
        return None;
    }
    let schedule: cron::Schedule = expr.parse().ok()?;
    let mut upcoming = schedule.upcoming(chrono::Utc);
    let first = upcoming.next()?;
    let second = upcoming.next()?;
    Some((second - first).num_minutes().max(1) as u64)
}

fn build_subscription_userinfo(
    cron_expr: Option<&str>,
    last_update: Option<DateTime<Utc>>,
) -> String {
    let expire = next_cron_timestamp(cron_expr).unwrap_or(0);
    let last = last_update
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    format!(
        "upload=0; download=0; total=0; expire={expire}; plan_name='ProxyForge'; app_url='https://github.com/43aquarius/ProxyForge'; last_update={last}"
    )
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
    let last_update = nodes
        .iter()
        .filter_map(|n| n.result.checked_at)
        .max();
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

    let rendered = converter.convert(&nodes, &profile);
    drop(nodes);
    match rendered {
        Ok(body) => {
            let mut out_headers = HeaderMap::new();
            out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            if let Ok(v) = HeaderValue::from_str(&build_subscription_userinfo(
                state.engine.config().server.cron.as_deref(),
                last_update,
            )) {
                out_headers.insert("subscription-userinfo", v);
            }
            if let Some(hours) = cron_interval_hours(state.engine.config().server.cron.as_deref()) {
                if let Ok(v) = HeaderValue::from_str(&hours.to_string()) {
                    out_headers.insert("profile-update-interval", v);
                }
            }
            out_headers.insert("profile-title", HeaderValue::from_static("ProxyForge"));
            (out_headers, body).into_response()
        }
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

/// v0.7.0：/api/trigger 可选请求体——指定国家或地区定向采集
#[derive(Deserialize, Default)]
struct TriggerBody {
    #[serde(default)]
    countries: Vec<String>,
    #[serde(default)]
    exclude_countries: Vec<String>,
}

async fn handle_trigger(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<String>,
) -> Response {
    if !check_auth(&state.engine, &headers, None) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    // v0.7.0：可选 JSON 体 {"countries":["SG","US"],"exclude_countries":["IR"]}
    // 空/非法体 → 沿用配置文件 [filter]；显式传空数组 → 关闭过滤
    let req: TriggerBody = body
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
        .unwrap_or_default();
    let run_filter = if req.countries.is_empty() && req.exclude_countries.is_empty() {
        None
    } else {
        Some(pf_engine::CountryFilter::parse(
            &req.countries,
            &req.exclude_countries,
        ))
    };

    let mut flag = state.running.write().await;
    if *flag {
        return (StatusCode::CONFLICT, "A check task is already running").into_response();
    }
    *flag = true;
    drop(flag);

    let bg_state = state.clone();
    tokio::spawn(async move {
        match bg_state.engine.run_once_with_filter(run_filter).await {
            Ok((report, nodes)) => {
                *bg_state.latest_nodes.write().await = nodes;
                info!(alive = report.alive_nodes, "manual trigger completed");
            }
            Err(e) => error!(error = %e, "manual trigger failed"),
        }
        *bg_state.running.write().await = false;
        pf_core::memory::reclaim_memory("server_after_trigger_run");
    });

    (StatusCode::ACCEPTED, "Pipeline run triggered").into_response()
}

async fn handle_clients(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !check_auth(&state.engine, &headers, None) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match pf_deploy::detect_and_apply(state.engine.config(), false, "auto", true).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct ImportClientQuery {
    key: String,
}

/// v0.6.1：控制台一键导入本机客户端——已运行则直接热载配置，未运行才拉起客户端
async fn handle_import_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ImportClientQuery>,
) -> Response {
    if !check_auth(&state.engine, &headers, None) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let key = query.key.trim();
    if key.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing client key").into_response();
    }
    match pf_deploy::detect_and_apply(state.engine.config(), true, key, true).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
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
    if let Some(mem) = pf_core::memory::current_rss() {
        body.push_str(&format!(
            "# HELP proxyforge_process_rss_bytes Resident set size (VmRSS) in bytes\n             # TYPE proxyforge_process_rss_bytes gauge\n             proxyforge_process_rss_bytes {}\n             # HELP proxyforge_process_rss_anon_bytes Anonymous heap/stack RSS (RssAnon) in bytes\n             # TYPE proxyforge_process_rss_anon_bytes gauge\n             proxyforge_process_rss_anon_bytes {}\n",
            mem.vm_rss_kb * 1024,
            mem.rss_anon_kb * 1024
        ));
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
