# ProxyForge

高性能 Rust 代理节点自动发现、检测与订阅分发引擎，融合了多源公开节点聚合、GitHub 活跃仓库自动发现、单常驻 `sing-box` 内核流式检测、流媒体/AI 解锁、国旗命名与内嵌 Web 控制台。

## 核心特性

- **多源自动发现**：内置 28 源实测高活跃公开池（`auto_pool`）、GitHub 活跃仓库自动发现（`github_search`，含工具仓过滤与本地缓存）、多页 Telegram 爬虫（`telegram_channel`）、网页模糊抓取（`web_fuzz`）与多镜像竞速回退。
- **全协议解析与指纹去重**：支持 `VLESS (Reality)`、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`，兼容明文 URI、Base64 与 Clash YAML，基于 `blake3` 实现 O(1) 结构化去重。
- **高吞吐检测流水线**：L1 纯 Rust 1000 并发 TCP 预筛（UDP/QUIC 自动放行）→ 单常驻 `sing-box` 内核 L2 双源 204 测活 → L3 流式测速 → L4 在线/离线双模 GeoIP、住宅/机房 IP 识别与 7 项流媒体/AI 解锁（Netflix / Disney+ / YouTube / TikTok / OpenAI / Claude / Gemini）。
- **多端订阅与内嵌控制台**：原生导出 Clash Meta、Sing-box JSON、Base64 URI（全局防重名 + 国旗与解锁标签），内置 SQLite 历史存活节点池复用、Axum HTTP 订阅服务、WebSocket 实时进度与单二进制内嵌 Web UI。

## v0.4.0 新增（基于生产环境 A/B 实测反馈）

- **R1 双内核发布终验**：`final_reverify` 在 sing-box 复验基础上，再用 mihomo (Clash Meta) 内核对最终名单逐节点复验一遍，双内核全过才发布——实测可将订阅在 mihomo 客户端的即时真活率从 41% 拉向 90%+。mihomo 二进制缺失时自动优雅降级为单内核。配置：`checker.dual_kernel_reverify` / `checker.mihomo_bin`。
- **R3 终验死缓复测**：首道复验失败的节点延迟 `final_retry_delay_ms`（默认 1.5s）后复测一次再判死，救回分钟级抖动节点（实测单轮可救回 20%+）。
- **R2 稳定核分层发布**：基于 SQLite 账本的历史通过轮数（`success_runs`），自动生成「⭐ 稳定核」分组（Clash 与 Sing-box 均有），并新增命名模板变量 `runs` 与 `age_min`（验证数据年龄）。
- **R7 国别兜底**：出口 IP 三路查询全败时，用节点 server 地址（IP 或域名解析）兜底补国别，消灭 🌐UN 残留。
- **R8 订阅拉取统计**：`/api/stats` 新增 `sub_hits`（按格式计数）与 `last_sub_fetch`；`/metrics` 新增 `proxyforge_sub_fetch_total` 计数器。
- **R5 通用 Webhook 发布器**：新增 `http_hook` 发布器（PUT/POST + 可选 Bearer 鉴权），适配自建订阅服务 / Cloudflare Worker / R2。

## 快速开始

```bash
# 1. 编译发布版
cargo build --release --bin proxyforge

# 2. 复制配置模板
cp config.example.toml config.toml

# 3. 校验配置
./target/release/proxyforge -c config.toml validate

# 4. 启动常驻服务（Web 控制台 http://127.0.0.1:8080 + 订阅分发 + Cron）
./target/release/proxyforge -c config.toml serve --run-on-start

# 或一次性运行（适配 GitHub Actions / Cron）
./target/release/proxyforge -c config.toml run --no-db
```

## 目录结构

- `crates/pf-core`：统一中间表示（`NodeIR`）、Trait 接口与配置模型
- `crates/pf-parser`：多格式解析器与 `blake3` 指纹去重
- `crates/pf-collector`：多镜像竞速、内置高产池、GitHub 自动发现、TG 与网页采集
- `crates/pf-checker`：L1–L4 检测流水线、`sing-box` 与 `mihomo` 双内核桥接及发布前终验
- `crates/pf-converter`：Clash / Sing-box / Base64 转换器与国旗/解锁重命名
- `crates/pf-publisher`：本地文件、GitHub Gist、WebDAV 与通用 HTTP Webhook 发布器
- `crates/pf-storage`：SQLite 持久化、EMA 历史评分与历史存活池复用
- `crates/pf-engine`：全链路编排与 Cron 定时调度
- `crates/pf-server`：Axum 订阅服务、WebSocket 进度流与内嵌 Web 控制台
- `crates/pf-cli`：`proxyforge` 命令行入口
