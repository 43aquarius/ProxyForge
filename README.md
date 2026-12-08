# ProxyForge

高性能 Rust 代理节点自动发现、检测与订阅分发引擎，融合了多源公开节点聚合、GitHub 活跃仓库自动发现、单常驻 `sing-box` 内核流式检测、流媒体/AI 解锁、国旗命名与内嵌 Web 控制台。

## 核心特性

- **多源自动发现**：内置 44 源实测高活跃公开池（`auto_pool`）、GitHub 活跃仓库自动发现（`github_search`，含工具仓过滤与本地缓存）、多页 Telegram 爬虫（`telegram_channel`）、网页模糊抓取（`web_fuzz`）与多镜像竞速回退。
- **全协议解析与指纹去重**：支持 `VLESS (Reality)`、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`，兼容明文 URI、Base64 与 Clash YAML，基于 `blake3` 实现 O(1) 结构化去重。
- **高吞吐检测流水线**：L1 纯 Rust 1000 并发 TCP 预筛（UDP/QUIC 自动放行）→ 单常驻 `sing-box` 内核 L2 双源 204 测活 → L3 流式测速 → L4 在线/离线双模 GeoIP、住宅/机房 IP 识别与 7 项流媒体/AI 解锁（Netflix / Disney+ / YouTube / TikTok / OpenAI / Claude / Gemini）。
- **多端订阅与内嵌控制台**：原生导出 Clash Meta、Sing-box JSON、Base64 URI（全局防重名 + 国旗与解锁标签），内置 SQLite 历史存活节点池复用、Axum HTTP 订阅服务、WebSocket 实时进度与单二进制内嵌 Web UI。

## v0.7.1 新增（内核捆绑去重 / 采集源大扩容 / 本机代理复用）

- **内核捆绑 + 自动去重**：release 包重新附带 mihomo / sing-box 内核；启动后检测到本机已装 Clash Verge / FlClash / Hiddify / v2rayN 等自带内核时，自动改用本机内核并删除包内捆绑副本（防止重复占盘）；包内内核被删且本机没有时自动下载。
- **采集源大扩容**：内置公开池从 44 源扩到 54 源（清理 11 个已失效源，新增 Leon406/SubCrawler、awesome-vpn、0xRadikal、V2Hive 协议分池、nexus-nodes 等 21 个经 GitHub API 逐一验证的高产源），GitHub 自动发现从 8 仓提至 16+12 仓双路搜索。
- **自动复用本机代理**：拉源 / 检测 URL / GitHub 发现 / 内核下载等出站请求自动走电脑上已运行的代理（环境变量 → Windows/macOS 系统代理 → Clash Verge / v2rayN 常见端口探测），无需配置；配置 `proxy_url` 显式指定仍然优先。

## v0.7.0 新增（定向采集 / 防删池 / 内核自动供给 / 控制台重设计）

- **定向采集（国家或地区过滤）**：Web 控制台新增「定向采集」面板——点选国家或地区标签即可只搜集指定国家或地区的节点；也可 CLI `proxyforge run --country SG,US,JP --exclude-country IR,RU` 或配置 `[filter] include_countries / exclude_countries`。GeoIP 定国后硬筛，命中国家或地区之外的节点不进订阅。
- **防自动删除（保留合并）**：新增 `[engine] retain_days = 3` / `retain_max_nodes = 800`——近 N 天验证通过的历史节点自动并入本轮发布集，单轮抖动失败不再导致节点从订阅中消失；超过 N 天未复验才逐出。
- **采集源扩容**：内置公开池从 28 源扩到 44 源（新增 Epodonios / barry-far / ALIILAPRO / soroushmirzaei TG 收割系等 16 个高产聚合源），默认 `target_nodes` 250 → 400，输出档 `max_nodes` 300 → 500。
- **内核自动供给**：启动时按优先级解析：配置路径 → PATH → 本机已装代理软件携带内核（Clash Verge / FlClash / Hiddify / v2rayN 关键词引导扫描）→ `./data/kernels` 缓存 → GitHub 最新 Release 自动下载（直连失败走 ghfast.top 镜像，gz/zip/tar.gz 自动解压 + version 冒烟）。v0.7.1 起 release 重新捆绑内核并对本机已有内核自动去重。
- **Web 控制台彻底重做**：玻璃拟态暗色设计——KPI 概览卡（节点/住宅/AI 解锁/平均延迟带宽/覆盖国家或地区）、定向采集面板、实时进度步进器（采集→TCP→存活测速→终验）、可排序可分页节点表（延迟/带宽/评分）、检测历史、Toast 通知与全新分享弹窗。

## v0.4.0 新增（基于生产环境 A/B 实测反馈）

- **R1 双内核发布终验**：`final_reverify` 在 sing-box 复验基础上，再用 mihomo (Clash Meta) 内核对最终名单逐节点复验一遍，双内核全过才发布——实测可将订阅在 mihomo 客户端的即时真活率从 41% 拉向 90%+。mihomo 二进制缺失时自动优雅降级为单内核。配置：`checker.dual_kernel_reverify` / `checker.mihomo_bin`。
- **R3 终验死缓复测**：首道复验失败的节点延迟 `final_retry_delay_ms`（默认 1.5s）后复测一次再判死，救回分钟级抖动节点（实测单轮可救回 20%+）。
- **R2 稳定核分层发布**：基于 SQLite 账本的历史通过轮数（`success_runs`），自动生成「⭐ 稳定核」分组（Clash 与 Sing-box 均有），并新增命名模板变量 `runs` 与 `age_min`（验证数据年龄）。
- **R7 国别兜底**：出口 IP 三路查询全败时，用节点 server 地址（IP 或域名解析）兜底补国别，消灭 🌐UN 残留。
- **R8 订阅拉取统计**：`/api/stats` 新增 `sub_hits`（按格式计数）与 `last_sub_fetch`；`/metrics` 新增 `proxyforge_sub_fetch_total` 计数器。
- **R5 通用 Webhook 发布器**：新增 `http_hook` 发布器（PUT/POST + 可选 Bearer 鉴权），适配自建订阅服务 / Cloudflare Worker / R2。

## v0.5.0 新增（让 PF 覆盖军火库运维会话的全部能力）

- **G1 跨次合并军火库（`[library]`）**：把多轮验证结果累积成一份常青订阅——宽容保留（`grace_days` 内通过不逐出）、稳定核门槛（`min_success_runs`）、连续失败上限（`max_fail_count`）、专项国置顶（`focus_countries`），每轮 `run` 后自动吸收重渲染，也可 `proxyforge library [--sweep]` 手动渲染（`--sweep` 渲染前对库内节点做 TCP 剔死，对齐军火库"合并时自动剔死"语义）。
- **G2 外部输入吸收（`proxyforge ingest`）**：一行命令吸收任意本地 `clash.yaml` / Base64 订阅 / 明文 URI 文件（或 http(s) URL），自动识别格式、指纹去重、全链路验证后吸收入库；上游已验证过的产物可用 `--no-verify` 直接入库。
- **G3 三检吸收法**：`ingest --verify-rounds 3 --verify-interval-secs 120` 同快照多轮 mihomo 抽检（每节点独立 socks listener，204 口径）——首轮失败但任一抽检通过则救回吸收（并集口径），全部轮次通过者获得额外稳定分（账本向稳定核倾斜）。
- **G5 防并发锁**：`[engine] lock_file` 配置后，`run` / `ingest` / `library --sweep` / serve-cron 全部共享同一把锁；陈锁（默认 1500s）自动回收接管；被占用时以退出码 4 终止。
- **G6 战报落盘**：`[engine] report_file` 每轮原子覆写完整 `RunReport`/`IngestReport` JSON（机器可读，适配 CI 与告警），`heartbeat_file` 追加一行心跳摘要。
- **G7 clash 产物 mihomo -t 硬校验**：发布前对渲染后的 clash.yaml 跑 `mihomo -t` 整配置校验，报错可定位时按 proxies 序号外科剔除后重渲染（最多 5 轮自愈），无法自愈则拒绝发布——订阅文件永远不会是非法配置。
- **G4 专项国置顶**：输出档可配 `focus_countries = ["US"]`，命中国别的节点与分组排在最前（对齐军火库 US 专项组高频用法）。

语义化退出码（N8 扩展）：0=成功，2=全部源/输入失败，3=部分源失败但有产出，4=防并发锁被占。

```bash
# 吸收外部订阅（默认全链路验证 + 入库 + 重渲染军火库）
./target/release/proxyforge -c config.toml ingest ./upstream-clash.yaml --source-name pf-upstream

# 三检吸收法（2 分钟间隔共三检，入并集、全过加稳定分）
./target/release/proxyforge -c config.toml ingest ./upstream-clash.yaml --verify-rounds 3 --verify-interval-secs 120

# 手动渲染军火库（渲染前 TCP 剔死）
./target/release/proxyforge -c config.toml library --sweep
```

## v0.6.0 新增（双击即用 / 分享二维码 / 一键导入）

- **U1 双击即用**：直接双击（无子命令）即可启动——`config.toml` 缺失时自动生成默认配置、启动常驻服务（订阅分发 + Cron）并自动打开浏览器控制台；默认端口改为 **7210**（`http://127.0.0.1:7210`）。无头环境用 `proxyforge serve --no-open` 禁用自动打开；内核二进制（sing-box / mihomo）自动回退到可执行文件同目录查找。
- **U2 分享链接与二维码**：Web 控制台每个节点一键生成 v2rayN / v2rayNG / Clash / NekoBox 通用分享链接（`vmess/vless/ss/trojan/hysteria2/tuic` 反向编码，与解析器构成 roundtrip 闭环）+ 节点二维码（`/api/qr`，SVG）；订阅中心一键出码与深链导入：v2rayNG `v2rayng://`、Clash Verge `clash://`、sing-box `sing-box://`、Hiddify `hiddify://`、Shadowrocket `sub://`；「复制全部 v2ray 链接」一键批量导入剪贴板。
- **U3 一键导入本机代理软件（`proxyforge deploy`）**：进程扫描（mihomo / clash / clash-verge / FlClash / sing-box / Hiddify / v2rayN / v2ray / xray / NekoRay 等）+ 已知配置路径探测 + Clash external-controller 探测；`--apply` 自动执行：clash 系内核备份并写入配置 → controller `PUT /configs` 热重载（无需重启），sing-box 内核备份写入 + SIGHUP，GUI 客户端发送深链一键导入，v2ray 系给出就绪订阅 URL。默认仅探测打印计划（DRY-RUN）。

## v0.6.1 修复（已运行客户端不再重复打开）

- **U3 修复：客户端已在运行时直接导入配置**：`proxyforge deploy --apply` 与 Web 控制台「一键导入」检测到目标客户端（Clash Verge / FlClash / Hiddify）已在运行时，不再拉起深链/新实例，而是读取其 external-controller（含 secret）直接热载 PF 配置；客户端未运行时才通过深链拉起导入。
- **控制台本机客户端区**：「订阅二维码 / 一键导入」弹窗新增「本机代理软件」列表，实时显示已运行/未运行状态与对应动作（已运行 → 直接导入；未运行 → 打开并导入）。
- **Windows 包精简**：双击即用后 `run.bat` / `serve.bat` 已无必要，安装包移除这两个脚本，改附 `使用说明.txt`（一次性运行仍可用 `proxyforge.exe run`）。

## 快速开始

```bash
# 0. 什么都不配：直接双击（或无子命令运行）——自动生成默认配置 + 启动服务 + 打开控制台
#    控制台地址: http://127.0.0.1:7210
./proxyforge

# 1. 编译发布版
cargo build --release --bin proxyforge

# 2. 复制配置模板
cp config.example.toml config.toml

# 3. 校验配置
./target/release/proxyforge -c config.toml validate

# 4. 启动常驻服务（Web 控制台 http://127.0.0.1:7210 + 订阅分发 + Cron；--no-open 不自动开浏览器）
./target/release/proxyforge -c config.toml serve --run-on-start

# 或一次性运行（适配 GitHub Actions / Cron）
./target/release/proxyforge -c config.toml run --no-db

# 吸收外部订阅文件（clash.yaml / base64 / 明文 URI，或 URL）
./target/release/proxyforge -c config.toml ingest ./upstream-clash.yaml

# 渲染跨次合并军火库（--sweep 渲染前 TCP 剔死）
./target/release/proxyforge -c config.toml library --sweep

# 探测本机代理软件并自动导入（先 DRY-RUN 看计划，再加 --apply 执行）
./target/release/proxyforge -c config.toml deploy
./target/release/proxyforge -c config.toml deploy --apply
```

## 目录结构

- `crates/pf-core`：统一中间表示（`NodeIR`）、Trait 接口与配置模型
- `crates/pf-parser`：多格式解析器与 `blake3` 指纹去重
- `crates/pf-collector`：多镜像竞速、内置高产池、GitHub 自动发现、TG 与网页采集
- `crates/pf-checker`：L1–L4 检测流水线、`sing-box` 与 `mihomo` 双内核桥接及发布前终验
- `crates/pf-converter`：Clash / Sing-box / Base64 转换器、国旗/解锁重命名与分享链接生成（vmess/vless/ss/trojan/hy2/tuic）
- `crates/pf-publisher`：本地文件、GitHub Gist、WebDAV 与通用 HTTP Webhook 发布器
- `crates/pf-storage`：SQLite 持久化、EMA 历史评分与历史存活池复用
- `crates/pf-engine`：全链路编排、Cron 定时调度、外部输入吸收（ingest 三检法）、跨次军火库渲染、防并发锁与战报落盘
- `crates/pf-server`：Axum 订阅服务、WebSocket 进度流、内嵌 Web 控制台（分享二维码 + 一键导入深链）与二维码端点
- `crates/pf-cli`：`proxyforge` 命令行入口与 `deploy` 本机代理软件探测导入
