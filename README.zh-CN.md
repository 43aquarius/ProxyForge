<div align="center">

<img src="docs/images/banner.png" alt="ProxyForge — 从公开互联网持续锻造可用代理节点" width="100%" />

<p>
  <a href="https://github.com/43aquarius/ProxyForge/releases/latest"><img src="https://img.shields.io/github/v/release/43aquarius/ProxyForge?style=flat-square&color=38bdf8" alt="Release" /></a>
  <a href="https://github.com/43aquarius/ProxyForge/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/43aquarius/ProxyForge/release.yml?style=flat-square&label=build" alt="Build" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64%20%7C%20arm64-38bdf8?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/rust-1.75%2B-dea584?style=flat-square" alt="Rust" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-818cf8?style=flat-square" alt="License" /></a>
</p>

<p><a href="README.md">English</a> · <b>简体中文</b></p>

</div>

---

**ProxyForge** 是一台持续运转的代理节点锻造引擎：从 67 个内置公开高产源与远程订阅清单自动采集，让每个候选节点通过四层真连检测与**双内核交叉终验**，最终以 Clash / Sing-box / Base64 订阅的形式分发——并附带内嵌 Web 控制台、二维码分享与国家或地区定向采集。

无需注册账号，无需配置任何 API。下载、双击，你就拥有了一条会自我刷新的"活"订阅。

## 为什么需要 ProxyForge

| 公开节点 lists 的老毛病 | ProxyForge 的解法 |
| --- | --- |
| 死节点泛滥——导入 500 个，能用的可能只有 40 个 | 每个节点发布前都要过 TCP → sing-box 测活 → 真实下载测速 → 解锁探测，最终名单再由第二个 **mihomo** 内核交叉复验（mihomo 客户端实测真活率 90%+） |
| 订阅几小时就腐烂 | 每 4 小时定时全量复验；**防删池**自动并入近几天验证通过的节点，单轮抖动不会让订阅变空 |
| 检测 URL 本身就需要代理才能访问 | ProxyForge 自动复用电脑上已运行的代理（环境变量 → 系统代理 → Clash Verge / v2rayN 端口探测），自身所有出站请求走它 |
| 内核要么缺失、要么到处重复 | mihomo / sing-box 随包附带；启动时发现本机已装 Clash Verge / FlClash / Hiddify 等客户端自带内核，就自动改用并**删除包内副本**，只有什么都没有时才下载 |
| 只想要特定国家的节点 | 控制台点选国家或地区（或 `--country SG,US,JP`），GeoIP 定国后全链路硬筛，命中国家或地区之外的节点不进订阅 |

## 工作原理

<img src="docs/images/pipeline-zh.png" alt="ProxyForge 检测流水线：采集、去重、TCP 预筛、sing-box 测活、测速画像、双内核终验、发布" width="100%" />

| 阶段 | 做了什么 | 为什么重要 |
| --- | --- | --- |
| **1. 多源采集** | 67 个内置高产源、远程订阅清单（AutoMergePublicNodes / subs-check 精选清单，一行一个订阅）、GitHub 仓库自动发现（双路搜索 16+12 仓）、Telegram 频道爬取，jsDelivr / ghfast / ghproxy 多镜像竞速，另有源健康账本（连续失败的源 7 天内自动跳过） | 每轮数万原始候选，零手工配置 |
| **2. 指纹去重** | 全协议解析（VLESS-Reality / VMess / Trojan / Shadowsocks / 带端口跳跃的 Hysteria2 / TUIC / SOCKS5，明文 URI / Base64 / Clash YAML），blake3 结构化指纹 | 10 个源重复宣传的同一节点只算一个，O(1) 内存去重 |
| **3. L1 TCP 预筛** | 纯 Rust 1000 并发握手预筛，UDP/QUIC 协议自动放行 | 拉起内核之前先廉价剔除不可达端点 |
| **4. L2 真连测活** | 常驻 sing-box 内核加载候选，逐节点建立真实代理连接探测 | 干掉"TCP 通但协议死"的假活节点 |
| **5. L3/L4 测速画像** | 分布式测速地址池真实下载测速、GeoIP 定国、住宅/机房 IP 识别、10 项流媒体与 AI 解锁探测（Netflix、Disney+、YouTube、TikTok、Spotify、Prime Video、HBO Max、OpenAI、Claude、Gemini），可选 Scamalytics IP 欺诈分 | 节点带国旗与真实能力命名，而不是营销标签 |
| **6. L5 双内核终验** | 最终名单再用 **mihomo (Clash Meta)** 复验一遍，双内核全过才发布 | 导入 Clash 的节点在 Clash 里真的能用 |
| **7. 发布分发** | Clash Meta YAML、Sing-box JSON、Base64 订阅；本地 / GitHub Gist / WebDAV / HTTP Webhook / S3 兼容（R2、MinIO、OSS）发布；国旗命名、稳定核分层、防删池 | 三种格式、五类后端，同一份事实 |

## Web 控制台

<div align="center">
  <img src="docs/images/console-dashboard.png" alt="ProxyForge 控制台：KPI 概览卡、定向采集面板、订阅分发、可排序节点表" width="100%" />
</div>

首次启动自动生成默认配置，并自动打开 `http://127.0.0.1:7210`。你可以：

- **实时 KPI** —— 可用节点数、住宅/ISP 数量、AI 解锁数、平均延迟与带宽、覆盖国家或地区
- **定向采集面板** —— 点选国家或地区标签后执行，全链路只保留命中的节点
- **订阅分发** —— Clash Verge / v2rayNG / sing-box / Hiddify / Shadowrocket 一键导入、订阅二维码、可复制的 `sub/clash`、`sub/singbox`、`sub/base64` 入口
- **可排序节点表** —— 按国家或地区、协议、IP 类型、解锁筛选；按延迟、带宽、评分排序；任意节点可单独分享链接 + 二维码
- **实时进度** —— 采集 → TCP → 测活测速 → 终验的步进器，WebSocket 实时推进

<div align="center">
  <img src="docs/images/console-share.png" alt="节点分享弹窗：二维码 + 一键导入各代理客户端" width="72%" />
</div>

## 快速开始

### 方式 A —— 双击即用（推荐）

1. 从 [Releases](https://github.com/43aquarius/ProxyForge/releases/latest) 下载对应平台的包
2. 解压后双击 `proxyforge.exe`（Windows）或运行 `./proxyforge`（Linux / macOS）
3. 控制台自动打开——点击**立即执行检测**，等待约两分钟

mihomo / sing-box 内核已随包附带。若本机装有 Clash Verge / FlClash / Hiddify / v2rayN，ProxyForge 会自动改用其内核并删除包内副本。

### 方式 B —— 命令行

```bash
# 一次性全链路（适合 CI / cron）
./proxyforge run

# 常驻订阅服务 + 控制台
./proxyforge serve --no-open

# 只搜集新加坡、美国、日本的节点
./proxyforge run --country SG,US,JP

# 排除特定国家或地区
./proxyforge run --country SG,US --exclude-country IR,RU
```

## 内核与代理的智能处理

<img src="docs/images/kernel-flow-zh.png" alt="内核解析顺序：配置路径、PATH、本机已有内核自动去重、包内捆绑、自动下载" width="100%" />

把老牌代理客户端做对的两件事内置进来：

- **内核供给** —— 解析顺序：配置路径 → `PATH` → 本机已装客户端携带的内核（Clash Verge / FlClash / Hiddify / v2rayN，关键词引导目录扫描）→ 包内副本 → GitHub Release 自动下载（镜像回退）。检测到本机内核时自动删除包内副本，磁盘不浪费在重复文件上。
- **本机代理复用** —— 检测 URL、拉取订阅源往往需要代理。ProxyForge 自动探测电脑上已运行的代理（环境变量 → Windows / macOS 系统代理 → 7890 / 7897 / 10808 等常见本地端口探测），自身出站流量全部走它。配置里显式写 `proxy_url` 时始终优先。

## 配置

首次运行自动生成完整的 `config.toml`。最常改的几项：

```toml
[checker]
target_nodes = 400          # 凑够这么多可用节点后提前收尾
dual_kernel_reverify = true # 最终名单必须同时通过 sing-box 与 mihomo
enable_ip_risk = false      # 可选：Scamalytics IP 欺诈分
# speed_test_urls = ["https://speed.cloudflare.com/__down?bytes=8388608", ...]

[engine]
retain_days = 3             # 保留近 N 天验证通过的节点（防删池）
retain_max_nodes = 800      # 历史节点并入上限

[filter]                    # 国家或地区定向（留空 = 不过滤）
include_countries = []      # 如 ["SG", "US", "JP"]
exclude_countries = []      # 如 ["IR", "RU"]

[server]
bind = "127.0.0.1:7210"     # 控制台 + 订阅入口
cron = "0 0 */4 * * *"      # 每 4 小时全量复验

# 可选：显式指定代理（不填则自动探测本机代理）
# proxy_url = "http://127.0.0.1:7890"

# v0.8.0 远程订阅清单（一行一个订阅）
[[collectors]]
kind = "remote_list"
name = "automerge-sources"
url = "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/sources.list"
max_subs = 30
```

发布支持 `local`、`github_gist`、`webdav`、`http_hook`，以及 v0.8.0 的 `s3`（SigV4，适配 Cloudflare R2 / MinIO / 阿里云 OSS / AWS S3）：

```toml
[[publishers]]
kind = "s3"
endpoint = "https://<account-id>.r2.cloudflarestorage.com"
bucket = "proxyforge"
region = "auto"
access_key_env = "PF_S3_ACCESS_KEY"
secret_key_env = "PF_S3_SECRET_KEY"
path_style = true
```

### CLI 速查

| 命令 | 说明 |
| --- | --- |
| `proxyforge` | 双击模式：启动服务并打开控制台 |
| `proxyforge run` | 一次性全链路，发布到 `./dist` |
| `proxyforge run --country SG,US` | 按国家或地区码定向采集 |
| `proxyforge serve --no-open` | 无头服务模式（订阅 + 控制台 + 定时任务） |
| `proxyforge deploy` | 探测本机代理软件并打印导入计划 |
| `proxyforge deploy --apply` | 已运行客户端直接热载配置；未运行则深链拉起 |
| `proxyforge ingest <文件\|URL>` | 吸收外部订阅（YAML / Base64 / URI 列表） |
| `proxyforge validate` | 校验当前配置文件 |

## 从源码构建

```bash
git clone https://github.com/43aquarius/ProxyForge.git
cd ProxyForge
cargo build --release
# 产物：target/release/proxyforge
```

要求 Rust 1.75+。内核在运行时自动解析，无需手动放置。

## 常见问题

**需要注册账号或 API Key 吗？**
不需要。所有采集源均为公开源，GitHub 仓库发现匿名可用；设置 `GITHUB_TOKEN` 环境变量仅用于提升 API 限流额度。

**为什么每轮节点数量会波动？**
公开节点天然高波动。防删池（`retain_days`）会把近几天验证通过的节点并入每次发布，订阅不会因为某一轮运气差而变空。

**会修改我已有的代理客户端吗？**
只有显式执行 `proxyforge deploy --apply` 时才会通过客户端自身的 external-controller 热载配置，此外不会写入任何东西。

**定向采集是怎么生效的？**
GeoIP 定国之后，出口国家或地区不在你选择范围内的节点会在发布前被直接丢弃——过滤作用于全链路，而不只是控制台展示。

## 许可证

[MIT](LICENSE)
