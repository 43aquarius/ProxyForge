<div align="center">

<img src="docs/images/banner.png" alt="ProxyForge — continuously forging verified proxy nodes from the public internet" width="100%" />

<p>
  <a href="https://github.com/43aquarius/ProxyForge/releases/latest"><img src="https://img.shields.io/github/v/release/43aquarius/ProxyForge?style=flat-square&color=38bdf8" alt="Release" /></a>
  <a href="https://github.com/43aquarius/ProxyForge/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/43aquarius/ProxyForge/release.yml?style=flat-square&label=build" alt="Build" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64%20%7C%20arm64-38bdf8?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/rust-1.75%2B-dea584?style=flat-square" alt="Rust" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-818cf8?style=flat-square" alt="License" /></a>
</p>

<p><b>English</b> · <a href="README.zh-CN.md">简体中文</a></p>

</div>

---

**ProxyForge** is a high-performance engine that continuously discovers, verifies, and distributes working proxy nodes. It aggregates 67 built-in public sources plus remote subscription lists, runs every candidate through a four-layer real-connection pipeline with **dual-kernel cross-verification**, and ships the survivors as ready-to-use Clash / Sing-box / Base64 subscriptions — with a built-in web console, QR sharing, and country-level targeting.

No accounts. No APIs to configure. Download, double-click, and you have a living subscription that keeps refreshing itself.

## Why ProxyForge

| Pain point of public node lists | How ProxyForge solves it |
| --- | --- |
| Lists are full of dead nodes — you import 500, maybe 40 work | Every node passes TCP → sing-box liveness → real download speed → unlock probes before publishing; a second **mihomo** kernel cross-verifies the final list (90%+ true-alive rate measured on mihomo clients) |
| Subscriptions rot within hours | A scheduled run every 4 hours re-verifies everything; a **retention pool** keeps nodes verified in recent days so a single flaky round never empties your subscription |
| Checking URLs often needs a proxy that the checker itself can't reach | ProxyForge auto-reuses the proxy already running on your machine (env vars → system proxy → Clash Verge / v2rayN port probing) for all of its own outbound traffic |
| Kernels are either missing or duplicated everywhere | mihomo / sing-box ship inside the release; on startup ProxyForge prefers a kernel already installed by Clash Verge / FlClash / Hiddify and **deletes its own bundled copy** to avoid duplicates, downloading one only if nothing exists |
| You only need nodes from certain countries | Pick countries or regions in the console (or `--country SG,US,JP`); GeoIP-based hard filtering keeps only matching nodes in the entire pipeline |

## How It Works

<img src="docs/images/pipeline-en.png" alt="ProxyForge detection pipeline: collection, dedup, TCP pre-filter, sing-box liveness, speed profiling, dual-kernel final verify, publishing" width="100%" />

| Stage | What happens | Why it matters |
| --- | --- | --- |
| **1. Collection** | 67 built-in high-yield sources, remote subscription lists (AutoMergePublicNodes / subs-check curated lists, one line per sub), GitHub repo auto-discovery (two search lanes, 16+12 repos), Telegram channel crawling, mirror racing across jsDelivr / ghfast / ghproxy, plus a source-health ledger that skips dead sources for 7 days | Tens of thousands of raw candidates per run without any manual configuration |
| **2. Dedup** | Full-protocol parsing (VLESS-Reality / VMess / Trojan / Shadowsocks / Hysteria2 with port hopping / TUIC / SOCKS5; plain URI / Base64 / Clash YAML) with blake3 structural fingerprints | The same node advertised by 10 sources counts once; O(1) memory dedup |
| **3. L1 TCP** | Pure-Rust 1,000-concurrent handshake pre-filter; UDP/QUIC protocols pass automatically | Cheap rejection of unreachable endpoints before spinning up kernels |
| **4. L2 Liveness** | A resident sing-box kernel loads candidates and probes each through a real proxy connection | Eliminates "TCP-alive but protocol-dead" nodes |
| **5. L3/L4 Profiling** | Streaming download speed test across a distributed speed-test pool, GeoIP country lookup, residential vs datacenter classification, 10 streaming/AI unlock probes (Netflix, Disney+, YouTube, TikTok, Spotify, Prime Video, HBO Max, OpenAI, Claude, Gemini), optional Scamalytics IP-fraud scoring | Nodes are named with flags and real capabilities, not marketing labels |
| **6. L5 Final verify** | The final list is verified again through **mihomo (Clash Meta)**; only nodes passing both kernels are published | What you import into Clash actually works in Clash |
| **7. Publish** | Clash Meta YAML, Sing-box JSON, Base64 subscription; local / GitHub Gist / WebDAV / HTTP hook / S3-compatible (R2, MinIO, OSS) publishing; flag naming, stable-core tiering, retention pool | Three formats, five distribution backends, one source of truth |

## The Web Console

<div align="center">
  <img src="docs/images/console-dashboard.png" alt="ProxyForge web console: KPI cards, country targeting panel, subscription distribution, sortable node table" width="100%" />
</div>

The console opens automatically at `http://127.0.0.1:7210` on first launch (default config is generated for you). It gives you:

- **Live KPIs** — available nodes, residential/ISP count, AI-unlocked nodes, average latency and bandwidth, country coverage
- **Country targeting panel** — click country or region chips, then run a targeted collection; the whole pipeline keeps only matching nodes
- **Subscription distribution** — one-click import for Clash Verge / v2rayNG / sing-box / Hiddify / Shadowrocket, QR codes, and copyable `sub/clash`, `sub/singbox`, `sub/base64` endpoints
- **Sortable node table** — filter by country, protocol, IP type, or unlock; sort by latency, bandwidth, or score; share any single node as a link + QR code
- **Live progress** — a stepper shows collection → TCP → liveness/speed → final verification in real time over WebSocket

<div align="center">
  <img src="docs/images/console-share.png" alt="Node sharing dialog with QR code and one-click import into proxy clients" width="72%" />
</div>

## Quick Start

### Option A — Double-click (recommended)

1. Download the package for your platform from [Releases](https://github.com/43aquarius/ProxyForge/releases/latest)
2. Extract and double-click `proxyforge.exe` (Windows) or run `./proxyforge` (Linux / macOS)
3. The console opens automatically — click **Run full detection** and wait about two minutes

Kernels (mihomo / sing-box) are already bundled. If your machine has Clash Verge / FlClash / Hiddify / v2rayN installed, ProxyForge automatically switches to that kernel and removes its bundled copy.

### Option B — Terminal

```bash
# One-shot full pipeline (CI / cron friendly)
./proxyforge run

# Keep the subscription server + console running
./proxyforge serve --no-open

# Collect only Singapore, US, and Japan nodes
./proxyforge run --country SG,US,JP

# Exclude specific countries or regions
./proxyforge run --country SG,US --exclude-country IR,RU
```

## Smart Kernel & Proxy Handling

<img src="docs/images/kernel-flow-en.png" alt="Kernel resolution order: config path, PATH, existing local kernel with automatic dedup, bundled copy, auto download" width="100%" />

Two things veteran proxy clients get right, built in:

- **Kernel supply** — resolution order: config path → `PATH` → kernel shipped by an installed client (Clash Verge / FlClash / Hiddify / v2rayN, found by keyword-guided directory scan) → bundled copy → automatic download from GitHub Releases (with mirror fallback). When a local kernel is found, the bundled copy is deleted so disk space is never wasted on duplicates.
- **Local proxy reuse** — checking URLs and fetching sources often requires a proxy. ProxyForge detects the proxy already running on your machine (environment variables → Windows / macOS system proxy → probing common local ports such as 7890 / 7897 / 10808) and routes its own outbound traffic through it. An explicit `proxy_url` in the config always wins.

## Configuration

A complete `config.toml` is generated on first run. The knobs you are most likely to touch:

```toml
[checker]
target_nodes = 400          # stop early once this many nodes pass
dual_kernel_reverify = true # final list must pass both sing-box and mihomo
enable_ip_risk = false      # optional Scamalytics IP-fraud scoring
# speed_test_urls = ["https://speed.cloudflare.com/__down?bytes=8388608", ...]

[engine]
retain_days = 3             # keep nodes verified within N days (anti-vanish pool)
retain_max_nodes = 800      # cap for merged historical nodes

[filter]                    # country or region targeting (empty = no filter)
include_countries = []      # e.g. ["SG", "US", "JP"]
exclude_countries = []      # e.g. ["IR", "RU"]

[server]
bind = "127.0.0.1:7210"     # console + subscription endpoints
cron = "0 0 */4 * * *"      # full re-verification every 4 hours

# Optional: pin a proxy explicitly (auto-detection is used when omitted)
# proxy_url = "http://127.0.0.1:7890"

# v0.8.0 remote subscription list (one URL per line)
[[collectors]]
kind = "remote_list"
name = "automerge-sources"
url = "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/sources.list"
max_subs = 30
```

Publishing supports `local`, `github_gist`, `webdav`, `http_hook`, and v0.8.0 `s3` (SigV4; Cloudflare R2 / MinIO / Alibaba OSS / AWS S3):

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

### CLI Reference

| Command | Description |
| --- | --- |
| `proxyforge` | Double-click mode: start the server and open the console |
| `proxyforge run` | One-shot full pipeline, publishes to `./dist` |
| `proxyforge run --country SG,US` | Targeted collection by country or region code |
| `proxyforge serve --no-open` | Headless server mode (subscription + console + cron) |
| `proxyforge deploy` | Detect installed proxy clients and print an import plan |
| `proxyforge deploy --apply` | Hot-load the config into a running client via its external controller; launch it via deep link if not running |
| `proxyforge ingest <file\|url>` | Absorb an external subscription (YAML / Base64 / URI list) |
| `proxyforge validate` | Validate the current config file |

## Build from Source

```bash
git clone https://github.com/43aquarius/ProxyForge.git
cd ProxyForge
cargo build --release
# binary: target/release/proxyforge
```

Requirements: Rust 1.75+. Kernels are resolved at runtime — no need to place them manually.

## FAQ

**Is any account or API key required?**
No. All sources are public; GitHub repository discovery works anonymously. Setting a `GITHUB_TOKEN` environment variable only raises the API rate limit.

**Why do node counts vary between runs?**
Public nodes are inherently volatile. The retention pool (`retain_days`) smooths this out by merging recently verified nodes into every publish, so your subscription does not shrink just because one round was unlucky.

**Does it modify my existing proxy client?**
Only with `proxyforge deploy --apply`, which hot-loads the generated config through the client's own external controller. Nothing is written without that explicit command.

**How does country targeting work?**
After GeoIP lookup, nodes whose exit country is not in your selection are dropped before publishing — the filter applies to the whole pipeline, not just the display.

## License

[MIT](LICENSE)
