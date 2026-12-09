use async_trait::async_trait;
use chrono::Utc;
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use pf_core::config::PublisherConfig;
use pf_core::{CoreError, CoreResult, Publisher};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

type HmacSha256 = Hmac<Sha256>;

/// 本地文件系统发布器（原子写入，避免读取到半截文件）
pub struct LocalPublisher {
    dir: PathBuf,
}

impl LocalPublisher {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

#[async_trait]
impl Publisher for LocalPublisher {
    fn target_name(&self) -> &str {
        "local"
    }

    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()> {
        tokio::fs::create_dir_all(&self.dir).await?;
        let target = self.dir.join(filename);
        let tmp = self.dir.join(format!(".{filename}.tmp"));
        tokio::fs::write(&tmp, content.as_bytes()).await?;
        tokio::fs::rename(&tmp, &target).await?;
        info!(path = %target.display(), bytes = content.len(), "published subscription to local file");
        Ok(())
    }
}

/// GitHub Gist 发布器（通过 PATCH /gists/{gist_id} 更新订阅文件）
pub struct GithubGistPublisher {
    gist_id: String,
    token_env: String,
    client: reqwest::Client,
}

impl GithubGistPublisher {
    pub fn new(gist_id: String, token_env: String) -> Self {
        Self {
            gist_id,
            token_env,
            client: reqwest::Client::builder()
                .user_agent("ProxyForge/0.1")
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .unwrap(),
        }
    }
}

#[async_trait]
impl Publisher for GithubGistPublisher {
    fn target_name(&self) -> &str {
        "github_gist"
    }

    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()> {
        let token = std::env::var(&self.token_env).map_err(|_| CoreError::Publish {
            target: "github_gist".into(),
            message: format!("environment variable '{}' is not set", self.token_env),
        })?;

        let url = format!("https://api.github.com/gists/{}", self.gist_id);
        let body = json!({
            "files": {
                filename: {
                    "content": content
                }
            }
        });

        let resp = self
            .client
            .patch(&url)
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .json(&body)
            .send()
            .await
            .map_err(|e| CoreError::Publish {
                target: "github_gist".into(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::Publish {
                target: "github_gist".into(),
                message: format!("HTTP {status}: {err_text}"),
            });
        }

        info!(gist_id = %self.gist_id, filename, "published subscription to GitHub Gist");
        Ok(())
    }
}

/// WebDAV 发布器（PUT 上传，兼容 Alist / Nextcloud / 坚果云等）
pub struct WebDavPublisher {
    base_url: String,
    username_env: Option<String>,
    password_env: Option<String>,
    client: reqwest::Client,
}

impl WebDavPublisher {
    pub fn new(
        base_url: String,
        username_env: Option<String>,
        password_env: Option<String>,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            username_env,
            password_env,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .unwrap(),
        }
    }
}

#[async_trait]
impl Publisher for WebDavPublisher {
    fn target_name(&self) -> &str {
        "webdav"
    }

    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()> {
        let url = format!("{}/{}", self.base_url, filename.trim_start_matches('/'));
        let mut req = self.client.put(&url).body(content.to_string());

        if let Some(u_env) = &self.username_env {
            let user = std::env::var(u_env).unwrap_or_default();
            let pass = self
                .password_env
                .as_deref()
                .and_then(|p| std::env::var(p).ok());
            req = req.basic_auth(user, pass);
        }

        let resp = req.send().await.map_err(|e| CoreError::Publish {
            target: "webdav".into(),
            message: e.to_string(),
        })?;

        if !resp.status().is_success() {
            return Err(CoreError::Publish {
                target: "webdav".into(),
                message: format!("HTTP {}", resp.status()),
            });
        }

        info!(url, "published subscription via WebDAV");
        Ok(())
    }
}

/// 通用 Webhook 发布器（R5：PUT/POST 到任意 HTTP 目标，适配自建订阅服务 / Cloudflare Worker / R2 等）
pub struct HttpHookPublisher {
    url: String,
    method: String,
    token_env: Option<String>,
    content_type: String,
    client: reqwest::Client,
}

impl HttpHookPublisher {
    pub fn new(
        url: String,
        method: String,
        token_env: Option<String>,
        content_type: String,
    ) -> Self {
        Self {
            url,
            method,
            token_env,
            content_type,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .unwrap(),
        }
    }
}

#[async_trait]
impl Publisher for HttpHookPublisher {
    fn target_name(&self) -> &str {
        "http_hook"
    }

    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()> {
        let method = reqwest::Method::from_bytes(self.method.to_uppercase().as_bytes()).map_err(|e| {
            CoreError::Publish {
                target: "http_hook".into(),
                message: format!("invalid http method '{}': {e}", self.method),
            }
        })?;

        let mut req = self
            .client
            .request(method, &self.url)
            .header(reqwest::header::CONTENT_TYPE, &self.content_type)
            .header("X-PF-Filename", filename)
            .body(content.to_string());

        if let Some(env) = &self.token_env {
            let token = std::env::var(env).map_err(|_| CoreError::Publish {
                target: "http_hook".into(),
                message: format!("environment variable '{}' is not set", env),
            })?;
            req = req.bearer_auth(token);
        }

        let resp = req.send().await.map_err(|e| CoreError::Publish {
            target: "http_hook".into(),
            message: e.to_string(),
        })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::Publish {
                target: "http_hook".into(),
                message: format!("HTTP {status}: {err_text}"),
            });
        }

        info!(url = %self.url, filename, "published subscription via http hook");
        Ok(())
    }
}

/// S3 兼容对象存储发布器（SigV4，适配 Cloudflare R2 / MinIO / 阿里云 OSS / AWS S3）
pub struct S3Publisher {
    endpoint: String,
    bucket: String,
    region: String,
    access_key_env: String,
    secret_key_env: String,
    path_style: bool,
    client: reqwest::Client,
}

/// S3 对象键的路径段转义集：保留 unreserved（字母数字与 -._~）与 `/`
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

fn encode_path(key: &str) -> String {
    key.split('/')
        .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn join_path(base: &str, parts: &[&str]) -> String {
    let mut out = base.trim_end_matches('/').to_string();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

fn host_with_port(host: &str, port: Option<u16>, scheme: &str) -> String {
    match port {
        Some(p) if !((scheme == "http" && p == 80) || (scheme == "https" && p == 443)) => {
            format!("{host}:{p}")
        }
        _ => host.to_string(),
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn s3_signature(secret: &str, date: &str, region: &str, string_to_sign: &str) -> String {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

impl S3Publisher {
    pub fn new(
        endpoint: String,
        bucket: String,
        region: String,
        access_key_env: String,
        secret_key_env: String,
        path_style: bool,
    ) -> Self {
        Self {
            endpoint,
            bucket,
            region,
            access_key_env,
            secret_key_env,
            path_style,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap(),
        }
    }

    fn target(&self, key: &str) -> CoreResult<(String, String, String)> {
        let base = reqwest::Url::parse(&self.endpoint).map_err(|e| CoreError::Publish {
            target: "s3".into(),
            message: format!("invalid endpoint '{}': {e}", self.endpoint),
        })?;
        let scheme = base.scheme().to_string();
        let host = base
            .host_str()
            .ok_or_else(|| CoreError::Publish {
                target: "s3".into(),
                message: format!("endpoint '{}' has no host", self.endpoint),
            })?
            .to_string();
        let port = base.port();
        let base_path = base.path().trim_end_matches('/').to_string();
        let encoded_key = encode_path(key);

        let (host_header, canonical_uri) = if self.path_style {
            (
                host_with_port(&host, port, &scheme),
                join_path(&base_path, &[&self.bucket, &encoded_key]),
            )
        } else {
            let vhost = format!("{}.{}", self.bucket, host);
            (
                host_with_port(&vhost, port, &scheme),
                join_path(&base_path, &[&encoded_key]),
            )
        };
        Ok((
            format!("{scheme}://{host_header}{canonical_uri}"),
            host_header,
            canonical_uri,
        ))
    }
}

#[async_trait]
impl Publisher for S3Publisher {
    fn target_name(&self) -> &str {
        "s3"
    }

    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()> {
        let access = std::env::var(&self.access_key_env).map_err(|_| CoreError::Publish {
            target: "s3".into(),
            message: format!("environment variable '{}' is not set", self.access_key_env),
        })?;
        let secret = std::env::var(&self.secret_key_env).map_err(|_| CoreError::Publish {
            target: "s3".into(),
            message: format!("environment variable '{}' is not set", self.secret_key_env),
        })?;

        let key = filename.trim_start_matches('/');
        let (url, host, canonical_uri) = self.target(key)?;
        let payload_hash = hex::encode(Sha256::digest(content.as_bytes()));
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();
        let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date";
        let content_type = "application/octet-stream";
        let canonical_headers = format!(
            "content-type:{content_type}\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        );
        let canonical_request = format!(
            "PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = s3_signature(&secret, &date, &self.region, &string_to_sign);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        );

        let resp = self
            .client
            .put(&url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header("x-amz-content-sha256", &payload_hash)
            .header("x-amz-date", &amz_date)
            .header("Authorization", authorization)
            .body(content.to_string())
            .send()
            .await
            .map_err(|e| CoreError::Publish {
                target: "s3".into(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::Publish {
                target: "s3".into(),
                message: format!("HTTP {status}: {err_text}"),
            });
        }

        info!(bucket = %self.bucket, key = %key, bytes = content.len(), "published subscription to S3-compatible storage");
        Ok(())
    }
}

/// 根据配置批量构建 Publisher 实例
pub fn build_publishers(configs: &[PublisherConfig]) -> Vec<Arc<dyn Publisher>> {
    configs
        .iter()
        .map(|cfg| -> Arc<dyn Publisher> {
            match cfg {
                PublisherConfig::Local { dir } => Arc::new(LocalPublisher::new(dir)),
                PublisherConfig::GithubGist { gist_id, token_env } => {
                    Arc::new(GithubGistPublisher::new(gist_id.clone(), token_env.clone()))
                }
                PublisherConfig::WebDav {
                    url,
                    username_env,
                    password_env,
                } => Arc::new(WebDavPublisher::new(
                    url.clone(),
                    username_env.clone(),
                    password_env.clone(),
                )),
                PublisherConfig::HttpHook {
                    url,
                    method,
                    token_env,
                    content_type,
                } => Arc::new(HttpHookPublisher::new(
                    url.clone(),
                    method.clone(),
                    token_env.clone(),
                    content_type.clone(),
                )),
                PublisherConfig::S3 {
                    endpoint,
                    bucket,
                    region,
                    access_key_env,
                    secret_key_env,
                    path_style,
                } => Arc::new(S3Publisher::new(
                    endpoint.clone(),
                    bucket.clone(),
                    region.clone(),
                    access_key_env.clone(),
                    secret_key_env.clone(),
                    *path_style,
                )),
            }
        })
        .collect()
}
