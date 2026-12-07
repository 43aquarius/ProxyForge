use async_trait::async_trait;
use pf_core::config::PublisherConfig;
use pf_core::{CoreError, CoreResult, Publisher};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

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
            }
        })
        .collect()
}
