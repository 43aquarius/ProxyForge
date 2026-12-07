use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("collector '{source_name}' failed: {message}")]
    Collector {
        source_name: String,
        message: String,
    },

    #[error("parse error: {0}")]
    Parse(String),

    #[error("checker engine error: {0}")]
    Checker(String),

    #[error("converter '{format}' failed: {message}")]
    Convert { format: String, message: String },

    #[error("publisher '{target}' failed: {message}")]
    Publish { target: String, message: String },

    #[error("storage error: {0}")]
    Storage(String),

    /// G5: 防并发锁被占用（CLI 约定退出码 4）
    #[error("another proxyforge run is active: {0}")]
    Busy(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type CoreResult<T> = Result<T, CoreError>;
