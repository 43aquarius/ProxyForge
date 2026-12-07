//! G5: 防并发运行锁（对齐军火库会话的 pnh.lock 语义）。
//!
//! - `run` / `ingest` / `library --sweep` / serve 内 cron 轮全部共享同一把锁
//! - 锁文件不存在则创建即持锁（原子 create_new，无竞态）
//! - 陈锁（mtime 超过 `lock_stale_secs`）自动回收并接管
//! - 持锁内容为 `pid=<pid> started=<ISO>`，被撞方日志可见对方身份
//! - RunLock Drop 时自动删锁（正常/panic 路径都走 Drop；进程被 kill 后陈锁机制兜底）

use pf_core::{CoreError, CoreResult};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};

#[derive(Debug)]
pub struct RunLock {
    path: PathBuf,
}

impl RunLock {
    /// 尝试持锁；`lock_file` 为 None 时视为不启用锁（返回 None，调用方零开销通过）。
    pub fn acquire(lock_file: Option<&str>, stale_secs: u64) -> CoreResult<Option<RunLock>> {
        let Some(p) = lock_file else {
            return Ok(None);
        };
        let path = Path::new(p);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        // 最多两轮：第一轮撞锁且为陈锁时回收后重试一次
        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    let _ = write!(
                        f,
                        "pid={} started={}",
                        std::process::id(),
                        chrono::Utc::now().to_rfc3339()
                    );
                    let _ = f.sync_all();
                    info!(lock = %path.display(), "run lock acquired");
                    return Ok(Some(RunLock { path: path.to_path_buf() }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = std::fs::read_to_string(path).unwrap_or_default();
                    match Self::lock_age(path) {
                        Ok(age) if age >= Duration::from_secs(stale_secs) => {
                            warn!(
                                lock = %path.display(),
                                age_secs = age.as_secs(),
                                stale_secs,
                                holder = %holder,
                                "stale run lock detected; recycling and taking over"
                            );
                            let _ = std::fs::remove_file(path);
                            continue;
                        }
                        Ok(age) => {
                            return Err(CoreError::Busy(format!(
                                "lock {} held for {}s (< stale {}s) by [{}]",
                                path.display(),
                                age.as_secs(),
                                stale_secs,
                                holder.trim()
                            )));
                        }
                        Err(_) => {
                            // 无法 stat（权限/竞态删除）——保守起见按陈锁回收
                            warn!(lock = %path.display(), "lock stat failed; recycling");
                            let _ = std::fs::remove_file(path);
                            if attempt == 1 {
                                return Err(CoreError::Busy(format!(
                                    "lock {} unreadable after recycle attempt",
                                    path.display()
                                )));
                            }
                            continue;
                        }
                    }
                }
                Err(e) => {
                    return Err(CoreError::Busy(format!(
                        "cannot create lock file {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        Err(CoreError::Busy(format!(
            "lock {p} still held after stale recycle attempt"
        )))
    }

    fn lock_age(path: &Path) -> CoreResult<Duration> {
        let meta = std::fs::metadata(path)?;
        let modified = meta.modified()?;
        let age = SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default();
        Ok(age)
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            warn!(lock = %self.path.display(), error = %e, "failed to remove run lock");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pf-lock-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn acquire_release_and_conflict() {
        let path = tmp_path("basic");
        let p_str = path.to_str().unwrap().to_string();

        // 不启用锁：Ok(None)
        assert!(RunLock::acquire(None, 1500).unwrap().is_none());

        // 持锁
        let guard = RunLock::acquire(Some(&p_str), 1500).unwrap().unwrap();
        assert!(path.exists());

        // 撞锁：Busy
        let err = RunLock::acquire(Some(&p_str), 1500).unwrap_err();
        assert!(matches!(err, CoreError::Busy(_)));

        // 释放后可再持
        drop(guard);
        assert!(!path.exists());
        let _g2 = RunLock::acquire(Some(&p_str), 1500).unwrap().unwrap();
    }

    #[test]
    fn stale_lock_recycled() {
        let path = tmp_path("stale");
        let p_str = path.to_str().unwrap().to_string();
        std::fs::write(&path, "pid=1 started=ancient").unwrap();
        // mtime 设为 1 小时前
        let old = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::open(&path)
            .and_then(|f| f.set_modified(old))
            .ok();

        // 陈锁（> 1500s）应被回收接管
        let guard = RunLock::acquire(Some(&p_str), 1500).unwrap().unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains(&format!("pid={}", std::process::id())));
        drop(guard);
    }
}
