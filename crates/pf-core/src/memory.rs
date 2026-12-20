use std::sync::OnceLock;
use tracing::{debug, info};

/// 可由顶层二进制注册的全局分配器回收钩子（例如 `mimalloc` 的 `mi_collect(true)`）。
static RECLAIM_HOOK: OnceLock<fn()> = OnceLock::new();

/// 注册全局分配器回收回调（应在进程启动阶段调用一次）。
pub fn register_reclaim_hook(hook: fn()) {
    let _ = RECLAIM_HOOK.set(hook);
}

/// 进程物理内存快照（Linux `/proc/self/status` 解析，单位 KiB）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStats {
    /// 总常驻物理内存（VmRSS，KiB）
    pub vm_rss_kb: u64,
    /// 匿名堆/栈常驻内存（RssAnon，KiB）
    pub rss_anon_kb: u64,
}

impl MemoryStats {
    pub fn vm_rss_mb(self) -> f64 {
        self.vm_rss_kb as f64 / 1024.0
    }

    pub fn rss_anon_mb(self) -> f64 {
        self.rss_anon_kb as f64 / 1024.0
    }
}

/// 读取当前进程物理内存占用（仅 Linux 有效，其他平台返回 `None`）。
pub fn current_rss() -> Option<MemoryStats> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        parse_proc_status(&status)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status(status: &str) -> Option<MemoryStats> {
    let mut vm_rss_kb = None;
    let mut rss_anon_kb = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss_kb = parse_kb_value(rest);
        } else if let Some(rest) = line.strip_prefix("RssAnon:") {
            rss_anon_kb = parse_kb_value(rest);
        }
        if vm_rss_kb.is_some() && rss_anon_kb.is_some() {
            break;
        }
    }
    Some(MemoryStats {
        vm_rss_kb: vm_rss_kb?,
        rss_anon_kb: rss_anon_kb.unwrap_or(0),
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_kb_value(s: &str) -> Option<u64> {
    s.split_whitespace().next()?.parse::<u64>().ok()
}

/// 主动将空闲堆页归还操作系统：
/// 1. 若注册了自定义分配器钩子（默认 `mimalloc::mi_collect(true)`），触发激进分段回收与 OS 页释放；
/// 2. 在 Linux glibc 环境下额外调用 `libc::malloc_trim(0)`，归还 C 库（如 SQLite / DNS）残留的空闲堆页。
pub fn reclaim_memory(reason: &str) {
    let before = current_rss();

    if let Some(hook) = RECLAIM_HOOK.get() {
        hook();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }

    let after = current_rss();
    match (before, after) {
        (Some(b), Some(a)) => {
            let saved_kb = b.vm_rss_kb.saturating_sub(a.vm_rss_kb);
            if saved_kb >= 1024 || reason.starts_with("after_run") || reason.starts_with("server_") {
                info!(
                    reason,
                    rss_before_mb = format_args!("{:.1}", b.vm_rss_mb()),
                    rss_after_mb = format_args!("{:.1}", a.vm_rss_mb()),
                    anon_after_mb = format_args!("{:.1}", a.rss_anon_mb()),
                    reclaimed_mb = format_args!("{:.1}", saved_kb as f64 / 1024.0),
                    "reclaimed idle heap pages to OS"
                );
            } else {
                debug!(
                    reason,
                    rss_after_mb = format_args!("{:.1}", a.vm_rss_mb()),
                    anon_after_mb = format_args!("{:.1}", a.rss_anon_mb()),
                    "memory reclaim pass finished"
                );
            }
        }
        _ => {
            debug!(reason, "memory reclaim pass finished");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_proc_status() {
        let sample = "Name:\tproxyforge\nVmRSS:\t  18432 kB\nRssAnon:\t   4096 kB\n";
        let stats = parse_proc_status(sample).expect("should parse");
        assert_eq!(stats.vm_rss_kb, 18432);
        assert_eq!(stats.rss_anon_kb, 4096);
        assert!((stats.vm_rss_mb() - 18.0).abs() < 0.01);
        assert!((stats.rss_anon_mb() - 4.0).abs() < 0.01);
    }

    #[test]
    fn reclaim_memory_is_safe_to_call() {
        reclaim_memory("unit_test");
        #[cfg(target_os = "linux")]
        {
            let rss = current_rss().expect("linux should report /proc/self/status");
            assert!(rss.vm_rss_kb > 0);
        }
    }
}
