use pf_core::config::{AppConfig, EngineConfig, LibraryConfig};

#[test]
fn engine_and_library_defaults() {
    let cfg: AppConfig = toml::from_str("version = 1\n").unwrap();
    assert!(cfg.engine.lock_file.is_none());
    assert_eq!(cfg.engine.lock_stale_secs, 1500);
    assert!(cfg.engine.report_file.is_none());
    assert!(cfg.engine.heartbeat_file.is_none());
    assert!(!cfg.library.enabled);
    assert!(cfg.library.absorb_runs);
    assert_eq!(cfg.library.max_nodes, 120);
    assert_eq!(cfg.library.grace_days, 14);
    assert_eq!(cfg.library.min_success_runs, 0);
    assert_eq!(cfg.library.max_fail_count, 5);
    assert!(cfg.library.focus_countries.is_empty());
    assert!(cfg.library.outputs.is_empty());
}

#[test]
fn engine_and_library_full_parse() {
    let raw = r#"
version = 1
[engine]
lock_file = "./data/proxyforge.lock"
lock_stale_secs = 900
report_file = "./data/last-run.json"
heartbeat_file = "./data/heartbeat.log"

[library]
enabled = true
max_nodes = 99
grace_days = 8
min_success_runs = 1
max_fail_count = 4
focus_countries = ["US", "JP"]
absorb_runs = false
[[library.outputs]]
name = "library-clash"
format = "clash"
filename = "library.yaml"
"#;
    let cfg: AppConfig = toml::from_str(raw).unwrap();
    assert_eq!(cfg.engine.lock_file.as_deref(), Some("./data/proxyforge.lock"));
    assert_eq!(cfg.engine.lock_stale_secs, 900);
    assert_eq!(cfg.engine.report_file.as_deref(), Some("./data/last-run.json"));
    assert_eq!(cfg.engine.heartbeat_file.as_deref(), Some("./data/heartbeat.log"));
    assert!(cfg.library.enabled);
    assert!(!cfg.library.absorb_runs);
    assert_eq!(cfg.library.max_nodes, 99);
    assert_eq!(cfg.library.grace_days, 8);
    assert_eq!(cfg.library.min_success_runs, 1);
    assert_eq!(cfg.library.max_fail_count, 4);
    assert_eq!(
        cfg.library.focus_countries,
        vec!["US".to_string(), "JP".to_string()]
    );
    assert_eq!(cfg.library.outputs.len(), 1);
    assert_eq!(cfg.library.outputs[0].filename, "library.yaml");
    assert!(cfg.library.outputs[0].focus_countries.is_none());

    // 序列化往返
    let s = toml::to_string(&cfg).unwrap();
    let back: AppConfig = toml::from_str(&s).unwrap();
    assert_eq!(back.library.focus_countries, cfg.library.focus_countries);
}

#[test]
fn defaults_standalone() {
    let e = EngineConfig::default();
    assert_eq!(e.lock_stale_secs, 1500);
    let l = LibraryConfig::default();
    assert_eq!(l.grace_days, 14);
    assert_eq!(l.max_nodes, 120);
}
