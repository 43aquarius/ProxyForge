use chrono::Utc;
use pf_core::{CheckedNode, NodeIR, Protocol};
use pf_storage::NodeStore;
use std::sync::Arc;

fn node(fp: u8, name: &str, cc: &str) -> CheckedNode {
    let mut n = CheckedNode::new(Arc::new(NodeIR {
        fingerprint: [fp; 32],
        name: name.into(),
        source: "t".into(),
        server: format!("1.2.3.{fp}"),
        port: 443,
        protocol: Protocol::Trojan {
            password: "p".into(),
        },
        tls: None,
        transport: None,
    }));
    n.result.country_code = Some(cc.into());
    n.result.score = 50.0;
    n
}

fn temp_db(tag: &str) -> String {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "pf-lib-test-{tag}-{}-{}.db",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    format!("sqlite://{}?mode=rwc", p.display())
}

#[tokio::test]
async fn library_query_focus_grace_and_eviction() {
    let store = NodeStore::connect(&temp_db("q")).await.unwrap();

    // 三节点入库：US(高分) / DE / 低分 US
    let mut us = node(1, "us1", "US");
    us.result.score = 90.0;
    let de = node(2, "de1", "DE");
    let mut us2 = node(3, "us2", "US");
    us2.result.score = 10.0;
    store
        .upsert_checked_nodes_no_strike(&[us.clone(), de.clone(), us2.clone()])
        .await
        .unwrap();

    // 专项国置顶：US 两条必须排在 DE 前，且按 ema_score 降序
    let lib = store
        .load_library_nodes(14, 0, 5, &["US".into()], 10)
        .await
        .unwrap();
    assert_eq!(lib.len(), 3);
    assert_eq!(lib[0].node.name, "us1");
    assert_eq!(lib[1].node.name, "us2");
    assert_eq!(lib[2].node.name, "de1");

    // 无 focus：按 ema_score 降序
    let lib = store.load_library_nodes(14, 0, 5, &[], 10).await.unwrap();
    assert_eq!(lib[0].node.name, "us1");

    // grace_days = 0：全部超期逐出（cutoff=now，last_checked_at < now）
    let lib = store.load_library_nodes(0, 0, 5, &[], 10).await.unwrap();
    assert!(lib.is_empty(), "grace_days=0 must evict everything");

    // 稳定门槛：min_success_runs = 2 过滤
    let lib = store.load_library_nodes(14, 2, 5, &[], 10).await.unwrap();
    assert!(lib.is_empty());

    // bump_success_runs：us1 加到 2 轮后满足门槛
    store.bump_success_runs(&[us.node.fingerprint]).await.unwrap();
    let lib = store.load_library_nodes(14, 2, 5, &[], 10).await.unwrap();
    assert_eq!(lib.len(), 1);
    assert_eq!(lib[0].node.name, "us1");
}

#[tokio::test]
async fn evict_dead_marks_fail_count() {
    let store = NodeStore::connect(&temp_db("evict")).await.unwrap();

    // 一个永不可达地址 + 一个可配置但同样不可达的节点
    let dead = node(7, "dead", "SG");
    store
        .upsert_checked_nodes_no_strike(&[dead.clone()])
        .await
        .unwrap();

    // TCP 剔死：1.2.3.7:443 不可达 → fail_count 打到 max
    let evicted = store.evict_dead_nodes(&[dead.clone()], 5).await.unwrap();
    assert_eq!(evicted, 1);

    // 剔出军火库（fail_count = 5 不小于 max_fail_count=5）
    let lib = store.load_library_nodes(14, 0, 5, &[], 10).await.unwrap();
    assert!(lib.is_empty(), "TCP-dead node must be evicted from library");
}
