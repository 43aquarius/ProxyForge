-- N7: 节点生命周期与连续失败记账（strike 账本）
ALTER TABLE nodes ADD COLUMN fail_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN first_seen_at TEXT;
