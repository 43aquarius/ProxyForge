-- v0.8.0：IP 欺诈风险分（Scamalytics，0-100；NULL = 未启用/未查询）
ALTER TABLE nodes ADD COLUMN ip_risk INTEGER;
