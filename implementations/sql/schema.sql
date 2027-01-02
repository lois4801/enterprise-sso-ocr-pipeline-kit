-- Enterprise SSO Claim & OCR Confidence Policy Engine — SQLite Schema & Synthetic Audit Seed (enterprise-sso-ocr-pipeline-kit)
CREATE TABLE IF NOT EXISTS sso_ocr_verifications (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_batch_id TEXT NOT NULL,
    policy_finding TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'FLAG', 'BLOCK')),
    spend_usd REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

INSERT INTO sso_ocr_verifications (document_batch_id, policy_finding, risk_score, decision, spend_usd, created_at) VALUES
('rec-001', 'compliant', 0, 'ALLOW', 0.42, '2027-01-01T10:00:00Z'),
('rec-002', 'expired_token', 30, 'FLAG', 1.15, '2027-01-01T10:05:00Z'),
('rec-003', 'untrusted_issuer', 70, 'BLOCK', 2.10, '2027-01-01T10:12:00Z'),
('rec-004', 'expired_token', 60, 'BLOCK', 0.95, '2027-01-01T10:20:00Z');
