-- Analytical & Governance Audit Queries (enterprise-sso-ocr-pipeline-kit)
SELECT decision, COUNT(*) AS event_count, ROUND(AVG(risk_score), 2) AS avg_risk_score
FROM sso_ocr_verifications
GROUP BY decision
ORDER BY event_count DESC;

SELECT policy_finding, COUNT(*) AS violations, MAX(risk_score) AS peak_risk
FROM sso_ocr_verifications
WHERE decision IN ('FLAG', 'BLOCK')
GROUP BY policy_finding
ORDER BY peak_risk DESC;

SELECT ROUND(SUM(spend_usd), 2) AS total_spend_usd,
       SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_events
FROM sso_ocr_verifications;
