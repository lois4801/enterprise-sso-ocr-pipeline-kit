from sso_ocr_kit.ocr_pipeline import DocumentIngestionPipeline, TesseractPyPDFBackend
from sso_ocr_kit.schemas import OBOExchangeRequest
from sso_ocr_kit.sso import OAuth2OBOSimulator, OIDCVerifier, SAML2Validator


def test_saml2_valid_and_expired_assertions() -> None:
    validator = SAML2Validator(
        expected_issuer="https://idp.example.local",
        expected_audience="https://concierge.example.local",
        signing_secret="test-saml-secret",
    )
    xml = validator.build_self_issued_assertion(
        subject_name_id="ops@example.local",
        attributes={"role": "reviewer", "tenant": "demo-corp"},
        ttl_seconds=300,
        now_ts=1_700_000_000,
    )
    ok = validator.validate(xml, now_ts=1_700_000_050)
    assert ok.valid is True
    assert ok.attributes["role"] == "reviewer"

    expired = validator.validate(xml, now_ts=1_700_001_000)
    assert expired.valid is False
    assert any("expired" in err.lower() for err in expired.errors)


def test_oidc_verifier_accepts_valid_and_rejects_tampered() -> None:
    verifier = OIDCVerifier(
        expected_issuer="https://idp.example.local",
        expected_audience="routeops-web",
        signing_secret="test-oidc-secret",
    )
    token = verifier.issue_token(
        subject="user-42",
        scopes=["openid", "docs:read"],
        nonce="n-991",
        now_ts=1_700_000_000,
    )
    valid = verifier.verify(token, expected_nonce="n-991", now_ts=1_700_000_010)
    assert valid.valid is True
    assert "docs:read" in valid.scopes

    tampered = token[:-3] + "xyz"
    bad = verifier.verify(tampered, expected_nonce="n-991", now_ts=1_700_000_010)
    assert bad.valid is False
    assert any("signature" in err.lower() for err in bad.errors)


def test_oauth2_obo_enforces_least_privilege() -> None:
    sim = OAuth2OBOSimulator(signing_secret="obo-secret", max_ttl_seconds=300)
    ok = sim.exchange(
        OBOExchangeRequest(
            parent_subject="user-42",
            parent_scopes=["docs:read", "intake:write"],
            requested_scopes=["docs:read"],
            target_service="safeintake-ocr",
            requested_ttl_seconds=600,
        )
    )
    assert ok.approved is True
    assert ok.expires_in_seconds == 300
    assert ok.granted_scopes == ["docs:read"]

    denied = sim.exchange(
        OBOExchangeRequest(
            parent_subject="user-42",
            parent_scopes=["docs:read"],
            requested_scopes=["docs:read", "admin:delete"],
            target_service="safeintake-ocr",
        )
    )
    assert denied.approved is False
    assert denied.token is None
    assert "admin:delete" in (denied.rejection_reason or "")


def test_document_ingestion_pipeline_enforces_pre_ai_pii_redaction() -> None:
    pipeline = DocumentIngestionPipeline()
    pages = [
        "Applicant: Jane Doe, email jane.doe@example.com, phone 902-555-0199.",
        "Government ID: 123-456-789, Card: 4532-1111-2222-3333.",
    ]
    report = pipeline.ingest(document_id="intake-001", source=pages)
    assert report.page_count == 2
    assert report.total_redactions == 4
    combined = " ".join(p.text for p in report.redacted_pages)
    assert "jane.doe@example.com" not in combined
    assert "902-555-0199" not in combined
    assert "123-456-789" not in combined
    assert "4532-1111-2222-3333" not in combined
    assert "[REDACTED_EMAIL]" in combined
    assert isinstance(TesseractPyPDFBackend.capabilities(), dict)
