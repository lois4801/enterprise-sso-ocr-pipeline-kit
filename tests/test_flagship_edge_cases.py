import pytest

from sso_ocr_kit.cli import main as cli_main, run_ocr_audit_demo, run_sso_audit_demo
from sso_ocr_kit.ocr_pipeline import (
    DocumentIngestionPipeline,
    PreAIRedactionHook,
    SyntheticTextBackend,
    TesseractPyPDFBackend,
)
from sso_ocr_kit.schemas import DocumentPage, OBOExchangeRequest
from sso_ocr_kit.sso import OAuth2OBOSimulator, OIDCVerifier, SAML2Validator


def test_saml2_wrong_audience_rejected():
    v = SAML2Validator(expected_issuer="https://idp.example.local", expected_audience="https://app.example.local", signing_secret="sec")
    assertion = v.build_self_issued_assertion(subject_name_id="alice@example.local", attributes={"role": "ops"}, ttl_seconds=300)
    wrong = SAML2Validator(expected_issuer="https://idp.example.local", expected_audience="https://other.example.local", signing_secret="sec")
    res = wrong.validate(assertion)
    assert res.valid is False


def test_saml2_tampered_signature_rejected():
    v = SAML2Validator(expected_issuer="https://idp.example.local", expected_audience="https://app.example.local", signing_secret="sec-1")
    assertion = v.build_self_issued_assertion(subject_name_id="bob@example.local", attributes={"role": "eng"}, ttl_seconds=300)
    other_key = SAML2Validator(expected_issuer="https://idp.example.local", expected_audience="https://app.example.local", signing_secret="sec-2")
    res = other_key.validate(assertion)
    assert res.valid is False


def test_saml2_expired_assertion_rejected():
    v = SAML2Validator(expected_issuer="https://idp.example.local", expected_audience="https://app.example.local", signing_secret="sec")
    assertion = v.build_self_issued_assertion(subject_name_id="carol@example.local", attributes={"role": "eng"}, ttl_seconds=-120)
    res = v.validate(assertion)
    assert res.valid is False


def test_oidc_issue_and_verify_valid_token():
    ver = OIDCVerifier(expected_issuer="https://idp.example.local", expected_audience="api-gateway", signing_secret="oidc-sec")
    tok = ver.issue_token(subject="user-42", scopes=("read", "write"), nonce="n-1", ttl_seconds=300)
    res = ver.verify(tok, expected_nonce="n-1")
    assert res.valid is True
    assert res.subject == "user-42"


def test_oidc_wrong_secret_rejected():
    ver1 = OIDCVerifier(expected_issuer="https://idp.example.local", expected_audience="api-gateway", signing_secret="sec-a")
    ver2 = OIDCVerifier(expected_issuer="https://idp.example.local", expected_audience="api-gateway", signing_secret="sec-b")
    tok = ver1.issue_token(subject="user-1", scopes=("read",), ttl_seconds=300)
    res = ver2.verify(tok)
    assert res.valid is False


def test_oidc_malformed_token_rejected():
    ver = OIDCVerifier(expected_issuer="https://idp.example.local", expected_audience="api-gateway", signing_secret="sec-a")
    res = ver.verify("not.a.valid.jwt.token")
    assert res.valid is False


def test_obo_exchange_downscopes_and_rejects_escalation():
    sim = OAuth2OBOSimulator(signing_secret="obo-sec", max_ttl_seconds=600)
    ok = sim.exchange(OBOExchangeRequest(
        parent_subject="svc-1",
        parent_scopes=("read", "ocr:extract"),
        requested_scopes=("read",),
        target_service="ocr-worker",
        requested_ttl_seconds=300,
    ))
    assert ok.approved is True
    assert "read" in ok.granted_scopes

    bad = sim.exchange(OBOExchangeRequest(
        parent_subject="svc-1",
        parent_scopes=("read",),
        requested_scopes=("admin:all",),
        target_service="ocr-worker",
        requested_ttl_seconds=300,
    ))
    assert bad.approved is False


def test_pre_ai_redaction_masks_email_and_phone():
    hook = PreAIRedactionHook()
    page = DocumentPage(page_number=1, text="Contact alice@example.com or 555-123-4567 for invoice.", backend_name="synthetic")
    redacted_page, spans = hook.redact_page(page)
    assert "alice@example.com" not in redacted_page.text
    assert "555-123-4567" not in redacted_page.text
    assert len(spans) >= 2


def test_pre_ai_redaction_preserves_clean_text():
    hook = PreAIRedactionHook()
    page = DocumentPage(page_number=1, text="Standard engineering report with zero sensitive data.", backend_name="synthetic")
    redacted_page, spans = hook.redact_page(page)
    assert "Standard engineering report" in redacted_page.text
    assert len(spans) == 0


def test_ingestion_pipeline_synthetic_backend_multiple_pages():
    pipe = DocumentIngestionPipeline(backend=SyntheticTextBackend())
    rep = pipe.ingest(document_id="doc-9", source=["Page 1: alice@example.com", "Page 2: clean content"])
    assert rep.page_count == 2
    assert rep.total_redactions >= 1


def test_tesseract_backend_capabilities_dict():
    caps = TesseractPyPDFBackend().capabilities()
    assert isinstance(caps, dict)


def test_cli_and_audit_demos_run_cleanly(capsys):
    assert isinstance(run_sso_audit_demo(), dict)
    assert isinstance(run_ocr_audit_demo(), dict)
    rc = cli_main(["verify-sso"])
    assert rc == 0
    assert len(capsys.readouterr().out.strip()) > 0
