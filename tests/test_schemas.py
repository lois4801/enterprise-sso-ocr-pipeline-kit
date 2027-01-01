import pytest

from sso_ocr_kit.schemas import (
    DocumentPage,
    OBOExchangeRequest,
    ProtocolScopeMode,
    SAMLValidationResult,
)


def test_obo_exchange_request_validation() -> None:
    req = OBOExchangeRequest(
        parent_subject="user@example.com",
        parent_scopes=["docs:read", "intake:write"],
        requested_scopes=["docs:read"],
        target_service="safeintake-ocr",
        requested_ttl_seconds=300,
    )
    assert req.target_service == "safeintake-ocr"

    with pytest.raises(ValueError, match="requested_ttl_seconds"):
        OBOExchangeRequest(
            parent_subject="user@example.com",
            parent_scopes=["docs:read"],
            requested_scopes=["docs:read"],
            target_service="safeintake-ocr",
            requested_ttl_seconds=7200,
        )


def test_document_page_validation() -> None:
    with pytest.raises(ValueError, match="page_number"):
        DocumentPage(page_number=0, text="sample", backend_name="synthetic")


def test_saml_result_defaults_to_self_issued() -> None:
    res = SAMLValidationResult(
        valid=True,
        issuer="https://idp.example.local",
        audience="https://concierge.example.local",
        subject_name_id="analyst@example.local",
        attributes={"role": "reviewer"},
    )
    assert res.scope_mode is ProtocolScopeMode.SELF_ISSUED_SIMULATION
