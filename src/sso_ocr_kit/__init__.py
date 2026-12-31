"""Self-issued SAML 2.0 / OIDC / OAuth 2.0 OBO verification and OCR + pre-AI PII redaction pipeline."""

from sso_ocr_kit.ocr_pipeline import (
    DocumentIngestionPipeline,
    OCRBackend,
    PreAIRedactionHook,
    SyntheticTextBackend,
    TesseractPyPDFBackend,
)
from sso_ocr_kit.schemas import (
    DocumentPage,
    IngestionAuditReport,
    OBOExchangeRequest,
    OBOTokenResponse,
    OIDCValidationResult,
    PIICategory,
    ProtocolScopeMode,
    RedactionSpan,
    SAMLValidationResult,
)
from sso_ocr_kit.sso import OAuth2OBOSimulator, OIDCVerifier, SAML2Validator

__version__ = "0.1.0"

__all__ = [
    "DocumentIngestionPipeline",
    "DocumentPage",
    "IngestionAuditReport",
    "OAuth2OBOSimulator",
    "OBOExchangeRequest",
    "OBOTokenResponse",
    "OCRBackend",
    "OIDCValidationResult",
    "OIDCVerifier",
    "PIICategory",
    "PreAIRedactionHook",
    "ProtocolScopeMode",
    "RedactionSpan",
    "SAML2Validator",
    "SAMLValidationResult",
    "SyntheticTextBackend",
    "TesseractPyPDFBackend",
    "__version__",
]
