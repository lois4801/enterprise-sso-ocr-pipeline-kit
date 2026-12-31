"""Typed schemas for Enterprise Single Sign-On (SSO) and Optical Character Recognition (OCR) pipelines."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class ProtocolScopeMode(str, Enum):
    """Explicitly documents that protocol checks run against self-issued fixtures."""

    SELF_ISSUED_SIMULATION = "self_issued_simulation"


class PIICategory(str, Enum):
    """Personally Identifiable Information (PII) categories masked before Artificial Intelligence (AI) processing."""

    EMAIL = "EMAIL"
    PHONE = "PHONE"
    GOVERNMENT_ID = "GOVERNMENT_ID"
    PAYMENT_CARD = "PAYMENT_CARD"


@dataclass(frozen=True)
class SAMLValidationResult:
    """Result of validating a self-issued Security Assertion Markup Language (SAML) 2.0 XML assertion."""

    valid: bool
    issuer: str
    audience: str
    subject_name_id: str
    attributes: Dict[str, str]
    errors: List[str] = field(default_factory=list)
    scope_mode: ProtocolScopeMode = ProtocolScopeMode.SELF_ISSUED_SIMULATION


@dataclass(frozen=True)
class OIDCValidationResult:
    """Result of verifying an OpenID Connect (OIDC) ID token."""

    valid: bool
    issuer: str
    audience: str
    subject: str
    nonce: Optional[str]
    scopes: List[str]
    errors: List[str] = field(default_factory=list)
    scope_mode: ProtocolScopeMode = ProtocolScopeMode.SELF_ISSUED_SIMULATION


@dataclass(frozen=True)
class OBOExchangeRequest:
    """Request for an OAuth 2.0 On-Behalf-Of (OBO) downstream scoped token exchange."""

    parent_subject: str
    parent_scopes: List[str]
    requested_scopes: List[str]
    target_service: str
    requested_ttl_seconds: int = 300

    def __post_init__(self) -> None:
        if not self.parent_subject.strip():
            raise ValueError("parent_subject must be non-empty.")
        if not self.target_service.strip():
            raise ValueError("target_service must be non-empty.")
        if not self.requested_scopes:
            raise ValueError("requested_scopes must contain at least one scope.")
        if self.requested_ttl_seconds <= 0 or self.requested_ttl_seconds > 3600:
            raise ValueError("requested_ttl_seconds must be between 1 and 3600.")


@dataclass(frozen=True)
class OBOTokenResponse:
    """Response emitted by the OAuth 2.0 On-Behalf-Of (OBO) least-privilege exchange."""

    approved: bool
    subject: str
    actor_service: str
    granted_scopes: List[str]
    expires_in_seconds: int
    token: Optional[str]
    rejection_reason: Optional[str] = None


@dataclass(frozen=True)
class RedactionSpan:
    """Audit record describing a single redacted PII span without storing raw sensitive text."""

    category: PIICategory
    page_number: int
    placeholder: str
    start: int
    end: int


@dataclass(frozen=True)
class DocumentPage:
    """Single extracted document page before or after pre-AI PII redaction."""

    page_number: int
    text: str
    backend_name: str

    def __post_init__(self) -> None:
        if self.page_number <= 0:
            raise ValueError("page_number must be >= 1.")


@dataclass(frozen=True)
class IngestionAuditReport:
    """Structured document ingestion report after mandatory pre-AI PII redaction."""

    document_id: str
    backend_name: str
    page_count: int
    total_redactions: int
    redaction_counts_by_category: Dict[str, int]
    redacted_pages: List[DocumentPage]
    content_sha256: str
    pre_ai_redaction_enforced: bool = True
    scope_notice: str = (
        "Self-issued protocol verification and privacy controls; no live Okta or Microsoft Entra ID tenant claimed."
    )
