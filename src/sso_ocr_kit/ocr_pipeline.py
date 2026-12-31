"""Pluggable Optical Character Recognition (OCR) & PDF ingestion with mandatory pre-AI PII redaction."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Protocol, Sequence, Tuple

from sso_ocr_kit.schemas import (
    DocumentPage,
    IngestionAuditReport,
    PIICategory,
    RedactionSpan,
)


class OCRBackend(Protocol):
    """Protocol implemented by pluggable OCR and PDF extraction adapters."""

    name: str

    def extract_pages(self, source: str | Path | Sequence[str]) -> List[DocumentPage]:
        """Extract ordered document pages from a file path or synthetic page fixtures."""


class SyntheticTextBackend:
    """Zero-dependency deterministic backend used in unit tests and Continuous Integration (CI)."""

    name = "synthetic-text"

    def extract_pages(self, source: str | Path | Sequence[str]) -> List[DocumentPage]:
        if isinstance(source, (str, Path)):
            text = Path(source).read_text(encoding="utf-8")
            raw_pages = text.split("\f")
        else:
            raw_pages = list(source)
        return [
            DocumentPage(page_number=i, text=page, backend_name=self.name)
            for i, page in enumerate(raw_pages, start=1)
        ]


class TesseractPyPDFBackend:
    """Pluggable host adapter for native tesseract OCR and pypdf PDF extraction."""

    name = "tesseract-pypdf"

    @staticmethod
    def capabilities() -> Dict[str, bool]:
        """Inspect host environment for optional tesseract binary and pypdf package."""
        has_tesseract = shutil.which("tesseract") is not None
        try:
            import pypdf  # noqa: F401

            has_pypdf = True
        except ImportError:
            has_pypdf = False
        return {"tesseract": has_tesseract, "pypdf": has_pypdf}

    def extract_pages(self, source: str | Path | Sequence[str]) -> List[DocumentPage]:
        if not isinstance(source, (str, Path)):
            return [
                DocumentPage(page_number=i, text=page, backend_name=self.name)
                for i, page in enumerate(source, start=1)
            ]
        path = Path(source)
        suffix = path.suffix.lower()
        if suffix == ".pdf":
            try:
                from pypdf import PdfReader
            except ImportError as exc:  # pragma: no cover - optional host package
                raise RuntimeError("pypdf is required to parse PDF files.") from exc
            reader = PdfReader(str(path))
            return [
                DocumentPage(page_number=i, text=(p.extract_text() or ""), backend_name=self.name)
                for i, p in enumerate(reader.pages, start=1)
            ]
        if suffix in {".png", ".jpg", ".jpeg", ".tiff", ".bmp"}:
            if shutil.which("tesseract") is None:
                raise RuntimeError("Native tesseract binary not found on PATH.")
            proc = subprocess.run(
                ["tesseract", str(path), "stdout"],
                check=True,
                capture_output=True,
                text=True,
            )
            return [DocumentPage(page_number=1, text=proc.stdout, backend_name=self.name)]
        return [DocumentPage(page_number=1, text=path.read_text(encoding="utf-8"), backend_name=self.name)]


class PreAIRedactionHook:
    """Mandatory pre-AI Personally Identifiable Information (PII) redaction filter."""

    _PATTERNS: List[Tuple[PIICategory, re.Pattern[str], str]] = [
        (
            PIICategory.EMAIL,
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            "[REDACTED_EMAIL]",
        ),
        (
            PIICategory.PAYMENT_CARD,
            re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b"),
            "[REDACTED_PAYMENT_CARD]",
        ),
        (
            PIICategory.GOVERNMENT_ID,
            re.compile(r"\b\d{3}-\d{3}-\d{3}\b|\b\d{3}-\d{2}-\d{4}\b"),
            "[REDACTED_GOV_ID]",
        ),
        (
            PIICategory.PHONE,
            re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
            "[REDACTED_PHONE]",
        ),
    ]

    def redact_page(self, page: DocumentPage) -> Tuple[DocumentPage, List[RedactionSpan]]:
        """Mask all supported PII categories on a page and return audit spans."""
        text = page.text
        spans: List[RedactionSpan] = []
        for category, pattern, placeholder in self._PATTERNS:
            for match in pattern.finditer(text):
                spans.append(
                    RedactionSpan(
                        category=category,
                        page_number=page.page_number,
                        placeholder=placeholder,
                        start=match.start(),
                        end=match.end(),
                    )
                )
            text = pattern.sub(placeholder, text)
        return (
            DocumentPage(page_number=page.page_number, text=text, backend_name=page.backend_name),
            spans,
        )


class DocumentIngestionPipeline:
    """Multi-page document ingestion pipeline enforcing mandatory pre-AI PII redaction."""

    def __init__(
        self,
        backend: OCRBackend | None = None,
        redactor: PreAIRedactionHook | None = None,
    ) -> None:
        self.backend: OCRBackend = backend or SyntheticTextBackend()
        self.redactor: PreAIRedactionHook = redactor or PreAIRedactionHook()

    def ingest(self, document_id: str, source: str | Path | Sequence[str]) -> IngestionAuditReport:
        """Extract pages, redact PII before downstream AI use, and emit an audit digest."""
        raw_pages = self.backend.extract_pages(source)
        redacted_pages: List[DocumentPage] = []
        counts: Dict[str, int] = {}
        total = 0
        hasher = hashlib.sha256()

        for page in raw_pages:
            clean_page, spans = self.redactor.redact_page(page)
            redacted_pages.append(clean_page)
            hasher.update(clean_page.text.encode("utf-8"))
            for span in spans:
                key = span.category.value
                counts[key] = counts.get(key, 0) + 1
                total += 1

        return IngestionAuditReport(
            document_id=document_id,
            backend_name=self.backend.name,
            page_count=len(redacted_pages),
            total_redactions=total,
            redaction_counts_by_category=counts,
            redacted_pages=redacted_pages,
            content_sha256=hasher.hexdigest(),
            pre_ai_redaction_enforced=True,
        )
