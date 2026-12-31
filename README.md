<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img src="assets/hero-light.svg" alt="enterprise-sso-ocr-pipeline-kit — Enterprise SSO and Pre-AI Privacy OCR Pipeline" width="1000">
</picture>

<br/>

[![CI](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-5B21B6?style=flat-square)
![Dependencies](https://img.shields.io/badge/runtime%20deps-0%20required-B45309?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)
[![Live Apps](https://img.shields.io/badge/Live%20Apps-Wayline%20%26%20Shieldra-5B21B6?style=flat-square)](https://shieldra.lodeeka.com)

<p>A zero-dependency Python toolkit for <strong>self-issued Security Assertion Markup Language (SAML) 2.0 / OpenID Connect (OIDC) / OAuth 2.0 On-Behalf-Of (OBO)</strong> protocol verification and <strong>pluggable Optical Character Recognition (OCR) document ingestion with mandatory pre-AI Personally Identifiable Information (PII) redaction</strong>.</p>

</div>

<img src="assets/divider.svg" alt="" width="100%">

> [!TIP]
> **Recruiter quick check:** inspect the 4 scoped [Merged Pull Requests](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/pulls?q=is%3Apr+is%3Amerged), confirm green Continuous Integration (CI), and visit [Wayline AI](https://wayline.lodeeka.com) and [Shieldra AI](https://shieldra.lodeeka.com) to see the live identity and privacy-first document intake workflows.

> [!IMPORTANT]
> **Honest Scope Note:** All SAML 2.0, OIDC, and OAuth 2.0 OBO checks run against **self-issued HMAC-SHA256 protocol fixtures** for deterministic local and CI testing—no live Okta or Microsoft Entra ID tenant is claimed. Document privacy controls align with Personal Information Protection and Electronic Documents Act (PIPEDA) technical best practices without claiming formal legal certification.

## 1. What This Repository Is For (Plain English)

Enterprise Artificial Intelligence (AI) deployments require two strict security gates before an AI model ever touches customer documents:
1. **Verified Identity & Least-Privilege Access**: Users sign in via Single Sign-On (SSO) using SAML 2.0 or OIDC, and downstream microservices receive narrowed OAuth 2.0 On-Behalf-Of (OBO) tokens that explicitly block privilege escalation.
2. **Mandatory Pre-AI Privacy Masking**: Scanned PDFs and images pass through Optical Character Recognition (OCR) and have emails, phone numbers, government IDs, and payment cards scrubbed *before* any downstream language model or human-review queue sees the text.

This repository packages the generic, Intellectual Property (IP)-safe patterns applied in **[Wayline AI](https://wayline.lodeeka.com)** (SSO/OBO protocol endpoints) and **[Shieldra AI](https://shieldra.lodeeka.com)** (`/api/intake/document-ocr`).

## 2. Animated Workflow Process

<p align="center">
  <img src="assets/workflow-process.gif" alt="Enterprise SSO and Pre-AI Privacy OCR Workflow" width="900">
</p>

**Plain-English Explanation:** First, **Wayline AI** validates the self-issued SAML 2.0 XML assertion or OIDC JSON Web Token (JWT) for issuer, audience, clock-skew expiration, and signature integrity. Second, the OAuth 2.0 OBO simulator issues a narrowed downstream token while rejecting any unauthorized scope escalation. Third, **Shieldra AI** extracts multi-page document text via a pluggable OCR backend (native `tesseract` / `pypdf` or synthetic CI pages). Finally, `PreAIRedactionHook` masks all 4 PII categories and produces a SHA-256 audit digest.

## 3. Animated Architecture & Data Flow

<p align="center">
  <img src="assets/architecture-data-flow.gif" alt="Identity and Document Redaction Data Flow across Wayline AI and Shieldra AI" width="900">
</p>

**Plain-English Explanation:** Raw enterprise identity tokens stay at the **Wayline AI** authentication gate, where only least-privilege scoped OBO tokens pass downstream. Incoming documents enter the **Shieldra AI** OCR pipeline and must clear the mandatory `PreAIRedactionHook` before reaching the redacted review queue—guaranteeing zero raw PII leaks to downstream AI models.

## 4. Quickstart & Command-Line Interface (CLI)

```bash
pip install -e ".[dev]"
pytest -v

# Audit self-issued SAML 2.0, OIDC, and OAuth 2.0 OBO least-privilege checks
sso-ocr-kit verify-sso --json

# Run multi-page OCR ingestion with mandatory pre-AI PII redaction
sso-ocr-kit ingest-demo --json
```

<details>
<summary><strong>Click to expand sample JSON ingestion audit report</strong></summary>

```json
{
  "ingestion_report": {
    "document_id": "demo-intake-2026",
    "backend_name": "synthetic-text",
    "page_count": 2,
    "total_redactions": 4,
    "redaction_counts_by_category": {
      "EMAIL": 1,
      "PHONE": 1,
      "GOVERNMENT_ID": 1,
      "PAYMENT_CARD": 1
    },
    "pre_ai_redaction_enforced": true
  }
}
```

</details>

## 5. Design Decisions, Tradeoffs & Known Limitations

- **Self-Issued HMAC Verification vs. External IdP**: Using self-issued HMAC-SHA256 tokens makes protocol validation 100% deterministic in offline CI without storing external tenant secrets; production deployments swap the verifier key resolver for asymmetric X.509 / JSON Web Key Set (JWKS) certificates.
- **Least-Privilege OBO Enforcement**: The OBO exchange strictly enforces `requested_scopes <= parent_scopes` and caps Time-To-Live (TTL) to prevent confused-deputy privilege escalation.
- **Pluggable OCR Backend Protocol**: `SyntheticTextBackend` keeps CI fast and dependency-free, while `TesseractPyPDFBackend` exposes native host `tesseract` and `pypdf` integration when installed.

## 6. Logical Pull Request (PR) Breakdown

| PR | Branch | Scope | Link |
|---|---|---|---|
| **PR #1** | `feat/core-schemas` | Typed SAML, OIDC, OBO, OCR, and PII redaction dataclasses | [View PR #1](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/pull/1) |
| **PR #2** | `feat/core-engine` | Self-issued SAML 2.0 / OIDC / OBO validators and pluggable OCR + Pre-AI PII redactor | [View PR #2](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/pull/2) |
| **PR #3** | `feat/cli-and-reporting` | `sso-ocr-kit` CLI, JSON audit reports, and integration tests | [View PR #3](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/pull/3) |
| **PR #4** | `docs/animated-readme-and-architecture` | Animated Dark/Light SVG hero banners, 2 studio-grade GIFs, and executive README | [View PR #4](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/pull/4) |

---
Part of Jay Lois's **[Technical Proof Dossier](https://github.com/lois4801/ai-engineering-proof-hub)** · Live Portfolio: **[engrjaylois.lodeeka.com](https://engrjaylois.lodeeka.com)**
