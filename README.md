<div align="center">

<img src="assets/hero-banner.svg" alt="enterprise-sso-ocr-pipeline-kit — Vault Charcoal & Titanium Steel" width="1000">

<br/>

[![CI](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/lois4801/enterprise-sso-ocr-pipeline-kit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-12161B?style=flat-square&labelColor=60A5FA)
![Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-1E293B?style=flat-square)
![Tests](https://img.shields.io/badge/tests-22%20passing-10B981?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)

<p><strong>Enterprise SSO & Pre-AI OCR Pipeline Kit</strong> — SAML 2.0 assertion validation, OIDC JWT verification, OAuth 2.0 On-Behalf-Of downscoping, and pre-AI document OCR with PII redaction.</p>

</div>

---

## 1. Architecture & Workflow Visuals

### Visual 1: Architecture Data Flow

<div align="center">
  <img src="assets/architecture-data-flow.gif" alt="enterprise-sso-ocr-pipeline-kit — Architecture Data Flow" width="940">
</div>

**What this visual shows and why it matters:** Traces federated SAML 2.0 / OIDC login through OAuth2 On-Behalf-Of token downscoping into the OCR Document Ingestion Pipeline and Pre-AI PII Redaction Hook.

### Visual 2: Workflow Process

<div align="center">
  <img src="assets/workflow-process.gif" alt="enterprise-sso-ocr-pipeline-kit — Workflow Process" width="940">
</div>

**What this visual shows and why it matters:** Step-by-step verification showing expired/tampered token rejection, privilege escalation blocking, and clean redacted document output.

---

## 2. Why This Matters

Enterprise AI ingestion pipelines face two critical security gates: verifying federated corporate identities with least-privilege downstream tokens, and scrubbing sensitive PII from scanned documents before any LLM sees the text. This kit implements both gates in clean, auditable, zero-dependency Python.

---

## 3. Module & Capability Matrix

| Module | Core Primitives | Guarantees & Failure Modes Handled |
| --- | --- | --- |
| `sso.py` | SAML2Validator, OIDCVerifier, OAuth2OBOSimulator | Signature, issuer, audience, nonce, and TTL validation plus strict OBO scope downscoping |
| `ocr_pipeline.py` | DocumentIngestionPipeline, PreAIRedactionHook, SyntheticTextBackend | Multi-page document extraction with automatic pre-AI PII scrubbing |
| `schemas.py` | SAMLValidationResult, OIDCValidationResult, OBOTokenResponse | Typed identity and redaction audit contracts |
| `cli.py` | sso-ocr-kit CLI | Runs verify-sso and ingest-demo workflows with structured JSON output |

---

## 4. Quickstart & Runnable Walkthrough

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
sso-ocr-kit verify-sso
```

---

## 5. Verification & Quality Summary

| Check | Status | Details |
| --- | --- | --- |
| Automated Test Suite | Passing (`22` tests) | Covers core paths, boundary conditions, failure/recovery, adversarial inputs, and CLI smoke tests |
| Visual Identity | Bespoke Luxury Theme | `Vault Charcoal & Titanium Steel` animated SVG hero (`assets/hero-banner.svg`) + animated workflow visual(s) |
| Runtime Footprint | `0 runtime` | Deterministic, local-first execution with reproducible seeds |
| Security & IP Hygiene | Verified (`0` leaks) | Zero secrets, zero private URLs, zero external credentials — see [`SECURITY.md`](SECURITY.md) |

---

## 6. Security & Scope Boundary

This repository is strictly a **standalone, synthetic open-source reference kit** designed for reproducible engineering verification, architecture evaluation, and CI testing. It contains **no production credentials, no private endpoints, and no proprietary application internals**. See [`SECURITY.md`](SECURITY.md) for responsible disclosure guidelines and [`LICENSE`](LICENSE) for MIT licensing terms.
---

## Multi-Language Proof Suite

This repository is part of a **37-repository polyglot open-source engineering suite** spanning 7 production languages and infrastructure stacks. Explore the full [AI Engineering Proof Hub](https://github.com/lois4801/ai-engineering-proof-hub) or jump directly to native flagship repositories:

| Language / Stack | Flagship Repository | Focus Area |
| :--- | :--- | :--- |
| **Python** | [ai-systems-engineering-capstone-kit](https://github.com/lois4801/ai-systems-engineering-capstone-kit) | Unified 6-role AI, ML, Gen AI, Agentic, SWE & FDE primitives |
| **TypeScript** | [ts-agentic-streaming-sdk-kit](https://github.com/lois4801/ts-agentic-streaming-sdk-kit) | SSE/NDJSON streaming, incremental PII redaction & HITL tool sandbox |
| **Go** | [go-ai-gateway-rate-limiter](https://github.com/lois4801/go-ai-gateway-rate-limiter) | Race-free sharded rate limiter, failover router & idempotency middleware |
| **Java 21** | [java-enterprise-ai-workflow-engine](https://github.com/lois4801/java-enterprise-ai-workflow-engine) | Immutable DAG Saga orchestrator, tenant RBAC & SHA-256 audit ledger |
| **C# / .NET 8** | [dotnet-ai-adapter-kit](https://github.com/lois4801/dotnet-ai-adapter-kit) | Enterprise .NET AI provider adapter, circuit breaker & escalation hooks |
| **SQL / dbt** | [sql-dbt-data-quality-kit](https://github.com/lois4801/sql-dbt-data-quality-kit) | ELT runner, data quality gates & dbt staging/mart schema tests |
| **Terraform HCL** | [multicloud-ai-terraform-iac](https://github.com/lois4801/multicloud-ai-terraform-iac) | Multi-cloud AI infrastructure, budget guardrails & policy-as-code |
