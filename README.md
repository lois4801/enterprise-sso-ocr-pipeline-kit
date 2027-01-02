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

## Multi-Language Implementations (TypeScript, Go, Java, C, C# / .NET 8 & SQLite SQL)

Alongside the primary Python package in `src/`, this repository includes native, zero-dependency domain implementations of **Enterprise SSO Claim & OCR Confidence Policy Engine** under `implementations/` so engineering teams can adopt or benchmark the same core logic across polyglot stacks:

| Language / Runtime | Directory | Run / Verification Command |
| :--- | :--- | :--- |
| **TypeScript (Node 24)** | `implementations/typescript/` | `node --test implementations/typescript/index.test.ts` |
| **Go (1.21+)** | `implementations/go/` | `cd implementations/go && go test -v ./...` |
| **Java (21 LTS)** | `implementations/java/` | `cd implementations/java && javac CoreEngine.java CoreEngineTest.java && java CoreEngineTest` |
| **C (C11 / GCC)** | `implementations/c/` | `gcc -std=c11 -Wall -Wextra -Werror implementations/c/core.c implementations/c/test_core.c -lm -o /tmp/test_core && /tmp/test_core` |
| **C# / .NET 8 (xUnit)** | `implementations/csharp/` | `dotnet test implementations/csharp/CoreEngine.csproj` |
| **SQLite SQL** | `implementations/sql/` | `python3 -c "import sqlite3; c=sqlite3.connect(':memory:'); c.executescript(open('implementations/sql/schema.sql').read()); print('SQLite schema & seed OK')"` |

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
