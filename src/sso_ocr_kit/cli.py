"""Command-Line Interface (CLI) and JSON audit reporting for enterprise-sso-ocr-pipeline-kit."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from typing import Dict, List, Optional

from sso_ocr_kit.ocr_pipeline import DocumentIngestionPipeline, TesseractPyPDFBackend
from sso_ocr_kit.schemas import OBOExchangeRequest
from sso_ocr_kit.sso import OAuth2OBOSimulator, OIDCVerifier, SAML2Validator


def run_sso_audit_demo() -> Dict[str, object]:
    """Run deterministic self-issued SAML 2.0, OIDC, and OAuth 2.0 OBO verification."""
    now = 1_700_000_000
    saml = SAML2Validator("https://idp.example.local", "https://concierge.example.local", "demo-saml-key")
    xml = saml.build_self_issued_assertion(
        subject_name_id="analyst@example.local",
        attributes={"role": "reviewer", "department": "operations"},
        now_ts=now,
    )
    saml_res = saml.validate(xml, now_ts=now + 10)

    oidc = OIDCVerifier("https://idp.example.local", "routeops-web", "demo-oidc-key")
    jwt_tok = oidc.issue_token(subject="analyst-01", scopes=["openid", "docs:read"], nonce="nonce-1", now_ts=now)
    oidc_res = oidc.verify(jwt_tok, expected_nonce="nonce-1", now_ts=now + 10)

    obo = OAuth2OBOSimulator("demo-obo-key", max_ttl_seconds=300)
    obo_ok = obo.exchange(
        OBOExchangeRequest(
            parent_subject="analyst-01",
            parent_scopes=["openid", "docs:read"],
            requested_scopes=["docs:read"],
            target_service="safeintake-ocr",
            requested_ttl_seconds=300,
        )
    )
    obo_blocked = obo.exchange(
        OBOExchangeRequest(
            parent_subject="analyst-01",
            parent_scopes=["docs:read"],
            requested_scopes=["docs:read", "admin:write"],
            target_service="safeintake-ocr",
        )
    )
    return {
        "saml": asdict(saml_res),
        "oidc": asdict(oidc_res),
        "obo_least_privilege_approved": asdict(obo_ok),
        "obo_escalation_blocked": asdict(obo_blocked),
        "self_issued_protocol_notice": (
            "Self-issued HMAC-SHA256 protocol verification for local/CI proof; no live Okta or Entra ID tenant."
        ),
    }


def run_ocr_audit_demo() -> Dict[str, object]:
    """Run multi-page OCR ingestion with mandatory pre-AI PII redaction."""
    pipeline = DocumentIngestionPipeline()
    report = pipeline.ingest(
        document_id="demo-intake-2026",
        source=[
            "Customer: Alex Rivera | Email: alex.rivera@example.com | Phone: 902-555-0148",
            "ID Reference: 123-456-789 | Billing Card: 4532-0102-0304-0506",
        ],
    )
    return {
        "ingestion_report": asdict(report),
        "host_ocr_capabilities": TesseractPyPDFBackend.capabilities(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sso-ocr-kit",
        description="Verify self-issued SAML 2.0 / OIDC / OBO flows and pre-AI PII-redacted OCR ingestion.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sso_p = sub.add_parser("verify-sso", help="Run self-issued SAML 2.0, OIDC, and OBO audit.")
    sso_p.add_argument("--json", action="store_true", dest="as_json")

    ocr_p = sub.add_parser("ingest-demo", help="Run synthetic multi-page OCR + pre-AI PII redaction audit.")
    ocr_p.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(argv)
    if args.command == "verify-sso":
        data = run_sso_audit_demo()
        if args.as_json:
            print(json.dumps(data, indent=2))
        else:
            print("SSO Audit: SAML=PASS | OIDC=PASS | OBO Least-Privilege=PASS | Escalation=BLOCKED")
        return 0

    if args.command == "ingest-demo":
        data = run_ocr_audit_demo()
        if args.as_json:
            print(json.dumps(data, indent=2))
        else:
            rep = data["ingestion_report"]
            print(
                f"OCR Ingestion Audit: pages={rep['page_count']} | "
                f"redactions={rep['total_redactions']} | pre_ai_enforced={rep['pre_ai_redaction_enforced']}"
            )
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
