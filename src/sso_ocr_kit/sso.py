"""Self-issued SAML 2.0, OIDC ID-token, and OAuth 2.0 On-Behalf-Of (OBO) protocol validators.

Explicit scope note: all cryptographic signatures use self-issued HMAC-SHA256 verification
for reproducible local and CI protocol testing; no live Okta or Microsoft Entra ID tenant is claimed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from sso_ocr_kit.schemas import (
    OBOExchangeRequest,
    OBOTokenResponse,
    OIDCValidationResult,
    SAMLValidationResult,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _hmac_sha256_hex(secret: str, payload: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


class SAML2Validator:
    """Self-issued Security Assertion Markup Language (SAML) 2.0 XML assertion parser and validator."""

    def __init__(
        self,
        expected_issuer: str,
        expected_audience: str,
        signing_secret: str,
        clock_skew_seconds: int = 30,
    ) -> None:
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.signing_secret = signing_secret
        self.clock_skew_seconds = clock_skew_seconds

    def build_self_issued_assertion(
        self,
        subject_name_id: str,
        attributes: Dict[str, str],
        ttl_seconds: int = 300,
        now_ts: Optional[int] = None,
    ) -> str:
        """Create a deterministic self-issued SAML 2.0 XML assertion for testing."""
        now = int(time.time()) if now_ts is None else now_ts
        not_before = datetime.fromtimestamp(now - 10, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        not_on_or_after = datetime.fromtimestamp(now + ttl_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        canonical = f"{self.expected_issuer}|{self.expected_audience}|{subject_name_id}|{not_before}|{not_on_or_after}"
        sig = _hmac_sha256_hex(self.signing_secret, canonical)

        attr_xml = "".join(
            f'<Attribute Name="{k}"><AttributeValue>{v}</AttributeValue></Attribute>'
            for k, v in sorted(attributes.items())
        )
        return (
            f'<Assertion Version="2.0">'
            f"<Issuer>{self.expected_issuer}</Issuer>"
            f"<Subject><NameID>{subject_name_id}</NameID></Subject>"
            f'<Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">'
            f"<AudienceRestriction><Audience>{self.expected_audience}</Audience></AudienceRestriction>"
            f"</Conditions>"
            f"<AttributeStatement>{attr_xml}</AttributeStatement>"
            f"<SignatureValue>{sig}</SignatureValue>"
            f"</Assertion>"
        )

    def validate(self, xml_payload: str, now_ts: Optional[int] = None) -> SAMLValidationResult:
        """Parse and validate issuer, audience, validity window, and self-issued signature."""
        errors: List[str] = []
        now = int(time.time()) if now_ts is None else now_ts
        try:
            root = ET.fromstring(xml_payload)
        except ET.ParseError as exc:
            return SAMLValidationResult(
                valid=False,
                issuer="",
                audience="",
                subject_name_id="",
                attributes={},
                errors=[f"Malformed SAML XML: {exc}"],
            )

        issuer = (root.findtext("Issuer") or "").strip()
        subject = (root.findtext("Subject/NameID") or "").strip()
        audience = (root.findtext("Conditions/AudienceRestriction/Audience") or "").strip()
        conditions = root.find("Conditions")
        sig_provided = (root.findtext("SignatureValue") or "").strip()

        not_before = conditions.attrib.get("NotBefore", "") if conditions is not None else ""
        not_on_or_after = conditions.attrib.get("NotOnOrAfter", "") if conditions is not None else ""

        if issuer != self.expected_issuer:
            errors.append(f"Issuer mismatch: expected {self.expected_issuer}, got {issuer}.")
        if audience != self.expected_audience:
            errors.append(f"Audience mismatch: expected {self.expected_audience}, got {audience}.")
        if not subject:
            errors.append("Missing Subject/NameID.")

        try:
            nb_ts = int(datetime.strptime(not_before, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
            noa_ts = int(datetime.strptime(not_on_or_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
            if now + self.clock_skew_seconds < nb_ts:
                errors.append("Assertion is not yet valid (NotBefore).")
            if now - self.clock_skew_seconds >= noa_ts:
                errors.append("Assertion has expired (NotOnOrAfter).")
        except ValueError:
            errors.append("Invalid or missing Conditions timestamps.")

        canonical = f"{issuer}|{audience}|{subject}|{not_before}|{not_on_or_after}"
        expected_sig = _hmac_sha256_hex(self.signing_secret, canonical)
        if not hmac.compare_digest(sig_provided, expected_sig):
            errors.append("Self-issued SAML signature verification failed.")

        attributes: Dict[str, str] = {}
        for attr in root.findall("AttributeStatement/Attribute"):
            name = attr.attrib.get("Name", "").strip()
            val = (attr.findtext("AttributeValue") or "").strip()
            if name:
                attributes[name] = val

        return SAMLValidationResult(
            valid=len(errors) == 0,
            issuer=issuer,
            audience=audience,
            subject_name_id=subject,
            attributes=attributes,
            errors=errors,
        )


class OIDCVerifier:
    """Self-issued OpenID Connect (OIDC) HS256 ID-token verifier."""

    def __init__(self, expected_issuer: str, expected_audience: str, signing_secret: str) -> None:
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.signing_secret = signing_secret

    def issue_token(
        self,
        subject: str,
        scopes: Sequence[str],
        nonce: Optional[str] = None,
        ttl_seconds: int = 300,
        now_ts: Optional[int] = None,
    ) -> str:
        """Issue a signed HS256 OIDC ID token for local/CI verification."""
        now = int(time.time()) if now_ts is None else now_ts
        header = {"alg": "HS256", "typ": "JWT"}
        claims = {
            "iss": self.expected_issuer,
            "aud": self.expected_audience,
            "sub": subject,
            "iat": now,
            "nbf": now - 5,
            "exp": now + ttl_seconds,
            "scope": " ".join(scopes),
        }
        if nonce is not None:
            claims["nonce"] = nonce
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.signing_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def verify(
        self,
        token: str,
        expected_nonce: Optional[str] = None,
        now_ts: Optional[int] = None,
    ) -> OIDCValidationResult:
        """Verify HS256 signature and standard OIDC claims."""
        now = int(time.time()) if now_ts is None else now_ts
        parts = token.split(".")
        if len(parts) != 3:
            return OIDCValidationResult(
                valid=False, issuer="", audience="", subject="", nonce=None, scopes=[],
                errors=["Malformed JWT: expected 3 dot-separated segments."]
            )
        h_b64, p_b64, s_b64 = parts
        errors: List[str] = []
        try:
            header = json.loads(_b64url_decode(h_b64))
            claims = json.loads(_b64url_decode(p_b64))
        except Exception as exc:
            return OIDCValidationResult(
                valid=False, issuer="", audience="", subject="", nonce=None, scopes=[],
                errors=[f"Unable to decode JWT segments: {exc}"]
            )

        if header.get("alg") != "HS256":
            errors.append(f"Unsupported JWT algorithm: {header.get('alg')}.")

        expected_sig = hmac.new(
            self.signing_secret.encode("utf-8"),
            f"{h_b64}.{p_b64}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(s_b64, _b64url_encode(expected_sig)):
            errors.append("OIDC token signature verification failed.")

        iss = str(claims.get("iss", ""))
        aud = str(claims.get("aud", ""))
        sub = str(claims.get("sub", ""))
        nonce = claims.get("nonce")
        scopes = [s for s in str(claims.get("scope", "")).split() if s]

        if iss != self.expected_issuer:
            errors.append(f"Issuer mismatch: expected {self.expected_issuer}, got {iss}.")
        if aud != self.expected_audience:
            errors.append(f"Audience mismatch: expected {self.expected_audience}, got {aud}.")
        if not sub:
            errors.append("Missing sub claim.")
        if int(claims.get("exp", 0)) <= now:
            errors.append("OIDC token has expired.")
        if int(claims.get("nbf", 0)) > now + 30:
            errors.append("OIDC token not yet valid (nbf).")
        if expected_nonce is not None and nonce != expected_nonce:
            errors.append("Nonce mismatch.")

        return OIDCValidationResult(
            valid=len(errors) == 0,
            issuer=iss,
            audience=aud,
            subject=sub,
            nonce=nonce,
            scopes=scopes,
            errors=errors,
        )


class OAuth2OBOSimulator:
    """Least-privilege OAuth 2.0 On-Behalf-Of (OBO) scoped token exchange simulator."""

    def __init__(self, signing_secret: str, max_ttl_seconds: int = 900) -> None:
        self.signing_secret = signing_secret
        self.max_ttl_seconds = max_ttl_seconds

    def exchange(self, request: OBOExchangeRequest) -> OBOTokenResponse:
        """Issue a narrowed downstream token only when requested_scopes <= parent_scopes."""
        parent_set = set(request.parent_scopes)
        requested_set = set(request.requested_scopes)
        escalated = sorted(requested_set - parent_set)
        if escalated:
            return OBOTokenResponse(
                approved=False,
                subject=request.parent_subject,
                actor_service=request.target_service,
                granted_scopes=[],
                expires_in_seconds=0,
                token=None,
                rejection_reason=f"Privilege escalation blocked; unauthorized scopes: {', '.join(escalated)}.",
            )

        ttl = min(request.requested_ttl_seconds, self.max_ttl_seconds)
        granted = sorted(requested_set)
        payload = json.dumps(
            {
                "sub": request.parent_subject,
                "act": {"sub": request.target_service},
                "scope": " ".join(granted),
                "ttl": ttl,
            },
            separators=(",", ":"),
        )
        sig = _hmac_sha256_hex(self.signing_secret, payload)
        token = f"obo.{_b64url_encode(payload.encode('utf-8'))}.{sig[:24]}"
        return OBOTokenResponse(
            approved=True,
            subject=request.parent_subject,
            actor_service=request.target_service,
            granted_scopes=granted,
            expires_in_seconds=ttl,
            token=token,
        )
