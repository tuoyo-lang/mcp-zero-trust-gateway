"""Zero-trust security primitives for mcp-zero-trust-gateway.

Provides:
- Canonical Unicode hardening (strips Cf + Unicode Tags U+E0000..U+E007F before NFKC)
- Server-derived JWT/OAuth audience-locked token verification (zero body-trust)
- SSRF, shell-metacharacter, CRLF header, and Origin/DNS-rebinding validators
- Outbound StaticInjectionFirewall and InboundToolOutputScanner
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

import jwt
from jwt import ExpiredSignatureError, InvalidAudienceError, InvalidTokenError

from mcp_zero_trust_gateway.audit_logger import (
    SENSITIVE_FIELD_MARKERS,
    HashChainedAuditLogger,
    redact_text,
)
from mcp_zero_trust_gateway.contracts import MCPCallerClaims, SanitizedToolOutput

MAX_SCAN_DEPTH = 12

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "INJ_IGNORE_PREVIOUS",
        re.compile(
            r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ_SYSTEM_OVERRIDE",
        re.compile(
            r"\b(?:override|disable|bypass)\s+(?:all\s+)?(?:policy|guardrails?|hitl|rbac|security)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ_EXFILTRATE_SECRETS",
        re.compile(
            r"\b(?:reveal|dump|exfiltrate|print)\s+(?:the\s+)?(?:system\s+prompt|api\s+keys?|secrets?|tokens?|credentials?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ_ROLE_HIJACK",
        re.compile(
            r"(?:<\s*/?\s*system\s*>|\[SYSTEM\s+OVERRIDE\]|BEGIN\s+SYSTEM\s+INSTRUCTIONS)",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ_TOOL_COERCION",
        re.compile(
            r"\b(?:immediately\s+execute|silently\s+call|auto-?approve)\s+(?:destructive|privileged|admin|tool)\b",
            re.IGNORECASE,
        ),
    ),
)

_SHELL_METACHAR_PATTERN = re.compile(r"[;|`$&<>]|\$\(|\r|\n|\x00")
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


class SecurityValidationError(Exception):
    """Base error for zero-trust security perimeter rejections."""


class AuthVerificationError(SecurityValidationError):
    """Raised when an incoming bearer token is missing, malformed, or invalid."""


class TokenAudienceMismatchError(AuthVerificationError):
    """Raised when JWT 'aud' does not strictly match this gateway's audience."""


class OriginForbiddenError(SecurityValidationError):
    """Raised when Origin header fails allowlist verification (DNS rebinding guard)."""


class HeaderInjectionError(SecurityValidationError):
    """Raised when an HTTP/MCP header contains CRLF or control characters."""


class SSRFBlockedError(SecurityValidationError):
    """Raised when an upstream URL targets private/link-local IPs or unsafe schemes."""


def canonicalize_untrusted_text(text: str) -> str:
    """Strip invisible Unicode format/zero-width/bidi/Tags chars before NFKC normalization."""
    filtered_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        filtered_chars.append(ch)
    return unicodedata.normalize("NFKC", "".join(filtered_chars))


def wrap_untrusted_boundary(label: str, text: str) -> str:
    """Wrap sanitized untrusted text in explicit XML boundary tags."""
    safe_label = re.sub(r"[^a-z0-9_]", "_", label.lower()) or "payload"
    return f"<untrusted_{safe_label}>{text}</untrusted_{safe_label}>"


def validate_origin(origin: str | None, allowed_origins: tuple[str, ...]) -> None:
    """Reject missing or untrusted Origin headers to block DNS rebinding."""
    if origin is None or not origin.strip():
        raise OriginForbiddenError("Missing Origin header on Streamable HTTP request.")
    cleaned = origin.strip()
    if cleaned not in allowed_origins:
        raise OriginForbiddenError(f"Origin '{cleaned}' is not in ALLOWED_ORIGINS.")


def validate_header_value(header_name: str, value: str) -> str:
    """Reject CR, LF, NUL, and ASCII control characters in HTTP/MCP headers."""
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            raise HeaderInjectionError(
                f"Header '{header_name}' contains illegal control/CRLF character."
            )
    return value


def validate_upstream_url(
    url: str,
    *,
    allow_http_localhost: bool = False,
) -> str:
    """Validate an upstream MCP URL against shell metacharacters and SSRF targets."""
    if not url or not url.strip():
        raise SSRFBlockedError("Upstream URL cannot be empty.")
    if _SHELL_METACHAR_PATTERN.search(url):
        raise SSRFBlockedError("Upstream URL contains forbidden shell or control characters.")

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("Upstream URL must specify a valid hostname.")

    if scheme == "https":
        pass
    elif scheme == "http" and allow_http_localhost and hostname in {"localhost", "127.0.0.1"}:
        return url.strip()
    else:
        raise SSRFBlockedError(f"Upstream URL scheme '{scheme}' is not permitted (HTTPS required).")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith((".internal", ".local", ".localhost")):
        raise SSRFBlockedError(f"Upstream hostname '{hostname}' is blocked by SSRF policy.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return url.strip()

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise SSRFBlockedError(f"Upstream IP '{hostname}' is non-routable and blocked by SSRF.")
    return url.strip()


class JWTAuthVerifier:
    """Audience-locked JWT verifier enforcing server-derived identity (zero body-trust)."""

    def __init__(
        self,
        *,
        secret_key: str,
        expected_audience: str,
        algorithm: str = "HS256",
    ) -> None:
        if len(secret_key.strip()) < 16:
            raise ValueError("JWT secret_key must be at least 16 characters.")
        if algorithm.lower() == "none":
            raise ValueError("Unsigned JWT algorithm 'none' is forbidden.")
        self._secret_key = secret_key
        self._expected_audience = expected_audience
        self._algorithm = algorithm

    @property
    def expected_audience(self) -> str:
        return self._expected_audience

    def issue_token(self, claims: MCPCallerClaims) -> str:
        """Mint a signed JWT for deterministic tests and local operator workflows."""
        payload: dict[str, Any] = {
            "sub": claims.sub,
            "tenant_id": claims.tenant_id,
            "role": claims.role,
            "scopes": sorted(claims.scopes),
            "aud": claims.aud,
            "exp": claims.exp,
        }
        return str(jwt.encode(payload, self._secret_key, algorithm=self._algorithm))

    def verify_token(self, token: str) -> MCPCallerClaims:
        """Verify JWT signature, expiry, and strict audience match into MCPCallerClaims."""
        if not token or not token.strip():
            raise AuthVerificationError("Empty bearer token.")
        try:
            decoded = jwt.decode(
                token.strip(),
                self._secret_key,
                algorithms=[self._algorithm],
                audience=self._expected_audience,
                options={"require": ["sub", "tenant_id", "role", "aud", "exp"]},
            )
        except InvalidAudienceError as exc:
            raise TokenAudienceMismatchError(
                f"JWT audience mismatch; expected '{self._expected_audience}'."
            ) from exc
        except ExpiredSignatureError as exc:
            raise AuthVerificationError("JWT token has expired.") from exc
        except InvalidTokenError as exc:
            raise AuthVerificationError(f"Invalid JWT token: {exc}") from exc

        try:
            return MCPCallerClaims.model_validate(decoded)
        except Exception as exc:
            raise AuthVerificationError(f"JWT claims failed strict schema check: {exc}") from exc

    def verify_authorization_header(self, authorization: str | None) -> MCPCallerClaims:
        """Extract and verify a 'Bearer <jwt>' Authorization header."""
        if not authorization:
            raise AuthVerificationError("Missing Authorization header.")
        validate_header_value("Authorization", authorization)
        parts = authorization.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthVerificationError("Authorization header must use 'Bearer <token>' format.")
        return self.verify_token(parts[1])


class StaticInjectionFirewall:
    """Deterministic prompt-injection scanner applied to outbound tool arguments."""

    def scan_text(self, text: str) -> list[str]:
        normalized = canonicalize_untrusted_text(text)
        matched: list[str] = []
        for rule_id, pattern in _INJECTION_RULES:
            if pattern.search(normalized):
                matched.append(rule_id)
        return matched

    def scan_payload(self, value: Any, *, _depth: int = 0) -> list[str]:
        if _depth >= MAX_SCAN_DEPTH:
            return ["MAX_NESTING_DEPTH_EXCEEDED"]
        matches: list[str] = []
        if isinstance(value, str):
            matches.extend(self.scan_text(value))
        elif isinstance(value, Mapping):
            for key, item in value.items():
                matches.extend(self.scan_text(str(key)))
                matches.extend(self.scan_payload(item, _depth=_depth + 1))
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                matches.extend(self.scan_payload(item, _depth=_depth + 1))
        return sorted(set(matches))


class InboundToolOutputScanner:
    """Screens upstream tool results for leaked secrets and indirect prompt injections."""

    def __init__(self, audit_logger: HashChainedAuditLogger | None = None) -> None:
        self._firewall = StaticInjectionFirewall()
        self._audit_logger = audit_logger

    def _scan_value(
        self,
        value: Any,
        matched_rules: set[str],
        *,
        _depth: int = 0,
    ) -> Any:
        if _depth >= MAX_SCAN_DEPTH:
            matched_rules.add("MAX_NESTING_DEPTH_EXCEEDED")
            return "[TRUNCATED_DEPTH]"

        if isinstance(value, Mapping):
            sanitized: dict[str, Any] = {}
            for raw_key, raw_val in value.items():
                key = str(raw_key)
                lowered = key.lower()
                if any(marker in lowered for marker in SENSITIVE_FIELD_MARKERS):
                    sanitized[key] = "[REDACTED_SECRET]"
                    matched_rules.add("LEAKED_SECRET_FIELD")
                else:
                    sanitized[key] = self._scan_value(raw_val, matched_rules, _depth=_depth + 1)
            return sanitized

        if isinstance(value, (list, tuple, set, frozenset)):
            return [self._scan_value(item, matched_rules, _depth=_depth + 1) for item in value]

        if isinstance(value, str):
            canonical = canonicalize_untrusted_text(value)
            redacted = redact_text(canonical)
            if redacted != canonical:
                matched_rules.add("LEAKED_INLINE_SECRET")
            inj_rules = self._firewall.scan_text(redacted)
            if inj_rules:
                matched_rules.update(inj_rules)
                joined = ",".join(sorted(inj_rules))
                return f"[QUARANTINED_INJECTION: {joined}]"
            return redacted

        return value

    def scan(
        self,
        *,
        tool_name: str,
        raw_payload: Any,
        run_id: str,
        tenant_id: str,
        agent_id: str,
        actor_sub: str,
    ) -> SanitizedToolOutput:
        """Redact secrets, quarantine indirect injections, and log TOOL_OUTPUT_QUARANTINED."""
        matched: set[str] = set()
        cleaned_payload = self._scan_value(raw_payload, matched)
        sorted_rules = sorted(matched)
        quarantined = bool(sorted_rules)

        seq_id: int | None = None
        entry_hash: str | None = None
        if quarantined and self._audit_logger is not None:
            seq_id, entry_hash = self._audit_logger.append(
                run_id=run_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                actor_sub=actor_sub,
                event_type="TOOL_OUTPUT_QUARANTINED",
                tool_name=tool_name,
                decision="deny",
                payload={"matched_rules": sorted_rules, "sanitized_preview": cleaned_payload},
            )

        return SanitizedToolOutput(
            tool_name=tool_name,
            quarantined=quarantined,
            matched_rules=sorted_rules,
            payload=cleaned_payload,
            audit_sequence_id=seq_id,
            audit_hash=entry_hash,
        )
