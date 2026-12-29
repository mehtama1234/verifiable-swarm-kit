"""Centralized Deny-by-Default Capability & Tenant-Isolation Policy Engine.

Uses standard library HMAC-SHA256 + canonical base64url constant-time comparison
(`hmac.compare_digest`) and strict short-lived scoped tokens rather than scattered
ad-hoc permission checks.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import threading
import time
from typing import Callable


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class AuthorizationError(PermissionError):
    """Raised on any authentication, expiry, signature, scope, or tenant violation."""


@dataclass(frozen=True)
class CapabilityClaims:
    subject: str
    tenant_id: str
    scopes: frozenset[str]
    expires_at: int
    token_id: str


class PolicyEngine:
    """Centralized zero-trust capability minting & deny-by-default authorization."""

    MAX_TTL_SECONDS = 900  # Force short-lived credentials (15 min max)
    MAX_TRACKED_ISSUED_JTIS = 16_384

    def __init__(
        self,
        signing_key: bytes,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise ValueError("signing_key must be at least 32 random bytes.")
        self._key = signing_key
        self._clock = clock
        self._lock = threading.Lock()
        self._revoked_token_ids: set[str] = set()
        self._token_tenant_map: dict[str, str] = {}

    def revoke_token(self, token_id: str, *, tenant_id: str | None = None) -> None:
        if not isinstance(token_id, str) or not token_id:
            raise ValueError("token_id must be a non-empty string.")
        if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id):
            raise ValueError("tenant_id must be a non-empty string or None.")
        with self._lock:
            self._revoked_token_ids.add(token_id)
            if tenant_id is not None and token_id not in self._token_tenant_map:
                self._token_tenant_map[token_id] = tenant_id

    def is_token_revoked(self, token_id: str) -> bool:
        if not isinstance(token_id, str) or not token_id:
            raise ValueError("token_id must be a non-empty string.")
        with self._lock:
            return token_id in self._revoked_token_ids

    def is_token_revoked_for_tenant(self, token_id: str, tenant_id: str) -> bool:
        """Return True iff `token_id` is revoked AND is not bound to a different tenant (zero cross-tenant JTI oracle)."""
        if not isinstance(token_id, str) or not token_id:
            raise ValueError("token_id must be a non-empty string.")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id must be a non-empty string.")
        with self._lock:
            if token_id not in self._revoked_token_ids:
                return False
            owner = self._token_tenant_map.get(token_id)
            return owner is None or owner == tenant_id

    def revoked_token_ids_for_tenant(self, tenant_id: str) -> frozenset[str]:
        """Return strictly the revoked JTIs known to belong to `tenant_id` (zero cross-tenant JTI bleed)."""
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id must be a non-empty string.")
        with self._lock:
            return frozenset(
                jti for jti in self._revoked_token_ids if self._token_tenant_map.get(jti) == tenant_id
            )

    def mint_scoped_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        scopes: set[str] | frozenset[str],
        ttl_seconds: int,
        token_id: str,
    ) -> str:
        if (
            not isinstance(subject, str)
            or not subject
            or not isinstance(tenant_id, str)
            or not tenant_id
            or not isinstance(token_id, str)
            or not token_id
        ):
            raise ValueError("subject, tenant_id, and token_id must be non-empty strings.")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer between 1 and {self.MAX_TTL_SECONDS}.")
        if not isinstance(scopes, (set, frozenset)) or not scopes:
            raise ValueError("scopes must be a non-empty set or frozenset of scope strings.")
        if any(not isinstance(s, str) or not s or "*" in s for s in scopes):
            raise ValueError("Wildcard or empty scopes are forbidden in zero-trust mode.")

        raw_clock = self._clock()
        if isinstance(raw_clock, bool) or not isinstance(raw_clock, (int, float)) or not math.isfinite(raw_clock):
            raise ValueError("Clock returned non-finite timestamp.")
        now = int(raw_clock)
        with self._lock:
            if token_id not in self._token_tenant_map and len(self._token_tenant_map) >= self.MAX_TRACKED_ISSUED_JTIS:
                for old_jti in list(self._token_tenant_map.keys()):
                    if old_jti not in self._revoked_token_ids:
                        del self._token_tenant_map[old_jti]
                        break
            if len(self._token_tenant_map) < self.MAX_TRACKED_ISSUED_JTIS:
                self._token_tenant_map[token_id] = tenant_id
        payload = {
            "sub": subject,
            "tid": tenant_id,
            "scp": sorted(scopes),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": token_id,
        }
        raw_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(raw_payload).rstrip(b"=")
        sig = hmac.new(self._key, b64_payload, hashlib.sha256).digest()
        b64_sig = base64.urlsafe_b64encode(sig).rstrip(b"=")
        return f"{b64_payload.decode('ascii')}.{b64_sig.decode('ascii')}"

    def authenticate_tenant(
        self,
        *,
        token: str,
        expected_tenant_id: str,
    ) -> CapabilityClaims:
        """Verify HMAC signature, canonical encoding, TTL, revocation, and exact tenant isolation."""
        if (
            not isinstance(token, str)
            or not isinstance(expected_tenant_id, str)
            or not token
            or not expected_tenant_id
        ):
            raise AuthorizationError("Invalid or missing token or tenant context.")

        if not token.isascii():
            raise AuthorizationError("Token envelope must be strict ASCII base64url.")

        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AuthorizationError("Malformed token envelope.")

        b64_payload_str, b64_sig_str = parts
        expected_sig = hmac.new(
            self._key, b64_payload_str.encode("ascii"), hashlib.sha256
        ).digest()
        expected_b64_sig = base64.urlsafe_b64encode(expected_sig).rstrip(b"=")

        if not hmac.compare_digest(expected_b64_sig, b64_sig_str.encode("ascii")):
            raise AuthorizationError("Signature verification failed.")

        try:
            padded_payload = b64_payload_str + "=" * (-len(b64_payload_str) % 4)
            decoded_payload = base64.urlsafe_b64decode(padded_payload.encode("ascii"))
            canonical_payload_b64 = base64.urlsafe_b64encode(decoded_payload).rstrip(b"=").decode("ascii")
            if canonical_payload_b64 != b64_payload_str:
                raise AuthorizationError("Non-canonical payload encoding.")
            data = json.loads(decoded_payload.decode("utf-8"))
        except AuthorizationError:
            raise
        except Exception as exc:
            raise AuthorizationError("Malformed token payload.") from exc

        if not isinstance(data, dict):
            raise AuthorizationError("Token payload must be an object.")

        token_id = data.get("jti")
        subject = data.get("sub")
        tenant_id = data.get("tid")
        exp = data.get("exp")
        iat = data.get("iat")
        raw_scopes = data.get("scp")

        if (
            not isinstance(token_id, str)
            or not token_id
            or not isinstance(subject, str)
            or not subject
            or not isinstance(tenant_id, str)
            or not tenant_id
            or not _is_strict_int(exp)
            or not _is_strict_int(iat)
            or not isinstance(raw_scopes, list)
            or not raw_scopes
            or not all(isinstance(s, str) and bool(s) and "*" not in s for s in raw_scopes)
        ):
            raise AuthorizationError("Invalid or forbidden claims in token.")

        if exp <= iat or (exp - iat) > self.MAX_TTL_SECONDS:
            raise AuthorizationError("Token TTL exceeds zero-trust policy bounds.")

        with self._lock:
            is_revoked = token_id in self._revoked_token_ids
        if is_revoked:
            raise AuthorizationError("Token has been revoked.")

        now = self._clock()
        if now >= exp or iat > now + 5:
            raise AuthorizationError("Token expired or not yet valid.")

        if not hmac.compare_digest(tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise AuthorizationError("Cross-tenant access denied.")

        return CapabilityClaims(
            subject=subject,
            tenant_id=tenant_id,
            scopes=frozenset(raw_scopes),
            expires_at=exp,
            token_id=token_id,
        )

    def authorize(
        self,
        *,
        token: str,
        expected_tenant_id: str,
        required_scope: str,
    ) -> CapabilityClaims:
        """Deny-by-default verification of signature, TTL, revocation, tenant isolation, and scope."""
        if not isinstance(required_scope, str) or not required_scope or "*" in required_scope:
            raise AuthorizationError("Invalid or missing required scope.")
        claims = self.authenticate_tenant(token=token, expected_tenant_id=expected_tenant_id)
        if required_scope not in claims.scopes:
            raise AuthorizationError(f"Missing required scope '{required_scope}'.")
        return claims
