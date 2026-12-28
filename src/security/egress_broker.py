"""Zero-Trust Outbound Egress Broker (Anti-DNS-Rebinding, Anti-Redirect-SSRF & Header Guard).

Closes the TOCTOU network-boundary gap between URL string validation and actual
outbound socket establishment in multi-agent swarms:
1. Tenant & capability authentication (`PolicyEngine`) BEFORE destination or DNS
   lookup (eliminating unauthenticated internal DNS-resolution oracles).
2. Strict allowlist of `PinnedEgressDestination`s (HTTPS port 443 only, canonical
   DNS hostnames, path-segment-aware prefix matching rejecting `%2f`/`%5c`
   proxy-differential path smuggling, double slashes, and `..` traversal).
3. RFC 9110 header sanitization rejecting CRLF/NUL/C0/C1 injection, duplicate
   case-insensitive headers, and hop-by-hop / smuggling / spoofing headers
   (`Host`, `Transfer-Encoding`, `Content-Length`, `Connection`, `Upgrade`, etc.).
4. Outbound secret-exfiltration scanning across URL query, headers, and binary/text
   request bodies via `UntrustedOutputFirewall`.
5. Single-resolution DNS pinning: resolves candidate A/AAAA records once, verifies
   *every* returned IP is globally routable (blocking round-robin private/NAT64/
   mapped-IPv6 DNS rebinding), charges `WalletShield`, records an HMAC-chained
   audit entry, and seals `(canonical_host, pinned_ip, port, method, path_and_query,
   headers_sha256, body_sha256)` into a short-TTL single-use `EgressGrant`.
6. Transport-boundary `consume_egress_grant` verification requiring the socket
   dialer to connect strictly to `pinned_ip` with TLS SNI `canonical_host`.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import socket
import threading
import time
from types import MappingProxyType
from typing import Callable
import urllib.parse

from src.guards.wallet_shield import WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import (
    BLOCKED_HOST_SUFFIXES,
    BLOCKED_INTERNAL_HOSTS,
    FirewallBlockedError,
    UntrustedOutputFirewall,
    _check_ip_is_public,
    _normalize_hostname_token,
    _unquote_to_fixed_point,
    _validate_safe_egress_url,
)
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


EGRESS_GRANT_PURPOSE = "egress:connect-grant-v1"

ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
FORBIDDEN_EGRESS_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "forwarded",
    }
)
SENSITIVE_REDIRECT_STRIP_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    }
)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_DIGITS = frozenset("0123456789abcdef")


class EgressBrokerError(PermissionError):
    """Base fail-closed exception for all ZeroTrustEgressBroker violations."""


class EgressDestinationBlockedError(EgressBrokerError):
    """Raised when host, port, method, path prefix, or payload size violates policy."""


class EgressDNSRebindingError(EgressBrokerError):
    """Raised when DNS resolution fails or returns any non-public/rebinding IP."""


class EgressHeaderSmugglingError(EgressBrokerError):
    """Raised when HTTP headers contain CRLF, controls, duplicates, or smuggling fields."""


class EgressGrantVerificationError(EgressBrokerError):
    """Raised when an EgressGrant is forged, expired, replayed, revoked, or mismatched at dial time."""


class EgressRedirectBlockedError(EgressBrokerError):
    """Raised when an HTTP redirect violates zero-trust redirect policy."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_dns_hostname_only(raw_host: str) -> str:
    """Normalize and verify `raw_host` is a canonical external DNS hostname (not an IP literal)."""
    if not isinstance(raw_host, str) or not raw_host or ":" in raw_host:
        raise ValueError("Destination host must be a non-empty DNS hostname (not an IPv6 literal).")
    host = _normalize_hostname_token(raw_host)
    if host in BLOCKED_INTERNAL_HOSTS or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Internal hostname '{host}' cannot be registered for egress.")
    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError(f"Egress hostname '{host}' must be a fully-qualified domain name.")
    last_label = labels[-1]
    if last_label.isdigit() or last_label.startswith("0x") or all(lbl.isdigit() for lbl in labels):
        raise ValueError(f"Numeric IP literal '{host}' is forbidden; register a DNS hostname.")
    if any(not _DNS_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"Invalid DNS label in '{host}'.")
    return host


def _normalize_allowed_prefix(prefix: str) -> str:
    if not isinstance(prefix, str) or not prefix.startswith("/"):
        raise ValueError("Each allowed_path_prefix must be a string starting with '/'.")
    if "\\" in prefix or "?" in prefix or "#" in prefix or "%" in prefix or ";" in prefix:
        raise ValueError(f"allowed_path_prefix '{prefix}' cannot contain '\\', '?', '#', '%', or ';'.")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in prefix):
        raise ValueError(f"allowed_path_prefix '{prefix}' contains whitespace or non-ASCII characters.")
    if prefix == "/":
        return "/"
    trimmed = prefix.rstrip("/")
    segments = trimmed.split("/")[1:]
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"allowed_path_prefix '{prefix}' contains empty or traversal segments.")
    return "/" + "/".join(segments)


def _validate_and_canonicalize_request_path(raw_path: str, raw_query: str) -> str:
    """Reject traversal, double-slash, semicolon matrix params (`..;`), `%2f`/`%5c` smuggling, and controls."""
    path = raw_path if raw_path else "/"
    if not path.startswith("/"):
        raise EgressDestinationBlockedError("URL path must start with '/'.")
    if "\\" in path or ";" in path or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in path):
        raise EgressDestinationBlockedError("URL path contains illegal characters or matrix ';' parameters.")

    raw_slash_count = path.count("/")
    try:
        unquoted_forms = _unquote_to_fixed_point(path, "egress URL path")
    except FirewallBlockedError as exc:
        raise EgressDestinationBlockedError(str(exc)) from exc

    for form in unquoted_forms:
        if "\x00" in form or "\\" in form or ";" in form:
            raise EgressDestinationBlockedError("Encoded backslash, semicolon, or null byte in egress path.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in form):
            raise EgressDestinationBlockedError("Encoded control character in egress path.")
        if form.count("/") != raw_slash_count:
            raise EgressDestinationBlockedError(
                "Percent-encoded slash ('%2F') path-differential smuggling is forbidden."
            )
        if "//" in form:
            raise EgressDestinationBlockedError("Empty '//' path segments are forbidden.")
        segs = form.split("/")[1:]
        if any(seg in (".", "..") for seg in segs):
            raise EgressDestinationBlockedError("Dot-segment path traversal is forbidden in egress URL.")

    if raw_query:
        if "\\" in raw_query or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw_query):
            raise EgressDestinationBlockedError("URL query contains illegal control or whitespace characters.")
        try:
            query_forms = _unquote_to_fixed_point(raw_query, "egress URL query")
        except FirewallBlockedError as exc:
            raise EgressDestinationBlockedError(str(exc)) from exc
        for qform in query_forms:
            if "\x00" in qform or "\r" in qform or "\n" in qform:
                raise EgressDestinationBlockedError("Encoded NUL/CRLF forbidden in URL query.")
        return f"{path}?{raw_query}"
    return path


def _path_matches_any_prefix(request_path: str, prefixes: tuple[str, ...]) -> bool:
    clean_path = request_path.split("?", 1)[0]
    for prefix in prefixes:
        if prefix == "/":
            return True
        if clean_path == prefix or clean_path.startswith(prefix + "/"):
            return True
    return False


def _sanitize_and_hash_headers(
    headers: Mapping[str, str] | None,
    *,
    firewall: UntrustedOutputFirewall,
) -> tuple[Mapping[str, str], str]:
    if headers is None:
        empty_digest = hashlib.sha256(b"{}").hexdigest()
        return MappingProxyType({}), empty_digest
    if not isinstance(headers, Mapping):
        raise EgressHeaderSmugglingError("headers must be a mapping of str -> str.")
    if len(headers) > 32:
        raise EgressHeaderSmugglingError("Too many egress HTTP headers (max 32).")

    canonical_lower_map: dict[str, str] = {}
    total_bytes = 0
    for raw_k, raw_v in headers.items():
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            raise EgressHeaderSmugglingError("HTTP header names and values must be strict strings.")
        if not _HEADER_NAME_RE.match(raw_k):
            raise EgressHeaderSmugglingError(f"Invalid RFC 9110 HTTP header token name: {raw_k!r}")
        lower_k = raw_k.lower()
        if lower_k in FORBIDDEN_EGRESS_HEADERS:
            raise EgressHeaderSmugglingError(
                f"Hop-by-hop, host-spoofing, or framing header '{raw_k}' is forbidden."
            )
        if lower_k in canonical_lower_map:
            raise EgressHeaderSmugglingError(
                f"Duplicate case-insensitive HTTP header '{raw_k}' rejected."
            )
        if len(raw_v) > 1024:
            raise EgressHeaderSmugglingError(f"Header '{raw_k}' exceeds 1024-char limit.")
        if any(ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in raw_v):
            raise EgressHeaderSmugglingError(
                f"CRLF, NUL, or control character injection blocked in header '{raw_k}'."
            )
        if raw_v != raw_v.strip(" "):
            raise EgressHeaderSmugglingError(
                f"Leading/trailing space ambiguity rejected in header '{raw_k}'."
            )
        try:
            raw_v.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EgressHeaderSmugglingError(f"Invalid UTF-8 surrogate in header '{raw_k}'.") from exc

        firewall.scan_outbound_text(f"{lower_k}: {raw_v}", f"header:{lower_k}")
        total_bytes += len(lower_k) + len(raw_v.encode("utf-8"))
        if total_bytes > 8192:
            raise EgressHeaderSmugglingError("Total egress HTTP header size exceeds 8192 bytes.")
        canonical_lower_map[lower_k] = raw_v

    sorted_items = dict(sorted(canonical_lower_map.items()))
    canonical_json = json.dumps(sorted_items, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    return MappingProxyType(sorted_items), digest


def _default_system_dns_resolver(host: str, port: int) -> Sequence[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if isinstance(sockaddr, tuple) and sockaddr and isinstance(sockaddr[0], str):
            ip_str = sockaddr[0]
            if ip_str not in ips:
                ips.append(ip_str)
    return tuple(ips)


@dataclass(frozen=True)
class PinnedEgressDestination:
    """Immutable allowlist policy for a single external HTTPS destination."""

    host: str
    required_scope: str
    port: int = 443
    allowed_methods: frozenset[str] = frozenset({"GET", "POST"})
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    max_request_body_bytes: int = 65_536
    max_response_body_bytes: int = 262_144
    cost_micros: int = 500
    allow_same_host_https_redirects: bool = False

    def __post_init__(self) -> None:
        canonical_host = _validate_dns_hostname_only(self.host)
        object.__setattr__(self, "host", canonical_host)

        if not isinstance(self.required_scope, str) or not self.required_scope or "*" in self.required_scope:
            raise ValueError("required_scope must be a non-empty string without wildcards.")
        try:
            self.required_scope.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("required_scope contains invalid UTF-8 surrogates.") from exc

        if not _is_strict_int(self.port) or self.port != 443:
            raise ValueError("Only standard TLS port 443 is permitted for zero-trust egress.")

        if not isinstance(self.allowed_methods, (set, frozenset)) or not self.allowed_methods:
            raise ValueError("allowed_methods must be a non-empty set of HTTP methods.")
        norm_methods: set[str] = set()
        for m in self.allowed_methods:
            if not isinstance(m, str) or m.upper() not in ALLOWED_HTTP_METHODS:
                raise ValueError(f"Unsupported HTTP method in allowed_methods: {m!r}")
            norm_methods.add(m.upper())
        object.__setattr__(self, "allowed_methods", frozenset(norm_methods))

        if (
            not isinstance(self.allowed_path_prefixes, (tuple, list))
            or isinstance(self.allowed_path_prefixes, (str, bytes))
            or not self.allowed_path_prefixes
        ):
            raise ValueError("allowed_path_prefixes must be a non-empty tuple of path strings.")
        norm_prefixes = tuple(_normalize_allowed_prefix(p) for p in self.allowed_path_prefixes)
        object.__setattr__(self, "allowed_path_prefixes", norm_prefixes)

        if (
            not _is_strict_int(self.max_request_body_bytes)
            or self.max_request_body_bytes < 0
            or self.max_request_body_bytes > 1_048_576
        ):
            raise ValueError("max_request_body_bytes must be an int between 0 and 1_048_576.")
        if (
            not _is_strict_int(self.max_response_body_bytes)
            or self.max_response_body_bytes <= 0
            or self.max_response_body_bytes > 4_194_304
        ):
            raise ValueError("max_response_body_bytes must be an int between 1 and 4_194_304.")
        if not _is_strict_int(self.cost_micros) or self.cost_micros <= 0:
            raise ValueError("cost_micros must be a positive integer.")
        if not isinstance(self.allow_same_host_https_redirects, bool):
            raise ValueError("allow_same_host_https_redirects must be a bool.")


@dataclass(frozen=True)
class EgressGrant:
    """Single-use DNS-pinned outbound connection grant sealed by `CryptoAgileKeyRing`."""

    grant_id: str
    tenant_id: str
    subject: str
    canonical_host: str
    pinned_ip: str
    port: int
    method: str
    canonical_path_and_query: str
    sanitized_headers: Mapping[str, str]
    headers_sha256: str
    body_sha256: str
    max_response_body_bytes: int
    expires_at: int
    redirect_depth: int
    audit_seq: int
    sealed_grant: str


class ZeroTrustEgressBroker:
    """Mediates, pins DNS IPs, charges WalletShield, and mints single-use connect grants."""

    MAX_GRANT_TTL_SECONDS = 60
    MAX_REDIRECT_HOPS = 3
    MAX_DNS_RECORDS = 32
    MAX_REPLAY_CACHE_SIZE = 4096

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        firewall: UntrustedOutputFirewall,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(firewall, UntrustedOutputFirewall):
            raise TypeError("firewall must be an UntrustedOutputFirewall.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if dns_resolver is not None and not callable(dns_resolver):
            raise TypeError("dns_resolver must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._firewall = firewall
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._resolver = _default_system_dns_resolver if dns_resolver is None else dns_resolver
        self._clock = clock

        self._lock = threading.Lock()
        self._destinations: dict[str, PinnedEgressDestination] = {}
        self._consumed_seqs: set[int] = set()
        self._evicted_seq_watermark: int = 0
        self._last_clock: float = 0.0

    def _now(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Egress broker clock returned invalid or non-finite timestamp.")
        val = float(raw)
        with self._lock:
            if val < self._last_clock:
                return self._last_clock
            self._last_clock = val
            return val

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroTrustEgressBroker requires an ACTIVE key in CryptoAgileKeyRing.")

    def register_destination(self, destination: PinnedEgressDestination) -> None:
        if not isinstance(destination, PinnedEgressDestination):
            raise TypeError("destination must be a PinnedEgressDestination.")
        with self._lock:
            self._destinations[destination.host] = destination

    def _record_block(self, tenant_id: str, actor: str, reason: str, details: Mapping[str, object]) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id, f"EgressBlocked:{reason}")
        self._audit.append(
            tenant_id=tenant_id,
            actor=actor,
            action="EGRESS_BLOCKED",
            details={"reason": reason[:160], **dict(details)},
        )

    def _resolve_and_pin_public_ip(
        self,
        *,
        canonical_host: str,
        port: int,
        tenant_id: str,
        actor: str,
    ) -> str:
        try:
            raw_records = self._resolver(canonical_host, port)
        except Exception as exc:
            self._record_block(
                tenant_id,
                actor,
                f"DNSResolutionFailed:{type(exc).__name__}",
                {"host": canonical_host},
            )
            raise EgressDNSRebindingError(
                f"DNS resolution failed for '{canonical_host}': {type(exc).__name__}"
            ) from exc

        if (
            not isinstance(raw_records, Sequence)
            or isinstance(raw_records, (str, bytes, bytearray))
            or len(raw_records) == 0
            or len(raw_records) > self.MAX_DNS_RECORDS
        ):
            self._record_block(tenant_id, actor, "InvalidDNSRecordSet", {"host": canonical_host})
            raise EgressDNSRebindingError(
                f"DNS resolver must return 1..{self.MAX_DNS_RECORDS} IP addresses for '{canonical_host}'."
            )

        validated_ips: list[str] = []
        for raw_ip in raw_records:
            if not isinstance(raw_ip, str) or not raw_ip or "%" in raw_ip or raw_ip != raw_ip.strip():
                self._record_block(tenant_id, actor, "MalformedDNSRecord", {"host": canonical_host})
                raise EgressDNSRebindingError(f"Malformed IP record returned for '{canonical_host}'.")
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError as exc:
                self._record_block(tenant_id, actor, "NonIPDNSRecord", {"host": canonical_host})
                raise EgressDNSRebindingError(
                    f"Non-IP record '{raw_ip}' returned for '{canonical_host}'."
                ) from exc
            try:
                _check_ip_is_public(ip_obj)
            except FirewallBlockedError as exc:
                self._record_block(
                    tenant_id,
                    actor,
                    "DNSRebindingPrivateIP",
                    {"host": canonical_host, "blocked_ip": ip_obj.compressed},
                )
                raise EgressDNSRebindingError(
                    f"DNS rebinding / non-public IP '{ip_obj.compressed}' blocked for '{canonical_host}'."
                ) from exc
            canonical_ip = ip_obj.compressed.lower()
            if canonical_ip not in validated_ips:
                validated_ips.append(canonical_ip)

        return validated_ips[0]

    def _scan_body_for_exfiltration(self, body_bytes: bytes, tenant_id: str, actor: str, host: str) -> None:
        if not body_bytes:
            return
        # Scan both UTF-8/Latin-1 text view (with NUL replaced so _validate_clean_utf8 succeeds)
        # AND full Base64 encoding of raw bytes (matching phase-invariant Base64 secret slices
        # even when raw secrets are embedded amidst arbitrary binary/NUL bytes).
        text_view = body_bytes.decode("utf-8", errors="replace").replace("\x00", " ")
        latin_view = body_bytes.decode("latin-1").replace("\x00", " ")
        b64_view = base64.b64encode(body_bytes).decode("ascii")
        try:
            self._firewall.scan_outbound_text(text_view, "egress_body_utf8")
            if latin_view != text_view:
                self._firewall.scan_outbound_text(latin_view, "egress_body_latin1")
            self._firewall.scan_outbound_text(b64_view, "egress_body_raw_b64")
        except FirewallBlockedError as exc:
            self._record_block(tenant_id, actor, "BodySecretExfiltration", {"host": host})
            raise

    def authorize_and_pin_egress(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        grant_ttl_seconds: int = 30,
        _redirect_depth: int = 0,
    ) -> EgressGrant:
        """Authenticate, enforce destination/header/secret policy, pin DNS IP, and seal a grant."""
        if not _is_strict_int(grant_ttl_seconds) or grant_ttl_seconds <= 0 or grant_ttl_seconds > self.MAX_GRANT_TTL_SECONDS:
            raise ValueError(f"grant_ttl_seconds must be an integer in 1..{self.MAX_GRANT_TTL_SECONDS}.")
        if not _is_strict_int(_redirect_depth) or _redirect_depth < 0 or _redirect_depth > self.MAX_REDIRECT_HOPS:
            raise EgressRedirectBlockedError("Maximum redirect hop limit exceeded.")
        if not isinstance(body, (bytes, bytearray)):
            raise TypeError("body must be bytes (or bytearray).")
        body_bytes = bytes(body)

        # Layer 1: Authenticate tenant token FIRST so unauthenticated callers cannot probe DNS/allowlists
        claims = self._policy.authenticate_tenant(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
        )

        if not isinstance(method, str) or method.upper() not in ALLOWED_HTTP_METHODS:
            self._record_block(claims.tenant_id, claims.subject, "InvalidMethod", {"method": str(method)[:16]})
            raise EgressDestinationBlockedError(f"Unsupported HTTP method: {method!r}")
        norm_method = method.upper()

        if not isinstance(url, str) or "#" in url:
            self._record_block(claims.tenant_id, claims.subject, "MalformedOrFragmentURL", {})
            raise EgressDestinationBlockedError("URL must be a canonical HTTPS string without '#fragment'.")

        try:
            _validate_safe_egress_url(url, allowed_hosts=None)
        except FirewallBlockedError as exc:
            self._record_block(claims.tenant_id, claims.subject, "UnsafeURL", {"detail": str(exc)[:120]})
            raise EgressDestinationBlockedError(str(exc)) from exc

        parsed = urllib.parse.urlsplit(url)
        assert parsed.hostname is not None
        if ":" in parsed.hostname:
            self._record_block(claims.tenant_id, claims.subject, "DirectIPLiteralForbidden", {})
            raise EgressDestinationBlockedError("Direct IP literals are forbidden; use a registered DNS host.")
        canonical_host = _normalize_hostname_token(parsed.hostname)

        with self._lock:
            dest = self._destinations.get(canonical_host)
        if dest is None:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "UnregisteredDestination",
                {"host": canonical_host},
            )
            raise EgressDestinationBlockedError(
                f"Egress host '{canonical_host}' is not registered in ZeroTrustEgressBroker."
            )

        # Layer 2: Scope check for this specific destination BEFORE DNS resolution
        if dest.required_scope not in claims.scopes:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "MissingEgressScope",
                {"host": canonical_host, "required_scope": dest.required_scope},
            )
            raise AuthorizationError(
                f"Missing required egress scope '{dest.required_scope}' for '{canonical_host}'."
            )

        if norm_method not in dest.allowed_methods:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "MethodNotAllowedForHost",
                {"host": canonical_host, "method": norm_method},
            )
            raise EgressDestinationBlockedError(
                f"HTTP method '{norm_method}' is not permitted for destination '{canonical_host}'."
            )

        if len(body_bytes) > dest.max_request_body_bytes:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "RequestBodyTooLarge",
                {"host": canonical_host, "size": len(body_bytes)},
            )
            raise EgressDestinationBlockedError(
                f"Request body ({len(body_bytes)}B) exceeds destination limit ({dest.max_request_body_bytes}B)."
            )
        if norm_method in ("GET", "HEAD") and len(body_bytes) > 0:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "BodyOnGetOrHead",
                {"host": canonical_host, "method": norm_method},
            )
            raise EgressDestinationBlockedError("Request body on GET/HEAD is forbidden (smuggling guard).")

        # Layer 3: Canonical path validation & prefix check
        try:
            canonical_path_query = _validate_and_canonicalize_request_path(parsed.path, parsed.query)
        except EgressDestinationBlockedError as exc:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "ForbiddenEgressPath",
                {"host": canonical_host},
            )
            raise

        if not _path_matches_any_prefix(canonical_path_query, dest.allowed_path_prefixes):
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "PathOutsideAllowedPrefixes",
                {"host": canonical_host, "path": canonical_path_query[:80]},
            )
            raise EgressDestinationBlockedError(
                f"Path '{canonical_path_query}' is outside allowed_path_prefixes for '{canonical_host}'."
            )

        # Layer 4: Secret exfiltration scan on URL + Header sanitization & scan + Body scan
        try:
            self._firewall.scan_outbound_text(url, "egress_url")
            sanitized_headers, headers_sha256 = _sanitize_and_hash_headers(headers, firewall=self._firewall)
        except (FirewallBlockedError, EgressHeaderSmugglingError) as exc:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                type(exc).__name__,
                {"host": canonical_host},
            )
            raise

        self._scan_body_for_exfiltration(body_bytes, claims.tenant_id, claims.subject, canonical_host)

        # Layer 5: Active signing key check + Single-resolution DNS pinning
        self._ensure_active_signing_key()
        pinned_ip = self._resolve_and_pin_public_ip(
            canonical_host=canonical_host,
            port=dest.port,
            tenant_id=claims.tenant_id,
            actor=claims.subject,
        )

        now_ts = self._now()
        if now_ts >= claims.expires_at:
            raise AuthorizationError("Capability token expired prior to egress grant issuance.")
        issued_at = int(math.floor(now_ts))
        expires_at = min(int(math.ceil(now_ts)) + grant_ttl_seconds, claims.expires_at)
        if expires_at <= now_ts:
            raise AuthorizationError("Insufficient remaining token TTL to mint egress grant.")

        body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        grant_id = secrets.token_hex(16)

        # Layer 6: Atomic WalletShield micro-dollar charge + Audit + Sealed Grant
        with self._shield.guard_call(claims.tenant_id, dest.cost_micros) as settle:
            settle(dest.cost_micros)

        audit_entry = self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="EGRESS_CONNECT_GRANTED",
            details={
                "grant_id": grant_id,
                "host": canonical_host,
                "pinned_ip": pinned_ip,
                "port": dest.port,
                "method": norm_method,
                "path": canonical_path_query.split("?", 1)[0],
                "body_sha256": body_sha256,
                "cost_micros": dest.cost_micros,
                "redirect_depth": _redirect_depth,
                "token_id": claims.token_id,
            },
        )

        envelope_claims = {
            "audit_entry_hash": audit_entry.entry_hash,
            "audit_seq": audit_entry.seq,
            "body_sha256": body_sha256,
            "canonical_host": canonical_host,
            "canonical_path_and_query": canonical_path_query,
            "expires_at": expires_at,
            "grant_id": grant_id,
            "headers_sha256": headers_sha256,
            "issued_at": issued_at,
            "max_response_body_bytes": dest.max_response_body_bytes,
            "method": norm_method,
            "pinned_ip": pinned_ip,
            "port": dest.port,
            "redirect_depth": _redirect_depth,
            "subject": claims.subject,
            "tenant_id": claims.tenant_id,
            "token_id": claims.token_id,
        }
        sealed_grant = self._keyring.seal(
            payload=json.dumps(envelope_claims, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=EGRESS_GRANT_PURPOSE,
        )

        return EgressGrant(
            grant_id=grant_id,
            tenant_id=claims.tenant_id,
            subject=claims.subject,
            canonical_host=canonical_host,
            pinned_ip=pinned_ip,
            port=dest.port,
            method=norm_method,
            canonical_path_and_query=canonical_path_query,
            sanitized_headers=sanitized_headers,
            headers_sha256=headers_sha256,
            body_sha256=body_sha256,
            max_response_body_bytes=dest.max_response_body_bytes,
            expires_at=expires_at,
            redirect_depth=_redirect_depth,
            audit_seq=audit_entry.seq,
            sealed_grant=sealed_grant,
        )

    def consume_egress_grant(
        self,
        *,
        sealed_grant: str,
        expected_tenant_id: str,
        dial_ip: str,
        tls_server_hostname: str,
        port: int,
        method: str,
        path_and_query: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> dict[str, object]:
        """Transport-boundary verification enforcing pinned IP, TLS SNI, revocation, TTL, and single use."""
        if (
            not isinstance(sealed_grant, str)
            or not sealed_grant
            or not isinstance(expected_tenant_id, str)
            or not expected_tenant_id
            or not isinstance(dial_ip, str)
            or not dial_ip
            or "%" in dial_ip
            or not isinstance(tls_server_hostname, str)
            or not tls_server_hostname
            or not _is_strict_int(port)
            or not isinstance(method, str)
            or not isinstance(path_and_query, str)
            or not isinstance(body, (bytes, bytearray))
        ):
            raise EgressGrantVerificationError("Invalid parameters supplied to consume_egress_grant.")

        body_bytes = bytes(body)
        try:
            dial_ip_obj = ipaddress.ip_address(dial_ip)
            _check_ip_is_public(dial_ip_obj)
            canonical_dial_ip = dial_ip_obj.compressed.lower()
        except (ValueError, FirewallBlockedError) as exc:
            raise EgressGrantVerificationError(f"Invalid or non-public dial_ip '{dial_ip}': {exc}") from exc

        try:
            raw = self._keyring.open(envelope=sealed_grant, expected_purpose=EGRESS_GRANT_PURPOSE)
            claims = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EgressGrantVerificationError(f"EgressGrant cryptographic verification failed: {exc}") from exc

        if not isinstance(claims, dict):
            raise EgressGrantVerificationError("Malformed EgressGrant payload.")

        rec_seq = claims.get("audit_seq")
        rec_tenant = claims.get("tenant_id")
        rec_token_id = claims.get("token_id")
        rec_host = claims.get("canonical_host")
        rec_ip = claims.get("pinned_ip")
        rec_port = claims.get("port")
        rec_method = claims.get("method")
        rec_path = claims.get("canonical_path_and_query")
        rec_hdr_hash = claims.get("headers_sha256")
        rec_body_hash = claims.get("body_sha256")
        rec_exp = claims.get("expires_at")

        if (
            not _is_strict_int(rec_seq)
            or rec_seq <= 0
            or not isinstance(rec_tenant, str)
            or not isinstance(rec_token_id, str)
            or not rec_token_id
            or not isinstance(rec_host, str)
            or not isinstance(rec_ip, str)
            or not _is_strict_int(rec_port)
            or not isinstance(rec_method, str)
            or not isinstance(rec_path, str)
            or not _is_canonical_sha256_hex(rec_hdr_hash)
            or not _is_canonical_sha256_hex(rec_body_hash)
            or not _is_strict_int(rec_exp)
        ):
            raise EgressGrantVerificationError("Malformed claim types inside EgressGrant.")
        assert isinstance(rec_hdr_hash, str) and isinstance(rec_body_hash, str)

        now_ts = self._now()
        if now_ts >= rec_exp:
            raise EgressGrantVerificationError("EgressGrant has expired.")

        if self._policy.is_token_revoked(rec_token_id):
            raise EgressGrantVerificationError("Originating capability token was revoked before dial.")

        if self._shield.is_kill_switch_active(expected_tenant_id) or self._shield.is_kill_switch_active(rec_tenant):
            raise EgressGrantVerificationError("Emergency kill-switch is active; outbound dial blocked.")

        try:
            _, actual_hdr_hash = _sanitize_and_hash_headers(headers, firewall=self._firewall)
        except (FirewallBlockedError, EgressHeaderSmugglingError) as exc:
            raise EgressGrantVerificationError(f"Dial headers failed sanitization: {exc}") from exc
        actual_body_hash = hashlib.sha256(body_bytes).hexdigest()

        try:
            tenant_ok = hmac.compare_digest(rec_tenant.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            ip_ok = hmac.compare_digest(rec_ip.encode("ascii"), canonical_dial_ip.encode("ascii"))
            # Strict exact ASCII match on TLS SNI prevents trailing-dot / case / punycode SNI mismatch
            sni_ok = tls_server_hostname.isascii() and hmac.compare_digest(
                rec_host.encode("ascii"), tls_server_hostname.encode("ascii")
            )
            method_ok = hmac.compare_digest(rec_method.encode("ascii"), method.encode("utf-8"))
            path_ok = hmac.compare_digest(rec_path.encode("utf-8"), path_and_query.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise EgressGrantVerificationError("Invalid encoding in dial parameters.") from exc

        if not tenant_ok:
            raise EgressGrantVerificationError("EgressGrant tenant_id mismatch.")
        if not ip_ok:
            raise EgressGrantVerificationError(
                f"DNS rebinding blocked at transport: dial_ip '{canonical_dial_ip}' != pinned_ip '{rec_ip}'."
            )
        if not sni_ok:
            raise EgressGrantVerificationError("TLS server_hostname does not match canonical_host.")
        if rec_port != port:
            raise EgressGrantVerificationError("Dial port does not match EgressGrant port.")
        if not method_ok:
            raise EgressGrantVerificationError("HTTP method does not match EgressGrant.")
        if not path_ok:
            raise EgressGrantVerificationError("Request path_and_query does not match EgressGrant.")
        if not hmac.compare_digest(rec_hdr_hash.encode("ascii"), actual_hdr_hash.encode("ascii")):
            raise EgressGrantVerificationError("Request headers SHA-256 mismatch.")
        if not hmac.compare_digest(rec_body_hash.encode("ascii"), actual_body_hash.encode("ascii")):
            raise EgressGrantVerificationError("Request body SHA-256 mismatch.")

        with self._lock:
            if rec_seq <= self._evicted_seq_watermark or rec_seq in self._consumed_seqs:
                raise EgressGrantVerificationError(f"EgressGrant replay blocked for audit_seq={rec_seq}.")
            self._consumed_seqs.add(rec_seq)
            if len(self._consumed_seqs) > self.MAX_REPLAY_CACHE_SIZE:
                lowest = min(self._consumed_seqs)
                self._consumed_seqs.remove(lowest)
                self._evicted_seq_watermark = max(self._evicted_seq_watermark, lowest)

        return claims

    def _verify_grant_dataclass_authenticity(
        self,
        grant: EgressGrant,
        expected_tenant_id: str,
    ) -> dict[str, object]:
        """Cryptographically verify `grant.sealed_grant` and ensure no dataclass field was tampered with."""
        if not isinstance(grant.sealed_grant, str) or not grant.sealed_grant:
            raise EgressGrantVerificationError("original_grant.sealed_grant must be a non-empty string.")
        try:
            raw = self._keyring.open(envelope=grant.sealed_grant, expected_purpose=EGRESS_GRANT_PURPOSE)
            sealed = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EgressGrantVerificationError(f"original_grant cryptographic check failed: {exc}") from exc

        if not isinstance(sealed, dict):
            raise EgressGrantVerificationError("Malformed sealed payload in original_grant.")

        s_exp = sealed.get("expires_at")
        s_tok = sealed.get("token_id")
        if not _is_strict_int(s_exp) or self._now() >= s_exp:
            raise EgressGrantVerificationError("original_grant has expired.")
        if not isinstance(s_tok, str) or not s_tok or self._policy.is_token_revoked(s_tok):
            raise EgressGrantVerificationError("Originating capability token for original_grant was revoked.")

        try:
            _, actual_hdr_sha256 = _sanitize_and_hash_headers(grant.sanitized_headers, firewall=self._firewall)
        except (FirewallBlockedError, EgressHeaderSmugglingError) as exc:
            raise EgressGrantVerificationError(f"original_grant.sanitized_headers invalid: {exc}") from exc

        if (
            sealed.get("tenant_id") != expected_tenant_id
            or grant.tenant_id != expected_tenant_id
            or sealed.get("grant_id") != grant.grant_id
            or sealed.get("subject") != grant.subject
            or sealed.get("canonical_host") != grant.canonical_host
            or sealed.get("pinned_ip") != grant.pinned_ip
            or sealed.get("port") != grant.port
            or sealed.get("method") != grant.method
            or sealed.get("canonical_path_and_query") != grant.canonical_path_and_query
            or sealed.get("headers_sha256") != grant.headers_sha256
            or actual_hdr_sha256 != grant.headers_sha256
            or sealed.get("body_sha256") != grant.body_sha256
            or sealed.get("max_response_body_bytes") != grant.max_response_body_bytes
            or sealed.get("expires_at") != grant.expires_at
            or sealed.get("redirect_depth") != grant.redirect_depth
            or sealed.get("audit_seq") != grant.audit_seq
        ):
            raise EgressGrantVerificationError(
                "original_grant dataclass fields diverge from cryptographically sealed EgressGrant!"
            )
        return sealed

    def validate_redirect(
        self,
        *,
        original_grant: EgressGrant,
        status_code: int,
        location_header: str,
        capability_token: str,
        original_body: bytes = b"",
        grant_ttl_seconds: int = 30,
    ) -> EgressGrant:
        """Fail-closed redirect handler: authenticates token & sealed_grant FIRST, then enforces policy."""
        if not isinstance(original_grant, EgressGrant):
            raise TypeError("original_grant must be an EgressGrant.")
        if not isinstance(original_grant.tenant_id, str) or not original_grant.tenant_id:
            raise AuthorizationError("Invalid tenant_id on original_grant.")

        # Layer 1: Authenticate capability_token & original_grant.sealed_grant BEFORE recording any tenant block
        # (defeats unauthenticated cross-tenant anomaly quarantine DoS and redirect_depth=0 dataclass forgery!)
        claims = self._policy.authenticate_tenant(
            token=capability_token,
            expected_tenant_id=original_grant.tenant_id,
        )
        sealed_orig = self._verify_grant_dataclass_authenticity(original_grant, claims.tenant_id)
        verified_host = str(sealed_orig["canonical_host"])
        verified_depth = int(sealed_orig["redirect_depth"])  # type: ignore[arg-type]
        verified_method = str(sealed_orig["method"])
        verified_body_sha256 = str(sealed_orig["body_sha256"])

        if not _is_strict_int(status_code) or status_code not in REDIRECT_STATUS_CODES:
            raise EgressRedirectBlockedError(f"Unsupported redirect HTTP status code: {status_code!r}")
        if not isinstance(location_header, str) or not location_header:
            raise EgressRedirectBlockedError("Missing or non-string redirect Location header.")

        with self._lock:
            dest = self._destinations.get(verified_host)
        if dest is None or not dest.allow_same_host_https_redirects:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "RedirectsDisabledForDestination",
                {"host": verified_host, "status": status_code},
            )
            raise EgressRedirectBlockedError(
                f"HTTP redirects are disabled for destination '{verified_host}'."
            )

        next_depth = verified_depth + 1
        if next_depth > self.MAX_REDIRECT_HOPS:
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "MaxRedirectHopsExceeded",
                {"host": verified_host},
            )
            raise EgressRedirectBlockedError(f"Redirect depth exceeds MAX_REDIRECT_HOPS ({self.MAX_REDIRECT_HOPS}).")

        if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch == "\\" for ch in location_header):
            self._record_block(
                claims.tenant_id,
                claims.subject,
                "MalformedRedirectLocation",
                {"host": verified_host},
            )
            raise EgressRedirectBlockedError("Redirect Location contains whitespace, backslashes, or controls.")

        if location_header.startswith("/"):
            if location_header.startswith("//"):
                self._record_block(
                    claims.tenant_id,
                    claims.subject,
                    "ProtocolRelativeRedirectBlocked",
                    {"host": verified_host},
                )
                raise EgressRedirectBlockedError("Protocol-relative '//' redirect is forbidden.")
            target_url = f"https://{verified_host}{location_header}"
        else:
            try:
                _validate_safe_egress_url(location_header, allowed_hosts=frozenset({verified_host}))
            except FirewallBlockedError as exc:
                self._record_block(
                    claims.tenant_id,
                    claims.subject,
                    "CrossOriginOrUnsafeRedirectBlocked",
                    {"host": verified_host},
                )
                raise EgressRedirectBlockedError(
                    f"Cross-origin or unsafe redirect blocked: {exc}"
                ) from exc
            target_url = location_header

        # Strip sensitive credentials even on same-host redirect hops
        stripped_headers = {
            k: v
            for k, v in original_grant.sanitized_headers.items()
            if k.lower() not in SENSITIVE_REDIRECT_STRIP_HEADERS
        }

        if status_code in (301, 302, 303) and verified_method not in ("GET", "HEAD"):
            next_method = "GET"
            next_body = b""
        else:
            next_method = verified_method
            next_body = bytes(original_body)
            if not hmac.compare_digest(
                hashlib.sha256(next_body).hexdigest().encode("ascii"),
                verified_body_sha256.encode("ascii"),
            ):
                raise EgressRedirectBlockedError("original_body does not match original_grant.body_sha256.")

        return self.authorize_and_pin_egress(
            capability_token=capability_token,
            expected_tenant_id=claims.tenant_id,
            method=next_method,
            url=target_url,
            headers=stripped_headers,
            body=next_body,
            grant_ttl_seconds=grant_ttl_seconds,
            _redirect_depth=next_depth,
        )
