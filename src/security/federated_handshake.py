"""Zero-Trust Federated Swarm & External MCP Handshake Broker.

Enables cross-organization agent-swarm collaboration and third-party MCP tool
exchange WITHOUT sharing root secrets across trust boundaries:
1. Directional RFC 5869 HKDF-SHA512 Key Isolation: derives distinct 64-byte
   HMAC-SHA512 subkeys per `(sender_domain, receiver_domain, key_id)` from a
   pinned bilateral peer secret, eliminating cross-peer key reuse and
   outbound-to-inbound envelope reflection attacks.
2. Remote Proof-Bundle Posture Attestation: inbound envelopes must carry a
   `proof_bundle_sha256` matching the peer's pinned digest allowlist and meet
   minimum invariant and adversarial red-team suite floors.
3. Per-Peer Nonce Isolation & Transient-Fault-Safe Anti-Replay: verifies
   canonical `fed1` HMAC-SHA512 and reserves per-peer in-flight nonces *before*
   policy/worm checks (so replaying one captured poisoned packet cannot inflate
   `anomaly_count`, while one noisy peer cannot exhaust another peer's nonce
   cache, and transient local rate limits release the nonce cleanly).
4. Prompt-Worm Quarantine, Secret-Echo Blocking & Deep Immutability: blocks
   multi-chunk split & hex/Base64 prompt worms plus echoed local secrets,
   auto-revokes peers exceeding `peer_anomaly_auto_revoke_threshold`, maps
   128-char domains into collision-free bounded memory keys/authors, and freezes
   all returned payload structures deeply under `MemoryTrustTier.UNTRUSTED_EXTERNAL`.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import Callable

from src.guards.wallet_shield import RateLimitExceededError, WalletShield
from src.security.ai_firewall import (
    FirewallBlockedError,
    UntrustedOutputFirewall,
    _is_forbidden_key,
    _precheck_json_nesting_depth,
)
from src.security.memory_guard import (
    MemoryPoisoningDetectedError,
    MemoryRecord,
    MemoryTrustTier,
    ZeroTrustMemoryGuard,
    _detect_prompt_poisoning,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_IPV4_LITERAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){3}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}:[a-z][a-z0-9_]{0,31}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_DIGITS = frozenset("0123456789abcdef")
_FORBIDDEN_DOMAIN_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa", ".onion")

_EXPECTED_FED1_HEADER_KEYS = frozenset(
    {
        "b64_payload",
        "expires_at",
        "invariant_count",
        "issued_at",
        "key_id",
        "nonce",
        "proof_bundle_sha256",
        "receiver_domain",
        "redteam_suite_count",
        "scope",
        "sender_domain",
        "tenant_id",
    }
)


class FederatedHandshakeError(PermissionError):
    """Base fail-closed exception for cross-domain federated swarm handshakes."""


class FederatedAuthenticationError(FederatedHandshakeError):
    """Raised when `fed1` MAC, peer registration, domain binding, or TTL fails."""


class FederatedPostureAttestationError(FederatedHandshakeError):
    """Raised when a peer's Proof-Bundle digest or invariant/red-team posture fails policy."""


class FederatedReplayError(FederatedHandshakeError):
    """Raised when a federated envelope nonce is replayed or per-peer replay cache is saturated."""


class FederatedPayloadQuarantineError(FederatedHandshakeError):
    """Raised when outbound/inbound secret exfiltration or inbound prompt-worm poisoning is blocked."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _canonicalize_federated_domain(domain: object, label: str = "domain") -> str:
    if not isinstance(domain, str) or not domain or len(domain) > 128:
        raise ValueError(f"{label} must be a non-empty domain string <= 128 chars.")
    canon = domain.strip().lower()
    if canon != domain.lower() or any(ch.isspace() for ch in domain):
        raise ValueError(f"{label} must not contain leading, trailing, or internal whitespace.")
    if not _DOMAIN_RE.match(canon) or _IPV4_LITERAL_RE.match(canon):
        raise ValueError(f"{label} '{domain}' is not a valid multi-label DNS domain (IP literals forbidden).")
    labels = canon.split(".")
    tld = labels[-1]
    # Reject shorthand/hex IPv4 literals (e.g. '127.1', '10.0.1', '0x7f.0x1') via ICANN non-numeric TLD rule
    if len(tld) < 2 or tld.isdigit() or tld.startswith("0x") or all(lbl.isdigit() for lbl in labels):
        raise ValueError(f"{label} '{domain}' uses a numeric/hex IP literal or invalid TLD.")
    if canon == "localhost" or any(canon.endswith(sfx) for sfx in _FORBIDDEN_DOMAIN_SUFFIXES):
        raise ValueError(f"{label} '{domain}' uses a forbidden loopback/internal suffix.")
    return canon


def _federated_peer_slug(canon_domain: str) -> str:
    """Collision-free <=45-char peer tag keeping `quarantine_key <= 76` and `author_agent_id <= 49` chars."""
    if len(canon_domain) <= 44:
        return canon_domain
    digest12 = hashlib.sha256(canon_domain.encode("ascii")).hexdigest()[:12]
    prefix31 = canon_domain[:31].rstrip(".-")
    return f"{prefix31}--{digest12}"


def _deep_freeze_json_value(value: object) -> object:
    """Recursively freeze dicts into MappingProxyType and lists/tuples into immutable tuples."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _deep_freeze_json_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze_json_value(item) for item in value)
    return value


def _validate_scope(scope: object, label: str = "scope") -> str:
    if not isinstance(scope, str) or "*" in scope or not _SCOPE_RE.match(scope):
        raise ValueError(f"{label} must match explicit 'namespace:action' without wildcards.")
    return scope


def _validate_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_tenant_id(tenant_id: object) -> str:
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 128:
        raise ValueError("tenant_id must be a non-empty string <= 128 chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tenant_id):
        raise ValueError("tenant_id cannot contain ASCII control characters.")
    tenant_id.encode("utf-8")
    return tenant_id


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_canonical(token: str, label: str) -> bytes:
    if not isinstance(token, str) or not token or not _B64URL_RE.match(token):
        raise FederatedAuthenticationError(f"Malformed base64url segment in {label}.")
    if len(token) % 4 == 1:
        raise FederatedAuthenticationError(f"Invalid base64url length in {label}.")
    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise FederatedAuthenticationError(f"Base64url decode failed in {label}.") from exc
    if _b64url_encode(decoded) != token:
        raise FederatedAuthenticationError(f"Non-canonical base64url padding/trailing bits in {label}.")
    return decoded


def _parse_json_rejecting_duplicate_keys(raw_text: str, label: str) -> dict[str, object]:
    def _no_dups_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise FederatedAuthenticationError(f"Duplicate JSON key '{k}' rejected in {label}.")
            if not k or "\x00" in k or _is_forbidden_key(k):
                raise FederatedAuthenticationError(f"Forbidden JSON key '{k}' rejected in {label}.")
            obj[k] = v
        return obj

    try:
        _precheck_json_nesting_depth(raw_text, 12)
    except FirewallBlockedError as exc:
        raise FederatedAuthenticationError(f"Excessive JSON nesting depth in {label}: {exc}") from exc

    def _reject_non_finite_constants(token: str) -> object:
        raise FederatedAuthenticationError(f"Non-standard JSON constant '{token}' rejected in {label}.")

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_no_dups_hook,
            parse_constant=_reject_non_finite_constants,
        )
    except FederatedAuthenticationError:
        raise
    except (ValueError, TypeError) as exc:
        raise FederatedAuthenticationError(f"Invalid JSON in {label}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise FederatedAuthenticationError(f"{label} must decode to a JSON object.")
    return parsed


def _validate_and_collect_payload_strings(
    root_obj: Mapping[str, object],
    *,
    max_depth: int = 12,
    max_nodes: int = 512,
) -> list[str]:
    if not isinstance(root_obj, Mapping):
        raise TypeError("payload must be a mapping.")
    strings_out: list[str] = []
    # Traverse deterministically so joined-string multi-chunk worm scanning preserves logical order
    def _walk(cur: object, depth: int, counter: list[int]) -> None:
        if depth > max_depth:
            raise ValueError(f"payload exceeds max nesting depth ({max_depth}).")
        counter[0] += 1
        if counter[0] > max_nodes:
            raise ValueError(f"payload exceeds max node count ({max_nodes}).")

        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise TypeError(f"payload mapping keys must be strict strings, got {type(k).__name__}.")
                if not k or "\x00" in k or _is_forbidden_key(k):
                    raise ValueError(f"Forbidden or null-containing key '{k}' in federated payload.")
                k.encode("utf-8")
                strings_out.append(k)
                _walk(v, depth + 1, counter)
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                _walk(item, depth + 1, counter)
        elif isinstance(cur, str):
            if "\x00" in cur:
                raise ValueError("Null byte forbidden inside federated payload string.")
            cur.encode("utf-8")
            strings_out.append(cur)
        elif cur is None or isinstance(cur, bool) or _is_strict_int(cur):
            return
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ValueError("Non-finite float forbidden inside federated payload.")
        else:
            raise TypeError(f"Unsupported type '{type(cur).__name__}' in federated payload.")

    _walk(root_obj, 1, [0])
    return strings_out


def _derive_directional_federation_subkey(
    *,
    bilateral_secret: bytes,
    sender_domain: str,
    receiver_domain: str,
    key_id: str,
) -> bytes:
    """RFC 5869 HKDF-SHA512 directional key derivation preventing cross-peer & reflection attacks."""
    salt = b"verifiable-swarm-kit-federated-hkdf-sha512-v1"
    prk = hmac.new(salt, bilateral_secret, hashlib.sha512).digest()
    parts = ("fed-dir-v1", sender_domain, receiver_domain, key_id)
    info = "|".join(f"{len(p)}:{p}" for p in parts).encode("ascii") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()


def _canonical_fed1_signing_input(
    *,
    b64_header: str,
    sender_domain: str,
    receiver_domain: str,
    key_id: str,
    nonce: str,
    issued_at: int,
    expires_at: int,
    tenant_id: str,
    scope: str,
    proof_bundle_sha256: str,
    invariant_count: int,
    redteam_suite_count: int,
    b64_payload: str,
) -> bytes:
    fields = (
        "federated-swarm-sig-v1",
        b64_header,
        sender_domain,
        receiver_domain,
        key_id,
        nonce,
        str(issued_at),
        str(expires_at),
        tenant_id,
        scope,
        proof_bundle_sha256,
        str(invariant_count),
        str(redteam_suite_count),
        b64_payload,
    )
    return "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")


def sign_external_peer_envelope(
    *,
    bilateral_secret: bytes,
    key_id: str,
    sender_domain: str,
    receiver_domain: str,
    tenant_id: str,
    scope: str,
    payload: Mapping[str, object],
    proof_bundle_sha256: str,
    invariant_count: int,
    redteam_suite_count: int,
    issued_at: int,
    expires_at: int,
    nonce: str | None = None,
) -> str:
    """Deterministic wire-format helper allowing an external federated peer/MCP server to sign `fed1`."""
    if not isinstance(bilateral_secret, (bytes, bytearray)) or len(bilateral_secret) < 32:
        raise ValueError("bilateral_secret must be at least 32 random bytes.")
    _validate_identifier(key_id, "key_id")
    canon_sender = _canonicalize_federated_domain(sender_domain, "sender_domain")
    canon_receiver = _canonicalize_federated_domain(receiver_domain, "receiver_domain")
    if canon_sender == canon_receiver:
        raise ValueError("sender_domain and receiver_domain must be distinct trust domains.")
    _validate_clean_tenant_id(tenant_id)
    _validate_scope(scope, "scope")
    if not _is_canonical_sha256_hex(proof_bundle_sha256):
        raise ValueError("proof_bundle_sha256 must be a 64-char lowercase hex SHA-256.")
    if not _is_strict_int(invariant_count) or invariant_count <= 0:
        raise ValueError("invariant_count must be a positive integer.")
    if not _is_strict_int(redteam_suite_count) or redteam_suite_count <= 0:
        raise ValueError("redteam_suite_count must be a positive integer.")
    if not _is_strict_int(issued_at) or not _is_strict_int(expires_at) or expires_at <= issued_at:
        raise ValueError("issued_at and expires_at must be integers with expires_at > issued_at.")

    _validate_and_collect_payload_strings(payload)
    payload_bytes = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    b64_payload = _b64url_encode(payload_bytes)
    actual_nonce = secrets.token_urlsafe(24) if nonce is None else _validate_identifier(nonce, "nonce")

    header_doc = {
        "b64_payload": b64_payload,
        "expires_at": expires_at,
        "invariant_count": invariant_count,
        "issued_at": issued_at,
        "key_id": key_id,
        "nonce": actual_nonce,
        "proof_bundle_sha256": proof_bundle_sha256,
        "receiver_domain": canon_receiver,
        "redteam_suite_count": redteam_suite_count,
        "scope": scope,
        "sender_domain": canon_sender,
        "tenant_id": tenant_id,
    }
    b64_header = _b64url_encode(json.dumps(header_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    subkey = _derive_directional_federation_subkey(
        bilateral_secret=bytes(bilateral_secret),
        sender_domain=canon_sender,
        receiver_domain=canon_receiver,
        key_id=key_id,
    )
    sig_input = _canonical_fed1_signing_input(
        b64_header=b64_header,
        sender_domain=canon_sender,
        receiver_domain=canon_receiver,
        key_id=key_id,
        nonce=actual_nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        tenant_id=tenant_id,
        scope=scope,
        proof_bundle_sha256=proof_bundle_sha256,
        invariant_count=invariant_count,
        redteam_suite_count=redteam_suite_count,
        b64_payload=b64_payload,
    )
    mac = hmac.new(subkey, sig_input, hashlib.sha512).digest()
    return f"fed1.{b64_header}.{_b64url_encode(mac)}"


@dataclass(frozen=True)
class PeerTrustAnchor:
    """Public metadata for a registered cross-organization federated swarm or MCP peer."""

    peer_domain: str
    active_key_id: str
    allowed_inbound_scopes: frozenset[str]
    allowed_outbound_scopes: frozenset[str]
    pinned_proof_bundle_digests: frozenset[str]
    min_invariant_count: int
    min_redteam_suite_count: int
    max_payload_bytes: int
    cost_micros_per_call: int
    revoked: bool


@dataclass(frozen=True)
class VerifiedFederatedIngress:
    """Deeply immutable Biba-quarantined (`UNTRUSTED_EXTERNAL`) inbound federated payload."""

    sender_domain: str
    receiver_domain: str
    tenant_id: str
    scope: str
    nonce: str
    key_id: str
    peer_proof_bundle_sha256: str
    peer_invariant_count: int
    peer_redteam_suite_count: int
    payload: Mapping[str, object]
    trust_tier: MemoryTrustTier
    quarantine_memory_key: str | None


@dataclass
class _PeerRecord:
    peer_domain: str
    active_key_id: str
    keys: dict[str, bytes]
    revoked_key_ids: set[str]
    allowed_inbound_scopes: frozenset[str]
    allowed_outbound_scopes: frozenset[str]
    pinned_proof_bundle_digests: frozenset[str]
    min_invariant_count: int
    min_redteam_suite_count: int
    max_payload_bytes: int
    cost_micros_per_call: int
    revoked: bool = False
    anomaly_count: int = 0
    seen_nonces: dict[str, float] = field(default_factory=dict)
    in_flight_nonces: set[str] = field(default_factory=set)


class FederatedSwarmTrustBroker:
    """Mediates zero-shared-root-secret cross-org swarm & MCP handshakes with Biba taint quarantine."""

    MAX_ENVELOPE_TTL_SECONDS = 300
    MAX_CLOCK_SKEW_SECONDS = 30
    MAX_PAYLOAD_BYTES_HARD_LIMIT = 16_384
    MAX_NONCES_PER_PEER = 1_024
    MAX_REGISTERED_PEERS = 256

    def __init__(
        self,
        *,
        local_domain: str,
        local_proof_bundle_sha256: str,
        local_invariant_count: int,
        local_redteam_suite_count: int,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        firewall: UntrustedOutputFirewall,
        audit_log: TamperEvidentAuditLog,
        memory_guard: ZeroTrustMemoryGuard | None = None,
        clock: Callable[[], float] = time.time,
        peer_anomaly_auto_revoke_threshold: int = 3,
    ) -> None:
        self._local_domain = _canonicalize_federated_domain(local_domain, "local_domain")
        if not _is_canonical_sha256_hex(local_proof_bundle_sha256):
            raise ValueError("local_proof_bundle_sha256 must be a 64-char lowercase hex SHA-256.")
        if not _is_strict_int(local_invariant_count) or local_invariant_count <= 0:
            raise ValueError("local_invariant_count must be a positive integer.")
        if not _is_strict_int(local_redteam_suite_count) or local_redteam_suite_count <= 0:
            raise ValueError("local_redteam_suite_count must be a positive integer.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(firewall, UntrustedOutputFirewall):
            raise TypeError("firewall must be an UntrustedOutputFirewall.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if memory_guard is not None and not isinstance(memory_guard, ZeroTrustMemoryGuard):
            raise TypeError("memory_guard must be a ZeroTrustMemoryGuard or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(peer_anomaly_auto_revoke_threshold) or peer_anomaly_auto_revoke_threshold <= 0:
            raise ValueError("peer_anomaly_auto_revoke_threshold must be a positive integer.")

        self._local_bundle_sha = local_proof_bundle_sha256
        self._local_inv_count = local_invariant_count
        self._local_rt_count = local_redteam_suite_count
        self._policy = policy_engine
        self._shield = wallet_shield
        self._firewall = firewall
        self._audit = audit_log
        self._memory = memory_guard
        self._clock = clock
        self._peer_anomaly_threshold = peer_anomaly_auto_revoke_threshold

        self._lock = threading.Lock()
        self._last_clock: float = 0.0
        self._peers: dict[str, _PeerRecord] = {}

    @property
    def local_domain(self) -> str:
        return self._local_domain

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("FederatedSwarmTrustBroker clock returned invalid timestamp.")
        now = float(raw)
        if now < self._last_clock:
            return self._last_clock
        self._last_clock = now
        return now

    @staticmethod
    def _evict_expired_peer_nonces_locked(rec: _PeerRecord, now: float) -> None:
        expired = [n for n, keep_until in rec.seen_nonces.items() if now >= keep_until]
        for n in expired:
            del rec.seen_nonces[n]

    def register_peer_trust_anchor(
        self,
        *,
        peer_domain: str,
        key_id: str,
        bilateral_secret: bytes,
        allowed_inbound_scopes: Set[str] | Sequence[str],
        allowed_outbound_scopes: Set[str] | Sequence[str],
        pinned_proof_bundle_digests: Set[str] | Sequence[str],
        min_invariant_count: int = 1,
        min_redteam_suite_count: int = 1,
        max_payload_bytes: int = 4096,
        cost_micros_per_call: int = 500,
    ) -> PeerTrustAnchor:
        """Register an explicit bilateral trust anchor for an external federated swarm or MCP server."""
        canon_peer = _canonicalize_federated_domain(peer_domain, "peer_domain")
        if canon_peer == self._local_domain:
            raise ValueError("Cannot register local_domain as an external federated peer.")
        _validate_identifier(key_id, "key_id")
        if not isinstance(bilateral_secret, (bytes, bytearray)) or len(bilateral_secret) < 32:
            raise ValueError("bilateral_secret must be at least 32 random bytes.")
        if isinstance(allowed_inbound_scopes, (str, bytes)) or isinstance(allowed_outbound_scopes, (str, bytes)):
            raise TypeError("Scope collections must not be bare strings.")
        if isinstance(pinned_proof_bundle_digests, (str, bytes)):
            raise TypeError("pinned_proof_bundle_digests must be a collection of hex SHA-256 strings.")

        in_scopes = frozenset(_validate_scope(s, "allowed_inbound_scope") for s in allowed_inbound_scopes)
        out_scopes = frozenset(_validate_scope(s, "allowed_outbound_scope") for s in allowed_outbound_scopes)
        if not in_scopes and not out_scopes:
            raise ValueError("At least one inbound or outbound scope must be permitted for a federated peer.")

        digests = frozenset(pinned_proof_bundle_digests)
        if not digests or not all(_is_canonical_sha256_hex(d) for d in digests):
            raise ValueError("pinned_proof_bundle_digests must contain >= 1 canonical 64-char lowercase SHA-256.")
        if not _is_strict_int(min_invariant_count) or min_invariant_count <= 0:
            raise ValueError("min_invariant_count must be a positive integer.")
        if not _is_strict_int(min_redteam_suite_count) or min_redteam_suite_count <= 0:
            raise ValueError("min_redteam_suite_count must be a positive integer.")
        if (
            not _is_strict_int(max_payload_bytes)
            or max_payload_bytes <= 0
            or max_payload_bytes > self.MAX_PAYLOAD_BYTES_HARD_LIMIT
        ):
            raise ValueError(f"max_payload_bytes must be in 1..{self.MAX_PAYLOAD_BYTES_HARD_LIMIT}.")
        if not _is_strict_int(cost_micros_per_call) or cost_micros_per_call <= 0:
            raise ValueError("cost_micros_per_call must be a positive integer.")

        with self._lock:
            if canon_peer in self._peers:
                raise ValueError(f"Federated peer '{canon_peer}' is already registered; use rotate_peer_key.")
            if len(self._peers) >= self.MAX_REGISTERED_PEERS:
                raise RateLimitExceededError("Maximum registered federated peers reached.")
            rec = _PeerRecord(
                peer_domain=canon_peer,
                active_key_id=key_id,
                keys={key_id: bytes(bilateral_secret)},
                revoked_key_ids=set(),
                allowed_inbound_scopes=in_scopes,
                allowed_outbound_scopes=out_scopes,
                pinned_proof_bundle_digests=digests,
                min_invariant_count=min_invariant_count,
                min_redteam_suite_count=min_redteam_suite_count,
                max_payload_bytes=max_payload_bytes,
                cost_micros_per_call=cost_micros_per_call,
            )
            self._peers[canon_peer] = rec
            return self._snapshot_anchor_locked(rec)

    @staticmethod
    def _snapshot_anchor_locked(rec: _PeerRecord) -> PeerTrustAnchor:
        return PeerTrustAnchor(
            peer_domain=rec.peer_domain,
            active_key_id=rec.active_key_id,
            allowed_inbound_scopes=rec.allowed_inbound_scopes,
            allowed_outbound_scopes=rec.allowed_outbound_scopes,
            pinned_proof_bundle_digests=rec.pinned_proof_bundle_digests,
            min_invariant_count=rec.min_invariant_count,
            min_redteam_suite_count=rec.min_redteam_suite_count,
            max_payload_bytes=rec.max_payload_bytes,
            cost_micros_per_call=rec.cost_micros_per_call,
            revoked=rec.revoked,
        )

    def rotate_peer_key(
        self,
        *,
        peer_domain: str,
        new_key_id: str,
        new_bilateral_secret: bytes,
        revoke_previous_keys: bool = False,
    ) -> PeerTrustAnchor:
        canon_peer = _canonicalize_federated_domain(peer_domain, "peer_domain")
        _validate_identifier(new_key_id, "new_key_id")
        if not isinstance(new_bilateral_secret, (bytes, bytearray)) or len(new_bilateral_secret) < 32:
            raise ValueError("new_bilateral_secret must be at least 32 random bytes.")
        if not isinstance(revoke_previous_keys, bool):
            raise ValueError("revoke_previous_keys must be a bool.")

        with self._lock:
            rec = self._peers.get(canon_peer)
            if rec is None:
                raise FederatedAuthenticationError(f"Unknown federated peer '{canon_peer}'.")
            if rec.revoked:
                raise FederatedAuthenticationError(f"Federated peer '{canon_peer}' is revoked.")
            if new_key_id in rec.keys or new_key_id in rec.revoked_key_ids:
                raise ValueError(f"Key ID '{new_key_id}' was already used for peer '{canon_peer}'.")
            if revoke_previous_keys:
                rec.revoked_key_ids.update(rec.keys.keys())
            rec.keys[new_key_id] = bytes(new_bilateral_secret)
            rec.active_key_id = new_key_id
            return self._snapshot_anchor_locked(rec)

    def revoke_peer(self, peer_domain: str, *, reason: str = "manual_operator_revocation") -> None:
        canon_peer = _canonicalize_federated_domain(peer_domain, "peer_domain")
        with self._lock:
            rec = self._peers.get(canon_peer)
            if rec is None:
                raise FederatedAuthenticationError(f"Unknown federated peer '{canon_peer}'.")
            already_revoked = rec.revoked
            rec.revoked = True
        if not already_revoked:
            self._audit.append(
                tenant_id="system",
                actor="federated_trust_broker",
                action="FEDERATED_PEER_REVOKED",
                details={"peer_domain": canon_peer, "reason": str(reason)[:160]},
            )

    def is_peer_revoked(self, peer_domain: str) -> bool:
        canon_peer = _canonicalize_federated_domain(peer_domain, "peer_domain")
        with self._lock:
            rec = self._peers.get(canon_peer)
            return True if rec is None else rec.revoked

    def issue_outbound_federation_envelope(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        peer_domain: str,
        required_scope: str,
        payload: Mapping[str, object],
        ttl_seconds: int = 120,
    ) -> str:
        """Authorize local agent, block outbound secret leaks, meter budget, and sign `fed1` envelope."""
        _validate_clean_tenant_id(expected_tenant_id)
        canon_peer = _canonicalize_federated_domain(peer_domain, "peer_domain")
        _validate_scope(required_scope, "required_scope")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_ENVELOPE_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be in 1..{self.MAX_ENVELOPE_TTL_SECONDS}.")

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise FederatedHandshakeError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            rec = self._peers.get(canon_peer)
            if rec is None or rec.revoked:
                raise FederatedAuthenticationError(f"Federated peer '{canon_peer}' is unregistered or revoked.")
            if required_scope not in rec.allowed_outbound_scopes:
                raise AuthorizationError(
                    f"Scope '{required_scope}' is not permitted for outbound federation to '{canon_peer}'."
                )
            key_id = rec.active_key_id
            secret = rec.keys[key_id]
            max_bytes = rec.max_payload_bytes
            cost_micros = rec.cost_micros_per_call
            now_ts = int(math.floor(self._monotonic_now_locked()))

        strings_in_payload = _validate_and_collect_payload_strings(payload)
        canonical_json = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
        payload_bytes = canonical_json.encode("utf-8")
        if len(payload_bytes) > max_bytes:
            raise FederatedPayloadQuarantineError(
                f"Outbound federated payload ({len(payload_bytes)}B) exceeds peer cap ({max_bytes}B)."
            )

        try:
            self._firewall.scan_outbound_text(canonical_json, field_name=f"federated_outbound:{canon_peer}")
            for s_val in strings_in_payload:
                if len(s_val) >= 8:
                    self._firewall.scan_outbound_text(s_val, field_name=f"federated_outbound_field:{canon_peer}")
        except FirewallBlockedError as exc:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="FEDERATED_OUTBOUND_EXFIL_BLOCKED",
                details={"peer_domain": canon_peer, "scope": required_scope},
            )
            raise FederatedPayloadQuarantineError(f"Outbound secret exfiltration blocked: {exc}") from exc

        with self._shield.guard_call(claims.tenant_id, cost_micros) as settle:
            envelope = sign_external_peer_envelope(
                bilateral_secret=secret,
                key_id=key_id,
                sender_domain=self._local_domain,
                receiver_domain=canon_peer,
                tenant_id=claims.tenant_id,
                scope=required_scope,
                payload=payload,
                proof_bundle_sha256=self._local_bundle_sha,
                invariant_count=self._local_inv_count,
                redteam_suite_count=self._local_rt_count,
                issued_at=now_ts,
                expires_at=now_ts + ttl_seconds,
            )
            settle(cost_micros)

        self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="FEDERATED_OUTBOUND_ISSUED",
            details={
                "cost_micros": cost_micros,
                "key_id": key_id,
                "peer_domain": canon_peer,
                "scope": required_scope,
            },
        )
        return envelope

    def verify_inbound_federation_envelope(
        self,
        *,
        envelope: str,
        expected_tenant_id: str,
        expected_scope: str,
        quarantine_ttl_seconds: int = 300,
    ) -> VerifiedFederatedIngress:
        """Authenticate `fed1` BEFORE side effects, enforce remote Proof-Bundle posture, and Biba-quarantine."""
        _validate_clean_tenant_id(expected_tenant_id)
        _validate_scope(expected_scope, "expected_scope")
        if (
            not _is_strict_int(quarantine_ttl_seconds)
            or quarantine_ttl_seconds <= 0
            or quarantine_ttl_seconds > ZeroTrustMemoryGuard.MAX_TTL_SECONDS
        ):
            raise ValueError(f"quarantine_ttl_seconds must be in 1..{ZeroTrustMemoryGuard.MAX_TTL_SECONDS}.")
        if not isinstance(envelope, str) or len(envelope) > 65_536:
            raise FederatedAuthenticationError("Invalid or oversized fed1 envelope.")

        parts = envelope.split(".")
        if len(parts) != 3 or parts[0] != "fed1":
            raise FederatedAuthenticationError("Envelope must match 'fed1.<b64_header>.<b64_mac>'.")
        _, b64_header, b64_mac = parts

        header_bytes = _b64url_decode_canonical(b64_header, "fed1.header")
        mac_bytes = _b64url_decode_canonical(b64_mac, "fed1.mac")
        if len(mac_bytes) != 64:
            raise FederatedAuthenticationError("fed1 HMAC-SHA512 tag must be 64 bytes.")

        try:
            header_text = header_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FederatedAuthenticationError("fed1 header is not valid UTF-8.") from exc

        header = _parse_json_rejecting_duplicate_keys(header_text, "fed1.header")
        if frozenset(header.keys()) != _EXPECTED_FED1_HEADER_KEYS:
            raise FederatedAuthenticationError("fed1 header key set mismatch.")

        raw_sender = header["sender_domain"]
        raw_receiver = header["receiver_domain"]
        key_id = header["key_id"]
        nonce = header["nonce"]
        issued_at = header["issued_at"]
        expires_at = header["expires_at"]
        tenant_id = header["tenant_id"]
        scope = header["scope"]
        bundle_sha = header["proof_bundle_sha256"]
        inv_count = header["invariant_count"]
        rt_count = header["redteam_suite_count"]
        b64_payload = header["b64_payload"]

        try:
            canon_sender = _canonicalize_federated_domain(raw_sender, "sender_domain")
            canon_receiver = _canonicalize_federated_domain(raw_receiver, "receiver_domain")
            _validate_identifier(key_id, "key_id")
            _validate_identifier(nonce, "nonce")
            _validate_clean_tenant_id(tenant_id)
            _validate_scope(scope, "scope")
        except ValueError as exc:
            raise FederatedAuthenticationError(f"Malformed fed1 header claim: {exc}") from exc

        if (
            raw_sender != canon_sender
            or raw_receiver != canon_receiver
            or not _is_strict_int(issued_at)
            or not _is_strict_int(expires_at)
            or not _is_canonical_sha256_hex(bundle_sha)
            or not _is_strict_int(inv_count)
            or inv_count <= 0
            or not _is_strict_int(rt_count)
            or rt_count <= 0
            or not isinstance(b64_payload, str)
            or not b64_payload
        ):
            raise FederatedAuthenticationError("Non-canonical or invalid claim types in fed1 header.")
        assert (
            isinstance(key_id, str)
            and isinstance(nonce, str)
            and isinstance(issued_at, int)
            and isinstance(expires_at, int)
            and isinstance(tenant_id, str)
            and isinstance(scope, str)
            and isinstance(bundle_sha, str)
            and isinstance(inv_count, int)
            and isinstance(rt_count, int)
        )

        expected_canon_header = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if not hmac.compare_digest(header_bytes, expected_canon_header):
            raise FederatedAuthenticationError("Non-canonical fed1 JSON header serialization rejected.")

        if not hmac.compare_digest(canon_receiver.encode("ascii"), self._local_domain.encode("ascii")):
            raise FederatedAuthenticationError(
                f"fed1 receiver_domain '{canon_receiver}' != local_domain '{self._local_domain}'."
            )
        if hmac.compare_digest(canon_sender.encode("ascii"), self._local_domain.encode("ascii")):
            raise FederatedAuthenticationError("Self-loopback sender_domain rejected.")

        with self._lock:
            rec = self._peers.get(canon_sender)
            if rec is None or rec.revoked:
                raise FederatedAuthenticationError(f"Federated peer '{canon_sender}' is unknown or revoked.")
            if key_id in rec.revoked_key_ids or key_id not in rec.keys:
                raise FederatedAuthenticationError(f"Unknown or revoked key_id '{key_id}' for peer '{canon_sender}'.")
            bilateral_secret = rec.keys[key_id]
            in_scopes = rec.allowed_inbound_scopes
            pinned_digests = rec.pinned_proof_bundle_digests
            min_inv = rec.min_invariant_count
            min_rt = rec.min_redteam_suite_count
            max_bytes = rec.max_payload_bytes
            cost_micros = rec.cost_micros_per_call
            now_f = self._monotonic_now_locked()

        # Step 1: Authenticate directional HMAC-SHA512 BEFORE any state/budget/nonce mutation!
        subkey = _derive_directional_federation_subkey(
            bilateral_secret=bilateral_secret,
            sender_domain=canon_sender,
            receiver_domain=self._local_domain,
            key_id=key_id,
        )
        sig_input = _canonical_fed1_signing_input(
            b64_header=b64_header,
            sender_domain=canon_sender,
            receiver_domain=self._local_domain,
            key_id=key_id,
            nonce=nonce,
            issued_at=issued_at,
            expires_at=expires_at,
            tenant_id=tenant_id,
            scope=scope,
            proof_bundle_sha256=bundle_sha,
            invariant_count=inv_count,
            redteam_suite_count=rt_count,
            b64_payload=b64_payload,
        )
        expected_mac = hmac.new(subkey, sig_input, hashlib.sha512).digest()
        if not hmac.compare_digest(mac_bytes, expected_mac):
            raise FederatedAuthenticationError("fed1 directional HMAC-SHA512 verification failed.")

        # Step 2: Enforce TTL & clock-skew window bounds before touching per-peer nonce cache
        if expires_at <= issued_at or (expires_at - issued_at) > self.MAX_ENVELOPE_TTL_SECONDS:
            raise FederatedAuthenticationError(
                f"fed1 envelope TTL exceeds MAX_ENVELOPE_TTL_SECONDS ({self.MAX_ENVELOPE_TTL_SECONDS}s)."
            )
        if float(issued_at) > (now_f + float(self.MAX_CLOCK_SKEW_SECONDS)):
            raise FederatedAuthenticationError("fed1 envelope issued_at exceeds future clock-skew allowance.")
        if now_f >= float(expires_at):
            raise FederatedAuthenticationError("fed1 envelope has expired.")

        # Step 3: Reserve per-peer in-flight nonce BEFORE posture/scope/worm checks!
        # This guarantees:
        # (a) Replaying one captured poisoned packet raises FederatedReplayError without re-incrementing anomaly_count.
        # (b) One noisy peer can never saturate another peer's MAX_NONCES_PER_PEER cache.
        # (c) Transient local budget/rate-limit contention releases the nonce cleanly instead of losing valid messages.
        keep_until = float(expires_at + self.MAX_CLOCK_SKEW_SECONDS)
        with self._lock:
            now_check = self._monotonic_now_locked()
            rec_live = self._peers.get(canon_sender)
            if rec_live is None or rec_live.revoked or key_id in rec_live.revoked_key_ids:
                raise FederatedAuthenticationError(f"Federated peer '{canon_sender}' or key '{key_id}' was revoked.")
            self._evict_expired_peer_nonces_locked(rec_live, now_check)
            if nonce in rec_live.seen_nonces or nonce in rec_live.in_flight_nonces:
                raise FederatedReplayError(f"Replayed federated envelope nonce '{nonce}' from '{canon_sender}'.")
            if (len(rec_live.seen_nonces) + len(rec_live.in_flight_nonces)) >= self.MAX_NONCES_PER_PEER:
                raise FederatedReplayError(
                    f"Per-peer federated anti-replay cache saturated for '{canon_sender}'; failing closed."
                )
            rec_live.in_flight_nonces.add(nonce)

        commit_nonce = False
        try:
            # Step 4: Tenant, scope, and Proof-Bundle posture checks (authenticated peer violations count as anomalies!)
            if not hmac.compare_digest(tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason="TenantBindingMismatch",
                )
                raise AuthorizationError("Inbound federated envelope tenant_id mismatch.")

            if not hmac.compare_digest(scope.encode("ascii"), expected_scope.encode("ascii")) or scope not in in_scopes:
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason=f"UnauthorizedInboundScope:{scope}",
                )
                if scope not in in_scopes:
                    raise AuthorizationError(f"Peer '{canon_sender}' is not authorized for inbound scope '{scope}'.")
                raise AuthorizationError("Inbound federated envelope scope mismatch.")

            if self._shield.is_kill_switch_active(expected_tenant_id):
                # Local tenant kill-switch is a local state condition: do not commit/burn peer nonce
                raise FederatedHandshakeError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

            digest_ok = any(hmac.compare_digest(bundle_sha.encode("ascii"), d.encode("ascii")) for d in pinned_digests)
            if not digest_ok:
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason="UnpinnedProofBundleDigest",
                )
                raise FederatedPostureAttestationError(
                    f"Peer '{canon_sender}' proof_bundle_sha256 '{bundle_sha[:12]}...' is not in pinned digest allowlist."
                )
            if inv_count < min_inv or rt_count < min_rt:
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason="InsufficientInvariantOrRedTeamPosture",
                )
                raise FederatedPostureAttestationError(
                    f"Peer '{canon_sender}' posture (invariants={inv_count}, redteam={rt_count}) "
                    f"below required minimum ({min_inv}, {min_rt})."
                )

            # Step 5: Decode, size-check (against BOTH peer cap and memory_guard cap!), and inspect payload
            payload_raw = _b64url_decode_canonical(b64_payload, "fed1.payload")
            if len(payload_raw) == 0 or len(payload_raw) > max_bytes:
                commit_nonce = True
                raise FederatedPayloadQuarantineError(
                    f"Inbound federated payload size ({len(payload_raw)}B) outside 1..{max_bytes}B bounds."
                )
            try:
                payload_text = payload_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                commit_nonce = True
                raise FederatedPayloadQuarantineError("Inbound federated payload is not valid UTF-8.") from exc

            payload_dict = _parse_json_rejecting_duplicate_keys(payload_text, "fed1.payload")
            try:
                payload_strings = _validate_and_collect_payload_strings(payload_dict)
            except (TypeError, ValueError) as exc:
                commit_nonce = True
                raise FederatedPayloadQuarantineError(f"Unsafe federated payload structure: {exc}") from exc

            canon_payload_str = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True, allow_nan=False)
            if self._memory is not None and len(canon_payload_str) > self._memory.max_content_chars:
                commit_nonce = True
                raise FederatedPayloadQuarantineError(
                    f"Canonical federated payload ({len(canon_payload_str)} chars) exceeds "
                    f"ZeroTrustMemoryGuard max_content_chars ({self._memory.max_content_chars})."
                )

            # Block echoed/reflected local secrets & AWS/PEM/GitHub credentials from entering shared memory!
            try:
                self._firewall.scan_outbound_text(canon_payload_str, field_name=f"federated_inbound:{canon_sender}")
                for s_item in payload_strings:
                    if len(s_item) >= 8:
                        self._firewall.scan_outbound_text(s_item, field_name=f"federated_inbound_field:{canon_sender}")
            except FirewallBlockedError as exc:
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason="InboundSecretEchoOrCredentialSmuggling",
                )
                raise FederatedPayloadQuarantineError(
                    f"Blocked inbound secret reflection/smuggling from '{canon_sender}': {exc}"
                ) from exc

            # Detect single-field, hex/Base64-encoded, AND multi-chunk array/key split prompt worms!
            poison_reason = _detect_prompt_poisoning(payload_text)
            if poison_reason is None:
                for s_item in payload_strings:
                    poison_reason = _detect_prompt_poisoning(s_item)
                    if poison_reason is not None:
                        break
            if poison_reason is None and len(payload_strings) > 1:
                joined_strings = " ".join(payload_strings)
                poison_reason = _detect_prompt_poisoning(joined_strings)

            if poison_reason is not None:
                commit_nonce = True
                self._record_peer_anomaly_and_maybe_revoke(
                    peer_domain=canon_sender,
                    tenant_id=expected_tenant_id,
                    reason=f"PromptWorm:{poison_reason}",
                )
                raise FederatedPayloadQuarantineError(
                    f"Blocked prompt-worm / poisoned inbound federated payload from '{canon_sender}' ({poison_reason})."
                )

            # Step 6: Meter inbound budget & write collision-free bounded key into UNTRUSTED_EXTERNAL memory quarantine
            peer_tag = _federated_peer_slug(canon_sender)
            with self._shield.guard_call(expected_tenant_id, cost_micros) as settle:
                quarantine_key: str | None = None
                if self._memory is not None:
                    nonce_digest = hashlib.sha256(f"{canon_sender}|{nonce}".encode("utf-8")).hexdigest()[:20]
                    quarantine_key = f"federated/{peer_tag}/{nonce_digest}"
                    try:
                        mem_rec: MemoryRecord = self._memory.write_entry(
                            tenant_id=expected_tenant_id,
                            memory_key=quarantine_key,
                            author_agent_id=f"fed:{peer_tag}",
                            trust_tier=MemoryTrustTier.UNTRUSTED_EXTERNAL,
                            content=canon_payload_str,
                            ttl_seconds=quarantine_ttl_seconds,
                        )
                        assert mem_rec.trust_tier == MemoryTrustTier.UNTRUSTED_EXTERNAL
                    except MemoryPoisoningDetectedError as exc:
                        commit_nonce = True
                        self._record_peer_anomaly_and_maybe_revoke(
                            peer_domain=canon_sender,
                            tenant_id=expected_tenant_id,
                            reason="MemoryGuardPoisoning",
                        )
                        raise FederatedPayloadQuarantineError(str(exc)) from exc
                settle(cost_micros)
                commit_nonce = True
        finally:
            with self._lock:
                rec_fin = self._peers.get(canon_sender)
                if rec_fin is not None:
                    rec_fin.in_flight_nonces.discard(nonce)
                    if commit_nonce:
                        rec_fin.seen_nonces[nonce] = keep_until

        self._audit.append(
            tenant_id=expected_tenant_id,
            actor=f"fed:{peer_tag}",
            action="FEDERATED_INBOUND_ACCEPTED",
            details={
                "cost_micros": cost_micros,
                "key_id": key_id,
                "nonce": nonce,
                "peer_domain": canon_sender,
                "quarantine_memory_key": quarantine_key,
                "scope": scope,
                "trust_tier": MemoryTrustTier.UNTRUSTED_EXTERNAL.value,
            },
        )

        frozen_payload = _deep_freeze_json_value(json.loads(canon_payload_str))
        assert isinstance(frozen_payload, Mapping)
        return VerifiedFederatedIngress(
            sender_domain=canon_sender,
            receiver_domain=self._local_domain,
            tenant_id=expected_tenant_id,
            scope=scope,
            nonce=nonce,
            key_id=key_id,
            peer_proof_bundle_sha256=bundle_sha,
            peer_invariant_count=inv_count,
            peer_redteam_suite_count=rt_count,
            payload=frozen_payload,
            trust_tier=MemoryTrustTier.UNTRUSTED_EXTERNAL,
            quarantine_memory_key=quarantine_key,
        )

    def _record_peer_anomaly_and_maybe_revoke(
        self,
        *,
        peer_domain: str,
        tenant_id: str,
        reason: str,
    ) -> None:
        auto_revoked = False
        with self._lock:
            rec = self._peers.get(peer_domain)
            if rec is not None and not rec.revoked:
                rec.anomaly_count += 1
                if rec.anomaly_count >= self._peer_anomaly_threshold:
                    rec.revoked = True
                    auto_revoked = True

        self._audit.append(
            tenant_id=tenant_id,
            actor=f"fed:{_federated_peer_slug(peer_domain)}",
            action="FEDERATED_INBOUND_POISON_BLOCKED",
            details={
                "auto_revoked_peer": auto_revoked,
                "peer_domain": peer_domain,
                "reason": reason[:120],
            },
        )
        if auto_revoked:
            self._audit.append(
                tenant_id="system",
                actor="federated_trust_broker",
                action="FEDERATED_PEER_REVOKED",
                details={
                    "peer_domain": peer_domain,
                    "reason": f"auto_revoked_threshold_breached:{reason[:96]}",
                },
            )
