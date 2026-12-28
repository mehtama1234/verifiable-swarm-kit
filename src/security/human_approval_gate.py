"""Anti-Rubber-Stamp Human-in-the-Loop High-Blast-Radius Escalation Gate.

Prevents autonomous agent swarms from executing irreversible or high-blast-radius
operations without verifiable, competence-amplified human step-up authorization:
1. Cryptographic Domain Separation: human approvers hold isolated 64-byte per-
   `(approver_id, epoch)` subkeys derived via RFC 5869 HKDF-SHA512 from a
   dedicated `human_root_secret` (completely separate from agent capability or
   swarm identity keys, so a compromised agent swarm can never self-approve),
   with broker-tracked `expires_at` ceilings preventing self-asserted TTL extensions.
2. Prompt-Injection-Sanitized Impact & Rollback Framing: `impact_summary` and
   `rollback_command` are sanitized via `sanitize_telemetry_text` and must retain
   meaningful character lengths post-sanitization.
3. Anti-Rubber-Stamp Invariants:
   - Minimum human review dwell time (`min_review_dwell_seconds`) enforced via
     monotonic clock so 0ms automated bot/script approvals fail closed.
   - Exact comprehension acknowledgement phrase binding
     (`"APPROVE <action_name> <tenant_id> <payload_sha256[:12]>"` / `"DENY ..."`).
   - Separation of Duties (`approver_id` cannot match requesting or calling agent
     `subject` case-insensitively on either `APPROVE` or `DENY`) and case-folded
     anti-Sybil dual-human control (`CRITICAL_IRREVERSIBLE` requires `>= 2`
     distinct human approvers).
   - Highest-precedence atomic human `DENY` veto (burns the challenge once under
     mutex and logs a single `HUMAN_ESCALATION_DENIED` entry even under 40-thread
     storms or prepended control-char `hsig1` payloads).
4. One-Time Challenge Ceremony & Single-Use `CryptoAgileKeyRing`-Sealed Receipt
   with post-ceremony approver revocation, epoch rotation, and agent token
   revocation checks on `verify_human_approval_receipt`.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from typing import Callable

from src.guards.wallet_shield import RateLimitExceededError, WalletShield
from src.resilience.offline_triage import sanitize_telemetry_text
from src.security.ai_firewall import (
    FirewallBlockedError,
    _is_forbidden_key,
    _precheck_json_nesting_depth,
)
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


HUMAN_RECEIPT_PURPOSE = "human:stepup-receipt-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_ACTION_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,96}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_DIGITS = frozenset("0123456789abcdef")
_EXPECTED_HSIG_HEADER_KEYS = frozenset(
    {
        "action_name",
        "approver_id",
        "b64_ack",
        "b64_rationale",
        "blast_radius_tier",
        "challenge_id",
        "decision",
        "epoch",
        "expires_at",
        "payload_sha256",
        "tenant_id",
    }
)


class HumanApprovalError(PermissionError):
    """Base fail-closed exception for all HumanEscalationGate violations."""


class HumanRubberStampBlockedError(HumanApprovalError):
    """Raised when dwell time or exact comprehension acknowledgement phrase fails."""


class HumanEscalationDeniedError(HumanApprovalError):
    """Raised when any human approver issues an explicit DENY veto."""


class HumanSybilApprovalError(HumanApprovalError):
    """Raised on duplicate approver identities or self-approval/self-deny by an agent subject."""


class HumanReceiptVerificationError(HumanApprovalError):
    """Raised when a downstream target rejects a forged, replayed, revoked, or mismatched receipt."""


class BlastRadiusTier(str, Enum):
    """Deterministic blast-radius classification governing required human controls."""

    READ_ONLY = "READ_ONLY"
    BOUNDED_WRITE = "BOUNDED_WRITE"
    HIGH_BLAST_RADIUS = "HIGH_BLAST_RADIUS"
    CRITICAL_IRREVERSIBLE = "CRITICAL_IRREVERSIBLE"

    @property
    def rank(self) -> int:
        if self == BlastRadiusTier.READ_ONLY:
            return 1
        if self == BlastRadiusTier.BOUNDED_WRITE:
            return 2
        if self == BlastRadiusTier.HIGH_BLAST_RADIUS:
            return 3
        return 4

    @property
    def default_min_approvers(self) -> int:
        if self == BlastRadiusTier.CRITICAL_IRREVERSIBLE:
            return 2
        if self == BlastRadiusTier.HIGH_BLAST_RADIUS:
            return 1
        return 0


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{name} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_action_name(value: object) -> str:
    if not isinstance(value, str) or not _ACTION_RE.match(value) or ".." in value:
        raise ValueError("action_name must match ^[A-Za-z0-9._:/-]{1,96}$ without '..'.")
    return value


def _validate_clean_utf8(value: object, name: str, *, min_len: int = 1, max_len: int = 512) -> str:
    if not isinstance(value, str) or len(value) < min_len or len(value) > max_len:
        raise ValueError(f"{name} must be a string of length {min_len}..{max_len}.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{name} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return value


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_canonical(token: str, label: str) -> bytes:
    if not isinstance(token, str) or not token or not _B64URL_RE.match(token):
        raise HumanApprovalError(f"Malformed base64url segment in {label}.")
    if len(token) % 4 == 1:
        raise HumanApprovalError(f"Invalid base64url length in {label}.")
    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise HumanApprovalError(f"Base64url decode failed in {label}.") from exc
    if _b64url_encode(decoded) != token:
        raise HumanApprovalError(f"Non-canonical base64url padding/trailing bits in {label}.")
    return decoded


def _validate_json_value_tree(root_obj: Mapping[str, object], *, max_depth: int = 12, max_nodes: int = 512) -> None:
    """Pre-serialization walk rejecting non-string dict keys (coercion collisions), dunders, and nested NULs."""
    stack: list[tuple[object, int]] = [(root_obj, 1)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"action_payload exceeds max nesting depth ({max_depth}).")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"action_payload exceeds max node count ({max_nodes}).")

        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise TypeError(f"action_payload mapping keys must be strict strings, got {type(k).__name__}.")
                if not k or "\x00" in k or _is_forbidden_key(k):
                    raise ValueError(f"Forbidden or NUL key '{k}' in action_payload.")
                try:
                    k.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError("action_payload key contains invalid UTF-8 surrogates.") from exc
                stack.append((v, depth + 1))
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                stack.append((item, depth + 1))
        elif isinstance(cur, str):
            if "\x00" in cur:
                raise ValueError("Null byte forbidden inside action_payload string value.")
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("action_payload string contains invalid UTF-8 surrogates.") from exc
        elif cur is None or isinstance(cur, bool) or isinstance(cur, int):
            continue
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ValueError("Non-finite float forbidden in action_payload.")
        else:
            raise TypeError(f"Unsupported value type '{type(cur).__name__}' in action_payload.")


def _canonicalize_action_payload(action_payload: Mapping[str, object]) -> tuple[str, str]:
    if not isinstance(action_payload, Mapping):
        raise TypeError("action_payload must be a mapping.")
    _validate_json_value_tree(action_payload, max_depth=12, max_nodes=512)

    try:
        raw_dump = json.dumps(dict(action_payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"action_payload must be strict finite JSON-serializable: {exc}") from exc

    encoded = raw_dump.encode("utf-8")
    if len(encoded) > 16_384:
        raise ValueError("action_payload exceeds 16384-byte limit.")
    try:
        _precheck_json_nesting_depth(raw_dump, 12)
    except FirewallBlockedError as exc:
        raise ValueError(str(exc)) from exc

    return raw_dump, hashlib.sha256(encoded).hexdigest()


def _derive_human_approver_subkey(
    *,
    human_root_secret: bytes,
    canonical_approver_id: str,
    epoch: int,
) -> bytes:
    salt = b"verifiable-swarm-kit-human-stepup-hkdf-sha512-v1"
    prk = hmac.new(salt, human_root_secret, hashlib.sha512).digest()
    parts = (canonical_approver_id, str(epoch))
    info = "|".join(f"{len(p)}:{p}" for p in parts).encode("ascii") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()


def _canonical_hsig_signing_input(
    *,
    b64_header: str,
    canonical_approver_id: str,
    epoch: int,
    expires_at: int,
    challenge_id: str,
    tenant_id: str,
    action_name: str,
    blast_radius_val: str,
    payload_sha256: str,
    decision: str,
    b64_ack: str,
    b64_rationale: str,
) -> bytes:
    fields = (
        "human-stepup-sig-v1",
        b64_header,
        canonical_approver_id,
        str(epoch),
        str(expires_at),
        challenge_id,
        tenant_id,
        action_name,
        blast_radius_val,
        payload_sha256,
        decision,
        b64_ack,
        b64_rationale,
    )
    return "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")


@dataclass(frozen=True)
class ApprovalChallenge:
    """Sanitized human step-up challenge bound to exact action & payload SHA-256."""

    challenge_id: str
    tenant_id: str
    requesting_subject: str
    requesting_token_id: str
    required_scope: str
    action_name: str
    blast_radius_tier: BlastRadiusTier
    payload_sha256: str
    sanitized_impact_summary: str
    sanitized_rollback_command: str
    expected_ack_phrase: str
    expected_deny_phrase: str
    required_approvers: int
    min_review_dwell_seconds: float
    issued_at: float
    expires_at: float


@dataclass(frozen=True)
class HumanApprovalReceipt:
    """Single-use `CryptoAgileKeyRing`-sealed human step-up authorization receipt."""

    challenge_id: str
    tenant_id: str
    requesting_subject: str
    action_name: str
    blast_radius_tier: BlastRadiusTier
    payload_sha256: str
    approvers: tuple[str, ...]
    audit_seq: int
    sealed_receipt: str


class HumanApproverCredential:
    """Isolated per-human signing credential (never holds `human_root_secret`)."""

    def __init__(
        self,
        *,
        approver_id: str,
        epoch: int,
        expires_at: int,
        derived_key: bytes,
    ) -> None:
        _validate_identifier(approver_id, "approver_id")
        if not _is_strict_int(epoch) or epoch <= 0:
            raise ValueError("epoch must be a positive integer.")
        if not _is_strict_int(expires_at) or expires_at <= 0:
            raise ValueError("expires_at must be a positive integer.")
        if not isinstance(derived_key, (bytes, bytearray)) or len(derived_key) != 64:
            raise ValueError("derived_key must be 64 bytes.")

        self._approver_id = approver_id
        self._canonical_id = approver_id.lower()
        self._epoch = epoch
        self._expires_at = expires_at
        self._derived_key = bytes(derived_key)

    @property
    def approver_id(self) -> str:
        return self._approver_id

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def expires_at(self) -> int:
        return self._expires_at

    def sign_decision(
        self,
        *,
        challenge: ApprovalChallenge,
        decision: str,
        typed_ack_phrase: str,
        rationale: str,
    ) -> str:
        """Sign an `hsig1.<b64_header>.<b64_mac>` human step-up approval or denial."""
        if not isinstance(challenge, ApprovalChallenge):
            raise TypeError("challenge must be an ApprovalChallenge.")
        if decision not in ("APPROVE", "DENY"):
            raise ValueError("decision must be 'APPROVE' or 'DENY'.")
        _validate_clean_utf8(typed_ack_phrase, "typed_ack_phrase", min_len=4, max_len=256)
        _validate_clean_utf8(rationale, "rationale", min_len=10, max_len=512)

        b64_ack = _b64url_encode(typed_ack_phrase.encode("utf-8"))
        b64_rationale = _b64url_encode(rationale.encode("utf-8"))
        header_doc = {
            "action_name": challenge.action_name,
            "approver_id": self._approver_id,
            "b64_ack": b64_ack,
            "b64_rationale": b64_rationale,
            "blast_radius_tier": challenge.blast_radius_tier.value,
            "challenge_id": challenge.challenge_id,
            "decision": decision,
            "epoch": self._epoch,
            "expires_at": self._expires_at,
            "payload_sha256": challenge.payload_sha256,
            "tenant_id": challenge.tenant_id,
        }
        canonical_header_bytes = json.dumps(header_doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64_header = _b64url_encode(canonical_header_bytes)
        sig_input = _canonical_hsig_signing_input(
            b64_header=b64_header,
            canonical_approver_id=self._canonical_id,
            epoch=self._epoch,
            expires_at=self._expires_at,
            challenge_id=challenge.challenge_id,
            tenant_id=challenge.tenant_id,
            action_name=challenge.action_name,
            blast_radius_val=challenge.blast_radius_tier.value,
            payload_sha256=challenge.payload_sha256,
            decision=decision,
            b64_ack=b64_ack,
            b64_rationale=b64_rationale,
        )
        mac = hmac.new(self._derived_key, sig_input, hashlib.sha512).digest()
        return f"hsig1.{b64_header}.{_b64url_encode(mac)}"


@dataclass(frozen=True)
class _VerifiedHumanSignature:
    approver_id: str
    canonical_approver_id: str
    epoch: int
    decision: str
    typed_ack_phrase: str
    rationale: str


class HumanEscalationGate:
    """Enforces anti-rubber-stamp human step-up & dual control for high-blast-radius actions."""

    MAX_CHALLENGE_TTL_SECONDS = 900
    MAX_APPROVER_CREDENTIAL_TTL_SECONDS = 3600
    MAX_ACTIVE_CHALLENGES_PER_TENANT = 64
    MAX_GLOBAL_ACTIVE_CHALLENGES = 512
    MAX_SIGNATURES_PER_CEREMONY = 16
    MAX_REPLAY_CACHE_SIZE = 4096

    def __init__(
        self,
        *,
        human_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        clock: Callable[[], float] = time.time,
        default_min_review_dwell_seconds: float = 2.0,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if not isinstance(human_root_secret, (bytes, bytearray)) or len(human_root_secret) < 64:
            raise ValueError("human_root_secret must be at least 64 random bytes.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if (
            isinstance(default_min_review_dwell_seconds, bool)
            or not isinstance(default_min_review_dwell_seconds, (int, float))
            or not math.isfinite(default_min_review_dwell_seconds)
            or default_min_review_dwell_seconds < 0.5
            or default_min_review_dwell_seconds > 300.0
        ):
            raise ValueError("default_min_review_dwell_seconds must be a finite number in 0.5..300.0.")
        if not isinstance(extra_secrets, Sequence) or isinstance(extra_secrets, (str, bytes)):
            raise TypeError("extra_secrets must be a sequence of strings.")

        self._human_root_secret = bytes(human_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._clock = clock
        self._default_dwell = float(default_min_review_dwell_seconds)

        self._lock = threading.Lock()
        self._last_clock: float = 0.0
        self._current_epoch: int = 1
        self._min_valid_epoch: int = 1
        self._registered_approvers: set[str] = set()
        self._approver_max_exp: dict[tuple[str, int], int] = {}
        self._revoked_approvers: set[str] = set()
        self._challenges: dict[str, ApprovalChallenge] = {}
        self._extra_secrets: set[str] = {s for s in extra_secrets if isinstance(s, str) and s}
        self._consumed_receipt_seqs: set[int] = set()
        self._evicted_seq_watermark: int = 0

    def register_sensitive_value(self, secret: str) -> None:
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be at least 8 characters.")
        with self._lock:
            self._extra_secrets.add(secret)

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("HumanEscalationGate clock returned invalid timestamp.")
        now = float(raw)
        if now < self._last_clock:
            return self._last_clock
        self._last_clock = now
        return now

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("HumanEscalationGate requires an ACTIVE key in CryptoAgileKeyRing.")

    def _sanitize(self, text: str) -> str:
        with self._lock:
            secrets_snap = tuple(self._extra_secrets)
        return sanitize_telemetry_text(text, extra_secrets=secrets_snap, max_chars=240)

    def _evict_expired_challenges_locked(self, now: float) -> None:
        expired = [cid for cid, ch in self._challenges.items() if now >= ch.expires_at]
        for cid in expired:
            del self._challenges[cid]

    def issue_human_credential(
        self,
        *,
        approver_id: str,
        ttl_seconds: int = 900,
    ) -> HumanApproverCredential:
        """Issue a short-TTL HKDF-isolated signing credential to a human operator."""
        _validate_identifier(approver_id, "approver_id")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_APPROVER_CREDENTIAL_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be in 1..{self.MAX_APPROVER_CREDENTIAL_TTL_SECONDS}.")
        canon = approver_id.lower()

        with self._lock:
            if canon in self._revoked_approvers:
                raise HumanApprovalError(f"Human approver '{approver_id}' is revoked.")
            now = self._monotonic_now_locked()
            epoch = self._current_epoch
            expires_at = int(math.floor(now)) + ttl_seconds
            self._registered_approvers.add(canon)
            prev_max = self._approver_max_exp.get((canon, epoch), 0)
            self._approver_max_exp[(canon, epoch)] = max(prev_max, expires_at)
            subkey = _derive_human_approver_subkey(
                human_root_secret=self._human_root_secret,
                canonical_approver_id=canon,
                epoch=epoch,
            )

        return HumanApproverCredential(
            approver_id=approver_id,
            epoch=epoch,
            expires_at=expires_at,
            derived_key=subkey,
        )

    def revoke_human_approver(self, approver_id: str) -> None:
        _validate_identifier(approver_id, "approver_id")
        with self._lock:
            self._revoked_approvers.add(approver_id.lower())

    def rotate_approver_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise ValueError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._current_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_epoch = self._current_epoch
            return self._current_epoch

    def requires_human_escalation(self, tier: BlastRadiusTier) -> bool:
        if not isinstance(tier, BlastRadiusTier):
            raise TypeError("tier must be a BlastRadiusTier.")
        return tier.rank >= BlastRadiusTier.HIGH_BLAST_RADIUS.rank

    def issue_approval_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        required_scope: str,
        action_name: str,
        action_payload: Mapping[str, object],
        blast_radius_tier: BlastRadiusTier,
        impact_summary: str,
        rollback_command: str,
        ttl_seconds: int = 300,
        min_approvers: int | None = None,
        min_review_dwell_seconds: float | None = None,
    ) -> ApprovalChallenge:
        """Authenticate agent token, sanitize prompt context, and mint a one-time human challenge."""
        _validate_clean_utf8(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_action_name(action_name)
        if not isinstance(blast_radius_tier, BlastRadiusTier):
            raise TypeError("blast_radius_tier must be a BlastRadiusTier.")
        if blast_radius_tier.rank < BlastRadiusTier.HIGH_BLAST_RADIUS.rank:
            raise ValueError("Human escalation challenges apply to HIGH_BLAST_RADIUS or CRITICAL_IRREVERSIBLE.")
        if not isinstance(impact_summary, str) or len(impact_summary.strip()) < 8 or len(impact_summary) > 1024:
            raise ValueError("impact_summary must be a non-empty string of 8..1024 chars.")
        if not isinstance(rollback_command, str) or len(rollback_command.strip()) < 4 or len(rollback_command) > 512:
            raise ValueError("rollback_command must be a non-empty string of 4..512 chars.")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_CHALLENGE_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be in 1..{self.MAX_CHALLENGE_TTL_SECONDS}.")

        tier_floor = blast_radius_tier.default_min_approvers
        if min_approvers is None:
            effective_approvers = tier_floor
        else:
            if not _is_strict_int(min_approvers) or min_approvers < tier_floor or min_approvers > 8:
                raise ValueError(f"min_approvers for {blast_radius_tier.value} must be an int in {tier_floor}..8.")
            effective_approvers = min_approvers

        if min_review_dwell_seconds is None:
            effective_dwell = self._default_dwell
        else:
            if (
                isinstance(min_review_dwell_seconds, bool)
                or not isinstance(min_review_dwell_seconds, (int, float))
                or not math.isfinite(min_review_dwell_seconds)
                or min_review_dwell_seconds < 0.5
                or min_review_dwell_seconds > 300.0
            ):
                raise ValueError("min_review_dwell_seconds must be a finite number in 0.5..300.0.")
            effective_dwell = float(min_review_dwell_seconds)

        # Layer 1: Authenticate agent token & required scope + verify tenant not kill-switched
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise HumanApprovalError(f"Kill-switch active for tenant '{claims.tenant_id}'; escalation blocked.")
        self._ensure_active_signing_key()

        _, payload_sha256 = _canonicalize_action_payload(action_payload)
        safe_impact = self._sanitize(impact_summary)
        safe_rollback = self._sanitize(rollback_command)
        # Re-enforce minimum meaningful character lengths AFTER stripping zero-width/markup/control padding!
        if len(safe_impact.strip()) < 8:
            raise ValueError("impact_summary must retain at least 8 meaningful characters after sanitization.")
        if len(safe_rollback.strip()) < 4:
            raise ValueError("rollback_command must retain at least 4 meaningful characters after sanitization.")

        expected_ack = f"APPROVE {action_name} {claims.tenant_id} {payload_sha256[:12]}"
        expected_deny = f"DENY {action_name} {claims.tenant_id} {payload_sha256[:12]}"
        challenge_id = f"hchal-{secrets.token_hex(16)}"

        with self._lock:
            now = self._monotonic_now_locked()
            self._evict_expired_challenges_locked(now)

            if float(claims.expires_at) <= now + effective_dwell:
                raise AuthorizationError(
                    "Agent capability token remaining TTL is shorter than required human review dwell time."
                )

            tenant_active = sum(1 for c in self._challenges.values() if c.tenant_id == claims.tenant_id)
            if tenant_active >= self.MAX_ACTIVE_CHALLENGES_PER_TENANT:
                raise RateLimitExceededError(
                    f"Tenant '{claims.tenant_id}' exceeded MAX_ACTIVE_CHALLENGES_PER_TENANT."
                )
            if len(self._challenges) >= self.MAX_GLOBAL_ACTIVE_CHALLENGES:
                raise RateLimitExceededError("Global active human challenge capacity reached.")

            expires_at = min(now + float(ttl_seconds), float(claims.expires_at))
            challenge = ApprovalChallenge(
                challenge_id=challenge_id,
                tenant_id=claims.tenant_id,
                requesting_subject=claims.subject,
                requesting_token_id=claims.token_id,
                required_scope=required_scope,
                action_name=action_name,
                blast_radius_tier=blast_radius_tier,
                payload_sha256=payload_sha256,
                sanitized_impact_summary=safe_impact,
                sanitized_rollback_command=safe_rollback,
                expected_ack_phrase=expected_ack,
                expected_deny_phrase=expected_deny,
                required_approvers=effective_approvers,
                min_review_dwell_seconds=effective_dwell,
                issued_at=now,
                expires_at=expires_at,
            )
            self._challenges[challenge_id] = challenge

        self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="HUMAN_CHALLENGE_ISSUED",
            details={
                "action_name": action_name,
                "blast_radius_tier": blast_radius_tier.value,
                "challenge_id": challenge_id,
                "payload_sha256": payload_sha256,
                "required_approvers": effective_approvers,
                "token_id": claims.token_id,
            },
        )
        return challenge

    def _verify_single_hsig(
        self,
        *,
        signed_envelope: str,
        challenge: ApprovalChallenge,
        now: float,
    ) -> _VerifiedHumanSignature:
        if not isinstance(signed_envelope, str) or signed_envelope.count(".") != 2:
            raise HumanApprovalError("Malformed hsig1 human signature envelope.")
        prefix, b64_header, b64_mac = signed_envelope.split(".")
        if prefix != "hsig1":
            raise HumanApprovalError("Unsupported human signature version prefix.")

        header_bytes = _b64url_decode_canonical(b64_header, "hsig1 header")
        mac_bytes = _b64url_decode_canonical(b64_mac, "hsig1 MAC")
        if len(mac_bytes) != 64:
            raise HumanApprovalError("Invalid HMAC-SHA512 digest length in hsig1.")

        def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for k, v in pairs:
                if k in out:
                    raise HumanApprovalError(f"Duplicate JSON key '{k}' in hsig1 header.")
                out[k] = v
            return out

        try:
            header_doc = json.loads(header_bytes.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
        except HumanApprovalError:
            raise
        except Exception as exc:
            raise HumanApprovalError("Malformed JSON in hsig1 header.") from exc

        if not isinstance(header_doc, dict) or set(header_doc.keys()) != _EXPECTED_HSIG_HEADER_KEYS:
            raise HumanApprovalError("hsig1 header keys do not match exact canonical schema.")
        canonical_reencoded = json.dumps(header_doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if canonical_reencoded != header_bytes:
            raise HumanApprovalError("Non-canonical JSON formatting in hsig1 header.")

        approver_id = header_doc["approver_id"]
        epoch = header_doc["epoch"]
        expires_at = header_doc["expires_at"]
        chal_id = header_doc["challenge_id"]
        tid = header_doc["tenant_id"]
        act = header_doc["action_name"]
        tier_val = header_doc["blast_radius_tier"]
        p_sha = header_doc["payload_sha256"]
        decision = header_doc["decision"]
        b64_ack = header_doc["b64_ack"]
        b64_rat = header_doc["b64_rationale"]

        if (
            not isinstance(approver_id, str)
            or not _ID_RE.match(approver_id)
            or not _is_strict_int(epoch)
            or epoch <= 0
            or not _is_strict_int(expires_at)
            or not isinstance(chal_id, str)
            or not isinstance(tid, str)
            or not isinstance(act, str)
            or not isinstance(tier_val, str)
            or not _is_canonical_sha256_hex(p_sha)
            or decision not in ("APPROVE", "DENY")
            or not isinstance(b64_ack, str)
            or not isinstance(b64_rat, str)
        ):
            raise HumanApprovalError("Invalid field types inside hsig1 header.")
        assert isinstance(epoch, int) and isinstance(expires_at, int) and isinstance(p_sha, str)

        canon_approver = approver_id.lower()
        with self._lock:
            is_registered = canon_approver in self._registered_approvers
            is_revoked = canon_approver in self._revoked_approvers
            min_epoch = self._min_valid_epoch
            cur_epoch = self._current_epoch
            max_issued_exp = self._approver_max_exp.get((canon_approver, epoch))
            subkey = _derive_human_approver_subkey(
                human_root_secret=self._human_root_secret,
                canonical_approver_id=canon_approver,
                epoch=epoch,
            )

        if not is_registered or max_issued_exp is None:
            raise HumanApprovalError(f"Unknown human approver '{approver_id}' or unissued epoch.")
        if is_revoked:
            raise HumanApprovalError(f"Human approver '{approver_id}' has been revoked.")
        if epoch < min_epoch or epoch > cur_epoch:
            raise HumanApprovalError(f"Human credential epoch {epoch} is outside valid range.")
        if expires_at > max_issued_exp:
            raise HumanApprovalError("hsig1 expires_at exceeds broker-issued credential ceiling.")
        if now >= float(expires_at):
            raise HumanApprovalError(f"Human credential for '{approver_id}' has expired.")

        expected_sig_input = _canonical_hsig_signing_input(
            b64_header=b64_header,
            canonical_approver_id=canon_approver,
            epoch=epoch,
            expires_at=expires_at,
            challenge_id=chal_id,
            tenant_id=tid,
            action_name=act,
            blast_radius_val=tier_val,
            payload_sha256=p_sha,
            decision=decision,
            b64_ack=b64_ack,
            b64_rationale=b64_rat,
        )
        expected_mac = hmac.new(subkey, expected_sig_input, hashlib.sha512).digest()
        if not hmac.compare_digest(mac_bytes, expected_mac):
            raise HumanApprovalError("hsig1 HMAC-SHA512 signature verification failed.")

        if (
            not hmac.compare_digest(chal_id.encode("utf-8"), challenge.challenge_id.encode("utf-8"))
            or not hmac.compare_digest(tid.encode("utf-8"), challenge.tenant_id.encode("utf-8"))
            or not hmac.compare_digest(act.encode("utf-8"), challenge.action_name.encode("utf-8"))
            or tier_val != challenge.blast_radius_tier.value
            or not hmac.compare_digest(p_sha.encode("ascii"), challenge.payload_sha256.encode("ascii"))
        ):
            raise HumanApprovalError("hsig1 statement does not match target ApprovalChallenge.")

        try:
            ack_phrase = _b64url_decode_canonical(b64_ack, "b64_ack").decode("utf-8")
            rationale = _b64url_decode_canonical(b64_rat, "b64_rationale").decode("utf-8")
            _validate_clean_utf8(ack_phrase, "typed_ack_phrase", min_len=4, max_len=256)
            _validate_clean_utf8(rationale, "rationale", min_len=10, max_len=512)
        except (UnicodeDecodeError, ValueError) as exc:
            # Convert ValueError to HumanApprovalError so malformed prepended hsig1 items never suppress honest vetoes!
            raise HumanApprovalError(f"Invalid ack/rationale inside hsig1: {exc}") from exc

        return _VerifiedHumanSignature(
            approver_id=approver_id,
            canonical_approver_id=canon_approver,
            epoch=epoch,
            decision=decision,
            typed_ack_phrase=ack_phrase,
            rationale=rationale,
        )

    def authorize_escalated_action(
        self,
        *,
        challenge_id: str,
        capability_token: str,
        expected_tenant_id: str,
        action_name: str,
        action_payload: Mapping[str, object],
        human_signatures: Sequence[str],
    ) -> HumanApprovalReceipt:
        """Verify agent token, dwell time, anti-rubber-stamp ack, dual-control quorum & zero DENY vetoes."""
        _validate_identifier(challenge_id, "challenge_id")
        _validate_clean_utf8(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_action_name(action_name)
        if (
            not isinstance(human_signatures, Sequence)
            or isinstance(human_signatures, (str, bytes, bytearray))
            or len(human_signatures) == 0
            or len(human_signatures) > self.MAX_SIGNATURES_PER_CEREMONY
        ):
            raise HumanApprovalError(
                f"human_signatures must be a non-empty sequence of 1..{self.MAX_SIGNATURES_PER_CEREMONY} strings."
            )

        # Authenticate caller tenant FIRST before probing challenge table
        caller_claims = self._policy.authenticate_tenant(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
        )
        if self._shield.is_kill_switch_active(caller_claims.tenant_id):
            raise HumanApprovalError("Emergency kill-switch active; human escalation execution blocked.")
        self._ensure_active_signing_key()

        _, actual_payload_sha256 = _canonicalize_action_payload(action_payload)

        with self._lock:
            now = self._monotonic_now_locked()
            self._evict_expired_challenges_locked(now)
            challenge = self._challenges.get(challenge_id)
            if challenge is None:
                raise HumanApprovalError(f"Unknown, expired, or already-consumed challenge '{challenge_id}'.")
            if not hmac.compare_digest(challenge.tenant_id.encode("utf-8"), caller_claims.tenant_id.encode("utf-8")):
                raise AuthorizationError("Cross-tenant challenge access denied.")

        # Re-verify required scope & originating token revocation
        if challenge.required_scope not in caller_claims.scopes:
            raise AuthorizationError(f"Caller token lacks required scope '{challenge.required_scope}'.")
        if self._policy.is_token_revoked(challenge.requesting_token_id):
            raise AuthorizationError("Originating challenge capability token has been revoked.")
        if challenge.action_name != action_name:
            raise HumanApprovalError("action_name does not match ApprovalChallenge.")
        if not hmac.compare_digest(actual_payload_sha256.encode("ascii"), challenge.payload_sha256.encode("ascii")):
            raise HumanApprovalError("action_payload SHA-256 diverges from ApprovalChallenge.")

        forbidden_self_subjects = {
            challenge.requesting_subject.lower(),
            caller_claims.subject.lower(),
        }

        # Scan ALL signatures so an authentic human DENY veto ALWAYS takes highest precedence,
        # atomically burns the challenge ONCE, and records a single HUMAN_ESCALATION_DENIED audit entry!
        verified_approvals: list[_VerifiedHumanSignature] = []
        first_verify_error: HumanApprovalError | None = None
        deny_sig: _VerifiedHumanSignature | None = None

        for raw_sig in human_signatures:
            try:
                vsig = self._verify_single_hsig(signed_envelope=raw_sig, challenge=challenge, now=now)
                if vsig.decision == "DENY":
                    if vsig.canonical_approver_id in forbidden_self_subjects:
                        if first_verify_error is None:
                            first_verify_error = HumanSybilApprovalError(
                                f"Separation-of-Duties violation: agent subject '{vsig.approver_id}' cannot self-DENY."
                            )
                        continue
                    if not hmac.compare_digest(
                        vsig.typed_ack_phrase.encode("utf-8"),
                        challenge.expected_deny_phrase.encode("utf-8"),
                    ):
                        if first_verify_error is None:
                            first_verify_error = HumanRubberStampBlockedError(
                                f"DENY typed_ack_phrase mismatch for '{vsig.approver_id}'."
                            )
                        continue
                    if deny_sig is None:
                        deny_sig = vsig
                else:
                    verified_approvals.append(vsig)
            except HumanApprovalError as exc:
                if first_verify_error is None:
                    first_verify_error = exc

        if deny_sig is not None:
            with self._lock:
                popped_deny = self._challenges.pop(challenge_id, None)
            if popped_deny is None:
                raise HumanApprovalError(f"Challenge '{challenge_id}' was concurrently consumed or expired.")
            self._audit.append(
                tenant_id=challenge.tenant_id,
                actor=deny_sig.approver_id,
                action="HUMAN_ESCALATION_DENIED",
                details={
                    "action_name": challenge.action_name,
                    "blast_radius_tier": challenge.blast_radius_tier.value,
                    "challenge_id": challenge_id,
                    "payload_sha256": challenge.payload_sha256,
                    "rationale": self._sanitize(deny_sig.rationale),
                },
            )
            raise HumanEscalationDeniedError(
                f"Human approver '{deny_sig.approver_id}' explicitly vetoed challenge '{challenge_id}'."
            )

        if first_verify_error is not None:
            raise first_verify_error

        # Anti-rubber-stamp dwell-time check (monotonic clock elapsed >= min_review_dwell_seconds)
        elapsed = now - challenge.issued_at
        if elapsed < challenge.min_review_dwell_seconds:
            raise HumanRubberStampBlockedError(
                f"Human review dwell time ({elapsed:.2f}s) is below anti-rubber-stamp minimum "
                f"({challenge.min_review_dwell_seconds:.2f}s)."
            )

        seen_approvers: dict[str, str] = {}
        approver_epochs: list[int] = []

        for vsig in verified_approvals:
            if vsig.canonical_approver_id in forbidden_self_subjects:
                raise HumanSybilApprovalError(
                    f"Separation-of-Duties violation: requesting subject '{vsig.approver_id}' cannot approve own action."
                )
            if vsig.canonical_approver_id in seen_approvers:
                raise HumanSybilApprovalError(
                    f"Duplicate human approver '{vsig.approver_id}' blocked (anti-Sybil dual control)."
                )
            if not hmac.compare_digest(
                vsig.typed_ack_phrase.encode("utf-8"),
                challenge.expected_ack_phrase.encode("utf-8"),
            ):
                raise HumanRubberStampBlockedError(
                    f"typed_ack_phrase mismatch for '{vsig.approver_id}'; exact comprehension phrase required."
                )
            seen_approvers[vsig.canonical_approver_id] = vsig.approver_id
            approver_epochs.append(vsig.epoch)

        if len(seen_approvers) < challenge.required_approvers:
            raise HumanApprovalError(
                f"Action '{action_name}' ({challenge.blast_radius_tier.value}) requires "
                f"{challenge.required_approvers} distinct human approver(s), got {len(seen_approvers)}."
            )

        # Atomically consume challenge_id (prevents 40-thread concurrent double-consumption!)
        with self._lock:
            popped = self._challenges.pop(challenge_id, None)
            if popped is None:
                raise HumanApprovalError(f"Challenge '{challenge_id}' was concurrently consumed or expired.")

        sorted_approvers = tuple(sorted(seen_approvers.values()))
        min_approver_epoch = min(approver_epochs)
        audit_entry = self._audit.append(
            tenant_id=challenge.tenant_id,
            actor=caller_claims.subject,
            action="HUMAN_ESCALATION_APPROVED",
            details={
                "action_name": challenge.action_name,
                "approvers": list(sorted_approvers),
                "blast_radius_tier": challenge.blast_radius_tier.value,
                "challenge_id": challenge_id,
                "dwell_seconds": round(elapsed, 3),
                "payload_sha256": challenge.payload_sha256,
                "token_id": caller_claims.token_id,
            },
        )

        receipt_doc = {
            "action_name": challenge.action_name,
            "approvers": list(sorted_approvers),
            "audit_entry_hash": audit_entry.entry_hash,
            "audit_seq": audit_entry.seq,
            "blast_radius_tier": challenge.blast_radius_tier.value,
            "caller_token_id": caller_claims.token_id,
            "challenge_id": challenge_id,
            "min_approver_epoch": min_approver_epoch,
            "payload_sha256": challenge.payload_sha256,
            "requesting_subject": caller_claims.subject,
            "requesting_token_id": challenge.requesting_token_id,
            "schema": "human-stepup-receipt-v1",
            "tenant_id": challenge.tenant_id,
        }
        sealed = self._keyring.seal(
            payload=json.dumps(receipt_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=HUMAN_RECEIPT_PURPOSE,
        )

        return HumanApprovalReceipt(
            challenge_id=challenge_id,
            tenant_id=challenge.tenant_id,
            requesting_subject=caller_claims.subject,
            action_name=challenge.action_name,
            blast_radius_tier=challenge.blast_radius_tier,
            payload_sha256=challenge.payload_sha256,
            approvers=sorted_approvers,
            audit_seq=audit_entry.seq,
            sealed_receipt=sealed,
        )

    def verify_human_approval_receipt(
        self,
        *,
        sealed_receipt: str,
        expected_tenant_id: str,
        expected_action_name: str,
        expected_action_payload: Mapping[str, object],
        min_blast_radius_tier: BlastRadiusTier = BlastRadiusTier.HIGH_BLAST_RADIUS,
        expected_requesting_subject: str | None = None,
        consume_once: bool = True,
    ) -> dict[str, object]:
        """Downstream protected-surface verification checking revocations, epochs, payload, and single use."""
        if not isinstance(consume_once, bool):
            raise ValueError("consume_once must be a bool.")
        if not isinstance(min_blast_radius_tier, BlastRadiusTier):
            raise TypeError("min_blast_radius_tier must be a BlastRadiusTier.")
        if expected_requesting_subject is not None and (
            not isinstance(expected_requesting_subject, str) or not expected_requesting_subject
        ):
            raise HumanReceiptVerificationError("expected_requesting_subject must be a non-empty string when provided.")
        if (
            not isinstance(sealed_receipt, str)
            or not sealed_receipt
            or not isinstance(expected_tenant_id, str)
            or not expected_tenant_id
            or not isinstance(expected_action_name, str)
            or not expected_action_name
        ):
            raise HumanReceiptVerificationError("Invalid parameters for verify_human_approval_receipt.")

        try:
            _, expected_sha256 = _canonicalize_action_payload(expected_action_payload)
        except (TypeError, ValueError) as exc:
            raise HumanReceiptVerificationError(f"Invalid expected_action_payload: {exc}") from exc

        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise HumanReceiptVerificationError("Emergency kill-switch active; human receipt rejected.")

        try:
            raw = self._keyring.open(envelope=sealed_receipt, expected_purpose=HUMAN_RECEIPT_PURPOSE)
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HumanReceiptVerificationError(f"Human receipt cryptographic verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "human-stepup-receipt-v1":
            raise HumanReceiptVerificationError("Malformed human approval receipt schema.")

        r_tid = doc.get("tenant_id")
        r_act = doc.get("action_name")
        r_sha = doc.get("payload_sha256")
        r_tier_str = doc.get("blast_radius_tier")
        r_seq = doc.get("audit_seq")
        r_apps = doc.get("approvers")
        r_min_ep = doc.get("min_approver_epoch")
        r_req_tok = doc.get("requesting_token_id")
        r_cal_tok = doc.get("caller_token_id")
        r_subj = doc.get("requesting_subject")

        if (
            not isinstance(r_tid, str)
            or not isinstance(r_act, str)
            or not _is_canonical_sha256_hex(r_sha)
            or r_tier_str not in {t.value for t in BlastRadiusTier}
            or not _is_strict_int(r_seq)
            or r_seq <= 0
            or not isinstance(r_apps, list)
            or not r_apps
            or not all(isinstance(a, str) and bool(_ID_RE.match(a)) for a in r_apps)
            or not _is_strict_int(r_min_ep)
            or r_min_ep <= 0
            or not isinstance(r_req_tok, str)
            or not r_req_tok
            or not isinstance(r_cal_tok, str)
            or not r_cal_tok
            or not isinstance(r_subj, str)
            or not r_subj
        ):
            raise HumanReceiptVerificationError("Invalid claim types inside human approval receipt.")
        assert (
            isinstance(r_sha, str)
            and isinstance(r_seq, int)
            and isinstance(r_tier_str, str)
            and isinstance(r_min_ep, int)
        )

        # Post-ceremony emergency revocation & epoch-invalidation checks
        if self._policy.is_token_revoked(r_req_tok) or self._policy.is_token_revoked(r_cal_tok):
            raise HumanReceiptVerificationError(
                "Agent capability token associated with human receipt has been revoked."
            )

        with self._lock:
            has_revoked_approver = any(a.lower() in self._revoked_approvers for a in r_apps)
            min_valid_epoch = self._min_valid_epoch
            cur_epoch = self._current_epoch

        if has_revoked_approver:
            raise HumanReceiptVerificationError("A human approver on this receipt has been revoked.")
        if r_min_ep < min_valid_epoch or r_min_ep > cur_epoch:
            raise HumanReceiptVerificationError(
                f"Human receipt approver epoch ({r_min_ep}) was invalidated by epoch rotation."
            )

        r_tier = BlastRadiusTier(r_tier_str)
        if r_tier.rank < min_blast_radius_tier.rank:
            raise HumanReceiptVerificationError(
                f"Receipt blast_radius_tier '{r_tier.value}' < required '{min_blast_radius_tier.value}'."
            )
        if len({a.lower() for a in r_apps}) < max(1, r_tier.default_min_approvers):
            raise HumanReceiptVerificationError("Receipt has insufficient distinct human approvers for its tier.")

        try:
            tid_ok = hmac.compare_digest(r_tid.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            act_ok = hmac.compare_digest(r_act.encode("utf-8"), expected_action_name.encode("utf-8"))
            subj_ok = (
                True
                if expected_requesting_subject is None
                else hmac.compare_digest(r_subj.encode("utf-8"), expected_requesting_subject.encode("utf-8"))
            )
        except UnicodeEncodeError as exc:
            raise HumanReceiptVerificationError("Invalid UTF-8 in expected parameters.") from exc

        if not tid_ok:
            raise HumanReceiptVerificationError("Human receipt tenant_id mismatch.")
        if not act_ok:
            raise HumanReceiptVerificationError("Human receipt action_name mismatch.")
        if not subj_ok:
            raise HumanReceiptVerificationError("Human receipt requesting_subject mismatch.")
        if not hmac.compare_digest(r_sha.encode("ascii"), expected_sha256.encode("ascii")):
            raise HumanReceiptVerificationError("Human receipt action_payload SHA-256 mismatch.")

        if consume_once:
            with self._lock:
                if r_seq <= self._evicted_seq_watermark or r_seq in self._consumed_receipt_seqs:
                    raise HumanReceiptVerificationError(f"Human receipt replay blocked for audit_seq={r_seq}.")
                self._consumed_receipt_seqs.add(r_seq)
                if len(self._consumed_receipt_seqs) > self.MAX_REPLAY_CACHE_SIZE:
                    lowest = min(self._consumed_receipt_seqs)
                    self._consumed_receipt_seqs.remove(lowest)
                    self._evicted_seq_watermark = max(self._evicted_seq_watermark, lowest)

        return doc
