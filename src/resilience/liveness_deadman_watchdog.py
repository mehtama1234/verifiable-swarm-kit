"""Phase 17 (North Star 8.0): Byzantine-Resilient Dead-Man's Switch, Anti-Precomputation Heartbeat Watchdog & Fencing-Ratcheted Orphan Takeover.

Solves three critical autonomous long-running swarm failure modes:
1. Pre-Computed Zombie Heartbeat Replay:
   - Requires `owner_agent_id` to be an active registered credential holder in `AgentIdentityBroker`.
   - Each heartbeat `k` must sign a server-issued one-time `challenge_nonce` bound to
     `proposal_id = "hb:<mission_id>:<k>"` via `AgentIdentityBroker` HKDF-SHA512 (`asig1`).
   - Because `challenge_nonce` for `k + 1` is minted *only after* `k` is verified and
     burned, a compromised or stalling agent CANNOT pre-sign future heartbeats!
2. Atomic Single-Winner Orphan Takeover + Distributed Split-Brain Fencing Ratchet:
   - Reuses a single epoch-scoped `pending_takeover_nonce` per `(mission_id, target_takeover_epoch)`
     and only consumes it upon valid SoD-compliant takeover (preventing `AgentIdentityBroker`
     global challenge-table exhaustion and rogue ticket-burn griefing!).
   - Enforces both agent AND capability-token Separation of Duties (`backup_agent != stalled_owner`,
     `backup_agent not in prior_failed_agents`, `backup_token != stalled_token`), caps
     `extend_max_mission_ms <= initial_max_mission_duration_ms`, ratchets distributed fencing
     epochs upward via `FencingTokenLeaseCoordinator.advance_fencing_epoch_floor`, and mints
     single-use `resilience:deadman-takeover-v1` proofs without self-quarantining recovering tenants!
3. Tenant-Isolated Constitutional Control-Plane Dead-Man's Auto-Containment:
   - Evaluates armed dead-man timers prior to every watchdog operation, forbids overwriting or
     disarming an already-armed/expired `switch_id`, and isolates ONLY the expired tenant's
     `WalletShield` kill-switch.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import math
import re
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.runtime.swarm_consensus import AttestationVerdict
from src.security.agent_identity import (
    AgentIdentityBroker,
    AgentIdentityError,
    AgentSigningCredential,
)
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


DEADMAN_TAKEOVER_PROOF_PURPOSE = "resilience:deadman-takeover-v1"

MAX_MISSIONS_PER_TENANT = 128
MAX_SWITCHES_PER_TENANT = 64
MAX_TRACKED_TENANTS = 256
MAX_TAKEOVERS_PER_MISSION = 8

_MISSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class LivenessWatchdogError(PermissionError):
    """Base fail-closed error for cryptographic heartbeat & dead-man liveness enforcement."""


class HeartbeatVerificationError(LivenessWatchdogError):
    """Raised when a worker heartbeat is forged, pre-computed, replayed, expired, or from a wrong actor."""


class MissionStillHealthyError(LivenessWatchdogError):
    """Raised when a backup agent attempts premature takeover of an active, non-expired mission."""


class MissionTakeoverConflictError(LivenessWatchdogError):
    """Raised on self-takeover, failed-agent ping-pong, concurrent race loss, or invalid takeover signature."""


class DeadManTakeoverProofError(LivenessWatchdogError):
    """Raised when a `resilience:deadman-takeover-v1` proof fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise DeadManTakeoverProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _validate_mission_id(value: object, label: str = "mission_id") -> str:
    if not isinstance(value, str) or not _MISSION_ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,40}}$ (colons forbidden).")
    return value


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValueError(f"{label} cannot contain ASCII control characters.")
        if unicodedata.category(ch) == "Cf":
            raise LivenessWatchdogError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _unquote_fixed_point(text: str, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _b64_invariants(raw: bytes) -> tuple[str, ...]:
    out: list[str] = []
    for pad in (b"", b"X", b"XX"):
        enc = base64.b64encode(pad + raw).decode("ascii")
        s = 0 if len(pad) == 0 else 4
        e = len(enc) - (4 if len(enc) % 4 != 0 or enc.endswith("=") else 0)
        core = enc[s:e]
        if len(core) >= 8:
            out.append(core)
            out.append(core.replace("+", "-").replace("/", "_"))
    return tuple(dict.fromkeys(out))


def _scan_watchdog_text(
    text: str,
    *,
    registered_secrets: Sequence[str],
    label: str,
) -> None:
    if any(unicodedata.category(ch) == "Cf" for ch in text):
        raise LivenessWatchdogError(f"Unicode format/BiDi character blocked in {label}.")
    unq = _unquote_fixed_point(text)
    if any(unicodedata.category(ch) == "Cf" for ch in unq):
        raise LivenessWatchdogError(f"URL-encoded Unicode format/BiDi character blocked in {label}.")
    nfkc = unicodedata.normalize("NFKC", unq)
    if (
        _detect_prompt_poisoning(text) is not None
        or _detect_prompt_poisoning(unq) is not None
        or _detect_prompt_poisoning(nfkc) is not None
    ):
        raise LivenessWatchdogError(f"Prompt-injection worm blocked in {label}.")

    no_ws = _WS_RE.sub("", nfkc)
    low_no_ws = no_ws.lower()
    hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
    b64_collapsed = _NON_B64_RE.sub("", no_ws)
    secret_bytes_list = [s.encode("utf-8") for s in registered_secrets]

    for spat in _HIGH_CONF_SECRET_PATTERNS:
        if spat.search(nfkc):
            raise LivenessWatchdogError(f"Credential pattern blocked in {label}.")
    for sec, sec_b in zip(registered_secrets, secret_bytes_list):
        if sec in text or sec in unq or sec in nfkc or sec in no_ws:
            raise LivenessWatchdogError(f"Registered runtime secret blocked in {label}.")
        sec_hex = sec_b.hex()
        if len(sec_hex) >= 10 and (
            sec_hex in low_no_ws
            or sec_hex[1:-1] in low_no_ws
            or sec_hex in hex_collapsed
            or sec_hex[1:-1] in hex_collapsed
        ):
            raise LivenessWatchdogError(f"Hex-encoded runtime secret blocked in {label}.")
        for bm in _b64_invariants(sec_b):
            if bm in no_ws or bm in b64_collapsed:
                raise LivenessWatchdogError(f"Base64-encoded runtime secret blocked in {label}.")

    b64_candidates = [m.group(0) for m in _B64_TOKEN_RE.finditer(no_ws)]
    if len(b64_collapsed) >= 12:
        if len(b64_collapsed) <= 8_192:
            b64_candidates.append(b64_collapsed)
        else:
            for offset in range(0, len(b64_collapsed), 4_096):
                b64_candidates.append(b64_collapsed[offset : offset + 8_192])

    for cand in b64_candidates:
        tok = cand.replace("-", "+").replace("_", "/")
        for trim in (0, 1, 2, 3):
            sub = tok[trim:]
            if len(sub) < 12:
                continue
            rem = len(sub) % 4
            if rem == 1:
                sub = sub[:-1]
            elif rem in (2, 3):
                sub = sub + ("=" * (4 - rem))
            try:
                dec = base64.b64decode(sub, validate=False)
            except Exception:
                continue
            if not dec:
                continue
            for sb in secret_bytes_list:
                if sb in dec:
                    raise LivenessWatchdogError(f"Decoded Base64 runtime secret blocked in {label}.")
            dec_text = dec.decode("utf-8", errors="ignore")
            if dec_text:
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(dec_text):
                        raise LivenessWatchdogError(f"Decoded Base64 credential pattern blocked in {label}.")
                if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                    raise LivenessWatchdogError(f"Decoded Base64 prompt worm blocked in {label}.")


class MissionWatchStatus(Enum):
    """Lifecycle status of a watched long-running autonomous mission."""

    ACTIVE = "ACTIVE"
    COMPLETED = "COMPLETED"


@dataclass(frozen=True)
class WatchedMissionHandle:
    """Immutable snapshot of a watched mission and its current single-use heartbeat challenge."""

    tenant_id: str
    mission_id: str
    mission_tag: str
    owner_agent_id: str
    owner_token_id: str
    heartbeat_seq: int
    expected_next_seq: int
    next_challenge_nonce: str
    last_checkpoint_sha256: str
    mission_context_sha256: str
    lease_deadline_ms: int
    max_mission_deadline_ms: int
    takeover_epoch: int
    fencing_epoch_floor: int
    status: MissionWatchStatus


@dataclass(frozen=True)
class TakeoverChallengeTicket:
    """One-time takeover challenge issued only once a watched mission is proven orphaned."""

    tenant_id: str
    mission_id: str
    orphan_reason: str
    stalled_owner_agent_id: str
    target_takeover_epoch: int
    challenge_nonce: str
    last_checkpoint_sha256: str
    mission_context_sha256: str


@dataclass(frozen=True)
class OrphanMissionTakeoverOutcome:
    """Cryptographically proven single-winner failover outcome with ratcheted fencing epoch."""

    tenant_id: str
    mission_id: str
    previous_owner_agent_id: str
    new_owner_agent_id: str
    orphan_reason: str
    takeover_epoch: int
    ratcheted_fencing_epoch: int
    resumed_from_checkpoint_sha256: str
    updated_mission: WatchedMissionHandle
    audit_seq: int
    sealed_takeover_proof: str


@dataclass(frozen=True)
class ArmedDeadManSwitch:
    """Tenant-isolated constitutional control-plane dead-man auto-containment timer."""

    tenant_id: str
    switch_id: str
    window_ms: int
    armed_at_ms: int
    expires_at_ms: int
    tripped: bool


def sign_mission_heartbeat_attestation(
    *,
    credential: AgentSigningCredential,
    mission_id: str,
    heartbeat_seq: int,
    challenge_nonce: str,
    checkpoint_sha256: str,
    mission_context_sha256: str,
) -> str:
    """Helper for an active mission worker to sign a non-precomputable HKDF heartbeat pulse."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    _validate_mission_id(mission_id)
    if not _is_strict_int(heartbeat_seq) or heartbeat_seq < 1:
        raise ValueError("heartbeat_seq must be a positive integer.")
    return credential.sign_proposal_attestation(
        proposal_id=f"hb:{mission_id}:{heartbeat_seq}",
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=checkpoint_sha256,
        proof_bundle_sha256=mission_context_sha256,
        challenge_nonce=challenge_nonce,
        evidence_summary=f"Mission {mission_id} liveness pulse seq={heartbeat_seq}.",
    )


def sign_orphan_takeover_attestation(
    *,
    credential: AgentSigningCredential,
    mission_id: str,
    target_takeover_epoch: int,
    challenge_nonce: str,
    last_checkpoint_sha256: str,
    mission_context_sha256: str,
) -> str:
    """Helper for a backup agent to sign an HKDF failover takeover attestation."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    _validate_mission_id(mission_id)
    if not _is_strict_int(target_takeover_epoch) or target_takeover_epoch < 1:
        raise ValueError("target_takeover_epoch must be a positive integer.")
    return credential.sign_proposal_attestation(
        proposal_id=f"takeover:{mission_id}:{target_takeover_epoch}",
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=last_checkpoint_sha256,
        proof_bundle_sha256=mission_context_sha256,
        challenge_nonce=challenge_nonce,
        evidence_summary=f"Orphan mission {mission_id} failover claim epoch={target_takeover_epoch}.",
    )


@dataclass
class _MutableMissionRecord:
    tenant_id: str
    mission_id: str
    mission_tag: str
    owner_agent_id: str
    canonical_owner_agent_id: str
    owner_token_id: str
    heartbeat_timeout_ms: int
    initial_max_mission_duration_ms: int
    heartbeat_seq: int
    expected_next_seq: int
    next_challenge_nonce: str
    last_checkpoint_sha256: str
    mission_context_sha256: str
    lease_deadline_ms: int
    max_mission_deadline_ms: int
    takeover_epoch: int
    fencing_epoch_floor: int
    prior_failed_canonical_agents: set[str]
    prior_failed_token_ids: set[str]
    pending_takeover_nonce: tuple[int, str] | None
    status: MissionWatchStatus

    def to_handle(self) -> WatchedMissionHandle:
        return WatchedMissionHandle(
            tenant_id=self.tenant_id,
            mission_id=self.mission_id,
            mission_tag=self.mission_tag,
            owner_agent_id=self.owner_agent_id,
            owner_token_id=self.owner_token_id,
            heartbeat_seq=self.heartbeat_seq,
            expected_next_seq=self.expected_next_seq,
            next_challenge_nonce=self.next_challenge_nonce,
            last_checkpoint_sha256=self.last_checkpoint_sha256,
            mission_context_sha256=self.mission_context_sha256,
            lease_deadline_ms=self.lease_deadline_ms,
            max_mission_deadline_ms=self.max_mission_deadline_ms,
            takeover_epoch=self.takeover_epoch,
            fencing_epoch_floor=self.fencing_epoch_floor,
            status=self.status,
        )


class CryptographicDeadManWatchdog:
    """Challenge-bound heartbeat liveness monitor, fencing-ratcheted orphan failover & dead-man switch."""

    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 2

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        fencing_epoch_provider: Callable[[str], int] | None = None,
        fencing_epoch_ratchet: Callable[[str, int], int] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(identity_broker, AgentIdentityBroker):
            raise TypeError("identity_broker must be an AgentIdentityBroker.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if fencing_epoch_provider is not None and not callable(fencing_epoch_provider):
            raise TypeError("fencing_epoch_provider must be callable or None.")
        if fencing_epoch_ratchet is not None and not callable(fencing_epoch_ratchet):
            raise TypeError("fencing_epoch_ratchet must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._fencing_provider = fencing_epoch_provider
        self._fencing_ratchet = fencing_epoch_ratchet
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._missions: OrderedDict[str, OrderedDict[str, _MutableMissionRecord]] = OrderedDict()
        self._switches: OrderedDict[str, OrderedDict[str, ArmedDeadManSwitch]] = OrderedDict()
        self._tenant_fencing_floor: dict[str, int] = {}
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be logged inside mission tags or switch IDs."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _monotonic_now_ms_locked(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        now_ms = int(float(raw) * 1000)
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicDeadManWatchdog requires an ACTIVE key in CryptoAgileKeyRing.")

    def _burn_nonce_quietly(self, nonce: str, proposal_id: str) -> None:
        try:
            self._identity.consume_challenge_nonce(
                expected_challenge_nonce=nonce,
                expected_proposal_id=proposal_id,
            )
        except AgentIdentityError:
            pass

    def _orphan_reason_locked(self, rec: _MutableMissionRecord, now_ms: int) -> str | None:
        if rec.status != MissionWatchStatus.ACTIVE:
            return None
        if self._identity.is_agent_revoked(rec.owner_agent_id):
            return "OWNER_AGENT_REVOKED"
        if self._policy.is_token_revoked(rec.owner_token_id):
            return "OWNER_TOKEN_REVOKED"
        if now_ms >= rec.lease_deadline_ms:
            return "HEARTBEAT_LEASE_EXPIRED"
        if now_ms >= rec.max_mission_deadline_ms:
            return "MAX_MISSION_WALLCLOCK_EXPIRED"
        return None

    def evaluate_deadman_switches(self, tenant_id: str) -> tuple[str, ...]:
        """Inspect armed switches for `tenant_id` and atomically trip tenant kill-switch on any expiry."""
        _validate_tenant_id(tenant_id, "tenant_id")
        newly_tripped: list[str] = []
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            s_map = self._switches.get(tenant_id)
            if not s_map:
                return ()
            for sid, sw in list(s_map.items()):
                if not sw.tripped and now_ms >= sw.expires_at_ms:
                    s_map[sid] = ArmedDeadManSwitch(
                        tenant_id=sw.tenant_id,
                        switch_id=sw.switch_id,
                        window_ms=sw.window_ms,
                        armed_at_ms=sw.armed_at_ms,
                        expires_at_ms=sw.expires_at_ms,
                        tripped=True,
                    )
                    newly_tripped.append(sid)

        if newly_tripped:
            self._shield.trip_kill_switch(tenant_id)
            for sid in newly_tripped:
                self._audit.append(
                    tenant_id=tenant_id,
                    actor="deadman-watchdog",
                    action="DEADMAN_CONTAINMENT_TRIPPED",
                    details={"switch_id": sid},
                )
        return tuple(newly_tripped)

    def _authorize_and_enforce_deadman(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        required_scope: str,
    ):
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if "|" in claims.tenant_id:
            raise ValueError("Authorized tenant_id cannot contain '|'.")
        # Always evaluate armed dead-man switches BEFORE checking `is_kill_switch_active`!
        self.evaluate_deadman_switches(claims.tenant_id)
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        return claims

    def start_watched_mission(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        mission_tag: str,
        owner_agent_id: str,
        initial_checkpoint_sha256: str,
        heartbeat_timeout_ms: int = 10_000,
        max_mission_duration_ms: int = 60_000,
        required_scope: str = "watchdog:start",
    ) -> WatchedMissionHandle:
        """Start a tenant-isolated watched mission with a registered non-revoked worker & initial challenge nonce."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(mission_id)
        _validate_id(mission_tag, "mission_tag")
        _validate_id(owner_agent_id, "owner_agent_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_hex64(initial_checkpoint_sha256):
            raise ValueError("initial_checkpoint_sha256 must be 64 lowercase hex chars.")
        if not _is_strict_int(heartbeat_timeout_ms) or heartbeat_timeout_ms < 100 or heartbeat_timeout_ms > 300_000:
            raise ValueError("heartbeat_timeout_ms must be an integer in [100, 300_000].")
        if (
            not _is_strict_int(max_mission_duration_ms)
            or max_mission_duration_ms < heartbeat_timeout_ms
            or max_mission_duration_ms > 3_600_000
        ):
            raise ValueError("max_mission_duration_ms must be an integer in [heartbeat_timeout_ms, 3_600_000].")

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            if not self._identity.is_agent_registered(owner_agent_id):
                raise LivenessWatchdogError(
                    f"Cannot start mission: owner_agent_id '{owner_agent_id}' is unregistered or revoked in AgentIdentityBroker."
                )

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_watchdog_text(
                f"{mission_id} {mission_tag} {owner_agent_id}",
                registered_secrets=secrets_snap,
                label=f"mission '{mission_id}'",
            )

            prov_fence = 0 if self._fencing_provider is None else int(self._fencing_provider(claims.tenant_id))
            ctx_fields = ("vsk-mission-ctx-v1", claims.tenant_id, mission_id, mission_tag)
            ctx_sha = hashlib.sha256("|".join(f"{len(f)}:{f}" for f in ctx_fields).encode("utf-8")).hexdigest()

            stale_nonces_to_burn: list[tuple[str, str]] = []
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._missions.get(claims.tenant_id)
                if t_map is None:
                    if len(self._missions) >= MAX_TRACKED_TENANTS:
                        raise LivenessWatchdogError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._missions[claims.tenant_id] = t_map

                if mission_id in t_map:
                    raise LivenessWatchdogError(f"Mission '{mission_id}' already exists for tenant '{claims.tenant_id}'.")
                if len(t_map) >= MAX_MISSIONS_PER_TENANT:
                    reclaimable_ids = [
                        mid
                        for mid, r in t_map.items()
                        if r.status == MissionWatchStatus.COMPLETED
                        or now_ms >= (r.max_mission_deadline_ms + r.heartbeat_timeout_ms)
                        or r.takeover_epoch >= MAX_TAKEOVERS_PER_MISSION
                    ]
                    for mid in reclaimable_ids:
                        evicted = t_map.pop(mid, None)
                        if evicted is not None and evicted.status == MissionWatchStatus.ACTIVE:
                            stale_nonces_to_burn.append(
                                (evicted.next_challenge_nonce, f"hb:{evicted.mission_id}:{evicted.expected_next_seq}")
                            )
                            if evicted.pending_takeover_nonce is not None:
                                tep, tnonce = evicted.pending_takeover_nonce
                                stale_nonces_to_burn.append((tnonce, f"takeover:{evicted.mission_id}:{tep}"))
                    if len(t_map) >= MAX_MISSIONS_PER_TENANT:
                        raise LivenessWatchdogError(f"Per-tenant mission limit ({MAX_MISSIONS_PER_TENANT}) reached.")

            for n_val, p_id in stale_nonces_to_burn:
                self._burn_nonce_quietly(n_val, p_id)

            ttl_sec = min(900, max(2, (heartbeat_timeout_ms + 1999) // 1000))
            first_nonce = self._identity.issue_challenge_nonce(
                proposal_id=f"hb:{mission_id}:1",
                ttl_seconds=ttl_sec,
            )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map2 = self._missions.setdefault(claims.tenant_id, OrderedDict())
                if mission_id in t_map2 or len(t_map2) >= MAX_MISSIONS_PER_TENANT:
                    self._burn_nonce_quietly(first_nonce, f"hb:{mission_id}:1")
                    raise LivenessWatchdogError(f"Concurrent mission conflict on '{mission_id}'.")

                cur_fence = max(self._tenant_fencing_floor.get(claims.tenant_id, 0), prov_fence)
                self._tenant_fencing_floor[claims.tenant_id] = cur_fence

                rec = _MutableMissionRecord(
                    tenant_id=claims.tenant_id,
                    mission_id=mission_id,
                    mission_tag=mission_tag,
                    owner_agent_id=owner_agent_id,
                    canonical_owner_agent_id=owner_agent_id.lower(),
                    owner_token_id=claims.token_id,
                    heartbeat_timeout_ms=heartbeat_timeout_ms,
                    initial_max_mission_duration_ms=max_mission_duration_ms,
                    heartbeat_seq=0,
                    expected_next_seq=1,
                    next_challenge_nonce=first_nonce,
                    last_checkpoint_sha256=initial_checkpoint_sha256,
                    mission_context_sha256=ctx_sha,
                    lease_deadline_ms=now_ms + heartbeat_timeout_ms,
                    max_mission_deadline_ms=now_ms + max_mission_duration_ms,
                    takeover_epoch=0,
                    fencing_epoch_floor=cur_fence,
                    prior_failed_canonical_agents=set(),
                    prior_failed_token_ids=set(),
                    pending_takeover_nonce=None,
                    status=MissionWatchStatus.ACTIVE,
                )
                t_map2[mission_id] = rec
                handle = rec.to_handle()

            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="WATCHDOG_MISSION_STARTED",
                details={
                    "fencing_epoch_floor": handle.fencing_epoch_floor,
                    "heartbeat_timeout_ms": heartbeat_timeout_ms,
                    "initial_checkpoint_sha256": initial_checkpoint_sha256,
                    "max_mission_duration_ms": max_mission_duration_ms,
                    "mission_id": mission_id,
                    "mission_tag": mission_tag,
                    "owner_agent_id": owner_agent_id,
                },
            )
            settle(self.OP_COST_MICROS)
            return handle

    def record_authenticated_heartbeat(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        checkpoint_sha256: str,
        signed_heartbeat_attestation: str,
        required_scope: str = "watchdog:heartbeat",
    ) -> WatchedMissionHandle:
        """Verify non-precomputable HKDF heartbeat signature, consume current nonce, and issue next nonce."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(mission_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_hex64(checkpoint_sha256):
            raise ValueError("checkpoint_sha256 must be 64 lowercase hex chars.")
        if not isinstance(signed_heartbeat_attestation, str) or not signed_heartbeat_attestation:
            raise ValueError("signed_heartbeat_attestation must be a non-empty string.")

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if rec is None:
                    raise HeartbeatVerificationError(f"Unknown mission '{mission_id}' for tenant '{claims.tenant_id}'.")
                if rec.status != MissionWatchStatus.ACTIVE:
                    raise HeartbeatVerificationError(f"Mission '{mission_id}' is no longer ACTIVE.")
                if not hmac.compare_digest(rec.owner_token_id.encode("utf-8"), claims.token_id.encode("utf-8")):
                    raise HeartbeatVerificationError(
                        "Heartbeat must be presented by the exact capability token_id currently owning the mission!"
                    )
                orphan = self._orphan_reason_locked(rec, now_ms)
                if orphan is not None:
                    raise HeartbeatVerificationError(
                        f"Mission '{mission_id}' liveness lease already expired/orphaned ({orphan})!"
                    )
                exp_seq = rec.expected_next_seq
                exp_nonce = rec.next_challenge_nonce
                exp_owner_canon = rec.canonical_owner_agent_id
                exp_ctx_sha = rec.mission_context_sha256
                hb_timeout = rec.heartbeat_timeout_ms
                max_dl = rec.max_mission_deadline_ms

            prop_id = f"hb:{mission_id}:{exp_seq}"
            try:
                att = self._identity.verify_agent_attestation(
                    signed_attestation=signed_heartbeat_attestation,
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=exp_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise HeartbeatVerificationError(f"Heartbeat HKDF signature verification failed: {exc}") from exc

            if (
                att.canonical_agent_id != exp_owner_canon
                or att.verdict != AttestationVerdict.APPROVE
                or not hmac.compare_digest(att.artifact_sha256.encode("ascii"), checkpoint_sha256.encode("ascii"))
                or not hmac.compare_digest(att.proof_bundle_sha256.encode("ascii"), exp_ctx_sha.encode("ascii"))
            ):
                raise HeartbeatVerificationError("Heartbeat attestation agent/checkpoint/context mismatch!")

            try:
                self._identity.consume_challenge_nonce(
                    expected_challenge_nonce=exp_nonce,
                    expected_proposal_id=prop_id,
                )
            except AgentIdentityError as exc:
                raise HeartbeatVerificationError(f"Heartbeat challenge_nonce already consumed: {exc}") from exc

            ttl_sec = min(900, max(2, (hb_timeout + 1999) // 1000))
            next_nonce = self._identity.issue_challenge_nonce(
                proposal_id=f"hb:{mission_id}:{exp_seq + 1}",
                ttl_seconds=ttl_sec,
            )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec2 = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if (
                    rec2 is None
                    or rec2.status != MissionWatchStatus.ACTIVE
                    or rec2.expected_next_seq != exp_seq
                    or self._orphan_reason_locked(rec2, now_ms) is not None
                ):
                    self._burn_nonce_quietly(next_nonce, f"hb:{mission_id}:{exp_seq + 1}")
                    raise HeartbeatVerificationError("Concurrent takeover or expiry invalidated heartbeat commit!")

                rec2.heartbeat_seq = exp_seq
                rec2.expected_next_seq = exp_seq + 1
                rec2.next_challenge_nonce = next_nonce
                rec2.last_checkpoint_sha256 = checkpoint_sha256
                rec2.lease_deadline_ms = min(max_dl, now_ms + hb_timeout)
                updated_handle = rec2.to_handle()

            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="WATCHDOG_HEARTBEAT_VERIFIED",
                details={
                    "checkpoint_sha256": checkpoint_sha256,
                    "heartbeat_seq": exp_seq,
                    "lease_deadline_ms": updated_handle.lease_deadline_ms,
                    "mission_id": mission_id,
                    "owner_agent_id": updated_handle.owner_agent_id,
                },
            )
            settle(1)
            return updated_handle

    def complete_watched_mission(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        final_checkpoint_sha256: str,
        required_scope: str = "watchdog:heartbeat",
    ) -> WatchedMissionHandle:
        """Mark an active, non-expired mission COMPLETED by its active owner and burn its pending nonce."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(mission_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_hex64(final_checkpoint_sha256):
            raise ValueError("final_checkpoint_sha256 must be 64 lowercase hex chars.")

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if rec is None or rec.status != MissionWatchStatus.ACTIVE:
                    raise LivenessWatchdogError(f"Mission '{mission_id}' is not ACTIVE.")
                if not hmac.compare_digest(rec.owner_token_id.encode("utf-8"), claims.token_id.encode("utf-8")):
                    raise LivenessWatchdogError("Only the active mission owner token can complete the mission.")
                orphan = self._orphan_reason_locked(rec, now_ms)
                if orphan is not None:
                    raise LivenessWatchdogError(f"Cannot complete orphaned/expired mission ({orphan})!")
                old_nonce = rec.next_challenge_nonce
                old_seq = rec.expected_next_seq
                pend_tk = rec.pending_takeover_nonce
                rec.pending_takeover_nonce = None
                rec.last_checkpoint_sha256 = final_checkpoint_sha256
                rec.status = MissionWatchStatus.COMPLETED
                done_handle = rec.to_handle()

            self._burn_nonce_quietly(old_nonce, f"hb:{mission_id}:{old_seq}")
            if pend_tk is not None:
                self._burn_nonce_quietly(pend_tk[1], f"takeover:{mission_id}:{pend_tk[0]}")
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="WATCHDOG_MISSION_COMPLETED",
                details={"final_checkpoint_sha256": final_checkpoint_sha256, "mission_id": mission_id},
            )
            settle(1)
            return done_handle

    def prepare_orphan_takeover_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        required_scope: str = "watchdog:takeover",
    ) -> TakeoverChallengeTicket:
        """Verify mission is genuinely orphaned and return a bounded single-per-epoch takeover challenge nonce."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(mission_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if rec is None:
                    raise LivenessWatchdogError(f"Unknown mission '{mission_id}' for tenant '{claims.tenant_id}'.")
                if rec.status != MissionWatchStatus.ACTIVE:
                    raise MissionTakeoverConflictError(f"Mission '{mission_id}' is already COMPLETED.")
                reason = self._orphan_reason_locked(rec, now_ms)
                if reason is None:
                    raise MissionStillHealthyError(
                        f"Mission '{mission_id}' is still healthy (deadline={rec.lease_deadline_ms}, now={now_ms})!"
                    )
                if rec.takeover_epoch >= MAX_TAKEOVERS_PER_MISSION:
                    raise MissionTakeoverConflictError(
                        f"Mission '{mission_id}' reached MAX_TAKEOVERS_PER_MISSION={MAX_TAKEOVERS_PER_MISSION}!"
                    )
                target_ep = rec.takeover_epoch + 1
                stalled_owner = rec.owner_agent_id
                last_cp = rec.last_checkpoint_sha256
                ctx_sha = rec.mission_context_sha256
                cached = rec.pending_takeover_nonce

            prop_id = f"takeover:{mission_id}:{target_ep}"
            if (
                cached is not None
                and cached[0] == target_ep
                and self._identity.is_challenge_nonce_active(
                    challenge_nonce=cached[1],
                    expected_proposal_id=prop_id,
                )
            ):
                nonce = cached[1]
            else:
                fresh_nonce = self._identity.issue_challenge_nonce(
                    proposal_id=prop_id,
                    ttl_seconds=120,
                )
                with self._lock:
                    rec2 = self._missions.get(claims.tenant_id, {}).get(mission_id)
                    if rec2 is None or rec2.status != MissionWatchStatus.ACTIVE or rec2.takeover_epoch + 1 != target_ep:
                        self._burn_nonce_quietly(fresh_nonce, prop_id)
                        raise MissionTakeoverConflictError("Concurrent mission state transition during takeover prepare.")
                    if (
                        rec2.pending_takeover_nonce is not None
                        and rec2.pending_takeover_nonce[0] == target_ep
                        and self._identity.is_challenge_nonce_active(
                            challenge_nonce=rec2.pending_takeover_nonce[1],
                            expected_proposal_id=prop_id,
                        )
                    ):
                        nonce = rec2.pending_takeover_nonce[1]
                        self._burn_nonce_quietly(fresh_nonce, prop_id)
                    else:
                        rec2.pending_takeover_nonce = (target_ep, fresh_nonce)
                        nonce = fresh_nonce

            settle(1)
            return TakeoverChallengeTicket(
                tenant_id=claims.tenant_id,
                mission_id=mission_id,
                orphan_reason=reason,
                stalled_owner_agent_id=stalled_owner,
                target_takeover_epoch=target_ep,
                challenge_nonce=nonce,
                last_checkpoint_sha256=last_cp,
                mission_context_sha256=ctx_sha,
            )

    def claim_orphaned_mission(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        challenge_ticket: TakeoverChallengeTicket,
        signed_takeover_attestation: str,
        extend_max_mission_ms: int | None = None,
        required_scope: str = "watchdog:takeover",
    ) -> OrphanMissionTakeoverOutcome:
        """Atomically elect a single SoD-compliant backup agent & token, ratchet fencing epoch, and seal proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(mission_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(challenge_ticket, TakeoverChallengeTicket):
            raise TypeError("challenge_ticket must be a TakeoverChallengeTicket.")
        if not isinstance(signed_takeover_attestation, str) or not signed_takeover_attestation:
            raise ValueError("signed_takeover_attestation must be a non-empty string.")
        if extend_max_mission_ms is not None and (
            not _is_strict_int(extend_max_mission_ms) or extend_max_mission_ms < 100 or extend_max_mission_ms > 3_600_000
        ):
            raise ValueError("extend_max_mission_ms must be an integer in [100, 3_600_000] or None.")

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        if challenge_ticket.tenant_id != claims.tenant_id or challenge_ticket.mission_id != mission_id:
            raise MissionTakeoverConflictError("TakeoverChallengeTicket tenant/mission mismatch.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            prop_id = f"takeover:{mission_id}:{challenge_ticket.target_takeover_epoch}"
            try:
                att = self._identity.verify_agent_attestation(
                    signed_attestation=signed_takeover_attestation,
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_ticket.challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise MissionTakeoverConflictError(f"Takeover HKDF attestation invalid: {exc}") from exc

            # IMPORTANT: Do NOT burn the shared epoch takeover nonce on invalid/unauthorized attempts
            # so a rogue caller cannot grief legitimate backup workers or fill AgentIdentityBroker tombstones!
            if att.verdict != AttestationVerdict.APPROVE:
                raise MissionTakeoverConflictError("Takeover attestation verdict was not APPROVE.")

            prov_fence = 0 if self._fencing_provider is None else int(self._fencing_provider(claims.tenant_id))

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if rec is None or rec.status != MissionWatchStatus.ACTIVE:
                    raise MissionTakeoverConflictError(f"Mission '{mission_id}' is not ACTIVE for takeover.")

                live_reason = self._orphan_reason_locked(rec, now_ms)
                if live_reason is None:
                    raise MissionStillHealthyError(
                        f"Mission '{mission_id}' recovered before takeover commit (race rejected)!"
                    )
                if (
                    rec.takeover_epoch + 1 != challenge_ticket.target_takeover_epoch
                    or rec.takeover_epoch >= MAX_TAKEOVERS_PER_MISSION
                ):
                    raise MissionTakeoverConflictError(
                        f"Mission '{mission_id}' takeover epoch {challenge_ticket.target_takeover_epoch} already claimed!"
                    )
                if (
                    not hmac.compare_digest(
                        att.artifact_sha256.encode("ascii"),
                        rec.last_checkpoint_sha256.encode("ascii"),
                    )
                    or not hmac.compare_digest(
                        att.proof_bundle_sha256.encode("ascii"),
                        rec.mission_context_sha256.encode("ascii"),
                    )
                ):
                    raise MissionTakeoverConflictError("Takeover attestation checkpoint/context digest mismatch!")

                # Strict Agent AND Capability-Token Separation of Duties!
                if (
                    att.canonical_agent_id == rec.canonical_owner_agent_id
                    or att.canonical_agent_id in rec.prior_failed_canonical_agents
                ):
                    raise MissionTakeoverConflictError(
                        f"Separation-of-Duties violation: failed agent '{att.agent_id}' cannot self-takeover '{mission_id}'!"
                    )
                if (
                    hmac.compare_digest(claims.token_id.encode("utf-8"), rec.owner_token_id.encode("utf-8"))
                    or claims.token_id in rec.prior_failed_token_ids
                ):
                    raise MissionTakeoverConflictError(
                        "Separation-of-Duties violation: stalled owner capability token_id cannot self-takeover!"
                    )

                eff_extend_ms = (
                    rec.initial_max_mission_duration_ms
                    if extend_max_mission_ms is None
                    else extend_max_mission_ms
                )
                if eff_extend_ms > rec.initial_max_mission_duration_ms:
                    raise MissionTakeoverConflictError(
                        f"extend_max_mission_ms ({eff_extend_ms}) cannot exceed initial_max_mission_duration_ms "
                        f"({rec.initial_max_mission_duration_ms})!"
                    )

                try:
                    self._identity.consume_challenge_nonce(
                        expected_challenge_nonce=challenge_ticket.challenge_nonce,
                        expected_proposal_id=prop_id,
                    )
                except AgentIdentityError as exc:
                    raise MissionTakeoverConflictError(f"Takeover challenge_nonce already consumed: {exc}") from exc

                prev_owner = rec.owner_agent_id
                prev_hb_nonce = rec.next_challenge_nonce
                prev_hb_seq = rec.expected_next_seq
                hb_timeout = rec.heartbeat_timeout_ms
                next_hb_seq = prev_hb_seq + 1
                ttl_sec = min(900, max(2, (hb_timeout + 1999) // 1000))
                new_hb_nonce = self._identity.issue_challenge_nonce(
                    proposal_id=f"hb:{mission_id}:{next_hb_seq}",
                    ttl_seconds=ttl_sec,
                )

                target_fence = max(
                    self._tenant_fencing_floor.get(claims.tenant_id, 0),
                    rec.fencing_epoch_floor,
                    prov_fence,
                ) + 1
                if self._fencing_ratchet is not None:
                    target_fence = max(target_fence, int(self._fencing_ratchet(claims.tenant_id, target_fence)))
                self._tenant_fencing_floor[claims.tenant_id] = target_fence

                rec.prior_failed_canonical_agents.add(rec.canonical_owner_agent_id)
                rec.prior_failed_token_ids.add(rec.owner_token_id)
                rec.owner_agent_id = att.agent_id
                rec.canonical_owner_agent_id = att.canonical_agent_id
                rec.owner_token_id = claims.token_id
                rec.expected_next_seq = next_hb_seq
                rec.next_challenge_nonce = new_hb_nonce
                rec.pending_takeover_nonce = None
                rec.takeover_epoch = challenge_ticket.target_takeover_epoch
                rec.fencing_epoch_floor = target_fence
                rec.max_mission_deadline_ms = max(rec.max_mission_deadline_ms, now_ms + eff_extend_ms)
                rec.lease_deadline_ms = min(rec.max_mission_deadline_ms, now_ms + hb_timeout)
                resumed_cp = rec.last_checkpoint_sha256
                new_handle = rec.to_handle()

            self._burn_nonce_quietly(prev_hb_nonce, f"hb:{mission_id}:{prev_hb_seq}")
            entry = self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="WATCHDOG_ORPHAN_MISSION_TAKEN_OVER",
                details={
                    "mission_id": mission_id,
                    "new_owner_agent_id": att.agent_id,
                    "orphan_reason": live_reason,
                    "previous_owner_agent_id": prev_owner,
                    "ratcheted_fencing_epoch": target_fence,
                    "resumed_from_checkpoint_sha256": resumed_cp,
                    "takeover_epoch": new_handle.takeover_epoch,
                },
            )
            proof_doc = {
                "actor_subject": claims.subject,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "mission_id": mission_id,
                "new_owner_agent_id": att.agent_id,
                "orphan_reason": live_reason,
                "previous_owner_agent_id": prev_owner,
                "ratcheted_fencing_epoch": target_fence,
                "resumed_from_checkpoint_sha256": resumed_cp,
                "takeover_epoch": new_handle.takeover_epoch,
                "tenant_id": claims.tenant_id,
            }
            sealed = self._keyring.seal(
                payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=DEADMAN_TAKEOVER_PROOF_PURPOSE,
            )
            settle(self.OP_COST_MICROS)
            return OrphanMissionTakeoverOutcome(
                tenant_id=claims.tenant_id,
                mission_id=mission_id,
                previous_owner_agent_id=prev_owner,
                new_owner_agent_id=att.agent_id,
                orphan_reason=live_reason,
                takeover_epoch=new_handle.takeover_epoch,
                ratcheted_fencing_epoch=target_fence,
                resumed_from_checkpoint_sha256=resumed_cp,
                updated_mission=new_handle,
                audit_seq=entry.seq,
                sealed_takeover_proof=sealed,
            )

    def arm_deadman_switch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        switch_id: str,
        window_ms: int = 30_000,
        required_scope: str = "watchdog:deadman",
    ) -> ArmedDeadManSwitch:
        """Arm a new tenant-scoped constitutional dead-man switch (cannot disarm or reset existing switches!)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(switch_id, "switch_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_strict_int(window_ms) or window_ms < 100 or window_ms > 86_400_000:
            raise ValueError("window_ms must be an integer in [100, 86_400_000].")

        # Evaluates all armed switches FIRST — so any already-expired switch immediately trips kill-switch!
        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_watchdog_text(switch_id, registered_secrets=secrets_snap, label="switch_id")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                s_map = self._switches.get(claims.tenant_id)
                if s_map is None:
                    if len(self._switches) >= MAX_TRACKED_TENANTS:
                        raise LivenessWatchdogError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    s_map = OrderedDict()
                    self._switches[claims.tenant_id] = s_map
                if switch_id in s_map:
                    raise LivenessWatchdogError(
                        f"Dead-man switch '{switch_id}' is already armed for tenant '{claims.tenant_id}' "
                        f"(use refresh_deadman_pulse; overwriting armed switches is forbidden)!"
                    )
                if len(s_map) >= MAX_SWITCHES_PER_TENANT:
                    raise LivenessWatchdogError(f"Per-tenant dead-man switch limit ({MAX_SWITCHES_PER_TENANT}) reached.")
                sw = ArmedDeadManSwitch(
                    tenant_id=claims.tenant_id,
                    switch_id=switch_id,
                    window_ms=window_ms,
                    armed_at_ms=now_ms,
                    expires_at_ms=now_ms + window_ms,
                    tripped=False,
                )
                s_map[switch_id] = sw

            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="DEADMAN_SWITCH_ARMED",
                details={"expires_at_ms": sw.expires_at_ms, "switch_id": switch_id, "window_ms": window_ms},
            )
            settle(1)
            return sw

    def refresh_deadman_pulse(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        switch_id: str,
        required_scope: str = "watchdog:deadman",
    ) -> ArmedDeadManSwitch:
        """Refresh an un-expired dead-man switch pulse before its window elapses."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(switch_id, "switch_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        claims = self._authorize_and_enforce_deadman(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                s_map = self._switches.get(claims.tenant_id, {})
                sw = s_map.get(switch_id)
                if sw is None:
                    raise LivenessWatchdogError(f"Unknown dead-man switch '{switch_id}' for tenant '{claims.tenant_id}'.")
                refreshed = ArmedDeadManSwitch(
                    tenant_id=sw.tenant_id,
                    switch_id=sw.switch_id,
                    window_ms=sw.window_ms,
                    armed_at_ms=sw.armed_at_ms,
                    expires_at_ms=now_ms + sw.window_ms,
                    tripped=False,
                )
                s_map[switch_id] = refreshed

            settle(1)
            return refreshed

    def verify_takeover_proof(
        self,
        *,
        sealed_takeover_proof: str,
        expected_tenant_id: str,
        expected_mission_id: str,
        expected_new_owner_agent_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify `resilience:deadman-takeover-v1` proof against kill-switch, dead-man switches, ledger, and replay."""
        _validate_tenant_id(expected_tenant_id)
        _validate_mission_id(expected_mission_id, "expected_mission_id")
        if expected_new_owner_agent_id is not None:
            _validate_id(expected_new_owner_agent_id, "expected_new_owner_agent_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")

        self.evaluate_deadman_switches(expected_tenant_id)
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise DeadManTakeoverProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        if not isinstance(sealed_takeover_proof, str) or not sealed_takeover_proof or len(sealed_takeover_proof) > 32_768:
            raise DeadManTakeoverProofError("Invalid sealed_takeover_proof envelope.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_takeover_proof,
                expected_purpose=DEADMAN_TAKEOVER_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DeadManTakeoverProofError(f"Takeover proof authentication failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise DeadManTakeoverProofError("Takeover proof payload must be a JSON object.")

        seq = doc.get("audit_seq")
        ent_hash = doc.get("audit_entry_hash")
        t_id = doc.get("tenant_id")
        actor_sub = doc.get("actor_subject")
        m_id = doc.get("mission_id")
        new_owner = doc.get("new_owner_agent_id")
        prev_owner = doc.get("previous_owner_agent_id")
        tk_ep = doc.get("takeover_epoch")
        fence_ep = doc.get("ratcheted_fencing_epoch")
        cp_sha = doc.get("resumed_from_checkpoint_sha256")
        reason = doc.get("orphan_reason")

        if (
            not _is_strict_int(seq)
            or seq <= 0
            or not _is_hex64(ent_hash)
            or not isinstance(t_id, str)
            or not hmac.compare_digest(t_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not isinstance(actor_sub, str)
            or not actor_sub
            or m_id != expected_mission_id
            or not isinstance(new_owner, str)
            or not isinstance(prev_owner, str)
            or not _is_strict_int(tk_ep)
            or tk_ep < 1
            or not _is_strict_int(fence_ep)
            or fence_ep < 1
            or not _is_hex64(cp_sha)
            or not isinstance(reason, str)
        ):
            raise DeadManTakeoverProofError("Takeover proof metadata mismatch.")

        if expected_new_owner_agent_id is not None and new_owner != expected_new_owner_agent_id:
            raise DeadManTakeoverProofError("Takeover proof new_owner_agent_id mismatch.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise DeadManTakeoverProofError(f"Audit ledger integrity check failed: {exc}") from exc

        if seq > len(entries):
            raise DeadManTakeoverProofError("Takeover proof references nonexistent audit_seq.")
        ledger_entry = entries[seq - 1]
        if (
            ledger_entry.action != "WATCHDOG_ORPHAN_MISSION_TAKEN_OVER"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), actor_sub.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), ent_hash.encode("ascii"))
        ):
            raise DeadManTakeoverProofError("Takeover proof failed live ledger lineage verification!")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ldet = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise DeadManTakeoverProofError("Corrupted details_json in ledger entry.") from exc
        if (
            not isinstance(ldet, dict)
            or ldet.get("mission_id") != expected_mission_id
            or ldet.get("new_owner_agent_id") != new_owner
            or ldet.get("previous_owner_agent_id") != prev_owner
            or ldet.get("takeover_epoch") != tk_ep
            or ldet.get("ratcheted_fencing_epoch") != fence_ep
            or ldet.get("resumed_from_checkpoint_sha256") != cp_sha
            or ldet.get("orphan_reason") != reason
        ):
            raise DeadManTakeoverProofError("Takeover proof details diverged from live audit ledger!")

        with self._lock:
            if seq <= self._evicted_proof_seq_watermark or seq in self._consumed_proof_seqs:
                raise DeadManTakeoverProofError(f"Takeover proof seq={seq} has already been consumed!")
            if consume_once:
                if len(self._consumed_proof_seqs) >= self.MAX_CONSUMED_PROOFS:
                    min_seq = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(min_seq)
                    if min_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = min_seq
                self._consumed_proof_seqs.add(seq)

        return MappingProxyType(doc)
