"""Byzantine-Resilient Multi-Model Semantic Output Consensus & Outlier Quarantine.

Prevents single-model hallucinations, prompt-injected minority replicas, and
compromised worker agents from dictating high-stakes runtime outputs:
1. Tenant-Isolated Anti-Sybil Consensus Rounds (`open_consensus_round` /
   `evaluate_semantic_quorum`):
   - Scopes open rounds by `(tenant_id, round_id)` with finite monotonic TTL
     expiration pruning and non-evicting per-tenant round quotas (preventing
     cross-tenant round pop/sabotage, existence oracles, and 512-round global DoS).
   - Authenticates each replica's isolated HKDF-SHA512 `asig1` signature, optional
     `allowed_replica_ids` roster, and `(candidate_sha256, context_sha256)` binding
     *before* attributing poison or outlier strikes.
   - Deduplicates identical network retries while immediately revoking any replica
     that signs two *conflicting* proposals in the same round (`EQUIVOCATION`).
2. Multi-Layer Poison Isolation Without Minority DoS:
   - Scans authenticated proposals for cross-tenant bleed (including non-string
     tenant alias values), BiDi/Cf Trojan-Source characters, `_detect_prompt_poisoning`
     worms (`<system>`, ANSI/C1, ChatML, Llama, plus decoded Base64 worms), and
     registered/pattern secrets across 6-pass fixed-point URL unquoting, 3-offset
     Base64, and hex.
   - Immediately revokes poisoned replicas in `AgentIdentityBroker` while allowing
     the remaining honest supermajority to commit consensus cleanly.
3. Exact Multi-Dimensional Helly L-infinity Bitmask Clustering & Median Agreement:
   - Computes exact maximal diameter-bounded clusters across arbitrary `1..8`
     `numeric_tolerances` dimensions (`max - min <= tolerance` on every coordinate
     via dimension-by-dimension interval bitmask intersection — zero missed 3D/4D
     clusters and zero false honest-replica outlier strikes!), synthesizes exact
     deterministic integer medians, and seals ledger-anchored single-use proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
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


SEMANTIC_CONSENSUS_PROOF_PURPOSE = "quorum:semantic-consensus-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
    }
)
_WS_RE = re.compile(r"\s+")

_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class SemanticQuorumError(PermissionError):
    """Base fail-closed error for Byzantine semantic quorum verification."""


class SemanticQuorumNoConsensusError(SemanticQuorumError):
    """Raised when clean authenticated replica proposals fail to reach a unique supermajority."""


class SemanticConsensusProofError(SemanticQuorumError):
    """Raised when a sealed semantic consensus proof fails cryptographic or ledger checks."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in envelope.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return value


def _deep_freeze_proposal(value: object, *, depth: int = 0, max_depth: int = 16) -> object:
    if depth > max_depth:
        raise ValueError(f"Proposal nesting depth exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in replica proposal.")
        return value
    if isinstance(value, str):
        if "\x00" in value or len(value) > 4096:
            raise ValueError("String in replica proposal contains NUL or exceeds 4096 chars.")
        value.encode("utf-8")
        return value
    if isinstance(value, Mapping):
        if len(value) > 64:
            raise ValueError("Mapping in replica proposal exceeds 64 keys.")
        out: dict[str, object] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not _KEY_RE.match(k) or k in _FORBIDDEN_KEYS or (
                k.startswith("__") and k.endswith("__")
            ):
                raise ValueError(f"Invalid or forbidden proposal key: {k!r}")
            out[k] = _deep_freeze_proposal(v, depth=depth + 1, max_depth=max_depth)
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        if len(value) > 128:
            raise ValueError("Sequence in replica proposal exceeds 128 items.")
        return tuple(_deep_freeze_proposal(item, depth=depth + 1, max_depth=max_depth) for item in value)
    raise TypeError(f"Unsupported value type in replica proposal: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


def canonical_proposal_sha256(proposal: Mapping[str, object]) -> str:
    """Compute canonical SHA-256 digest over a structured JSON replica proposal."""
    if not isinstance(proposal, Mapping):
        raise TypeError("proposal must be a Mapping.")
    frozen = _deep_freeze_proposal(proposal)
    raw = json.dumps(
        _thaw_for_json(frozen),
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def sign_replica_proposal(
    *,
    credential: AgentSigningCredential,
    round_id: str,
    challenge_nonce: str,
    context_sha256: str,
    candidate_output: Mapping[str, object],
    rationale_summary: str = "Independent replica semantic evaluation completed cleanly.",
) -> "ReplicaProposalSubmission":
    """Helper for an independent replica agent to sign its structured candidate proposal."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    frozen = _deep_freeze_proposal(candidate_output)
    assert isinstance(frozen, Mapping)
    cand_sha = canonical_proposal_sha256(frozen)
    att = credential.sign_proposal_attestation(
        proposal_id=round_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=cand_sha,
        proof_bundle_sha256=context_sha256,
        challenge_nonce=challenge_nonce,
        evidence_summary=rationale_summary,
    )
    return ReplicaProposalSubmission(
        candidate_output=frozen,
        signed_attestation=att,
    )


def _b64_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    results: set[str] = set()
    full_b64 = base64.b64encode(secret_bytes).decode("ascii").rstrip("=")
    if len(full_b64) >= 6:
        results.add(full_b64)
        results.add(base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("="))
    starts = (0, 2, 3)
    sec_len = len(secret_bytes)
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + secret_bytes
        enc = base64.b64encode(padded).decode("ascii")
        url_enc = base64.urlsafe_b64encode(padded).decode("ascii")
        s_idx = starts[offset]
        e_idx = (4 * (offset + sec_len)) // 3
        if e_idx - s_idx >= 6:
            results.add(enc[s_idx:e_idx])
            results.add(url_enc[s_idx:e_idx])
    return tuple(results)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> tuple[str, ...]:
    forms: list[str] = [text]
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        forms.append(nxt)
        cur = nxt
    return tuple(forms)


def _scan_proposal_for_poison(
    node: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
) -> str | None:
    """Return a non-empty poison reason if `node` bleeds cross-tenant data, BiDi/ANSI, secrets, or prompt worms."""
    collected_strings: list[str] = []

    def _walk(cur: object) -> str | None:
        if isinstance(cur, str):
            if any(unicodedata.category(ch) == "Cf" for ch in cur):
                return "UNICODE_BIDI_OR_FORMAT_CHAR"
            raw_poison = _detect_prompt_poisoning(cur)
            if raw_poison is not None:
                return f"PROMPT_POISON:{raw_poison}"
            collected_strings.append(cur)
            return None
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                k_str = str(k)
                if any(unicodedata.category(ch) == "Cf" for ch in k_str):
                    return "UNICODE_BIDI_OR_FORMAT_KEY"
                collected_strings.append(k_str)
                norm_k = _NON_ALNUM_RE.sub("", k_str.lower())
                if norm_k in _TENANT_KEY_ALIASES:
                    if not isinstance(v, str) or not hmac.compare_digest(
                        v.encode("utf-8"),
                        expected_tenant_id.encode("utf-8"),
                    ):
                        return f"CROSS_TENANT_BLEED:{k_str}"
                sub_err = _walk(v)
                if sub_err is not None:
                    return sub_err
        elif isinstance(cur, (tuple, list)):
            for item in cur:
                sub_err = _walk(item)
                if sub_err is not None:
                    return sub_err
        return None

    bleed_or_raw = _walk(node)
    if bleed_or_raw is not None:
        return bleed_or_raw

    if not collected_strings:
        return None

    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    joined_space = " ".join(collected_strings)
    joined_concat = "".join(collected_strings)

    for text_probe in (joined_space, joined_concat):
        for unquoted in _unquote_fixed_point(text_probe):
            if any(unicodedata.category(ch) == "Cf" for ch in unquoted):
                return "ENCODED_UNICODE_BIDI_CHAR"
            poison = _detect_prompt_poisoning(unquoted)
            if poison is not None:
                return f"PROMPT_POISON:{poison}"
            nfkc = unicodedata.normalize("NFKC", unquoted)
            no_ws = _WS_RE.sub("", nfkc)
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    return "CREDENTIAL_PATTERN_LEAK"
            low_no_ws = no_ws.lower()
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in unquoted or sec in nfkc or sec in no_ws:
                    return "REGISTERED_RUNTIME_SECRET_LEAK"
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (sec_hex in low_no_ws or sec_hex[1:-1] in low_no_ws):
                    return "ENCODED_HEX_SECRET_LEAK"
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws:
                        return "ENCODED_B64_SECRET_LEAK"

            # Decode candidate Base64 tokens to catch Base64-encoded prompt worms & AKIA/PEM/runtime secrets!
            for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                tok = b64_m.group(0).replace("-", "+").replace("_", "/")
                for trim in (0, 1, 2, 3):
                    sub = tok[trim:]
                    if len(sub) < 8:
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
                            return "DECODED_B64_RUNTIME_SECRET_LEAK"
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            return "ENCODED_B64_PROMPT_WORM"
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                return "ENCODED_B64_CREDENTIAL_PATTERN"
    return None


def _find_maximal_diameter_clusters(
    vectors: Sequence[tuple[int, ...]],
    tolerances: Sequence[int],
    min_cluster_size: int,
) -> list[list[int]]:
    """Exact Helly/$L_\\infty$ interval bitmask intersection across `1..8` tolerance dimensions."""
    n = len(vectors)
    dims = len(tolerances)
    candidate_masks: list[int] = [(1 << n) - 1]

    for d in range(dims):
        tol_d = tolerances[d]
        anchors_d = sorted({vectors[i][d] for i in range(n)})
        win_masks: list[int] = []
        for lo in anchors_d:
            hi = lo + tol_d
            w_mask = 0
            for i in range(n):
                if lo <= vectors[i][d] <= hi:
                    w_mask |= 1 << i
            if w_mask.bit_count() >= min_cluster_size:
                win_masks.append(w_mask)

        raw_intersections: set[int] = set()
        for prev_m in candidate_masks:
            for w_m in win_masks:
                inter = prev_m & w_m
                if inter.bit_count() >= min_cluster_size:
                    raw_intersections.add(inter)

        if not raw_intersections:
            return []

        # Keep only bitwise-maximal clusters so intermediate mask count never explodes
        sorted_desc = sorted(raw_intersections, key=lambda m: (m.bit_count(), m), reverse=True)
        maximal: list[int] = []
        for m in sorted_desc:
            if not any((m & kept) == m for kept in maximal):
                maximal.append(m)
        candidate_masks = maximal

    clusters: list[list[int]] = []
    for m in candidate_masks:
        members = [i for i in range(n) if (m >> i) & 1]
        clusters.append(members)
    return clusters


@dataclass(frozen=True)
class SemanticConsensusRound:
    """Open consensus round challenge binding tenant, schema, quorum threshold, and context hash."""

    round_id: str
    tenant_id: str
    challenge_nonce: str
    context_sha256: str
    expires_at: float
    total_expected_replicas: int
    quorum_size: int
    required_output_keys: frozenset[str]
    numeric_tolerances: Mapping[str, int]
    allowed_roles: frozenset[SwarmRole]
    allowed_canonical_replicas: frozenset[str] | None = None


@dataclass(frozen=True)
class ReplicaProposalSubmission:
    """Single replica's structured proposal paired with its HKDF `asig1` attestation."""

    candidate_output: Mapping[str, object]
    signed_attestation: str


@dataclass(frozen=True)
class SemanticConsensusOutcome:
    """Verified supermajority output, replica attribution, and sealed proof receipt."""

    round_id: str
    tenant_id: str
    agreed_output: Mapping[str, object]
    agreed_output_sha256: str
    agreeing_replicas: tuple[str, ...]
    divergent_outlier_replicas: tuple[str, ...]
    poisoned_revoked_replicas: tuple[str, ...]
    auto_revoked_outlier_replicas: tuple[str, ...]
    invalid_signature_drops: int
    audit_seq: int
    sealed_consensus_proof: str


class ByzantineSemanticQuorumVerifier:
    """Evaluates `2f + 1` signed multi-model semantic consensus and quarantines Byzantine outliers."""

    MAX_OPEN_ROUNDS = 512
    MAX_OPEN_ROUNDS_PER_TENANT = 64
    MAX_TOLERANCE_DIMENSIONS = 8
    MAX_TRACKED_OUTLIER_AGENTS = 4_096
    MAX_CONSUMED_PROOFS = 4_096

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        outlier_quarantine_threshold: int = 3,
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
        if not _is_strict_int(outlier_quarantine_threshold) or outlier_quarantine_threshold < 1:
            raise ValueError("outlier_quarantine_threshold must be a positive integer.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._outlier_threshold = outlier_quarantine_threshold
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now: float = 0.0
        # Keyed by (tenant_id, round_id) -> zero cross-tenant round collision, oracle, or sabotage!
        self._open_rounds: OrderedDict[tuple[str, str], SemanticConsensusRound] = OrderedDict()
        self._outlier_strikes: OrderedDict[str, int] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        now = float(raw)
        if now > self._last_now:
            self._last_now = now
        return self._last_now

    def _prune_expired_rounds_locked(self, now: float) -> None:
        expired_keys = [rk for rk, rnd in self._open_rounds.items() if now >= rnd.expires_at]
        for rk in expired_keys:
            del self._open_rounds[rk]

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ByzantineSemanticQuorumVerifier requires an ACTIVE key in CryptoAgileKeyRing.")

    def open_consensus_round(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        round_id: str,
        prompt_or_context: str,
        total_expected_replicas: int,
        quorum_size: int,
        required_output_keys: frozenset[str] | set[str],
        numeric_tolerances: Mapping[str, int] | None = None,
        allowed_roles: frozenset[SwarmRole] | set[SwarmRole] | None = None,
        allowed_replica_ids: frozenset[str] | set[str] | Sequence[str] | None = None,
        ttl_seconds: int = 180,
        required_scope: str = "quorum:semantic",
    ) -> SemanticConsensusRound:
        """Authorize caller and mint a tenant-isolated, TTL-bounded `SemanticConsensusRound`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(round_id, "round_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(prompt_or_context, str) or not prompt_or_context or "\x00" in prompt_or_context:
            raise ValueError("prompt_or_context must be a non-empty non-NUL string.")
        prompt_or_context.encode("utf-8")

        if not _is_strict_int(total_expected_replicas) or total_expected_replicas < 3 or total_expected_replicas > 31:
            raise ValueError("total_expected_replicas must be an integer in [3, 31] for BFT consensus.")
        min_majority = (total_expected_replicas // 2) + 1
        if not _is_strict_int(quorum_size) or quorum_size < min_majority or quorum_size > total_expected_replicas:
            raise ValueError(
                f"quorum_size must be a strict majority in [{min_majority}, {total_expected_replicas}]."
            )
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > 900:
            raise ValueError("ttl_seconds must be an integer in [1, 900].")

        if not isinstance(required_output_keys, (set, frozenset)) or not required_output_keys:
            raise ValueError("required_output_keys must be a non-empty set of top-level keys.")
        clean_req_keys = frozenset(_validate_id(k, "required_output_keys item") for k in required_output_keys)

        clean_tols: dict[str, int] = {}
        if numeric_tolerances is not None:
            if not isinstance(numeric_tolerances, Mapping):
                raise TypeError("numeric_tolerances must be a Mapping of key -> non-negative int.")
            if len(numeric_tolerances) > self.MAX_TOLERANCE_DIMENSIONS:
                raise ValueError(
                    f"numeric_tolerances cannot exceed {self.MAX_TOLERANCE_DIMENSIONS} dimensions."
                )
            for tk, tv in numeric_tolerances.items():
                if tk not in clean_req_keys:
                    raise ValueError(f"numeric_tolerances key '{tk}' must be in required_output_keys.")
                if not _is_strict_int(tv) or tv < 0:
                    raise ValueError(f"Tolerance for '{tk}' must be a non-negative integer.")
                clean_tols[tk] = int(tv)

        if allowed_roles is None:
            clean_roles = frozenset({SwarmRole.BUILDER, SwarmRole.INDEPENDENT_VERIFIER})
        else:
            if not isinstance(allowed_roles, (set, frozenset)) or not allowed_roles:
                raise ValueError("allowed_roles must be a non-empty set of SwarmRole.")
            for r in allowed_roles:
                if not isinstance(r, SwarmRole):
                    raise TypeError("allowed_roles items must be SwarmRole enums.")
            clean_roles = frozenset(allowed_roles)

        clean_allowed_replicas: frozenset[str] | None = None
        if allowed_replica_ids is not None:
            if isinstance(allowed_replica_ids, (str, bytes)) or not allowed_replica_ids:
                raise ValueError("allowed_replica_ids must be a non-empty collection of agent_id strings or None.")
            folded_set = frozenset(_validate_id(aid, "allowed_replica_ids item").lower() for aid in allowed_replica_ids)
            if len(folded_set) < quorum_size:
                raise ValueError("allowed_replica_ids must include at least quorum_size distinct replicas.")
            clean_allowed_replicas = folded_set

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        ctx_sha = hashlib.sha256(
            f"{claims.tenant_id}|{round_id}|{prompt_or_context}".encode("utf-8")
        ).hexdigest()
        round_key = (claims.tenant_id, round_id)

        with self._lock:
            now = self._monotonic_now_locked()
            self._prune_expired_rounds_locked(now)
            if round_key in self._open_rounds:
                raise ValueError(f"Consensus round '{round_id}' already exists for tenant '{claims.tenant_id}'.")
            tenant_open_count = sum(1 for (tid, _) in self._open_rounds if tid == claims.tenant_id)
            if tenant_open_count >= self.MAX_OPEN_ROUNDS_PER_TENANT:
                raise SemanticQuorumError(
                    f"Per-tenant open consensus round quota ({self.MAX_OPEN_ROUNDS_PER_TENANT}) reached."
                )
            if len(self._open_rounds) >= self.MAX_OPEN_ROUNDS:
                raise SemanticQuorumError(f"Maximum active open consensus rounds ({self.MAX_OPEN_ROUNDS}) reached.")

            nonce = self._identity.issue_challenge_nonce(proposal_id=round_id, ttl_seconds=ttl_seconds)
            rnd = SemanticConsensusRound(
                round_id=round_id,
                tenant_id=claims.tenant_id,
                challenge_nonce=nonce,
                context_sha256=ctx_sha,
                expires_at=now + float(ttl_seconds),
                total_expected_replicas=total_expected_replicas,
                quorum_size=quorum_size,
                required_output_keys=clean_req_keys,
                numeric_tolerances=MappingProxyType(clean_tols),
                allowed_roles=clean_roles,
                allowed_canonical_replicas=clean_allowed_replicas,
            )
            self._open_rounds[round_key] = rnd
        return rnd

    @staticmethod
    def _skeleton_and_tol_vector(
        proposal: Mapping[str, object],
        tol_keys_sorted: Sequence[str],
    ) -> tuple[str, tuple[int, ...]] | None:
        tol_vals: list[int] = []
        skel_map = dict(_thaw_for_json(proposal))  # type: ignore[arg-type]
        for tk in tol_keys_sorted:
            val = proposal.get(tk)
            if not _is_strict_int(val):
                return None
            tol_vals.append(int(val))  # type: ignore[arg-type]
            skel_map[tk] = "__NUMERIC_TOLERANCE_SLOT__"
        skel_json = json.dumps(skel_map, separators=(",", ":"), sort_keys=True, allow_nan=False)
        return skel_json, tuple(tol_vals)

    def evaluate_semantic_quorum(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        round_id: str,
        submissions: Sequence[ReplicaProposalSubmission],
        required_scope: str = "quorum:semantic",
    ) -> SemanticConsensusOutcome:
        """Verify replica signatures, revoke equivocators/poisoners, and commit unique `2f + 1` consensus."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(round_id, "round_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(submissions, Sequence) or isinstance(submissions, (str, bytes)):
            raise TypeError("submissions must be a Sequence of ReplicaProposalSubmission.")
        if len(submissions) == 0 or len(submissions) > 64:
            raise ValueError("submissions length must be in [1, 64].")
        # Validate submission item types BEFORE popping the round or burning its challenge_nonce!
        for sub in submissions:
            if not isinstance(sub, ReplicaProposalSubmission):
                raise TypeError("All submissions must be ReplicaProposalSubmission instances.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        round_key = (claims.tenant_id, round_id)
        with self._lock:
            now = self._monotonic_now_locked()
            self._prune_expired_rounds_locked(now)
            rnd = self._open_rounds.pop(round_key, None)
            secrets_snapshot = tuple(self._registered_secrets)

        if rnd is None:
            raise SemanticQuorumError(f"Unknown, expired, or already-finalized consensus round '{round_id}'.")

        self._identity.consume_challenge_nonce(
            expected_challenge_nonce=rnd.challenge_nonce,
            expected_proposal_id=round_id,
        )

        invalid_sig_drops = 0
        auth_by_replica: dict[str, tuple[str, Mapping[str, object], str]] = {}
        equivocating_canon_ids: set[str] = set()
        poisoned_revoked: list[str] = []

        for sub in submissions:
            try:
                frozen_cand = _deep_freeze_proposal(sub.candidate_output)
                assert isinstance(frozen_cand, Mapping)
                cand_sha = canonical_proposal_sha256(frozen_cand)
                att = self._identity.verify_agent_attestation(
                    signed_attestation=sub.signed_attestation,
                    expected_proposal_id=round_id,
                    expected_challenge_nonce=rnd.challenge_nonce,
                )
            except (AgentIdentityError, ValueError, TypeError):
                invalid_sig_drops += 1
                continue

            if (
                att.verdict != AttestationVerdict.APPROVE
                or att.role not in rnd.allowed_roles
                or (
                    rnd.allowed_canonical_replicas is not None
                    and att.canonical_agent_id not in rnd.allowed_canonical_replicas
                )
                or not hmac.compare_digest(att.artifact_sha256.encode("ascii"), cand_sha.encode("ascii"))
                or not hmac.compare_digest(att.proof_bundle_sha256.encode("ascii"), rnd.context_sha256.encode("ascii"))
            ):
                invalid_sig_drops += 1
                continue

            canon_id = att.canonical_agent_id
            if canon_id in equivocating_canon_ids:
                continue

            prev = auth_by_replica.get(canon_id)
            if prev is not None:
                if hmac.compare_digest(prev[2].encode("ascii"), cand_sha.encode("ascii")):
                    continue
                del auth_by_replica[canon_id]
                equivocating_canon_ids.add(canon_id)
                self._identity.revoke_agent(att.agent_id)
                poisoned_revoked.append(att.agent_id)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=att.agent_id,
                    action="BYZANTINE_REPLICA_EQUIVOCATION_REVOKED",
                    details={"round_id": round_id},
                )
                continue

            auth_by_replica[canon_id] = (att.agent_id, frozen_cand, cand_sha)

        # Dynamic safety + liveness majority: if uninvited extra agents participate when no roster was pinned,
        # require BOTH >= rnd.quorum_size AND a strict majority of all distinct participating authenticated agents
        # so 1 extra uninvited agent cannot abort a 3-of-3 honest supermajority!
        total_distinct_auth = len(auth_by_replica) + len(equivocating_canon_ids)
        effective_quorum_size = max(rnd.quorum_size, (total_distinct_auth // 2) + 1)

        tol_keys_sorted = tuple(sorted(rnd.numeric_tolerances.keys()))
        tol_bounds = tuple(int(rnd.numeric_tolerances[tk]) for tk in tol_keys_sorted)

        clean_entries: list[tuple[str, str, Mapping[str, object], str, tuple[int, ...]]] = []
        schema_outlier_ids: list[tuple[str, str]] = []

        for canon_id in sorted(auth_by_replica.keys()):
            orig_id, frozen_cand, _ = auth_by_replica[canon_id]
            poison_reason = _scan_proposal_for_poison(
                frozen_cand,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snapshot,
            )
            if poison_reason is not None:
                self._identity.revoke_agent(orig_id)
                poisoned_revoked.append(orig_id)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=orig_id,
                    action="BYZANTINE_REPLICA_POISON_REVOKED",
                    details={"poison_reason": poison_reason, "round_id": round_id},
                )
                continue

            if not rnd.required_output_keys.issubset(set(frozen_cand.keys())):
                schema_outlier_ids.append((canon_id, orig_id))
                continue

            skel_pair = self._skeleton_and_tol_vector(frozen_cand, tol_keys_sorted)
            if skel_pair is None:
                schema_outlier_ids.append((canon_id, orig_id))
                continue

            clean_entries.append((canon_id, orig_id, frozen_cand, skel_pair[0], skel_pair[1]))

        by_skel: dict[str, list[tuple[str, str, Mapping[str, object], tuple[int, ...]]]] = {}
        for c_id, o_id, prop, skel_j, t_vec in clean_entries:
            by_skel.setdefault(skel_j, []).append((c_id, o_id, prop, t_vec))

        winning_members: list[tuple[str, str, Mapping[str, object], tuple[int, ...]]] | None = None
        winning_agreed_map: dict[str, object] | None = None
        winning_agreed_sha: str = ""

        for skel_j in sorted(by_skel.keys()):
            group = by_skel[skel_j]
            if len(group) < effective_quorum_size:
                continue

            if not tol_keys_sorted:
                cand_members = group
                synth_map = dict(_thaw_for_json(cand_members[0][2]))  # type: ignore[arg-type]
                synth_sha = canonical_proposal_sha256(synth_map)
                winning_members = cand_members
                winning_agreed_map = synth_map
                winning_agreed_sha = synth_sha
                break

            vectors = [item[3] for item in group]
            maximal_clusters = _find_maximal_diameter_clusters(
                vectors=vectors,
                tolerances=tol_bounds,
                min_cluster_size=effective_quorum_size,
            )
            if not maximal_clusters:
                continue

            best_size = max(len(c) for c in maximal_clusters)
            top_clusters = [c for c in maximal_clusters if len(c) == best_size]
            best_candidates_by_sha: dict[
                str, tuple[list[tuple[str, str, Mapping[str, object], tuple[int, ...]]], dict[str, object]]
            ] = {}
            for idxs in top_clusters:
                in_box = [group[i] for i in idxs]
                synth = dict(_thaw_for_json(in_box[0][2]))  # type: ignore[arg-type]
                for d, tk in enumerate(tol_keys_sorted):
                    vals_sorted = sorted(x[3][d] for x in in_box)
                    synth[tk] = vals_sorted[len(vals_sorted) // 2]
                s_sha = canonical_proposal_sha256(synth)
                best_candidates_by_sha.setdefault(s_sha, (in_box, synth))

            if len(best_candidates_by_sha) > 1:
                raise SemanticQuorumNoConsensusError(
                    f"Ambiguous tied tolerance clusters of size {best_size} in round '{round_id}'."
                )
            only_sha, (chosen_members, chosen_synth) = next(iter(best_candidates_by_sha.items()))
            winning_members = chosen_members
            winning_agreed_map = chosen_synth
            winning_agreed_sha = only_sha
            break

        if winning_members is None or winning_agreed_map is None:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="SEMANTIC_QUORUM_FAILED_NO_CONSENSUS",
                details={
                    "clean_replicas": len(clean_entries),
                    "effective_quorum_size": effective_quorum_size,
                    "invalid_signature_drops": invalid_sig_drops,
                    "poisoned_revoked": sorted(poisoned_revoked),
                    "round_id": round_id,
                },
            )
            raise SemanticQuorumNoConsensusError(
                f"Round '{round_id}' failed to reach {effective_quorum_size}-vote semantic consensus."
            )

        winner_canon_set = {m[0] for m in winning_members}
        agreeing_orig = tuple(sorted(m[1] for m in winning_members))

        divergent_pairs: list[tuple[str, str]] = list(schema_outlier_ids)
        for c_id, o_id, _, _, _ in clean_entries:
            if c_id not in winner_canon_set:
                divergent_pairs.append((c_id, o_id))

        auto_revoked_outliers: list[str] = []
        with self._lock:
            for c_id, o_id in divergent_pairs:
                if c_id not in self._outlier_strikes and len(self._outlier_strikes) >= self.MAX_TRACKED_OUTLIER_AGENTS:
                    self._outlier_strikes.popitem(last=False)
                strikes = self._outlier_strikes.get(c_id, 0) + 1
                self._outlier_strikes[c_id] = strikes
                self._outlier_strikes.move_to_end(c_id)
                if strikes >= self._outlier_threshold:
                    auto_revoked_outliers.append(o_id)

        for o_id in sorted(set(auto_revoked_outliers)):
            self._identity.revoke_agent(o_id)
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=o_id,
                action="BYZANTINE_REPLICA_AUTO_REVOKED",
                details={
                    "outlier_threshold": self._outlier_threshold,
                    "round_id": round_id,
                },
            )

        frozen_agreed = _deep_freeze_proposal(winning_agreed_map)
        assert isinstance(frozen_agreed, Mapping)
        divergent_orig = tuple(sorted({o_id for _, o_id in divergent_pairs}))
        poisoned_sorted = tuple(sorted(set(poisoned_revoked)))
        auto_rev_sorted = tuple(sorted(set(auto_revoked_outliers)))

        commit_entry = self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="SEMANTIC_QUORUM_CONSENSUS_COMMITTED",
            details={
                "agreed_output_sha256": winning_agreed_sha,
                "agreeing_replicas": list(agreeing_orig),
                "auto_revoked_outliers": list(auto_rev_sorted),
                "divergent_outliers": list(divergent_orig),
                "poisoned_revoked": list(poisoned_sorted),
                "quorum_size": effective_quorum_size,
                "round_id": round_id,
            },
        )
        proof_doc = {
            "agreed_output_sha256": winning_agreed_sha,
            "agreeing_replicas": list(agreeing_orig),
            "audit_entry_hash": commit_entry.entry_hash,
            "audit_seq": commit_entry.seq,
            "context_sha256": rnd.context_sha256,
            "quorum_size": effective_quorum_size,
            "round_id": round_id,
            "tenant_id": claims.tenant_id,
            "total_expected_replicas": rnd.total_expected_replicas,
        }
        sealed_proof = self._keyring.seal(
            payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=SEMANTIC_CONSENSUS_PROOF_PURPOSE,
        )

        return SemanticConsensusOutcome(
            round_id=round_id,
            tenant_id=claims.tenant_id,
            agreed_output=frozen_agreed,
            agreed_output_sha256=winning_agreed_sha,
            agreeing_replicas=agreeing_orig,
            divergent_outlier_replicas=divergent_orig,
            poisoned_revoked_replicas=poisoned_sorted,
            auto_revoked_outlier_replicas=auto_rev_sorted,
            invalid_signature_drops=invalid_sig_drops,
            audit_seq=commit_entry.seq,
            sealed_consensus_proof=sealed_proof,
        )

    def verify_consensus_proof(
        self,
        *,
        sealed_consensus_proof: str,
        expected_round_id: str,
        expected_tenant_id: str,
        expected_output_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, supermajority claims, and single-use consumption of a consensus proof."""
        if not isinstance(sealed_consensus_proof, str) or not sealed_consensus_proof:
            raise SemanticConsensusProofError("sealed_consensus_proof must be a non-empty string.")
        _validate_id(expected_round_id, "expected_round_id")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise SemanticConsensusProofError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_consensus_proof,
                expected_purpose=SEMANTIC_CONSENSUS_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise SemanticConsensusProofError(f"Consensus proof envelope verification failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise SemanticConsensusProofError("Malformed consensus proof JSON.")
        if not hmac.compare_digest(str(doc.get("round_id", "")).encode("utf-8"), expected_round_id.encode("utf-8")):
            raise SemanticConsensusProofError("Consensus proof round_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("tenant_id", "")).encode("utf-8"),
            expected_tenant_id.encode("utf-8"),
        ):
            raise SemanticConsensusProofError("Consensus proof tenant_id mismatch.")
        if expected_output_sha256 is not None and not hmac.compare_digest(
            str(doc.get("agreed_output_sha256", "")).encode("ascii"),
            expected_output_sha256.encode("ascii"),
        ):
            raise SemanticConsensusProofError("Consensus proof agreed_output_sha256 mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise SemanticConsensusProofError("Consensus proof missing valid audit_seq or audit_entry_hash.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise SemanticConsensusProofError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise SemanticConsensusProofError("Consensus proof audit_seq exceeds audit ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "SEMANTIC_QUORUM_CONSENSUS_COMMITTED"
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise SemanticConsensusProofError("Consensus proof audit_entry_hash mismatch against ledger.")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise SemanticConsensusProofError(f"Replay detected for semantic consensus proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
