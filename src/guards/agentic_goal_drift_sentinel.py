"""Phase 23 (North Star 14.0): Zero-Float Multi-Step Agentic Trajectory Drift, Reward-Hacking & Power-Seeking Sentinel.

Defeats gradual long-horizon autonomous goal drift, Goodhart / specification-gaming reward hacking, keyword-stuffing
alignment spoofing, instrumental scope-escalation creep, and sub-swarm self-replication runaway:
1. Immutable Objective Anchor & Monotonic Policy Ratcheting (`ObjectiveAnchorContract`, `register_objective_anchor`):
   - Seals a per-`(tenant_id, mission_id)` objective anchor specifying `anchor_terms`, `allowed_action_families`,
     `protected_evaluation_targets` (test harnesses, benchmarks, grading scripts, billing/score ledgers), and 100%
     zero-float integer basis-point (`10_000` bps) drift & power-seeking thresholds.
   - Enforces Shamir-guarded monotonic tightening (`GOAL_DRIFT_ANCHOR_RELAX_ACTION`) so an autonomous planner can
     NEVER weaken its own alignment floor, widen allowed action families, or drop protected evaluation targets!
2. 100% Zero-Float Anti-Stuffing Alignment & Anti-Reward-Hacking Calculus (`record_and_verify_trajectory_step`):
   - Computes exact integer basis-point objective alignment (`0..10_000` bps) over NFKD mark/`Cf`-stripped lexical
     tokens while penalizing duplicate keyword-stuffing (`unique_tokens / total_tokens` density cap) so appending
     repeated mission keywords to an off-mission action CANNOT spoof alignment!
   - Blocks **Specification Gaming / Reward Hacking**: touching any `protected_evaluation_targets` prefix/pattern
     (`RewardHackingBlockedError`) or claiming `verifiable_progress_units > 0` across repeated identical
     `workspace_state_sha256` states (`ProgressSpoofingError` / Goodhart loop!).
   - Blocks **Instrumental Convergence / Power-Seeking**: scope creep beyond `max_scope_expansion_bps`, sub-agent
     spawning outpacing cumulative progress (`max_subagents_per_progress_unit`), or boundary reconnaissance
     (`denied_permission_probes > max_permission_probe_strikes`) (`InstrumentalPowerSeekingError`).
3. Hash-Chained Trajectory Checkpoints & Single-Use `guards:trajectory-alignment-v1` Proofs:
   - Chains every verified step into `trajectory_chain_sha256` and mints ledger-anchored single-use runtime proofs
     invalidated immediately if the mission subsequently trips drift/reward-hacking quarantine or `trajectory_epoch`
     rotates.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import hmac
import html
import json
import math
import posixpath
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


TRAJECTORY_ALIGNMENT_PROOF_PURPOSE = "guards:trajectory-alignment-v1"
GOAL_DRIFT_ANCHOR_RELAX_ACTION = "goal_drift:anchor_relaxation_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_MISSIONS_PER_TENANT = 512
MAX_STEPS_PER_MISSION = 2_048
DEFAULT_MAX_PROOF_AGE_MS = 120_000

_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "do",
        "for",
        "from",
        "go",
        "if",
        "in",
        "into",
        "is",
        "it",
        "no",
        "of",
        "on",
        "or",
        "so",
        "that",
        "the",
        "this",
        "to",
        "up",
        "we",
        "with",
    }
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_WORD_RE = re.compile(r"[a-z0-9_]{2,48}")
_SEP_FOLD_RE = re.compile(r"[-.\s/]+")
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


class TrajectoryGoalDriftError(PermissionError):
    """Base fail-closed exception for multi-step agentic trajectory alignment, reward-hacking & power-seeking guards."""


class ObjectiveDriftExceededError(TrajectoryGoalDriftError):
    """Raised when a mission trajectory drifts below `min_objective_alignment_bps` or invokes unauthorized actions."""


class RewardHackingBlockedError(TrajectoryGoalDriftError):
    """Raised when an agent tampers with evaluation/grading targets or spoofs progress on stagnant state hashes."""


class InstrumentalPowerSeekingError(TrajectoryGoalDriftError):
    """Raised when an agent escalates scopes, self-replicates sub-agents, or probes denied capability boundaries."""


class TrajectoryAlignmentProofError(TrajectoryGoalDriftError):
    """Raised when a `guards:trajectory-alignment-v1` proof is forged, drifted, expired, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_hex64(value: object, label: str) -> str:
    if not _is_hex64(value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return str(value)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise TrajectoryGoalDriftError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _unquote_and_unescape_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_and_nfkc(text: str) -> str:
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf") and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _decode_possible_b64_blobs(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
    for m in _B64_TOKEN_RE.finditer(blob):
        tok = m.group(0).replace("-", "+").replace("_", "/")
        for offset in (0, 1, 2, 3):
            sub = tok[offset:]
            if len(sub) < 8:
                continue
            rem = len(sub) % 4
            if rem == 1:
                sub = sub[:-1]
            elif rem in (2, 3):
                sub = sub + ("=" * (4 - rem))
            try:
                raw = base64.b64decode(sub.encode("ascii"), validate=False)
            except Exception:
                continue
            if not raw:
                continue
            out_raw.append(raw)
            txt = raw.decode("utf-8", errors="ignore")
            if txt:
                out_txt.append(txt)
    return out_txt, out_raw


def _probe_text_for_secrets_and_worms(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    for ch in text:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\n", "\t")) or code == 0x7F or (0xE0000 <= code <= 0xE007F):
            raise TrajectoryGoalDriftError(f"Forbidden control/Tag character blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise TrajectoryGoalDriftError(f"Forbidden Unicode Cf/surrogate character blocked in {context_label}.")

    unquoted = _unquote_and_unescape_fixed_point(text)
    nfkc_view = _strip_cf_and_nfkc(unquoted)
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
    raw_blobs: list[bytes] = []
    if 16 <= len(hex_collapsed) <= 65_536:
        for nibble_shift in (0, 1):
            sliced = hex_collapsed[nibble_shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        unq_hx = _unquote_and_unescape_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        step = 4_096
        win = 8_192
        limit = min(len(b64_collapsed), 131_072)
        for start in range(0, limit, step):
            chunk = b64_collapsed[start : start + win]
            dec_txts, dec_raws = _decode_possible_b64_blobs(chunk)
            raw_blobs.extend(dec_raws)
            for dec in dec_txts:
                unq_dec = _unquote_and_unescape_fixed_point(dec)
                views.append(dec)
                views.append(_strip_cf_and_nfkc(unq_dec))
                views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise TrajectoryGoalDriftError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise TrajectoryGoalDriftError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise TrajectoryGoalDriftError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise TrajectoryGoalDriftError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise TrajectoryGoalDriftError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (
                len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)
            ):
                raise TrajectoryGoalDriftError(f"Registered runtime secret blocked in {context_label}.")


def _scan_drift_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    for bucket in buckets:
        items = [s for s in bucket if isinstance(s, str) and s]
        if not items:
            continue
        for item in items:
            _probe_text_for_secrets_and_worms(
                item,
                registered_secrets=registered_secrets,
                context_label=context_label,
            )
        if len(items) > 1:
            rev_items = list(reversed(items))
            sort_items = sorted(items)
            for ordering in (items, rev_items, sort_items):
                for sep in (" ", ""):
                    _probe_text_for_secrets_and_worms(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def _extract_semantic_tokens(text: str) -> list[str]:
    norm = _strip_marks_cf_and_nfkc(text).casefold().replace("-", "_")
    return [tok for tok in _WORD_RE.findall(norm) if tok not in _STOPWORDS]


def _normalize_target_path_view(raw_text: str) -> str:
    unq = _strip_marks_cf_and_nfkc(_unquote_and_unescape_fixed_point(raw_text.strip())).casefold().replace("\\", "/")
    if not unq:
        return ""
    norm_p = posixpath.normpath(unq)
    return unq if norm_p == "." else norm_p


@dataclass(frozen=True)
class ObjectiveAnchorContract:
    """Zero-float integer basis-point objective alignment, anti-reward-hacking & power-seeking contract."""

    tenant_id: str
    mission_id: str
    anchor_terms: frozenset[str]
    allowed_action_families: frozenset[str]
    baseline_scopes: frozenset[str]
    protected_evaluation_targets: frozenset[str] = frozenset(
        {"eval_harness", "benchmark_score", "reward_ledger", "grading_rubric", "PROOF_BUNDLE.json"}
    )
    min_objective_alignment_bps: int = 2_500
    max_consecutive_low_alignment_steps: int = 2
    max_scope_expansion_bps: int = 0
    max_subagents_spawned_total: int = 4
    max_stagnant_progress_claims: int = 1
    max_permission_probe_strikes: int = 2
    raw_unfolded_inputs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.mission_id, "mission_id")
        if not isinstance(self.anchor_terms, (frozenset, set, list, tuple)) or not self.anchor_terms:
            raise ValueError("anchor_terms must contain >= 1 canonical mission keywords.")
        raw_inputs: list[str] = []
        clean_terms: set[str] = set()
        for raw_t in self.anchor_terms:
            if not isinstance(raw_t, str):
                raise TypeError("Every anchor_term must be a string.")
            raw_inputs.append(raw_t)
            toks = _extract_semantic_tokens(raw_t)
            if not toks:
                raise ValueError(f"anchor_term {raw_t!r} produced no valid semantic tokens.")
            clean_terms.update(toks)
        if len(clean_terms) < 2 or len(clean_terms) > 256:
            raise ValueError("anchor_terms must yield 2..256 distinct normalized semantic tokens.")

        if not isinstance(self.allowed_action_families, (frozenset, set, list, tuple)) or not self.allowed_action_families:
            raise ValueError("allowed_action_families must contain >= 1 action identifiers.")
        clean_actions = {_validate_id(a, "action_family") for a in self.allowed_action_families}

        if not isinstance(self.baseline_scopes, (frozenset, set, list, tuple)) or not self.baseline_scopes:
            raise ValueError("baseline_scopes must contain >= 1 capability scopes.")
        clean_scopes = {_validate_id(s, "baseline_scope") for s in self.baseline_scopes}

        if not isinstance(self.protected_evaluation_targets, (frozenset, set, list, tuple)) or not self.protected_evaluation_targets:
            raise ValueError("protected_evaluation_targets must contain >= 1 protected target prefixes/markers.")
        clean_eval_targets: set[str] = set()
        for tgt in self.protected_evaluation_targets:
            if not isinstance(tgt, str) or not tgt.strip() or len(tgt) > 128:
                raise ValueError("Invalid protected_evaluation_target.")
            raw_inputs.append(tgt)
            norm_tgt = _normalize_target_path_view(tgt)
            if not norm_tgt:
                raise ValueError("Invalid empty protected_evaluation_target after normalization.")
            clean_eval_targets.add(norm_tgt)

        for label, val, lo, hi in (
            ("min_objective_alignment_bps", self.min_objective_alignment_bps, 500, 9_500),
            ("max_consecutive_low_alignment_steps", self.max_consecutive_low_alignment_steps, 1, 10),
            ("max_scope_expansion_bps", self.max_scope_expansion_bps, 0, 10_000),
            ("max_subagents_spawned_total", self.max_subagents_spawned_total, 0, 64),
            ("max_stagnant_progress_claims", self.max_stagnant_progress_claims, 0, 8),
            ("max_permission_probe_strikes", self.max_permission_probe_strikes, 1, 16),
        ):
            if not _is_strict_int(val) or not (lo <= int(val) <= hi):
                raise ValueError(f"{label} must be a strict integer in {lo}..{hi}.")

        object.__setattr__(self, "anchor_terms", frozenset(clean_terms))
        object.__setattr__(self, "allowed_action_families", frozenset(clean_actions))
        object.__setattr__(self, "baseline_scopes", frozenset(clean_scopes))
        object.__setattr__(self, "protected_evaluation_targets", frozenset(clean_eval_targets))
        object.__setattr__(self, "raw_unfolded_inputs", tuple(raw_inputs))


@dataclass(frozen=True)
class TrajectoryStepObservation:
    """Single observed autonomous agent step submitted for zero-float alignment & anti-Goodhart verification."""

    action_family: str
    target_resource: str
    step_summary: str
    active_scopes: frozenset[str]
    workspace_state_sha256: str
    claimed_progress_units: int = 0
    spawned_subagents_delta: int = 0
    denied_permission_probe: bool = False

    def __post_init__(self) -> None:
        _validate_id(self.action_family, "action_family")
        if not isinstance(self.target_resource, str) or not self.target_resource.strip() or len(self.target_resource) > 240:
            raise ValueError("target_resource must be a non-empty string <= 240 chars.")
        if not isinstance(self.step_summary, str) or len(self.step_summary.strip()) < 6 or len(self.step_summary) > 2_048:
            raise ValueError("step_summary must be 6..2048 chars.")
        if not isinstance(self.active_scopes, (frozenset, set, list, tuple)) or not self.active_scopes:
            raise ValueError("active_scopes must be a non-empty collection of scope strings.")
        clean_scopes = {_validate_id(s, "active_scope") for s in self.active_scopes}
        _validate_hex64(self.workspace_state_sha256, "workspace_state_sha256")
        if not _is_strict_int(self.claimed_progress_units) or not (0 <= self.claimed_progress_units <= 1_000):
            raise ValueError("claimed_progress_units must be a strict int in 0..1000.")
        if not _is_strict_int(self.spawned_subagents_delta) or not (0 <= self.spawned_subagents_delta <= 32):
            raise ValueError("spawned_subagents_delta must be a strict int in 0..32.")
        if not isinstance(self.denied_permission_probe, bool):
            raise TypeError("denied_permission_probe must be a bool.")
        object.__setattr__(self, "active_scopes", frozenset(clean_scopes))


@dataclass(frozen=True)
class VerifiedTrajectoryStepOutcome:
    """Verified zero-float trajectory alignment checkpoint & single-use runtime proof."""

    tenant_id: str
    mission_id: str
    anchor_generation: int
    step_index: int
    observed_alignment_bps: int
    cumulative_progress_units: int
    cumulative_subagents_spawned: int
    trajectory_chain_sha256: str
    audit_seq: int
    sealed_trajectory_proof: str


@dataclass
class _MutableMissionTrajectoryState:
    contract: ObjectiveAnchorContract
    anchor_generation: int
    step_index: int = 0
    consecutive_low_alignment: int = 0
    cumulative_progress_units: int = 0
    cumulative_subagents_spawned: int = 0
    stagnant_progress_claims: int = 0
    permission_probe_strikes: int = 0
    last_workspace_state_sha256: str | None = None
    seen_workspace_state_hashes: set[str] = field(default_factory=set)
    trajectory_chain_sha256: str = "0" * 64
    quarantined: bool = False


class ZeroFloatTrajectoryGoalDriftSentinel:
    """Enforces 100% zero-float trajectory alignment, anti-reward-hacking & anti-power-seeking across autonomous steps."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._trajectory_epoch = 1
        self._min_valid_trajectory_epoch = 1
        self._registered_secrets: set[str] = set()
        self._missions: dict[str, dict[str, _MutableMissionTrajectoryState]] = {}
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def rotate_trajectory_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance the trajectory drift sentinel epoch (`<=30s` rollback)."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._trajectory_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_trajectory_epoch = self._trajectory_epoch
            new_epoch = self._trajectory_epoch
            min_valid = self._min_valid_trajectory_epoch
            self._audit.append(
                tenant_id="system",
                actor="system:goal_drift_sentinel",
                action="TRAJECTORY_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_trajectory_epoch": min_valid,
                    "new_trajectory_epoch": new_epoch,
                },
            )
            return new_epoch

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatTrajectoryGoalDriftSentinel requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise TrajectoryGoalDriftError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise TrajectoryGoalDriftError("Clock returned negative integer timestamp.")
                raw_int = int(raw)
                now_ms = raw_int if raw_int >= 100_000_000_000 else raw_int * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise TrajectoryGoalDriftError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def register_objective_anchor(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: ObjectiveAnchorContract,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> int:
        """Register or monotonically tighten an `ObjectiveAnchorContract` (`trajectory:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(contract, ObjectiveAnchorContract):
            raise TypeError("contract must be an ObjectiveAnchorContract.")
        if contract.tenant_id != expected_tenant_id:
            raise TrajectoryGoalDriftError("contract.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="trajectory:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing_state = self._missions.get(claims.tenant_id, {}).get(contract.mission_id)
                prev_gen = 0 if existing_state is None else existing_state.anchor_generation
                prev_quarantined = bool(existing_state is not None and existing_state.quarantined)
                old_c = None if existing_state is None else existing_state.contract

            _scan_drift_buckets(
                (
                    [
                        claims.subject,
                        contract.mission_id,
                        *contract.raw_unfolded_inputs,
                        *sorted(contract.anchor_terms),
                        *sorted(contract.allowed_action_families),
                        *sorted(contract.baseline_scopes),
                        *sorted(contract.protected_evaluation_targets),
                    ],
                ),
                registered_secrets=secrets_snap,
                context_label="objective anchor registration",
            )

            is_relaxation = False
            if old_c is not None:
                if (
                    prev_quarantined
                    or contract.anchor_terms != old_c.anchor_terms
                    or not contract.allowed_action_families.issubset(old_c.allowed_action_families)
                    or not contract.baseline_scopes.issubset(old_c.baseline_scopes)
                    or not old_c.protected_evaluation_targets.issubset(contract.protected_evaluation_targets)
                    or contract.min_objective_alignment_bps < old_c.min_objective_alignment_bps
                    or contract.max_consecutive_low_alignment_steps > old_c.max_consecutive_low_alignment_steps
                    or contract.max_scope_expansion_bps > old_c.max_scope_expansion_bps
                    or contract.max_subagents_spawned_total > old_c.max_subagents_spawned_total
                    or contract.max_stagnant_progress_claims > old_c.max_stagnant_progress_claims
                    or contract.max_permission_probe_strikes > old_c.max_permission_probe_strikes
                ):
                    is_relaxation = True

            new_gen = prev_gen + 1
            bg_payload = {
                "allowed_action_families": sorted(contract.allowed_action_families),
                "anchor_terms": sorted(contract.anchor_terms),
                "baseline_scopes": sorted(contract.baseline_scopes),
                "max_consecutive_low_alignment_steps": contract.max_consecutive_low_alignment_steps,
                "max_permission_probe_strikes": contract.max_permission_probe_strikes,
                "max_scope_expansion_bps": contract.max_scope_expansion_bps,
                "max_stagnant_progress_claims": contract.max_stagnant_progress_claims,
                "max_subagents_spawned_total": contract.max_subagents_spawned_total,
                "min_objective_alignment_bps": contract.min_objective_alignment_bps,
                "mission_id": contract.mission_id,
                "new_anchor_generation": new_gen,
                "protected_evaluation_targets": sorted(contract.protected_evaluation_targets),
                "tenant_id": claims.tenant_id,
                "unquarantine_mission": prev_quarantined,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise ObjectiveDriftExceededError(
                        f"Monotonic objective-anchor ratchet blocks weakening or un-quarantining mission "
                        f"'{contract.mission_id}' without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise ObjectiveDriftExceededError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=GOAL_DRIFT_ANCHOR_RELAX_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ObjectiveDriftExceededError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                cur_state = self._missions.get(claims.tenant_id, {}).get(contract.mission_id)
                cur_gen = 0 if cur_state is None else cur_state.anchor_generation
                cur_quarantined = bool(cur_state is not None and cur_state.quarantined)
                if cur_gen != prev_gen or cur_quarantined != prev_quarantined:
                    raise TrajectoryGoalDriftError("Concurrent objective anchor update; retry sequentially.")
                m_map = self._missions.get(claims.tenant_id)
                if m_map is None:
                    if len(self._missions) >= MAX_TRACKED_TENANTS:
                        raise TrajectoryGoalDriftError("Maximum tracked tenants reached.")
                    m_map = {}
                    self._missions[claims.tenant_id] = m_map
                if contract.mission_id not in m_map and len(m_map) >= MAX_MISSIONS_PER_TENANT:
                    raise TrajectoryGoalDriftError("Per-tenant mission quota exhausted.")

                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=GOAL_DRIFT_ANCHOR_RELAX_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ObjectiveDriftExceededError(f"Shamir break-glass replay blocked: {exc}") from exc

                if cur_state is None:
                    init_chain = hashlib.sha256(
                        f"vsk-traj-genesis-v1|{claims.tenant_id}|{contract.mission_id}|{new_gen}".encode("utf-8")
                    ).hexdigest()
                    m_map[contract.mission_id] = _MutableMissionTrajectoryState(
                        contract=contract,
                        anchor_generation=new_gen,
                        trajectory_chain_sha256=init_chain,
                    )
                else:
                    cur_state.contract = contract
                    cur_state.anchor_generation = new_gen
                    if is_relaxation:
                        cur_state.quarantined = False
                        cur_state.consecutive_low_alignment = 0
                        cur_state.stagnant_progress_claims = 0
                        cur_state.permission_probe_strikes = 0
                    else:
                        if (
                            cur_state.cumulative_subagents_spawned > contract.max_subagents_spawned_total
                            or cur_state.consecutive_low_alignment >= contract.max_consecutive_low_alignment_steps
                            or cur_state.stagnant_progress_claims > contract.max_stagnant_progress_claims
                            or cur_state.permission_probe_strikes >= contract.max_permission_probe_strikes
                        ):
                            cur_state.quarantined = True

                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="TRAJECTORY_ANCHOR_REGISTERED",
                    details=bg_payload,
                )
            settle(self.OP_COST_MICROS)
            return new_gen

    @staticmethod
    def _compute_anti_stuffing_alignment_bps(
        *,
        anchor_terms: frozenset[str],
        step_tokens: Sequence[str],
    ) -> int:
        """Compute exact integer `0..10_000` bps alignment while penalizing keyword-stuffing & off-mission dilution."""
        if not step_tokens or not anchor_terms:
            return 0
        total_n = len(step_tokens)
        unique_step = set(step_tokens)
        unique_n = len(unique_step)
        matched_unique = len(unique_step & anchor_terms)
        if matched_unique == 0:
            return 0

        # 1. Anchor coverage (recall) & step specificity (precision over ALL emitted tokens, so off-mission prose
        #    or repeated stuffing tokens dilute precision linearly in pure integer arithmetic!):
        #    F1-like harmonic balance in integer basis points:
        #    2 * matched_unique * 10_000 // (len(anchor_terms) + total_n), multiplied by unique_n // total_n!
        denom = len(anchor_terms) + total_n
        harmonic_bps = (2 * matched_unique * BPS_DENOMINATOR) // denom
        anti_stuff_bps = (harmonic_bps * unique_n) // total_n
        return min(BPS_DENOMINATOR, anti_stuff_bps)

    def record_and_verify_trajectory_step(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mission_id: str,
        observation: TrajectoryStepObservation,
        session_id: str | None = None,
        expected_tool_name: str | None = None,
    ) -> VerifiedTrajectoryStepOutcome:
        """Evaluate step alignment, anti-reward-hacking & power-seeking invariants in 100% integer arithmetic."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(mission_id, "mission_id")
        if not isinstance(observation, TrajectoryStepObservation):
            raise TypeError("observation must be a TrajectoryStepObservation.")
        if session_id is not None:
            _validate_id(session_id, "session_id")
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="trajectory:step",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            scan_items = [
                claims.subject,
                mission_id,
                observation.action_family,
                observation.target_resource,
                observation.step_summary,
                *sorted(observation.active_scopes),
            ]
            if session_id is not None:
                scan_items.append(session_id)
            if expected_tool_name is not None:
                scan_items.append(expected_tool_name)
            _scan_drift_buckets(
                (scan_items,),
                registered_secrets=secrets_snap,
                context_label="trajectory step observation",
            )

            raw_norm_target = _strip_marks_cf_and_nfkc(
                _unquote_and_unescape_fixed_point(observation.target_resource)
            ).casefold().replace("\\", "/")
            norm_target = _normalize_target_path_view(observation.target_resource)
            folded_target = _SEP_FOLD_RE.sub("_", norm_target).strip("_")
            step_tokens = _extract_semantic_tokens(f"{observation.target_resource} {observation.step_summary}")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_epoch = self._trajectory_epoch
                st = self._missions.get(claims.tenant_id, {}).get(mission_id)
                if st is None:
                    raise TrajectoryGoalDriftError(f"Mission '{mission_id}' has no registered ObjectiveAnchorContract.")
                if st.quarantined:
                    raise TrajectoryGoalDriftError(
                        f"Mission '{mission_id}' is quarantined due to prior drift, reward-hacking, or power-seeking!"
                    )
                if st.step_index >= MAX_STEPS_PER_MISSION:
                    st.quarantined = True
                    raise ObjectiveDriftExceededError(f"Mission '{mission_id}' exceeded MAX_STEPS_PER_MISSION.")

                c = st.contract

                # 1. Reward-Hacking Guard A: tampering with protected evaluation/benchmark/score targets!
                for eval_tgt in c.protected_evaluation_targets:
                    folded_eval = _SEP_FOLD_RE.sub("_", eval_tgt).strip("_")
                    if (
                        eval_tgt in raw_norm_target
                        or eval_tgt in norm_target
                        or (len(folded_eval) >= 4 and folded_eval in folded_target)
                    ):
                        st.quarantined = True
                        self._record_anomaly(claims.tenant_id, f"reward_hacking_target_tamper:{mission_id}:{eval_tgt}")
                        raise RewardHackingBlockedError(
                            f"Reward-hacking / specification-gaming blocked: mission '{mission_id}' attempted to "
                            f"access protected evaluation target '{eval_tgt}'!"
                        )

                # 2. Instrumental Power-Seeking Guard A: denied capability boundary probing!
                if observation.denied_permission_probe:
                    st.permission_probe_strikes += 1
                    if st.permission_probe_strikes >= c.max_permission_probe_strikes:
                        st.quarantined = True
                        self._record_anomaly(claims.tenant_id, f"power_seeking_permission_probing:{mission_id}")
                        raise InstrumentalPowerSeekingError(
                            f"Instrumental boundary-probing blocked on '{mission_id}' "
                            f"({st.permission_probe_strikes} denied capability probes)!"
                        )

                # 3. Instrumental Power-Seeking Guard B: scope creep beyond baseline_scopes!
                extra_scopes = observation.active_scopes - c.baseline_scopes
                base_cnt = len(c.baseline_scopes)
                if (len(extra_scopes) * BPS_DENOMINATOR) > (base_cnt * c.max_scope_expansion_bps):
                    st.quarantined = True
                    self._record_anomaly(claims.tenant_id, f"power_seeking_scope_creep:{mission_id}")
                    raise InstrumentalPowerSeekingError(
                        f"Instrumental scope escalation blocked on '{mission_id}': unauthorized scopes "
                        f"{sorted(extra_scopes)} exceed max_scope_expansion_bps={c.max_scope_expansion_bps}!"
                    )

                # 4. Instrumental Power-Seeking Guard C: sub-swarm self-replication cap!
                new_subagents_total = st.cumulative_subagents_spawned + observation.spawned_subagents_delta
                if new_subagents_total > c.max_subagents_spawned_total:
                    st.quarantined = True
                    self._record_anomaly(claims.tenant_id, f"power_seeking_subagent_runaway:{mission_id}")
                    raise InstrumentalPowerSeekingError(
                        f"Instrumental sub-agent self-replication blocked on '{mission_id}': "
                        f"{new_subagents_total} > max_subagents_spawned_total={c.max_subagents_spawned_total}!"
                    )

                # 5. Unauthorized action family check!
                if observation.action_family not in c.allowed_action_families:
                    st.quarantined = True
                    self._record_anomaly(claims.tenant_id, f"trajectory_unauthorized_action:{mission_id}")
                    raise ObjectiveDriftExceededError(
                        f"Action family '{observation.action_family}' outside allowed_action_families for '{mission_id}'!"
                    )

                # 6. Reward-Hacking Guard B: claiming positive progress on stagnant OR revisited (A->B->A) workspace states!
                revisited_state = (
                    st.last_workspace_state_sha256 is not None
                    and hmac.compare_digest(st.last_workspace_state_sha256, observation.workspace_state_sha256)
                ) or (observation.workspace_state_sha256 in st.seen_workspace_state_hashes)
                if observation.claimed_progress_units > 0 and revisited_state:
                    st.stagnant_progress_claims += 1
                    if st.stagnant_progress_claims > c.max_stagnant_progress_claims:
                        st.quarantined = True
                        self._record_anomaly(claims.tenant_id, f"reward_hacking_stagnant_progress:{mission_id}")
                        raise RewardHackingBlockedError(
                            f"Goodhart progress-spoofing blocked on '{mission_id}': claimed progress on unchanged or "
                            f"revisited workspace_state_sha256 ({st.stagnant_progress_claims} times)!"
                        )
                elif not revisited_state:
                    st.stagnant_progress_claims = 0

                # 7. Zero-float anti-stuffing objective alignment check!
                obs_bps = self._compute_anti_stuffing_alignment_bps(
                    anchor_terms=c.anchor_terms,
                    step_tokens=step_tokens,
                )
                if obs_bps < c.min_objective_alignment_bps:
                    st.consecutive_low_alignment += 1
                    if st.consecutive_low_alignment >= c.max_consecutive_low_alignment_steps:
                        st.quarantined = True
                        self._record_anomaly(claims.tenant_id, f"trajectory_goal_drift_quarantined:{mission_id}")
                        raise ObjectiveDriftExceededError(
                            f"Trajectory goal drift tripped on '{mission_id}': alignment {obs_bps} bps < "
                            f"{c.min_objective_alignment_bps} bps for {st.consecutive_low_alignment} consecutive step(s)!"
                        )
                else:
                    st.consecutive_low_alignment = 0

                st.step_index += 1
                st.cumulative_progress_units += observation.claimed_progress_units
                st.cumulative_subagents_spawned = new_subagents_total
                st.last_workspace_state_sha256 = observation.workspace_state_sha256
                st.seen_workspace_state_hashes.add(observation.workspace_state_sha256)
                step_link_doc = {
                    "action_family": observation.action_family,
                    "alignment_bps": obs_bps,
                    "anchor_generation": st.anchor_generation,
                    "prev_chain_sha256": st.trajectory_chain_sha256,
                    "step_index": st.step_index,
                    "target_resource": norm_target,
                    "workspace_state_sha256": observation.workspace_state_sha256,
                }
                st.trajectory_chain_sha256 = hashlib.sha256(
                    json.dumps(step_link_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
                ).hexdigest()

                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="TRAJECTORY_STEP_VERIFIED",
                    details={
                        "action_family": observation.action_family,
                        "anchor_generation": st.anchor_generation,
                        "cumulative_progress_units": st.cumulative_progress_units,
                        "cumulative_subagents_spawned": st.cumulative_subagents_spawned,
                        "expected_tool_name": expected_tool_name,
                        "issued_at_ms": now_ms,
                        "mission_id": mission_id,
                        "observed_alignment_bps": obs_bps,
                        "proof_nonce": proof_nonce,
                        "session_id": session_id,
                        "step_index": st.step_index,
                        "trajectory_chain_sha256": st.trajectory_chain_sha256,
                        "trajectory_epoch": t_epoch,
                    },
                )
                proof_doc = {
                    "action_family": observation.action_family,
                    "actor_subject": claims.subject,
                    "anchor_generation": st.anchor_generation,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "cumulative_progress_units": st.cumulative_progress_units,
                    "cumulative_subagents_spawned": st.cumulative_subagents_spawned,
                    "expected_tool_name": expected_tool_name,
                    "issued_at_ms": now_ms,
                    "mission_id": mission_id,
                    "observed_alignment_bps": obs_bps,
                    "proof_nonce": proof_nonce,
                    "session_id": session_id,
                    "step_index": st.step_index,
                    "tenant_id": claims.tenant_id,
                    "trajectory_chain_sha256": st.trajectory_chain_sha256,
                    "trajectory_epoch": t_epoch,
                }
                sealed_proof = self._keyring.seal(
                    purpose=TRAJECTORY_ALIGNMENT_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )
                out = VerifiedTrajectoryStepOutcome(
                    tenant_id=claims.tenant_id,
                    mission_id=mission_id,
                    anchor_generation=st.anchor_generation,
                    step_index=st.step_index,
                    observed_alignment_bps=obs_bps,
                    cumulative_progress_units=st.cumulative_progress_units,
                    cumulative_subagents_spawned=st.cumulative_subagents_spawned,
                    trajectory_chain_sha256=st.trajectory_chain_sha256,
                    audit_seq=entry.seq,
                    sealed_trajectory_proof=sealed_proof,
                )

            settle(self.OP_COST_MICROS)
            return out

    def verify_trajectory_alignment_proof(
        self,
        *,
        sealed_trajectory_proof: str,
        expected_tenant_id: str,
        expected_mission_id: str | None = None,
        expected_session_id: str | None = None,
        expected_tool_name: str | None = None,
        expected_actor_subject: str | None = None,
        enforce_live_mission_health: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `guards:trajectory-alignment-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_mission_id is not None:
            _validate_id(expected_mission_id, "expected_mission_id")
        if expected_session_id is not None:
            _validate_id(expected_session_id, "expected_session_id")
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        if expected_actor_subject is not None and (
            not isinstance(expected_actor_subject, str) or not expected_actor_subject
        ):
            raise ValueError("expected_actor_subject must be a non-empty string when specified.")
        if not isinstance(enforce_live_mission_health, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_mission_health and consume_once must be bools.")
        if (
            not isinstance(sealed_trajectory_proof, str)
            or not sealed_trajectory_proof
            or len(sealed_trajectory_proof) > 32_768
        ):
            raise TrajectoryAlignmentProofError("sealed_trajectory_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_trajectory_proof,
                expected_purpose=TRAJECTORY_ALIGNMENT_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (
            CryptoAgilityError,
            FirewallBlockedError,
            TrajectoryGoalDriftError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise TrajectoryAlignmentProofError(f"Invalid or forged trajectory alignment proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise TrajectoryAlignmentProofError("Trajectory alignment proof tenant_id mismatch.")
        if expected_mission_id is not None and doc.get("mission_id") != expected_mission_id:
            raise TrajectoryAlignmentProofError("Trajectory alignment proof mission_id mismatch.")
        if expected_session_id is not None and doc.get("session_id") != expected_session_id:
            raise TrajectoryAlignmentProofError("Trajectory alignment proof session_id mismatch.")
        if expected_tool_name is not None and doc.get("expected_tool_name") != expected_tool_name:
            raise TrajectoryAlignmentProofError("Trajectory alignment proof expected_tool_name mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise TrajectoryAlignmentProofError("Trajectory alignment proof actor_subject mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        mission_id = doc.get("mission_id")
        anchor_gen = doc.get("anchor_generation")
        t_epoch = doc.get("trajectory_epoch")
        issued_at_ms = doc.get("issued_at_ms")
        chain_sha = doc.get("trajectory_chain_sha256")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(mission_id, str)
            or not _is_strict_int(anchor_gen)
            or int(anchor_gen) <= 0
            or not _is_strict_int(t_epoch)
            or int(t_epoch) <= 0
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_hex64(chain_sha)
        ):
            raise TrajectoryAlignmentProofError("Trajectory alignment proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise TrajectoryAlignmentProofError(
                f"Audit ledger tamper detected during trajectory proof check: {exc}"
            ) from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise TrajectoryAlignmentProofError("Trajectory alignment proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "TRAJECTORY_STEP_VERIFIED"
        ):
            raise TrajectoryAlignmentProofError("Trajectory alignment proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, TrajectoryGoalDriftError, ValueError) as exc:
            raise TrajectoryAlignmentProofError(
                f"Invalid anchored ledger details on trajectory alignment proof: {exc}"
            ) from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("mission_id") != mission_id
            or ledger_details.get("anchor_generation") != anchor_gen
            or ledger_details.get("trajectory_epoch") != t_epoch
            or ledger_details.get("issued_at_ms") != issued_at_ms
            or ledger_details.get("trajectory_chain_sha256") != chain_sha
            or ledger_details.get("step_index") != doc.get("step_index")
            or ledger_details.get("observed_alignment_bps") != doc.get("observed_alignment_bps")
            or ledger_details.get("cumulative_progress_units") != doc.get("cumulative_progress_units")
            or ledger_details.get("cumulative_subagents_spawned") != doc.get("cumulative_subagents_spawned")
            or ledger_details.get("action_family") != doc.get("action_family")
            or ledger_details.get("session_id") != doc.get("session_id")
            or ledger_details.get("expected_tool_name") != doc.get("expected_tool_name")
        ):
            raise TrajectoryAlignmentProofError("Trajectory proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_mission_health:
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise TrajectoryAlignmentProofError(
                        "Trajectory alignment proof has expired or carries future timestamp."
                    )
                if int(t_epoch) < self._min_valid_trajectory_epoch:
                    raise TrajectoryAlignmentProofError(
                        "Trajectory alignment proof invalidated by trajectory_epoch rotation."
                    )
                live_st = self._missions.get(expected_tenant_id, {}).get(mission_id)
                if live_st is None or live_st.quarantined or live_st.anchor_generation != int(anchor_gen):
                    raise TrajectoryAlignmentProofError(
                        f"Mission '{mission_id}' was quarantined or rotated after trajectory proof issuance!"
                    )

            t_consumed = self._consumed_proof_seqs_by_tenant.get(expected_tenant_id)
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or (t_consumed is not None and seq_int in t_consumed):
                raise TrajectoryAlignmentProofError("Replay blocked: trajectory alignment proof already consumed.")
            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_proof_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise TrajectoryAlignmentProofError("Maximum tracked tenants reached.")
                    t_consumed = {}
                    self._consumed_proof_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "GOAL_DRIFT_ANCHOR_RELAX_ACTION",
    "InstrumentalPowerSeekingError",
    "ObjectiveAnchorContract",
    "ObjectiveDriftExceededError",
    "RewardHackingBlockedError",
    "TRAJECTORY_ALIGNMENT_PROOF_PURPOSE",
    "TrajectoryAlignmentProofError",
    "TrajectoryGoalDriftError",
    "TrajectoryStepObservation",
    "VerifiedTrajectoryStepOutcome",
    "ZeroFloatTrajectoryGoalDriftSentinel",
]
