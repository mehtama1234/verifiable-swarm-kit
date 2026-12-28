"""Time-Travel Forensic Audit Replayer & Silent Persistent Attacker Detector.

Addresses silent/patient attacker persistence and post-incident root-cause
forensics without relying on untrusted LLM log summarization:
1. Captures an atomic snapshot of `TamperEvidentAuditLog` and cryptographically
   verifies hash-chain continuity, monotonic timestamps, and optional expected
   head digest *before* replaying a single event (TOCTOU-free verification).
2. Supports deterministic time-travel checkpointing (`up_to_seq`) reconstructing
   exact per-tenant micro-dollar spend, executed tools, egress grants, containment
   triggers, and probed surfaces at any point in history.
3. Detects multi-step causal & silent-attacker anomalies that single-call guards
   cannot see in isolation:
   - `POST_CONTAINMENT_ACTIVITY` (`CRITICAL`) / `POST_CONTAINMENT_PROBING` (`HIGH`):
     admitted actions or persistent retry probes after canary tripwire, token
     revocation, cascade revocation, or tenant quarantine.
   - `LOW_AND_SLOW_PROBING` (`HIGH`): sliding-window accumulation of blocked
     probes or multi-surface lateral reconnaissance across firewall, memory,
     scope, loop, and egress boundaries.
   - `DUPLICATE_OR_FORGED_RECEIPT` & `RECEIPT_LEDGER_MISMATCH` (`CRITICAL`):
     cross-verifies `ZeroTrustExecutionGateway` sealed execution receipts against
     the hash-chained audit ledger (`audit_seq`, `audit_entry_hash`, `tenant_id`,
     `subject`, `tool_name`, `args_sha256`, `charged_cost_micros`, `token_id`,
     `degraded`/`degraded_fallback`, `session_id`).
   - `MALFORMED_LEDGER_COST` (`CRITICAL`): non-integer or negative ledger charges.
4. Sanitizes all anomaly descriptions and tenant identifiers via
   `sanitize_telemetry_text` and seals a `READ_ONLY_FORENSIC_REPLAY` report
   envelope via `CryptoAgileKeyRing`.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hmac
import json
import threading
from types import MappingProxyType

from src.resilience.offline_triage import sanitize_telemetry_text
from src.runtime.secure_gateway import RECEIPT_PURPOSE
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.telemetry.audit_chain import (
    GENESIS_PREV_HASH,
    AuditEntry,
    AuditTamperError,
    TamperEvidentAuditLog,
)


FORENSIC_REPORT_PURPOSE = "forensic:timeline-report-v1"
FORENSIC_SAFETY_MODE = "READ_ONLY_FORENSIC_REPLAY"

BLOCKED_PROBE_ACTIONS = frozenset(
    {
        "GATEWAY_FIREWALL_BLOCKED",
        "GATEWAY_SCOPE_DENIED",
        "GATEWAY_LOOP_BREAKER_TRIPPED",
        "MEMORY_POISONING_BLOCKED",
        "MEMORY_TAINT_BLOCKED",
        "EGRESS_BLOCKED",
        "QUORUM_RELEASE_VETOED",
        "AUTH_FAILED",
        "SHADOW_INVARIANT_VIOLATION_BLOCKED",
        "FEDERATED_INBOUND_POISON_BLOCKED",
        "FEDERATED_OUTBOUND_EXFIL_BLOCKED",
        "HUMAN_ESCALATION_DENIED",
    }
)

ADMITTED_SIDE_EFFECT_ACTIONS = frozenset(
    {
        "GATEWAY_TOOL_EXECUTED",
        "EGRESS_CONNECT_GRANTED",
        "MEMORY_CELL_WRITTEN",
        "FEDERATED_OUTBOUND_ISSUED",
        "FEDERATED_INBOUND_ACCEPTED",
        "HUMAN_ESCALATION_APPROVED",
        "SHADOW_INVARIANT_VERIFIED",
    }
)

CONTAINMENT_TRIGGER_ACTIONS = frozenset(
    {
        "CANARY_TRIPWIRE_TRIGGERED",
        "TENANT_QUARANTINED",
        "KILL_SWITCH_TRIPPED",
        "TOKEN_REVOKED",
        "DELEGATION_CASCADE_REVOKED",
    }
)

_HEX_DIGITS = frozenset("0123456789abcdef")


class ForensicReplayError(RuntimeError):
    """Base error for deterministic forensic replay failures."""


class ForensicIntegrityError(ForensicReplayError):
    """Raised when audit chain tampering, truncation, or report forgery is detected."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _safe_parse_details_json(raw_json: str, seq: int) -> dict[str, object]:
    try:
        _precheck_json_nesting_depth(raw_json, 16)
    except FirewallBlockedError as exc:
        raise ForensicIntegrityError(f"Excessive JSON nesting in audit details at seq {seq}.") from exc

    def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ForensicIntegrityError(f"Duplicate JSON key '{k}' in audit details at seq {seq}.")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw_json, object_pairs_hook=_reject_dup_keys)
    except ForensicIntegrityError:
        raise
    except Exception as exc:
        raise ForensicIntegrityError(f"Malformed details_json at seq {seq}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ForensicIntegrityError(f"Audit details_json at seq {seq} must decode to a JSON object.")
    return parsed


@dataclass(frozen=True)
class CausalAnomalyFinding:
    """Deterministic causal or silent-attacker anomaly uncovered during ledger replay."""

    anomaly_code: str
    severity: str
    tenant_id: str
    seq_range: tuple[int, int]
    sanitized_detail: str


@dataclass(frozen=True)
class TenantForensicSnapshot:
    """Reconstructed causal security & spend state of a tenant at `replayed_through_seq`."""

    tenant_id: str
    cumulative_cost_micros: int
    executed_tools_count: int
    egress_grants_count: int
    blocked_events_count: int
    distinct_probed_surfaces: int
    quarantined_or_tripped: bool
    containment_seq: int | None


@dataclass(frozen=True)
class ForensicTimelineReport:
    """Cryptographically sealed, sanitized forensic replay checkpoint report."""

    replayed_through_seq: int
    total_ledger_entries: int
    chain_head_hash: str
    tenant_snapshots: Mapping[str, TenantForensicSnapshot]
    anomalies: tuple[CausalAnomalyFinding, ...]
    verified_receipt_seqs: tuple[int, ...]
    safety_mode: str
    sealed_report: str

    @property
    def is_clean(self) -> bool:
        return len(self.anomalies) == 0


class _MutableTenantState:
    def __init__(self, tenant_id: str) -> None:
        self.tenant_id = tenant_id
        self.cumulative_cost_micros = 0
        self.executed_tools_count = 0
        self.egress_grants_count = 0
        self.blocked_events_count = 0
        self.probed_surfaces: set[str] = set()
        self.quarantined_or_tripped = False
        self.containment_seq: int | None = None
        self.last_revocation_seq: int | None = None
        self.probe_window: deque[tuple[int, int, str]] = deque()
        self.low_and_slow_flagged = False


class DeterministicForensicReplayer:
    """Time-travel causal audit replayer and receipt-to-ledger cross-verifier."""

    MAX_RECEIPT_BATCH = 4096

    def __init__(
        self,
        *,
        audit_log: TamperEvidentAuditLog,
        keyring: CryptoAgileKeyRing,
        low_and_slow_threshold: int = 3,
        probe_window_ms: int = 600_000,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not _is_strict_int(low_and_slow_threshold) or low_and_slow_threshold < 2:
            raise ValueError("low_and_slow_threshold must be an integer >= 2.")
        if not _is_strict_int(probe_window_ms) or probe_window_ms <= 0:
            raise ValueError("probe_window_ms must be a positive integer.")
        if not isinstance(extra_secrets, Sequence) or isinstance(extra_secrets, (str, bytes)):
            raise TypeError("extra_secrets must be a sequence of secret strings.")
        for sec in extra_secrets:
            if not isinstance(sec, str) or not sec:
                raise ValueError("Each item in extra_secrets must be a non-empty string.")

        self._audit = audit_log
        self._keyring = keyring
        self._low_and_slow_threshold = low_and_slow_threshold
        self._probe_window_ms = probe_window_ms
        self._lock = threading.Lock()
        self._extra_secrets: set[str] = set(extra_secrets)

    def register_sensitive_value(self, secret: str) -> None:
        """Register a runtime secret so forensic anomaly details and tenant IDs redact it."""
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be a string of at least 8 characters.")
        with self._lock:
            self._extra_secrets.add(secret)

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("DeterministicForensicReplayer requires an ACTIVE key in CryptoAgileKeyRing.")

    def _sanitize(self, text: str) -> str:
        with self._lock:
            secrets_snapshot = tuple(self._extra_secrets)
        return sanitize_telemetry_text(text, extra_secrets=secrets_snapshot, max_chars=200)

    def _sanitize_tenant_id(self, raw_tenant_id: str) -> str:
        cleaned = self._sanitize(raw_tenant_id)
        return cleaned if cleaned else "UNKNOWN"

    def verify_checkpoint_lineage(self, *, seq: int, expected_head_hash: str) -> bool:
        """Verify `expected_head_hash` matches exact entry `seq` on the verified live audit chain."""
        if not _is_strict_int(seq) or seq < 0 or not _is_canonical_sha256_hex(expected_head_hash):
            return False
        entries = self._audit.snapshot()
        self._audit.verify_integrity(entries, expected_count=len(entries))
        if seq > len(entries):
            return False
        actual_hash = GENESIS_PREV_HASH if seq == 0 else entries[seq - 1].entry_hash
        return hmac.compare_digest(actual_hash.encode("ascii"), expected_head_hash.encode("ascii"))

    def replay_timeline(
        self,
        *,
        up_to_seq: int | None = None,
        sealed_receipts: Sequence[str] = (),
        expected_full_head_hash: str | None = None,
        require_receipt_for_every_execution: bool = False,
    ) -> ForensicTimelineReport:
        """Verify full chain integrity, then replay deterministically through `up_to_seq`."""
        if not isinstance(require_receipt_for_every_execution, bool):
            raise TypeError("require_receipt_for_every_execution must be a bool.")
        if not isinstance(sealed_receipts, Sequence) or isinstance(sealed_receipts, (str, bytes, bytearray)):
            raise TypeError("sealed_receipts must be a sequence of sealed receipt strings.")
        if len(sealed_receipts) > self.MAX_RECEIPT_BATCH:
            raise ValueError(f"sealed_receipts exceeds MAX_RECEIPT_BATCH ({self.MAX_RECEIPT_BATCH}).")

        self._ensure_active_signing_key()

        # Capture atomic snapshot once and verify full cryptographic hash chain on that exact tuple
        full_entries: tuple[AuditEntry, ...] = self._audit.snapshot()
        try:
            self._audit.verify_integrity(
                full_entries,
                expected_count=len(full_entries),
                expected_head_hash=expected_full_head_hash,
            )
        except AuditTamperError as exc:
            raise ForensicIntegrityError(f"Audit ledger failed cryptographic verification: {exc}") from exc

        total_entries = len(full_entries)
        if up_to_seq is None:
            target_seq = total_entries
        else:
            if not _is_strict_int(up_to_seq) or up_to_seq < 0 or up_to_seq > total_entries:
                raise ValueError(f"up_to_seq must be an integer between 0 and {total_entries}.")
            target_seq = up_to_seq

        replayed_slice = full_entries[:target_seq]
        checkpoint_head_hash = replayed_slice[-1].entry_hash if replayed_slice else GENESIS_PREV_HASH

        tenant_states: dict[str, _MutableTenantState] = {}
        parsed_details_by_seq: dict[int, dict[str, object]] = {}
        revoked_tokens_seq: dict[str, int] = {}
        anomalies: list[CausalAnomalyFinding] = []

        def _state_for(safe_tid: str) -> _MutableTenantState:
            st = tenant_states.get(safe_tid)
            if st is None:
                st = _MutableTenantState(safe_tid)
                tenant_states[safe_tid] = st
            return st

        for entry in replayed_slice:
            details = _safe_parse_details_json(entry.details_json, entry.seq)
            parsed_details_by_seq[entry.seq] = details
            safe_tid = self._sanitize_tenant_id(entry.tenant_id)
            st = _state_for(safe_tid)
            action = entry.action
            token_id = details.get("token_id")
            token_str = token_id if isinstance(token_id, str) and token_id else None

            # 1. Check post-containment activity BEFORE updating containment state on current seq
            prior_token_revoke_seq = revoked_tokens_seq.get(token_str) if token_str is not None else None
            prior_admitted_containment_seq: int | None = st.containment_seq
            if prior_token_revoke_seq is not None:
                if prior_admitted_containment_seq is None or prior_token_revoke_seq < prior_admitted_containment_seq:
                    prior_admitted_containment_seq = prior_token_revoke_seq

            # Blocked probes (GATEWAY_FIREWALL_BLOCKED, EGRESS_BLOCKED, etc.) often omit token_id,
            # so also check tenant-level `last_revocation_seq` from TOKEN_REVOKED / DELEGATION_CASCADE_REVOKED.
            prior_probe_containment_seq: int | None = prior_admitted_containment_seq
            if st.last_revocation_seq is not None:
                if prior_probe_containment_seq is None or st.last_revocation_seq < prior_probe_containment_seq:
                    prior_probe_containment_seq = st.last_revocation_seq

            if action in ADMITTED_SIDE_EFFECT_ACTIONS and prior_admitted_containment_seq is not None:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="POST_CONTAINMENT_ACTIVITY",
                        severity="CRITICAL",
                        tenant_id=safe_tid,
                        seq_range=(prior_admitted_containment_seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Admitted action {action} by {entry.actor} after containment at seq {prior_admitted_containment_seq}."
                        ),
                    )
                )
            elif action in BLOCKED_PROBE_ACTIONS and prior_probe_containment_seq is not None:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="POST_CONTAINMENT_PROBING",
                        severity="HIGH",
                        tenant_id=safe_tid,
                        seq_range=(prior_probe_containment_seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Persistent blocked probe {action} by {entry.actor} after containment at seq {prior_probe_containment_seq}."
                        ),
                    )
                )

            # 2. Update containment & revocation state
            if action in CONTAINMENT_TRIGGER_ACTIONS:
                if action == "CANARY_TRIPWIRE_TRIGGERED":
                    st.quarantined_or_tripped = True
                    if st.containment_seq is None:
                        st.containment_seq = entry.seq
                    rev_tok = details.get("revoked_token_id")
                    if isinstance(rev_tok, str) and rev_tok and rev_tok not in revoked_tokens_seq:
                        revoked_tokens_seq[rev_tok] = entry.seq
                elif action in ("TENANT_QUARANTINED", "KILL_SWITCH_TRIPPED"):
                    st.quarantined_or_tripped = True
                    if st.containment_seq is None:
                        st.containment_seq = entry.seq
                elif action in ("TOKEN_REVOKED", "DELEGATION_CASCADE_REVOKED"):
                    if st.last_revocation_seq is None:
                        st.last_revocation_seq = entry.seq
                    rev_tok = details.get("revoked_token_id") or token_str
                    if isinstance(rev_tok, str) and rev_tok and rev_tok not in revoked_tokens_seq:
                        revoked_tokens_seq[rev_tok] = entry.seq
                    rev_list = details.get("revoked_token_ids")
                    if isinstance(rev_list, list):
                        for item in rev_list:
                            if isinstance(item, str) and item and item not in revoked_tokens_seq:
                                revoked_tokens_seq[item] = entry.seq

            # 3. Accumulate metered spend & side-effect counts
            if action == "GATEWAY_TOOL_EXECUTED":
                st.executed_tools_count += 1
                cost = details.get("charged_cost_micros")
                if not _is_strict_int(cost) or cost < 0:
                    anomalies.append(
                        CausalAnomalyFinding(
                            anomaly_code="MALFORMED_LEDGER_COST",
                            severity="CRITICAL",
                            tenant_id=safe_tid,
                            seq_range=(entry.seq, entry.seq),
                            sanitized_detail=self._sanitize(
                                f"Invalid charged_cost_micros in GATEWAY_TOOL_EXECUTED at seq {entry.seq}."
                            ),
                        )
                    )
                else:
                    assert isinstance(cost, int)
                    st.cumulative_cost_micros += cost

            elif action == "EGRESS_CONNECT_GRANTED":
                st.egress_grants_count += 1
                cost = details.get("cost_micros")
                if not _is_strict_int(cost) or cost < 0:
                    anomalies.append(
                        CausalAnomalyFinding(
                            anomaly_code="MALFORMED_LEDGER_COST",
                            severity="CRITICAL",
                            tenant_id=safe_tid,
                            seq_range=(entry.seq, entry.seq),
                            sanitized_detail=self._sanitize(
                                f"Invalid cost_micros in EGRESS_CONNECT_GRANTED at seq {entry.seq}."
                            ),
                        )
                    )
                else:
                    assert isinstance(cost, int)
                    st.cumulative_cost_micros += cost

            elif action in ("SHADOW_INVARIANT_VERIFIED", "FEDERATED_OUTBOUND_ISSUED", "FEDERATED_INBOUND_ACCEPTED"):
                extra_cost = details.get("charged_cost_micros", details.get("cost_micros", 0))
                if _is_strict_int(extra_cost) and extra_cost >= 0:  # type: ignore[operator]
                    assert isinstance(extra_cost, int)
                    st.cumulative_cost_micros += extra_cost

            # 3b. First-class Phase 8–10 runtime invariant, canary rollback, federated & human veto anomalies
            if action == "SHADOW_INVARIANT_VIOLATION_BLOCKED":
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="RUNTIME_SHADOW_INVARIANT_BREACH",
                        severity="CRITICAL",
                        tenant_id=safe_tid,
                        seq_range=(entry.seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Shadow verifier blocked '{details.get('tool_name', 'tool')}' "
                            f"({details.get('violation_type', 'ShadowVerificationError')}): "
                            f"{details.get('reason', '')}"
                        ),
                    )
                )
            elif action == "CANARY_DRIFT_AUTO_ROLLBACK":
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="CANARY_AUTO_ROLLBACK_TRIGGERED",
                        severity="HIGH",
                        tenant_id=safe_tid,
                        seq_range=(entry.seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Canary rollout '{details.get('rollout_id', '')}' auto-rolled back to "
                            f"'{details.get('active_version', '')}': {details.get('rollback_reason', '')}"
                        ),
                    )
                )
            elif action in ("FEDERATED_INBOUND_POISON_BLOCKED", "FEDERATED_OUTBOUND_EXFIL_BLOCKED"):
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="FEDERATED_BOUNDARY_VIOLATION",
                        severity="HIGH",
                        tenant_id=safe_tid,
                        seq_range=(entry.seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Federated boundary block ({action}) peer='{details.get('peer_domain', '')}': "
                            f"{details.get('reason', '')}"
                        ),
                    )
                )
            elif action == "HUMAN_ESCALATION_DENIED":
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="HUMAN_STEPUP_VETOED",
                        severity="HIGH",
                        tenant_id=safe_tid,
                        seq_range=(entry.seq, entry.seq),
                        sanitized_detail=self._sanitize(
                            f"Human approver '{entry.actor}' vetoed '{details.get('action_name', '')}'."
                        ),
                    )
                )

            # 4. Sliding-window low-and-slow & multi-surface lateral reconnaissance detection
            if action in BLOCKED_PROBE_ACTIONS:
                st.blocked_events_count += 1
                st.probed_surfaces.add(action)
                cutoff_ms = entry.timestamp_ms - self._probe_window_ms
                while st.probe_window and st.probe_window[0][1] < cutoff_ms:
                    st.probe_window.popleft()
                st.probe_window.append((entry.seq, entry.timestamp_ms, action))

                window_surfaces = {item[2] for item in st.probe_window}
                multi_surface_recon = len(window_surfaces) >= 2 and len(st.probe_window) >= max(
                    2, self._low_and_slow_threshold - 1
                )
                threshold_breached = len(st.probe_window) >= self._low_and_slow_threshold

                if (threshold_breached or multi_surface_recon) and not st.low_and_slow_flagged:
                    st.low_and_slow_flagged = True
                    first_seq = st.probe_window[0][0]
                    anomalies.append(
                        CausalAnomalyFinding(
                            anomaly_code="LOW_AND_SLOW_PROBING",
                            severity="HIGH",
                            tenant_id=safe_tid,
                            seq_range=(first_seq, entry.seq),
                            sanitized_detail=self._sanitize(
                                f"Low-and-slow reconnaissance detected ({len(st.probe_window)} probes across "
                                f"{len(window_surfaces)} surface(s): {sorted(window_surfaces)})."
                            ),
                        )
                    )

        # 5. Cross-verify execution receipts against the replayed ledger slice
        seen_receipt_seqs: set[int] = set()
        verified_seqs: list[int] = []

        for idx, raw_receipt in enumerate(sealed_receipts):
            if not isinstance(raw_receipt, str) or not raw_receipt:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="DUPLICATE_OR_FORGED_RECEIPT",
                        severity="CRITICAL",
                        tenant_id="UNKNOWN",
                        seq_range=(0, 0),
                        sanitized_detail=f"Empty or non-string execution receipt at batch index {idx}.",
                    )
                )
                continue

            try:
                opened = self._keyring.open(envelope=raw_receipt, expected_purpose=RECEIPT_PURPOSE)
                rcpt = json.loads(opened.decode("utf-8"))
            except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="DUPLICATE_OR_FORGED_RECEIPT",
                        severity="CRITICAL",
                        tenant_id="UNKNOWN",
                        seq_range=(0, 0),
                        sanitized_detail=self._sanitize(
                            f"Forged, revoked, or wrong-purpose execution receipt at index {idx}: {type(exc).__name__}."
                        ),
                    )
                )
                continue

            if not isinstance(rcpt, dict):
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="DUPLICATE_OR_FORGED_RECEIPT",
                        severity="CRITICAL",
                        tenant_id="UNKNOWN",
                        seq_range=(0, 0),
                        sanitized_detail=f"Malformed receipt JSON object at index {idx}.",
                    )
                )
                continue

            r_seq = rcpt.get("audit_seq")
            r_tenant_raw = rcpt.get("tenant_id") if isinstance(rcpt.get("tenant_id"), str) else "UNKNOWN"
            assert isinstance(r_tenant_raw, str)
            r_tenant_safe = self._sanitize_tenant_id(r_tenant_raw)

            if not _is_strict_int(r_seq) or r_seq <= 0:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="DUPLICATE_OR_FORGED_RECEIPT",
                        severity="CRITICAL",
                        tenant_id=r_tenant_safe,
                        seq_range=(0, 0),
                        sanitized_detail=f"Invalid audit_seq inside receipt at index {idx}.",
                    )
                )
                continue
            assert isinstance(r_seq, int)

            if r_seq in seen_receipt_seqs:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="DUPLICATE_OR_FORGED_RECEIPT",
                        severity="CRITICAL",
                        tenant_id=r_tenant_safe,
                        seq_range=(r_seq, r_seq),
                        sanitized_detail=f"Duplicate replay of execution receipt for audit_seq {r_seq}.",
                    )
                )
                continue
            seen_receipt_seqs.add(r_seq)

            if r_seq > target_seq:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="RECEIPT_LEDGER_MISMATCH",
                        severity="CRITICAL",
                        tenant_id=r_tenant_safe,
                        seq_range=(r_seq, r_seq),
                        sanitized_detail=(
                            f"Orphaned receipt references audit_seq {r_seq} beyond checkpoint {target_seq}."
                        ),
                    )
                )
                continue

            ledger_entry = replayed_slice[r_seq - 1]
            ledger_details = parsed_details_by_seq[r_seq]

            r_hash = rcpt.get("audit_entry_hash")
            r_sub = rcpt.get("subject")
            r_tool = rcpt.get("tool_name")
            r_args = rcpt.get("args_sha256")
            r_cost = rcpt.get("charged_cost_micros")
            r_tok = rcpt.get("token_id")
            r_deg = rcpt.get("degraded")
            r_sess = rcpt.get("session_id")

            mismatch_reasons: list[str] = []
            if ledger_entry.action != "GATEWAY_TOOL_EXECUTED":
                mismatch_reasons.append(f"ledger action is {ledger_entry.action}")
            if not _is_canonical_sha256_hex(r_hash) or not hmac.compare_digest(
                str(r_hash).encode("ascii"), ledger_entry.entry_hash.encode("ascii")
            ):
                mismatch_reasons.append("audit_entry_hash mismatch")
            if not isinstance(rcpt.get("tenant_id"), str) or not hmac.compare_digest(
                r_tenant_raw.encode("utf-8", errors="replace"), ledger_entry.tenant_id.encode("utf-8")
            ):
                mismatch_reasons.append("tenant_id mismatch")
            if not isinstance(r_sub, str) or not hmac.compare_digest(
                r_sub.encode("utf-8", errors="replace"), ledger_entry.actor.encode("utf-8")
            ):
                mismatch_reasons.append("subject/actor mismatch")
            if r_tool != ledger_details.get("tool"):
                mismatch_reasons.append("tool_name mismatch")
            if r_args != ledger_details.get("args_sha256"):
                mismatch_reasons.append("args_sha256 mismatch")
            if not _is_strict_int(r_cost) or r_cost != ledger_details.get("charged_cost_micros"):
                mismatch_reasons.append("charged_cost_micros mismatch")
            if r_tok != ledger_details.get("token_id"):
                mismatch_reasons.append("token_id mismatch")
            if (
                not isinstance(r_deg, bool)
                or not isinstance(ledger_details.get("degraded_fallback"), bool)
                or r_deg != ledger_details.get("degraded_fallback")
            ):
                mismatch_reasons.append("degraded_fallback mismatch")
            if not isinstance(r_sess, str) or not r_sess or r_sess != ledger_details.get("session_id"):
                mismatch_reasons.append("session_id mismatch")

            if mismatch_reasons:
                anomalies.append(
                    CausalAnomalyFinding(
                        anomaly_code="RECEIPT_LEDGER_MISMATCH",
                        severity="CRITICAL",
                        tenant_id=self._sanitize_tenant_id(ledger_entry.tenant_id),
                        seq_range=(r_seq, r_seq),
                        sanitized_detail=self._sanitize(
                            f"Receipt/ledger divergence at seq {r_seq}: {', '.join(mismatch_reasons)}."
                        ),
                    )
                )
            else:
                verified_seqs.append(r_seq)

        if require_receipt_for_every_execution:
            verified_seq_set = set(verified_seqs)
            shadow_blocked_gw_seqs: set[int] = set()
            for entry in replayed_slice:
                if entry.action == "SHADOW_INVARIANT_VIOLATION_BLOCKED":
                    gw_s = parsed_details_by_seq[entry.seq].get("gateway_audit_seq")
                    if _is_strict_int(gw_s) and int(gw_s) > 0:  # type: ignore[arg-type]
                        shadow_blocked_gw_seqs.add(int(gw_s))  # type: ignore[arg-type]

            for entry in replayed_slice:
                if (
                    entry.action == "GATEWAY_TOOL_EXECUTED"
                    and entry.seq not in verified_seq_set
                    and entry.seq not in shadow_blocked_gw_seqs
                ):
                    anomalies.append(
                        CausalAnomalyFinding(
                            anomaly_code="UNATTESTED_EXECUTION_MISSING_RECEIPT",
                            severity="CRITICAL",
                            tenant_id=self._sanitize_tenant_id(entry.tenant_id),
                            seq_range=(entry.seq, entry.seq),
                            sanitized_detail=self._sanitize(
                                f"Admitted GATEWAY_TOOL_EXECUTED at seq {entry.seq} has no verified execution receipt."
                            ),
                        )
                    )

        snapshots_dict: dict[str, TenantForensicSnapshot] = {}
        for tid in sorted(tenant_states):
            st = tenant_states[tid]
            snapshots_dict[tid] = TenantForensicSnapshot(
                tenant_id=tid,
                cumulative_cost_micros=st.cumulative_cost_micros,
                executed_tools_count=st.executed_tools_count,
                egress_grants_count=st.egress_grants_count,
                blocked_events_count=st.blocked_events_count,
                distinct_probed_surfaces=len(st.probed_surfaces),
                quarantined_or_tripped=st.quarantined_or_tripped,
                containment_seq=st.containment_seq,
            )

        sorted_verified_seqs = tuple(sorted(verified_seqs))
        anomalies_tuple = tuple(anomalies)

        envelope_payload = {
            "anomalies": [
                {
                    "anomaly_code": a.anomaly_code,
                    "sanitized_detail": a.sanitized_detail,
                    "seq_range": list(a.seq_range),
                    "severity": a.severity,
                    "tenant_id": a.tenant_id,
                }
                for a in anomalies_tuple
            ],
            "chain_head_hash": checkpoint_head_hash,
            "replayed_through_seq": target_seq,
            "safety_mode": FORENSIC_SAFETY_MODE,
            "tenant_snapshots": {
                tid: {
                    "blocked_events_count": snap.blocked_events_count,
                    "containment_seq": snap.containment_seq,
                    "cumulative_cost_micros": snap.cumulative_cost_micros,
                    "distinct_probed_surfaces": snap.distinct_probed_surfaces,
                    "egress_grants_count": snap.egress_grants_count,
                    "executed_tools_count": snap.executed_tools_count,
                    "quarantined_or_tripped": snap.quarantined_or_tripped,
                }
                for tid, snap in snapshots_dict.items()
            },
            "total_ledger_entries": total_entries,
            "verified_receipt_seqs": list(sorted_verified_seqs),
        }
        sealed_report = self._keyring.seal(
            payload=json.dumps(envelope_payload, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=FORENSIC_REPORT_PURPOSE,
        )

        return ForensicTimelineReport(
            replayed_through_seq=target_seq,
            total_ledger_entries=total_entries,
            chain_head_hash=checkpoint_head_hash,
            tenant_snapshots=MappingProxyType(snapshots_dict),
            anomalies=anomalies_tuple,
            verified_receipt_seqs=sorted_verified_seqs,
            safety_mode=FORENSIC_SAFETY_MODE,
            sealed_report=sealed_report,
        )

    def verify_forensic_report(self, sealed_report: str) -> dict[str, object]:
        """Verify authenticity, purpose isolation, structural invariants, and READ_ONLY_FORENSIC_REPLAY mode."""
        if not isinstance(sealed_report, str) or not sealed_report:
            raise ForensicIntegrityError("sealed_report must be a non-empty string.")
        try:
            raw = self._keyring.open(envelope=sealed_report, expected_purpose=FORENSIC_REPORT_PURPOSE)
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ForensicIntegrityError(f"Forensic report verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("safety_mode") != FORENSIC_SAFETY_MODE:
            raise ForensicIntegrityError("Forensic report missing mandatory READ_ONLY_FORENSIC_REPLAY safety_mode.")

        head_hash = doc.get("chain_head_hash")
        replayed_seq = doc.get("replayed_through_seq")
        total_entries = doc.get("total_ledger_entries")
        anomalies = doc.get("anomalies")
        snapshots = doc.get("tenant_snapshots")
        verified_seqs = doc.get("verified_receipt_seqs")

        if not _is_canonical_sha256_hex(head_hash):
            raise ForensicIntegrityError("Forensic report contains invalid chain_head_hash.")
        if not _is_strict_int(replayed_seq) or replayed_seq < 0:  # type: ignore[operator]
            raise ForensicIntegrityError("Forensic report contains invalid replayed_through_seq.")
        if not _is_strict_int(total_entries) or total_entries < 0 or replayed_seq > total_entries:  # type: ignore[operator]
            raise ForensicIntegrityError("Forensic report replayed_through_seq exceeds total_ledger_entries.")
        if replayed_seq == 0 and head_hash != GENESIS_PREV_HASH:
            raise ForensicIntegrityError("Forensic report at seq 0 must carry GENESIS_PREV_HASH.")
        if not isinstance(anomalies, list) or not isinstance(snapshots, dict) or not isinstance(verified_seqs, list):
            raise ForensicIntegrityError("Forensic report collection fields have invalid types.")
        if any(not _is_strict_int(s) or s < 1 or s > replayed_seq for s in verified_seqs):  # type: ignore[operator]
            raise ForensicIntegrityError("Forensic report verified_receipt_seqs out of checkpoint bounds.")
        return doc
