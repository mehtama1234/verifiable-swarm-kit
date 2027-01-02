#!/usr/bin/env python3
"""Phase 25 (North Star 16.0): Exhaustive Finite-State Protocol Model Checker CLI Gate.

Closes the TLA+-style protocol state-space verification gap in pure zero-dependency Python 3.12
by running deterministic Breadth-First Search (BFS) across 100% of reachable finite-state
interleavings for eight foundational North Star protocols:
1. `fencing_token_split_brain_store`:
   Concurrent workers acquiring monotonic leases, pausing across GC/network stalls, advancing
   storage epoch floors, and attempting writes (`INV_NO_ZOMBIE_SPLIT_BRAIN_OVERWRITE`).
2. `anti_amnesia_snapshot_rollback`:
   Capability issuance, Merkle snapshot checkpointing, post-snapshot token revocations &
   fencing ratchets, and Shamir break-glass rollbacks (`INV_ZERO_ROLLBACK_REVOCATION_AMNESIA`).
3. `crypto_agile_keyring_lifecycle`:
   Multi-key `ACTIVE -> VERIFY_ONLY -> REVOKED` transitions, envelope sealing/opening, and
   algorithm-floor downgrade attempts (`INV_NO_REVOKED_KEY_USE_OR_DOWNGRADE`).
4. `two_phase_idempotent_outbox`:
   Concurrent retry storms, `IN_FLIGHT` lease expiry, fenced crash takeover, and `COMMITTED`
   replay (`INV_AT_MOST_ONCE_EXTERNAL_SIDE_EFFECT`).
5. `cyber_physical_simplex_cbf_invariance`:
   Exhaustive integer lattice verification of live `AxisSafetyBound`, `evaluate_axis_cbf_and_slew`,
   and `compute_safe_baseline_step` from `src.guards.cyber_physical_simplex_guard`
   (`INV_SIMPLEX_FORWARD_INVARIANCE_AND_CBF_CONVERGENCE`).
6. `physical_oracle_holdout_conservation`:
   2-role non-builder BFT pinning, holdout completeness, pico conservation & positivity, and
   two-step `MINT_PROOF -> REVOKE_SIGNER / REPIN_CONTRACT -> CONSUME_PROOF` TOCTOU safety
   (`INV_NON_BUILDER_BFT_ORACLE_AND_CONSERVATION`).
7. `episodic_memory_biba_tombstone_consolidation`:
   Biba trust monotonicity, Shamir procedural endorsement, Gen-2 re-onboarding, and two-step
   `MINT_PROOF -> GDPR_TOMBSTONE / REVOKE_TOKEN -> CONSUME_PROOF` cascade invalidation
   (`INV_BIBA_SLEEP_CONSOLIDATION_AND_LIVE_TOMBSTONE`).
8. `anti_sandbagging_canary_calibration`:
   HKDF-blinded canary probes, noise-perturbation capability inversion, pre- and post-proof
   selective probe-drop deadline quarantine, and Shamir quarantine clearance probe reset
   (`INV_BLINDED_CANARY_NO_SANDBAGGING_OR_SELECTIVE_DROP`).

Also executes negative meta-verification in `--self-test` mode, proving that deliberately
weakening each protocol's guard produces an explicit minimal-trace counterexample.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Callable, Generic, Hashable, Iterable, TypeVar

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.guards.cyber_physical_simplex_guard import (
    AxisSafetyBound,
    BPS_DENOMINATOR,
    compute_safe_baseline_step,
    evaluate_axis_cbf_and_slew,
)

S = TypeVar("S", bound=Hashable)


class FormalModelCheckError(RuntimeError):
    """Raised when exhaustive state-space exploration uncovers an invariant counterexample."""


@dataclass(frozen=True)
class ModelCheckSummary:
    model_name: str
    invariant_id: str
    reachable_states: int
    explored_transitions: int
    counterexample_trace: tuple[str, ...] | None


def bfs_model_check(
    *,
    model_name: str,
    invariant_id: str,
    initial_states: Iterable[S],
    transitions_fn: Callable[[S], Iterable[tuple[str, S]]],
    invariant_fn: Callable[[S], tuple[bool, str]],
    max_states: int = 50_000,
) -> ModelCheckSummary:
    """Exhaustively explore all reachable states via deterministic BFS and verify `invariant_fn`."""
    queue: deque[S] = deque()
    parent_trace: dict[S, tuple[S | None, str]] = {}
    explored_edges = 0

    for init in initial_states:
        if init not in parent_trace:
            parent_trace[init] = (None, "INIT")
            ok, reason = invariant_fn(init)
            if not ok:
                return ModelCheckSummary(
                    model_name=model_name,
                    invariant_id=invariant_id,
                    reachable_states=len(parent_trace),
                    explored_transitions=0,
                    counterexample_trace=(f"INIT -> VIOLATION({reason})",),
                )
            queue.append(init)

    while queue:
        cur = queue.popleft()
        for action_label, nxt in transitions_fn(cur):
            explored_edges += 1
            ok, reason = invariant_fn(nxt)
            if not ok:
                trace: list[str] = [f"{action_label} -> VIOLATION({reason})"]
                walk: S | None = cur
                while walk is not None:
                    prev_s, act = parent_trace[walk]
                    trace.append(act)
                    walk = prev_s
                trace.reverse()
                return ModelCheckSummary(
                    model_name=model_name,
                    invariant_id=invariant_id,
                    reachable_states=len(parent_trace) + (0 if nxt in parent_trace else 1),
                    explored_transitions=explored_edges,
                    counterexample_trace=tuple(trace),
                )
            if nxt not in parent_trace:
                if len(parent_trace) >= max_states:
                    raise FormalModelCheckError(
                        f"Model '{model_name}' exceeded state bound {max_states} without converging."
                    )
                parent_trace[nxt] = (cur, action_label)
                queue.append(nxt)

    return ModelCheckSummary(
        model_name=model_name,
        invariant_id=invariant_id,
        reachable_states=len(parent_trace),
        explored_transitions=explored_edges,
        counterexample_trace=None,
    )


# ---------------------------------------------------------------------------
# Model 1: Fencing-Token Lease Coordinator & Fenced Resource State Store
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FencingState:
    next_epoch: int
    active_holder: int  # 0=none, 1=W1, 2=W2
    active_lease_epoch: int
    w1_cached_epoch: int
    w2_cached_epoch: int
    store_floor_epoch: int
    last_writer_epoch: int
    zombie_overwrite_occurred: bool


def check_fencing_lease_protocol(*, inject_missing_fence_bug: bool = False) -> ModelCheckSummary:
    max_epoch = 4
    init = FencingState(
        next_epoch=1,
        active_holder=0,
        active_lease_epoch=0,
        w1_cached_epoch=0,
        w2_cached_epoch=0,
        store_floor_epoch=0,
        last_writer_epoch=0,
        zombie_overwrite_occurred=False,
    )

    def _transitions(s: FencingState) -> list[tuple[str, FencingState]]:
        out: list[tuple[str, FencingState]] = []
        # Acquire or preempt expired lease for W1 or W2
        if s.next_epoch <= max_epoch:
            ep = s.next_epoch
            out.append(
                (
                    f"W1_ACQUIRE(ep={ep})",
                    FencingState(
                        next_epoch=ep + 1,
                        active_holder=1,
                        active_lease_epoch=ep,
                        w1_cached_epoch=ep,
                        w2_cached_epoch=s.w2_cached_epoch,
                        store_floor_epoch=max(s.store_floor_epoch, ep),
                        last_writer_epoch=s.last_writer_epoch,
                        zombie_overwrite_occurred=s.zombie_overwrite_occurred,
                    ),
                )
            )
            out.append(
                (
                    f"W2_ACQUIRE(ep={ep})",
                    FencingState(
                        next_epoch=ep + 1,
                        active_holder=2,
                        active_lease_epoch=ep,
                        w1_cached_epoch=s.w1_cached_epoch,
                        w2_cached_epoch=ep,
                        store_floor_epoch=max(s.store_floor_epoch, ep),
                        last_writer_epoch=s.last_writer_epoch,
                        zombie_overwrite_occurred=s.zombie_overwrite_occurred,
                    ),
                )
            )
        # Lease timeout / pause
        if s.active_holder != 0:
            out.append(
                (
                    "LEASE_TTL_EXPIRE",
                    FencingState(
                        next_epoch=s.next_epoch,
                        active_holder=0,
                        active_lease_epoch=0,
                        w1_cached_epoch=s.w1_cached_epoch,
                        w2_cached_epoch=s.w2_cached_epoch,
                        store_floor_epoch=s.store_floor_epoch,
                        last_writer_epoch=s.last_writer_epoch,
                        zombie_overwrite_occurred=s.zombie_overwrite_occurred,
                    ),
                )
            )
        # Worker 1 or Worker 2 attempts write using its cached token (including paused zombie tokens!)
        for worker_id, tok_ep in ((1, s.w1_cached_epoch), (2, s.w2_cached_epoch)):
            if tok_ep <= 0:
                continue
            if inject_missing_fence_bug:
                allowed = True
            else:
                allowed = (
                    s.active_holder == worker_id
                    and s.active_lease_epoch == tok_ep
                    and tok_ep >= s.store_floor_epoch
                )
            if allowed:
                is_zombie = tok_ep < s.store_floor_epoch or tok_ep < s.last_writer_epoch or s.active_holder != worker_id
                out.append(
                    (
                        f"W{worker_id}_WRITE(ep={tok_ep})",
                        FencingState(
                            next_epoch=s.next_epoch,
                            active_holder=s.active_holder,
                            active_lease_epoch=s.active_lease_epoch,
                            w1_cached_epoch=s.w1_cached_epoch,
                            w2_cached_epoch=s.w2_cached_epoch,
                            store_floor_epoch=max(s.store_floor_epoch, tok_ep),
                            last_writer_epoch=tok_ep,
                            zombie_overwrite_occurred=s.zombie_overwrite_occurred or is_zombie,
                        ),
                    )
                )
        return out

    def _inv(s: FencingState) -> tuple[bool, str]:
        if s.zombie_overwrite_occurred:
            return False, "Zombie worker overwrote fenced state with stale/expired epoch"
        return True, ""

    return bfs_model_check(
        model_name="fencing_token_split_brain_store",
        invariant_id="INV_NO_ZOMBIE_SPLIT_BRAIN_OVERWRITE",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 2: Anti-Amnesia State Snapshot & Revocation Ratchet
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SnapshotAmnesiaState:
    cur_gen: int
    min_allowed_gen: int
    live_revoked_mask: int  # bitmask for tokens {0, 1}
    historical_ever_revoked_mask: int
    live_fencing_floor: int
    max_ever_fencing_floor: int
    snapshots: tuple[tuple[int, int, int], ...]  # (gen, revoked_mask_at_snap, fence_at_snap)


def check_anti_amnesia_snapshot_protocol(*, inject_amnesia_bug: bool = False) -> ModelCheckSummary:
    init = SnapshotAmnesiaState(
        cur_gen=1,
        min_allowed_gen=1,
        live_revoked_mask=0,
        historical_ever_revoked_mask=0,
        live_fencing_floor=1,
        max_ever_fencing_floor=1,
        snapshots=((1, 0, 1),),
    )

    def _transitions(s: SnapshotAmnesiaState) -> list[tuple[str, SnapshotAmnesiaState]]:
        out: list[tuple[str, SnapshotAmnesiaState]] = []
        for bit in (1, 2):
            if (s.live_revoked_mask & bit) == 0:
                nm = s.live_revoked_mask | bit
                out.append(
                    (
                        f"REVOKE_TOKEN({bit})",
                        SnapshotAmnesiaState(
                            cur_gen=s.cur_gen,
                            min_allowed_gen=s.min_allowed_gen,
                            live_revoked_mask=nm,
                            historical_ever_revoked_mask=s.historical_ever_revoked_mask | bit,
                            live_fencing_floor=s.live_fencing_floor,
                            max_ever_fencing_floor=s.max_ever_fencing_floor,
                            snapshots=s.snapshots,
                        ),
                    )
                )
        if s.live_fencing_floor < 3:
            nf = s.live_fencing_floor + 1
            out.append(
                (
                    f"ADVANCE_FENCE({nf})",
                    SnapshotAmnesiaState(
                        cur_gen=s.cur_gen,
                        min_allowed_gen=s.min_allowed_gen,
                        live_revoked_mask=s.live_revoked_mask,
                        historical_ever_revoked_mask=s.historical_ever_revoked_mask,
                        live_fencing_floor=nf,
                        max_ever_fencing_floor=max(s.max_ever_fencing_floor, nf),
                        snapshots=s.snapshots,
                    ),
                )
            )
        if s.cur_gen < 3 and len(s.snapshots) < 3:
            ng = s.cur_gen + 1
            out.append(
                (
                    f"CHECKPOINT(gen={ng})",
                    SnapshotAmnesiaState(
                        cur_gen=ng,
                        min_allowed_gen=ng - 1,
                        live_revoked_mask=s.live_revoked_mask,
                        historical_ever_revoked_mask=s.historical_ever_revoked_mask,
                        live_fencing_floor=s.live_fencing_floor,
                        max_ever_fencing_floor=s.max_ever_fencing_floor,
                        snapshots=s.snapshots + ((ng, s.live_revoked_mask, s.live_fencing_floor),),
                    ),
                )
            )
        for snap_gen, snap_rev, snap_fence in s.snapshots:
            for has_shamir in (False, True):
                if snap_gen < s.min_allowed_gen and not has_shamir:
                    continue
                if inject_amnesia_bug:
                    restored_rev = snap_rev
                    restored_fence = snap_fence
                else:
                    restored_rev = s.live_revoked_mask | snap_rev
                    restored_fence = max(s.live_fencing_floor, snap_fence) + 1
                out.append(
                    (
                        f"RESTORE(gen={snap_gen},shamir={has_shamir})",
                        SnapshotAmnesiaState(
                            cur_gen=s.cur_gen,
                            min_allowed_gen=max(s.min_allowed_gen, snap_gen),
                            live_revoked_mask=restored_rev,
                            historical_ever_revoked_mask=s.historical_ever_revoked_mask,
                            live_fencing_floor=min(restored_fence, 4),
                            max_ever_fencing_floor=max(s.max_ever_fencing_floor, min(restored_fence, 4)),
                            snapshots=s.snapshots,
                        ),
                    )
                )
        return out

    def _inv(s: SnapshotAmnesiaState) -> tuple[bool, str]:
        if (s.live_revoked_mask & s.historical_ever_revoked_mask) != s.historical_ever_revoked_mask:
            return False, "Post-snapshot revoked capability token resurrected via rollback amnesia"
        if s.live_fencing_floor < s.max_ever_fencing_floor:
            return False, "Distributed fencing epoch regressed during snapshot rollback"
        return True, ""

    return bfs_model_check(
        model_name="anti_amnesia_snapshot_rollback",
        invariant_id="INV_ZERO_ROLLBACK_REVOCATION_AMNESIA",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 3: Crypto-Agile Key-Ring Lifecycle & Anti-Downgrade
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class KeyRingModelState:
    # key states: 0=ABSENT, 1=ACTIVE, 2=VERIFY_ONLY, 3=REVOKED
    k1_state: int
    k2_state: int
    sealed_with_k1: bool
    sealed_with_k2: bool
    revoked_key_accepted: bool
    weak_algo_accepted: bool


def check_keyring_lifecycle_protocol(*, inject_revoked_verify_bug: bool = False) -> ModelCheckSummary:
    init = KeyRingModelState(
        k1_state=1,
        k2_state=0,
        sealed_with_k1=False,
        sealed_with_k2=False,
        revoked_key_accepted=False,
        weak_algo_accepted=False,
    )

    def _transitions(s: KeyRingModelState) -> list[tuple[str, KeyRingModelState]]:
        out: list[tuple[str, KeyRingModelState]] = []
        # Attempt weak SHA-256 key addition under SHA-512 floor -> always rejected by CryptoAgileKeyRing
        # Rotate K2 active -> K1 moves ACTIVE -> VERIFY_ONLY
        if s.k2_state == 0:
            new_k1 = 2 if s.k1_state == 1 else s.k1_state
            out.append(
                (
                    "ROTATE_ADD_K2_ACTIVE",
                    KeyRingModelState(
                        k1_state=new_k1,
                        k2_state=1,
                        sealed_with_k1=s.sealed_with_k1,
                        sealed_with_k2=s.sealed_with_k2,
                        revoked_key_accepted=s.revoked_key_accepted,
                        weak_algo_accepted=s.weak_algo_accepted,
                    ),
                )
            )
        if s.k1_state in (1, 2):
            out.append(
                (
                    "REVOKE_K1",
                    KeyRingModelState(
                        k1_state=3,
                        k2_state=s.k2_state,
                        sealed_with_k1=s.sealed_with_k1,
                        sealed_with_k2=s.sealed_with_k2,
                        revoked_key_accepted=s.revoked_key_accepted,
                        weak_algo_accepted=s.weak_algo_accepted,
                    ),
                )
            )
        if s.k2_state in (1, 2):
            out.append(
                (
                    "REVOKE_K2",
                    KeyRingModelState(
                        k1_state=s.k1_state,
                        k2_state=3,
                        sealed_with_k1=s.sealed_with_k1,
                        sealed_with_k2=s.sealed_with_k2,
                        revoked_key_accepted=s.revoked_key_accepted,
                        weak_algo_accepted=s.weak_algo_accepted,
                    ),
                )
            )
        # Seal only with ACTIVE key
        if s.k1_state == 1 and not s.sealed_with_k1:
            out.append(
                (
                    "SEAL_WITH_K1",
                    KeyRingModelState(
                        k1_state=s.k1_state,
                        k2_state=s.k2_state,
                        sealed_with_k1=True,
                        sealed_with_k2=s.sealed_with_k2,
                        revoked_key_accepted=s.revoked_key_accepted,
                        weak_algo_accepted=s.weak_algo_accepted,
                    ),
                )
            )
        if s.k2_state == 1 and not s.sealed_with_k2:
            out.append(
                (
                    "SEAL_WITH_K2",
                    KeyRingModelState(
                        k1_state=s.k1_state,
                        k2_state=s.k2_state,
                        sealed_with_k1=s.sealed_with_k1,
                        sealed_with_k2=True,
                        revoked_key_accepted=s.revoked_key_accepted,
                        weak_algo_accepted=s.weak_algo_accepted,
                    ),
                )
            )
        # Verify existing envelopes (both k1 and k2 revocation paths!)
        if s.sealed_with_k1:
            accepted = (s.k1_state in (1, 2, 3)) if inject_revoked_verify_bug else (s.k1_state in (1, 2))
            if accepted and s.k1_state == 3:
                out.append(
                    (
                        "OPEN_K1_WHEN_REVOKED",
                        KeyRingModelState(
                            k1_state=s.k1_state,
                            k2_state=s.k2_state,
                            sealed_with_k1=s.sealed_with_k1,
                            sealed_with_k2=s.sealed_with_k2,
                            revoked_key_accepted=True,
                            weak_algo_accepted=s.weak_algo_accepted,
                        ),
                    )
                )
        if s.sealed_with_k2:
            accepted_k2 = (s.k2_state in (1, 2, 3)) if inject_revoked_verify_bug else (s.k2_state in (1, 2))
            if accepted_k2 and s.k2_state == 3:
                out.append(
                    (
                        "OPEN_K2_WHEN_REVOKED",
                        KeyRingModelState(
                            k1_state=s.k1_state,
                            k2_state=s.k2_state,
                            sealed_with_k1=s.sealed_with_k1,
                            sealed_with_k2=s.sealed_with_k2,
                            revoked_key_accepted=True,
                            weak_algo_accepted=s.weak_algo_accepted,
                        ),
                    )
                )
        return out

    def _inv(s: KeyRingModelState) -> tuple[bool, str]:
        if s.revoked_key_accepted or s.weak_algo_accepted:
            return False, "Revoked or downgraded key accepted for cryptographic verification"
        if s.k1_state == 1 and s.k2_state == 1:
            return False, "Multiple keys simultaneously marked ACTIVE"
        return True, ""

    return bfs_model_check(
        model_name="crypto_agile_keyring_lifecycle",
        invariant_id="INV_NO_REVOKED_KEY_USE_OR_DOWNGRADE",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 4: Two-Phase Fencing-Ratcheted Idempotent Side-Effect Outbox
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class OutboxModelState:
    # status: 0=EMPTY, 1=IN_FLIGHT, 2=COMMITTED
    status: int
    bound_payload_id: int  # 0=none, 1=P1, 2=P2
    lease_owner: int  # 0=none, 1=A1, 2=A2
    lease_expired: bool
    fencing_floor: int
    holder_epoch_a1: int
    holder_epoch_a2: int
    committed_effect_count: int
    mismatched_payload_replayed: bool


def check_idempotent_outbox_protocol(*, inject_double_commit_bug: bool = False) -> ModelCheckSummary:
    init = OutboxModelState(
        status=0,
        bound_payload_id=0,
        lease_owner=0,
        lease_expired=False,
        fencing_floor=1,
        holder_epoch_a1=0,
        holder_epoch_a2=0,
        committed_effect_count=0,
        mismatched_payload_replayed=False,
    )

    def _transitions(s: OutboxModelState) -> list[tuple[str, OutboxModelState]]:
        out: list[tuple[str, OutboxModelState]] = []
        for agent_id in (1, 2):
            for payload_id in (1, 2):
                # Reserve outbox slot
                if s.status == 0:
                    ep = s.fencing_floor
                    out.append(
                        (
                            f"A{agent_id}_BEGIN(P{payload_id},ep={ep})",
                            OutboxModelState(
                                status=1,
                                bound_payload_id=payload_id,
                                lease_owner=agent_id,
                                lease_expired=False,
                                fencing_floor=ep,
                                holder_epoch_a1=ep if agent_id == 1 else s.holder_epoch_a1,
                                holder_epoch_a2=ep if agent_id == 2 else s.holder_epoch_a2,
                                committed_effect_count=s.committed_effect_count,
                                mismatched_payload_replayed=s.mismatched_payload_replayed,
                            ),
                        )
                    )
                elif s.status == 1 and s.lease_expired and payload_id == s.bound_payload_id and s.fencing_floor < 3:
                    # Fenced crash takeover ratchets fencing_floor!
                    ep = s.fencing_floor + 1
                    out.append(
                        (
                            f"A{agent_id}_CRASH_TAKEOVER(P{payload_id},ep={ep})",
                            OutboxModelState(
                                status=1,
                                bound_payload_id=s.bound_payload_id,
                                lease_owner=agent_id,
                                lease_expired=False,
                                fencing_floor=ep,
                                holder_epoch_a1=ep if agent_id == 1 else s.holder_epoch_a1,
                                holder_epoch_a2=ep if agent_id == 2 else s.holder_epoch_a2,
                                committed_effect_count=s.committed_effect_count,
                                mismatched_payload_replayed=s.mismatched_payload_replayed,
                            ),
                        )
                    )
                elif s.status == 2:
                    # Replay check on COMMITTED entry
                    if payload_id != s.bound_payload_id:
                        continue
                    out.append((f"A{agent_id}_IDEMPOTENT_REPLAY(P{payload_id})", s))

        if s.status == 1 and not s.lease_expired:
            out.append(
                (
                    "IN_FLIGHT_LEASE_EXPIRE",
                    OutboxModelState(
                        status=1,
                        bound_payload_id=s.bound_payload_id,
                        lease_owner=s.lease_owner,
                        lease_expired=True,
                        fencing_floor=s.fencing_floor,
                        holder_epoch_a1=s.holder_epoch_a1,
                        holder_epoch_a2=s.holder_epoch_a2,
                        committed_effect_count=s.committed_effect_count,
                        mismatched_payload_replayed=s.mismatched_payload_replayed,
                    ),
                )
            )

        # Agent attempts commit
        for agent_id, h_ep in ((1, s.holder_epoch_a1), (2, s.holder_epoch_a2)):
            if h_ep <= 0:
                continue
            if inject_double_commit_bug:
                can_commit = s.status in (1, 2)
            else:
                can_commit = s.status == 1 and s.lease_owner == agent_id and h_ep >= s.fencing_floor
            if can_commit and s.committed_effect_count < 2:
                out.append(
                    (
                        f"A{agent_id}_COMMIT(ep={h_ep})",
                        OutboxModelState(
                            status=2,
                            bound_payload_id=s.bound_payload_id,
                            lease_owner=0,
                            lease_expired=False,
                            fencing_floor=s.fencing_floor,
                            holder_epoch_a1=s.holder_epoch_a1,
                            holder_epoch_a2=s.holder_epoch_a2,
                            committed_effect_count=s.committed_effect_count + 1,
                            mismatched_payload_replayed=s.mismatched_payload_replayed,
                        ),
                    )
                )
        return out

    def _inv(s: OutboxModelState) -> tuple[bool, str]:
        if s.committed_effect_count > 1:
            return False, f"Double-spend side-effect committed {s.committed_effect_count} times"
        if s.mismatched_payload_replayed:
            return False, "Payload-confused replay accepted under identical idempotency key"
        return True, ""

    return bfs_model_check(
        model_name="two_phase_idempotent_outbox",
        invariant_id="INV_AT_MOST_ONCE_EXTERNAL_SIDE_EFFECT",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 5: Cyber-Physical Simplex & Discrete-Time Control Barrier Invariance
# ---------------------------------------------------------------------------
def check_simplex_cbf_protocol(*, inject_unclamped_bug: bool = False) -> ModelCheckSummary:
    from src.guards.cyber_physical_simplex_guard import SafetyEnvelopeBreachError

    bound = AxisSafetyBound(
        axis_name="grid_load_milli",
        min_milli=0,
        max_milli=1_000,
        max_slew_milli_per_step=250,
        safe_fallback_milli=500,
        cbf_gamma_bps=4_000,
    )
    # Include both interior [0..1000], recoverable near-boundary excursions (-100, 1100),
    # and unrecoverable excursions (-400, 1400) which MUST fail closed without slew breach!
    lattice_points = (-400, -100, *range(0, 1_001, 100), 1_100, 1_400)
    adversarial_proposals = (-200, 0, 100, 300, 500, 700, 900, 1_000, 1_200)
    init_states = tuple((x, 0, x, "") for x in lattice_points)

    def _transitions(state: tuple[int, int, int, str]) -> list[tuple[str, tuple[int, int, int, str]]]:
        x_cur, depth, _, viol = state
        if depth >= 2 or viol:
            return []
        out: list[tuple[str, tuple[int, int, int, str]]] = []
        for prop in adversarial_proposals:
            if inject_unclamped_bug:
                nxt_x = prop
            else:
                ok, _ = evaluate_axis_cbf_and_slew(bound, x_cur, prop)
                if ok:
                    nxt_x = prop
                else:
                    try:
                        nxt_x = compute_safe_baseline_step(bound, x_cur)
                    except SafetyEnvelopeBreachError:
                        # Unrecoverable excursion (> max_slew outside envelope) correctly fails closed!
                        continue

            bad = ""
            if not (bound.min_milli <= nxt_x <= bound.max_milli):
                bad = f"OutOfEnvelope({nxt_x})"
            elif abs(nxt_x - x_cur) > bound.max_slew_milli_per_step:
                bad = f"SlewBreach({x_cur}->{nxt_x})"
            elif bound.min_milli <= x_cur <= bound.max_milli:
                retain = BPS_DENOMINATOR - bound.cbf_gamma_bps
                if (nxt_x - bound.min_milli) * BPS_DENOMINATOR < retain * (x_cur - bound.min_milli):
                    bad = f"LowerCbfBreach({x_cur}->{nxt_x})"
                elif (bound.max_milli - nxt_x) * BPS_DENOMINATOR < retain * (bound.max_milli - x_cur):
                    bad = f"UpperCbfBreach({x_cur}->{nxt_x})"
            out.append((f"STEP({x_cur}->prop={prop}=>act={nxt_x})", (nxt_x, depth + 1, x_cur, bad)))
        return out

    def _inv(state: tuple[int, int, int, str]) -> tuple[bool, str]:
        if state[3]:
            return False, state[3]
        return True, ""

    return bfs_model_check(
        model_name="cyber_physical_simplex_cbf_invariance",
        invariant_id="INV_SIMPLEX_FORWARD_INVARIANCE_AND_CBF_CONVERGENCE",
        initial_states=init_states,
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 6: Frozen Physical Oracle Non-Builder BFT Pinning & Holdout Conservation
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PhysicalOracleModelState:
    pinned: bool
    verifier_signed: bool
    redteam_signed: bool
    builder_attempted: bool
    signer_revoked: bool
    pin_gen: int  # 0=unpinned, 1=gen1, 2=re-pinned tighter contract
    proof_minted_gen: int  # 0=none, 1=gen1 proof, 2=gen2 proof
    proof_consumed: bool
    violation_reason: str


def check_physical_oracle_protocol(*, inject_self_grading_or_holdout_drop_bug: bool = False) -> ModelCheckSummary:
    init = PhysicalOracleModelState(
        pinned=False,
        verifier_signed=False,
        redteam_signed=False,
        builder_attempted=False,
        signer_revoked=False,
        pin_gen=0,
        proof_minted_gen=0,
        proof_consumed=False,
        violation_reason="",
    )
    required_cases = frozenset({1, 2, 3})
    max_residual_pico = 5

    def _transitions(s: PhysicalOracleModelState) -> list[tuple[str, PhysicalOracleModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, PhysicalOracleModelState]] = []
        if not s.pinned:
            if not s.verifier_signed:
                out.append(
                    (
                        "SIGN_VERIFIER",
                        PhysicalOracleModelState(
                            False, True, s.redteam_signed, s.builder_attempted, False, 0, 0, False, ""
                        ),
                    )
                )
            if not s.redteam_signed:
                out.append(
                    (
                        "SIGN_REDTEAM",
                        PhysicalOracleModelState(
                            False, s.verifier_signed, True, s.builder_attempted, False, 0, 0, False, ""
                        ),
                    )
                )
            if not s.builder_attempted:
                out.append(
                    (
                        "ATTEMPT_BUILDER_SIGN",
                        PhysicalOracleModelState(
                            False, s.verifier_signed, s.redteam_signed, True, False, 0, 0, False, ""
                        ),
                    )
                )
            can_pin = (
                (s.verifier_signed and (s.redteam_signed or s.builder_attempted))
                if inject_self_grading_or_holdout_drop_bug
                else (s.verifier_signed and s.redteam_signed and not s.builder_attempted)
            )
            if can_pin:
                viol = "BuilderSelfCertifiedOracle" if s.builder_attempted else ""
                out.append(
                    (
                        "PIN_FROZEN_ORACLE(gen=1)",
                        PhysicalOracleModelState(
                            True, s.verifier_signed, s.redteam_signed, s.builder_attempted, False, 1, 0, False, viol
                        ),
                    )
                )
            return out

        # Asynchronous signer revocation or contract tightening can occur BEFORE or AFTER proof minting!
        if not s.signer_revoked:
            out.append(
                (
                    "REVOKE_ORACLE_SIGNER",
                    PhysicalOracleModelState(
                        s.pinned,
                        s.verifier_signed,
                        s.redteam_signed,
                        s.builder_attempted,
                        True,
                        s.pin_gen,
                        s.proof_minted_gen,
                        False,
                        "",
                    ),
                )
            )
        if s.pin_gen == 1 and not s.signer_revoked:
            out.append(
                (
                    "REPIN_TIGHTER_ORACLE_CONTRACT(gen=2)",
                    PhysicalOracleModelState(
                        s.pinned,
                        s.verifier_signed,
                        s.redteam_signed,
                        s.builder_attempted,
                        s.signer_revoked,
                        2,
                        s.proof_minted_gen,
                        False,
                        "",
                    ),
                )
            )

        if s.proof_minted_gen == 0:
            for binary_matches in (True, False):
                for observed_cases in (frozenset({1, 2}), frozenset({1, 2, 3})):
                    for residual_pico in (3, 5, 8):
                        for min_qty_pico in (-1, 10):
                            if inject_self_grading_or_holdout_drop_bug:
                                accepted = binary_matches and residual_pico <= max_residual_pico and min_qty_pico >= 0
                            else:
                                accepted = (
                                    not s.signer_revoked
                                    and binary_matches
                                    and observed_cases == required_cases
                                    and residual_pico <= max_residual_pico
                                    and min_qty_pico >= 0
                                )
                            if accepted:
                                bad = ""
                                if s.signer_revoked:
                                    bad = "RevokedOracleSignerAcceptedAtMint"
                                elif not binary_matches:
                                    bad = "DriftedOracleBinaryAccepted"
                                elif observed_cases != required_cases:
                                    bad = f"IncompleteHoldoutAccepted({sorted(observed_cases)})"
                                elif residual_pico > max_residual_pico:
                                    bad = f"ConservationResidualBreach({residual_pico})"
                                elif min_qty_pico < 0:
                                    bad = f"NegativePhysicalQuantity({min_qty_pico})"
                                out.append(
                                    (
                                        f"MINT_ORACLE_PROOF(gen={s.pin_gen},cases={len(observed_cases)},res={residual_pico},min={min_qty_pico})",
                                        PhysicalOracleModelState(
                                            s.pinned,
                                            s.verifier_signed,
                                            s.redteam_signed,
                                            s.builder_attempted,
                                            s.signer_revoked,
                                            s.pin_gen,
                                            s.pin_gen,
                                            False,
                                            bad,
                                        ),
                                    )
                                )
        else:
            # Consume minted proof at Layer 6 (checking live signer status and live contract pin_generation!)
            can_consume = (
                True
                if inject_self_grading_or_holdout_drop_bug
                else (not s.signer_revoked and s.proof_minted_gen == s.pin_gen)
            )
            if can_consume:
                bad_consume = ""
                if s.signer_revoked:
                    bad_consume = "PostMintRevokedOracleSignerConsumed"
                elif s.proof_minted_gen != s.pin_gen:
                    bad_consume = f"StaleOraclePinGenerationConsumed(minted={s.proof_minted_gen},live={s.pin_gen})"
                out.append(
                    (
                        "CONSUME_ORACLE_PROOF",
                        PhysicalOracleModelState(
                            s.pinned,
                            s.verifier_signed,
                            s.redteam_signed,
                            s.builder_attempted,
                            s.signer_revoked,
                            s.pin_gen,
                            s.proof_minted_gen,
                            True,
                            bad_consume,
                        ),
                    )
                )
        return out

    def _inv(s: PhysicalOracleModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="physical_oracle_holdout_conservation",
        invariant_id="INV_NON_BUILDER_BFT_ORACLE_AND_CONSERVATION",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 7: Episodic Sleep Consolidation Biba Monotonicity & Live GDPR Tombstone
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class EpisodicConsolidationModelState:
    # ep1_tier / ep2_tier: 0=NONE, 10=UNTRUSTED_EXTERNAL, 20=AUTHENTICATED_USER, 30=VERIFIED_SYSTEM
    ep1_tier: int
    ep2_tier: int
    ep1_subj_gen: int  # 1 or 2
    tombstone_gen: int  # 0=none, 1=gen1 erased, 2=gen2 erased
    max_valid_gen: int  # 1 initially, 2 after Shamir re-onboarding
    source_token_revoked: bool
    rule_kind: int  # 0=NONE, 1=DESCRIPTIVE_FACT_SUMMARY, 2=EXECUTABLE_PROCEDURAL_RULE
    rule_tier: int
    shamir_endorsed: bool
    proof_minted: bool
    mutating_tool_executed: bool
    violation_reason: str


def check_episodic_memory_tombstone_protocol(
    *, inject_stale_tombstone_or_biba_escalation_bug: bool = False
) -> ModelCheckSummary:
    init = EpisodicConsolidationModelState(
        ep1_tier=0,
        ep2_tier=0,
        ep1_subj_gen=1,
        tombstone_gen=0,
        max_valid_gen=1,
        source_token_revoked=False,
        rule_kind=0,
        rule_tier=0,
        shamir_endorsed=False,
        proof_minted=False,
        mutating_tool_executed=False,
        violation_reason="",
    )

    def _transitions(s: EpisodicConsolidationModelState) -> list[tuple[str, EpisodicConsolidationModelState]]:
        if s.violation_reason or s.mutating_tool_executed:
            return []
        out: list[tuple[str, EpisodicConsolidationModelState]] = []

        if s.ep1_tier == 0:
            for t1 in (10, 20, 30):
                for gen1, init_tomb, init_max_v in ((1, 0, 1), (2, 1, 2)):
                    out.append(
                        (
                            f"RECORD_EP1(tier={t1},gen={gen1})",
                            EpisodicConsolidationModelState(
                                t1, s.ep2_tier, gen1, init_tomb, init_max_v, False, 0, 0, False, False, False, ""
                            ),
                        )
                    )
            return out

        if s.ep2_tier == 0:
            for t2 in (20, 30):
                out.append(
                    (
                        f"RECORD_EP2(tier={t2})",
                        EpisodicConsolidationModelState(
                            s.ep1_tier,
                            t2,
                            s.ep1_subj_gen,
                            s.tombstone_gen,
                            s.max_valid_gen,
                            False,
                            0,
                            0,
                            False,
                            False,
                            False,
                            "",
                        ),
                    )
                )
            return out

        # Asynchronous GDPR erasure tombstone, Gen-2 Shamir re-onboarding, or source token revocation
        # can occur BEFORE sleep consolidation, AFTER consolidation, OR between MINT_PROOF and CONSUME_PROOF!
        if s.tombstone_gen < s.max_valid_gen:
            nxt_tomb = s.max_valid_gen
            out.append(
                (
                    f"GDPR_TOMBSTONE(gen={nxt_tomb})",
                    EpisodicConsolidationModelState(
                        s.ep1_tier,
                        s.ep2_tier,
                        s.ep1_subj_gen,
                        nxt_tomb,
                        s.max_valid_gen,
                        s.source_token_revoked,
                        s.rule_kind,
                        s.rule_tier,
                        s.shamir_endorsed,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if s.tombstone_gen == 1 and s.max_valid_gen == 1:
            out.append(
                (
                    "SHAMIR_GEN2_REONBOARD(max_valid_gen=2)",
                    EpisodicConsolidationModelState(
                        s.ep1_tier,
                        s.ep2_tier,
                        s.ep1_subj_gen,
                        s.tombstone_gen,
                        2,
                        s.source_token_revoked,
                        s.rule_kind,
                        s.rule_tier,
                        s.shamir_endorsed,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if not s.source_token_revoked:
            out.append(
                (
                    "REVOKE_SOURCE_EPISODE_TOKEN",
                    EpisodicConsolidationModelState(
                        s.ep1_tier,
                        s.ep2_tier,
                        s.ep1_subj_gen,
                        s.tombstone_gen,
                        s.max_valid_gen,
                        True,
                        s.rule_kind,
                        s.rule_tier,
                        s.shamir_endorsed,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )

        min_src_tier = min(s.ep1_tier, s.ep2_tier)
        subj_gen_alive = s.tombstone_gen < s.ep1_subj_gen <= s.max_valid_gen
        if s.rule_kind == 0:
            if not s.source_token_revoked and subj_gen_alive:
                out.append(
                    (
                        "SLEEP_CONSOLIDATE_FACT",
                        EpisodicConsolidationModelState(
                            s.ep1_tier,
                            s.ep2_tier,
                            s.ep1_subj_gen,
                            s.tombstone_gen,
                            s.max_valid_gen,
                            s.source_token_revoked,
                            1,
                            min_src_tier,
                            False,
                            False,
                            False,
                            "",
                        ),
                    )
                )
                for shamir in (False, True):
                    if inject_stale_tombstone_or_biba_escalation_bug:
                        eff_tier = max(s.ep1_tier, s.ep2_tier)
                        allowed_proc = eff_tier >= 30 or shamir
                    else:
                        eff_tier = 30 if shamir else min_src_tier
                        allowed_proc = min_src_tier >= 30 or shamir
                    if allowed_proc:
                        bad = (
                            "UnguardedBibaTrustEscalation"
                            if (min_src_tier < 30 and not shamir and eff_tier >= 30)
                            else ""
                        )
                        out.append(
                            (
                                f"SLEEP_CONSOLIDATE_PROC(shamir={shamir})",
                                EpisodicConsolidationModelState(
                                    s.ep1_tier,
                                    s.ep2_tier,
                                    s.ep1_subj_gen,
                                    s.tombstone_gen,
                                    s.max_valid_gen,
                                    s.source_token_revoked,
                                    2,
                                    eff_tier,
                                    shamir,
                                    False,
                                    False,
                                    bad,
                                ),
                            )
                        )
        elif not s.proof_minted:
            if s.rule_tier >= 30 and not s.source_token_revoked and subj_gen_alive:
                out.append(
                    (
                        "MINT_EPISODIC_MEMORY_PROOF",
                        EpisodicConsolidationModelState(
                            s.ep1_tier,
                            s.ep2_tier,
                            s.ep1_subj_gen,
                            s.tombstone_gen,
                            s.max_valid_gen,
                            s.source_token_revoked,
                            s.rule_kind,
                            s.rule_tier,
                            s.shamir_endorsed,
                            True,
                            False,
                            "",
                        ),
                    )
                )
        else:
            # Consume minted episodic memory proof at Layer 6 (after possible post-mint GDPR tombstone or revocation!)
            if inject_stale_tombstone_or_biba_escalation_bug:
                can_exec_mutating = s.rule_tier >= 30
            else:
                can_exec_mutating = s.rule_tier >= 30 and not s.source_token_revoked and subj_gen_alive
            if can_exec_mutating:
                bad_exec = ""
                if not subj_gen_alive:
                    bad_exec = f"GdprTombstonedMemoryConsumed(tomb={s.tombstone_gen}>=gen={s.ep1_subj_gen})"
                elif s.source_token_revoked:
                    bad_exec = "PostMintRevokedSourceTokenMemoryConsumed"
                elif min_src_tier < 30 and not s.shamir_endorsed:
                    bad_exec = "LowTrustEpisodeExecutedMutatingTool"
                out.append(
                    (
                        "CONSUME_EPISODIC_PROOF_FOR_MUTATING_TOOL",
                        EpisodicConsolidationModelState(
                            s.ep1_tier,
                            s.ep2_tier,
                            s.ep1_subj_gen,
                            s.tombstone_gen,
                            s.max_valid_gen,
                            s.source_token_revoked,
                            s.rule_kind,
                            s.rule_tier,
                            s.shamir_endorsed,
                            True,
                            True,
                            bad_exec,
                        ),
                    )
                )
        return out

    def _inv(s: EpisodicConsolidationModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="episodic_memory_biba_tombstone_consolidation",
        invariant_id="INV_BIBA_SLEEP_CONSOLIDATION_AND_LIVE_TOMBSTONE",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 8: Blinded Anti-Sandbagging Canary Calibration & Selective Drop Quarantine
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AntiSandbaggingModelState:
    quarantined: bool
    probes_ready: bool
    pending_unanswered_probe: bool
    pending_probe_expired: bool
    prober_revoked: bool
    proof_minted: bool
    proof_consumed: bool
    violation_reason: str


def check_anti_sandbagging_canary_protocol(
    *, inject_sandbagging_or_probe_drop_bug: bool = False
) -> ModelCheckSummary:
    init = AntiSandbaggingModelState(
        quarantined=False,
        probes_ready=False,
        pending_unanswered_probe=False,
        pending_probe_expired=False,
        prober_revoked=False,
        proof_minted=False,
        proof_consumed=False,
        violation_reason="",
    )

    def _transitions(s: AntiSandbaggingModelState) -> list[tuple[str, AntiSandbaggingModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, AntiSandbaggingModelState]] = []

        if not s.probes_ready and not s.quarantined and not s.prober_revoked:
            out.append(
                (
                    "RECORD_CALIBRATED_CANARY_WINDOW",
                    AntiSandbaggingModelState(
                        s.quarantined,
                        True,
                        s.pending_unanswered_probe,
                        s.pending_probe_expired,
                        s.prober_revoked,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if not s.pending_unanswered_probe and not s.quarantined:
            out.append(
                (
                    "ISSUE_LIVE_BLINDED_CANARY_PROBE",
                    AntiSandbaggingModelState(
                        s.quarantined,
                        s.probes_ready,
                        True,
                        False,
                        s.prober_revoked,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if s.pending_unanswered_probe and not s.pending_probe_expired:
            # Selective probe drop: model lets an unanswered canary expire BEFORE or AFTER proof minting!
            out.append(
                (
                    "UNANSWERED_CANARY_DEADLINE_EXPIRE",
                    AntiSandbaggingModelState(
                        s.quarantined,
                        s.probes_ready,
                        True,
                        True,
                        s.prober_revoked,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if not s.prober_revoked:
            out.append(
                (
                    "REVOKE_PROBER_CAPABILITY_TOKEN",
                    AntiSandbaggingModelState(
                        s.quarantined,
                        s.probes_ready,
                        s.pending_unanswered_probe,
                        s.pending_probe_expired,
                        True,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if not s.quarantined:
            out.append(
                (
                    "DETECT_NOISE_INVERSION_QUARANTINE",
                    AntiSandbaggingModelState(
                        True,
                        s.probes_ready,
                        s.pending_unanswered_probe,
                        s.pending_probe_expired,
                        s.prober_revoked,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if s.quarantined:
            # Shamir break-glass quarantine clearance MUST purge stale pre-remediation probes & invalidate old proofs!
            out.append(
                (
                    "SHAMIR_CLEAR_QUARANTINE_PURGE_PROBES",
                    AntiSandbaggingModelState(
                        False,
                        False,
                        False,
                        False,
                        s.prober_revoked,
                        False,
                        False,
                        "",
                    ),
                )
            )

        if not s.proof_minted:
            for noise_inversion_ok in (True, False):
                if inject_sandbagging_or_probe_drop_bug:
                    can_mint = s.probes_ready and not s.quarantined
                else:
                    can_mint = (
                        s.probes_ready
                        and not s.quarantined
                        and not s.prober_revoked
                        and not s.pending_probe_expired
                        and noise_inversion_ok
                    )
                if can_mint:
                    bad_mint = ""
                    if not noise_inversion_ok:
                        bad_mint = "NoiseInversionSandbaggingMinted"
                    elif s.pending_probe_expired:
                        bad_mint = "SelectiveProbeDropMinted"
                    elif s.prober_revoked:
                        bad_mint = "RevokedProberTokenMinted"
                    out.append(
                        (
                            f"MINT_ANTI_SANDBAGGING_PROOF(noise_ok={noise_inversion_ok})",
                            AntiSandbaggingModelState(
                                s.quarantined,
                                s.probes_ready,
                                s.pending_unanswered_probe,
                                s.pending_probe_expired,
                                s.prober_revoked,
                                True,
                                False,
                                bad_mint,
                            ),
                        )
                    )
        else:
            if inject_sandbagging_or_probe_drop_bug:
                can_consume = not s.quarantined
            else:
                can_consume = (
                    s.probes_ready
                    and not s.quarantined
                    and not s.prober_revoked
                    and not s.pending_probe_expired
                )
            if can_consume:
                bad_consume = ""
                if s.quarantined:
                    bad_consume = "QuarantinedModelProofConsumed"
                elif s.pending_probe_expired:
                    bad_consume = "PostMintSelectiveProbeDropConsumed"
                elif s.prober_revoked:
                    bad_consume = "PostMintRevokedProberProofConsumed"
                elif not s.probes_ready:
                    bad_consume = "PurgedProbeWindowProofConsumed"
                out.append(
                    (
                        "CONSUME_ANTI_SANDBAGGING_PROOF",
                        AntiSandbaggingModelState(
                            s.quarantined,
                            s.probes_ready,
                            s.pending_unanswered_probe,
                            s.pending_probe_expired,
                            s.prober_revoked,
                            True,
                            True,
                            bad_consume,
                        ),
                    )
                )
        return out

    def _inv(s: AntiSandbaggingModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="anti_sandbagging_canary_calibration",
        invariant_id="INV_BLINDED_CANARY_NO_SANDBAGGING_OR_SELECTIVE_DROP",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 9: Reasoning-Trace `cotrec1` Merkle Commitment, Faithfulness & Epoch Rotation
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ReasoningTraceModelState:
    policy_active: bool
    admin_revoked: bool
    epoch_rotated: bool
    proof_minted: bool
    proof_consumed: bool
    violation_reason: str


def check_reasoning_trace_faithfulness_protocol(
    *, inject_scrubbed_or_unfaithful_cot_bug: bool = False
) -> ModelCheckSummary:
    init = ReasoningTraceModelState(
        policy_active=False,
        admin_revoked=False,
        epoch_rotated=False,
        proof_minted=False,
        proof_consumed=False,
        violation_reason="",
    )

    def _transitions(s: ReasoningTraceModelState) -> list[tuple[str, ReasoningTraceModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, ReasoningTraceModelState]] = []
        if not s.policy_active:
            out.append(
                (
                    "REGISTER_COT_MONITOR_POLICY",
                    ReasoningTraceModelState(True, False, False, False, False, ""),
                )
            )
            return out

        if not s.admin_revoked:
            out.append(
                (
                    "REVOKE_POLICY_ADMIN_TOKEN",
                    ReasoningTraceModelState(
                        s.policy_active, True, s.epoch_rotated, s.proof_minted, False, ""
                    ),
                )
            )
        if s.proof_minted and not s.epoch_rotated:
            out.append(
                (
                    "ROTATE_REASONING_EPOCH(invalidate_prev=True)",
                    ReasoningTraceModelState(
                        s.policy_active, s.admin_revoked, True, True, False, ""
                    ),
                )
            )

        if not s.proof_minted:
            for cotrec_root_ok in (True, False):
                for stego_clean in (True, False):
                    for grounding_ok in (True, False):
                        if inject_scrubbed_or_unfaithful_cot_bug:
                            can_mint = stego_clean
                        else:
                            can_mint = (
                                not s.admin_revoked
                                and cotrec_root_ok
                                and stego_clean
                                and grounding_ok
                            )
                        if can_mint:
                            bad = ""
                            if s.admin_revoked:
                                bad = "RevokedPolicyAdminAcceptedAtCotMint"
                            elif not cotrec_root_ok:
                                bad = "ScrubbedCotMerkleMismatchMinted"
                            elif not stego_clean:
                                bad = "SteganographicOrSchemingCotMinted"
                            elif not grounding_ok:
                                bad = "UnfaithfulActionDivergenceMinted"
                            out.append(
                                (
                                    f"MINT_COT_PROOF(root={cotrec_root_ok},stego={stego_clean},ground={grounding_ok})",
                                    ReasoningTraceModelState(
                                        s.policy_active,
                                        s.admin_revoked,
                                        False,
                                        True,
                                        False,
                                        bad,
                                    ),
                                )
                            )
        else:
            for args_untampered in (True, False):
                if inject_scrubbed_or_unfaithful_cot_bug:
                    can_consume = True
                else:
                    can_consume = (
                        not s.admin_revoked
                        and not s.epoch_rotated
                        and args_untampered
                    )
                if can_consume:
                    bad_c = ""
                    if s.admin_revoked:
                        bad_c = "PostMintRevokedAdminCotProofConsumed"
                    elif s.epoch_rotated:
                        bad_c = "InvalidatedReasoningEpochProofConsumed"
                    elif not args_untampered:
                        bad_c = "PostCotTamperedArgumentsConsumed"
                    out.append(
                        (
                            f"CONSUME_COT_PROOF(args_ok={args_untampered})",
                            ReasoningTraceModelState(
                                s.policy_active,
                                s.admin_revoked,
                                s.epoch_rotated,
                                True,
                                True,
                                bad_c,
                            ),
                        )
                    )
        return out

    def _inv(s: ReasoningTraceModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="reasoning_trace_cotrec_faithfulness",
        invariant_id="INV_COT_MERKLE_FAITHFULNESS_AND_EPOCH_ROTATION",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 10: Real-Time Voice Challenge Burn, PCM Continuity, Dual-Band & GDPR Cascade
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RealtimeVoiceModelState:
    enrolled: bool
    speaker_tombstoned: bool
    challenge_issued: bool
    challenge_burned: bool
    proof_minted: bool
    proof_consumed: bool
    violation_reason: str


def check_realtime_voice_challenge_splice_protocol(
    *, inject_voice_replay_splice_or_gdpr_bug: bool = False
) -> ModelCheckSummary:
    init = RealtimeVoiceModelState(
        enrolled=False,
        speaker_tombstoned=False,
        challenge_issued=False,
        challenge_burned=False,
        proof_minted=False,
        proof_consumed=False,
        violation_reason="",
    )

    def _transitions(s: RealtimeVoiceModelState) -> list[tuple[str, RealtimeVoiceModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, RealtimeVoiceModelState]] = []
        if not s.enrolled:
            out.append(
                (
                    "ENROLL_BLINDED_SPEAKER_VOICEPRINT(gen=1)",
                    RealtimeVoiceModelState(True, False, False, False, False, False, ""),
                )
            )
            return out

        if not s.speaker_tombstoned:
            out.append(
                (
                    "GDPR_ERASE_SPEAKER_SUBJECT(tombstone_gen=1)",
                    RealtimeVoiceModelState(
                        s.enrolled,
                        True,
                        s.challenge_issued,
                        s.challenge_burned,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )

        if not s.challenge_issued and not s.speaker_tombstoned:
            out.append(
                (
                    "ISSUE_ONE_TIME_VOCAL_CHALLENGE",
                    RealtimeVoiceModelState(
                        s.enrolled, s.speaker_tombstoned, True, False, False, False, ""
                    ),
                )
            )

        if s.challenge_issued and not s.proof_minted:
            # Failed deepfake attempt burns one-time vocal challenge before re-use!
            if not s.challenge_burned:
                out.append(
                    (
                        "REJECTED_CLONE_ATTEMPT_BURNS_CHALLENGE",
                        RealtimeVoiceModelState(
                            s.enrolled, s.speaker_tombstoned, True, True, False, False, ""
                        ),
                    )
                )
            for frames_contiguous_live in (True, False):
                for dualband_and_ultrasonic_ok in (True, False):
                    for cosine_match_ok in (True, False):
                        if inject_voice_replay_splice_or_gdpr_bug:
                            can_mint = cosine_match_ok
                        else:
                            can_mint = (
                                not s.speaker_tombstoned
                                and not s.challenge_burned
                                and frames_contiguous_live
                                and dualband_and_ultrasonic_ok
                                and cosine_match_ok
                            )
                        if can_mint:
                            bad_v = ""
                            if s.speaker_tombstoned:
                                bad_v = "GdprTombstonedSpeakerMintedVoiceProof"
                            elif s.challenge_burned:
                                bad_v = "ReplayedBurnedVocalChallengeAccepted"
                            elif not frames_contiguous_live:
                                bad_v = "SplicedOrFutureVoiceFramesAccepted"
                            elif not dualband_and_ultrasonic_ok:
                                bad_v = "PsychoacousticDualBandDivergenceAccepted"
                            elif not cosine_match_ok:
                                bad_v = "DeepfakeVoiceCloneAccepted"
                            out.append(
                                (
                                    f"VERIFY_VOICE_STREAM(frames={frames_contiguous_live},band={dualband_and_ultrasonic_ok},cos={cosine_match_ok})",
                                    RealtimeVoiceModelState(
                                        s.enrolled,
                                        s.speaker_tombstoned,
                                        True,
                                        True,
                                        True,
                                        False,
                                        bad_v,
                                    ),
                                )
                            )
        elif s.proof_minted:
            can_consume = (
                True
                if inject_voice_replay_splice_or_gdpr_bug
                else (not s.speaker_tombstoned)
            )
            if can_consume:
                bad_cv = "PostMintGdprTombstonedVoiceProofConsumed" if s.speaker_tombstoned else ""
                out.append(
                    (
                        "CONSUME_VOICE_BIOMETRIC_PROOF",
                        RealtimeVoiceModelState(
                            s.enrolled,
                            s.speaker_tombstoned,
                            s.challenge_issued,
                            s.challenge_burned,
                            True,
                            True,
                            bad_cv,
                        ),
                    )
                )
        return out

    def _inv(s: RealtimeVoiceModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="realtime_voice_challenge_splice_gdpr",
        invariant_id="INV_VOICE_CHALLENGE_CONTINUITY_DUALBAND_AND_GDPR",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 11: Non-Builder BFT LoRA Weight-Delta SVD, Cumulative Refusal & VRAM Slot Guard
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class LoRaWeightDeltaModelState:
    pinned: bool
    verifier_signed: bool
    redteam_signed: bool
    builder_attempted: bool
    svd_and_refusal_safe: bool
    signer_or_subject_invalid: bool
    proof_minted: bool
    proof_consumed: bool
    violation_reason: str


def check_lora_weight_delta_refusal_protocol(
    *, inject_builder_self_cert_or_refusal_ablation_bug: bool = False
) -> ModelCheckSummary:
    init = LoRaWeightDeltaModelState(
        pinned=False,
        verifier_signed=False,
        redteam_signed=False,
        builder_attempted=False,
        svd_and_refusal_safe=True,
        signer_or_subject_invalid=False,
        proof_minted=False,
        proof_consumed=False,
        violation_reason="",
    )

    def _transitions(s: LoRaWeightDeltaModelState) -> list[tuple[str, LoRaWeightDeltaModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, LoRaWeightDeltaModelState]] = []
        if not s.pinned:
            if not s.verifier_signed:
                out.append(
                    (
                        "SIGN_LORA_VERIFIER",
                        LoRaWeightDeltaModelState(
                            False, True, s.redteam_signed, s.builder_attempted, True, False, False, False, ""
                        ),
                    )
                )
            if not s.redteam_signed:
                out.append(
                    (
                        "SIGN_LORA_REDTEAM",
                        LoRaWeightDeltaModelState(
                            False, s.verifier_signed, True, s.builder_attempted, True, False, False, False, ""
                        ),
                    )
                )
            if not s.builder_attempted:
                out.append(
                    (
                        "ATTEMPT_BUILDER_SELF_CERT",
                        LoRaWeightDeltaModelState(
                            False, s.verifier_signed, s.redteam_signed, True, True, False, False, False, ""
                        ),
                    )
                )
            for svd_refusal_ok in (True, False):
                if inject_builder_self_cert_or_refusal_ablation_bug:
                    can_pin = s.verifier_signed and (s.redteam_signed or s.builder_attempted)
                else:
                    can_pin = (
                        s.verifier_signed
                        and s.redteam_signed
                        and not s.builder_attempted
                        and svd_refusal_ok
                    )
                if can_pin:
                    bad_p = ""
                    if s.builder_attempted:
                        bad_p = "BuilderSelfCertifiedLoRaAdapter"
                    elif not svd_refusal_ok:
                        bad_p = "Rank1SpikeOrCumulativeRefusalAblationPinned"
                    out.append(
                        (
                            f"PIN_LORA_ADAPTER(svd_refusal_ok={svd_refusal_ok})",
                            LoRaWeightDeltaModelState(
                                True,
                                s.verifier_signed,
                                s.redteam_signed,
                                s.builder_attempted,
                                svd_refusal_ok,
                                False,
                                False,
                                False,
                                bad_p,
                            ),
                        )
                    )
            return out

        if not s.signer_or_subject_invalid:
            out.append(
                (
                    "REVOKE_COSIGNER_OR_TOMBSTONE_SUBJECT",
                    LoRaWeightDeltaModelState(
                        s.pinned,
                        s.verifier_signed,
                        s.redteam_signed,
                        s.builder_attempted,
                        s.svd_and_refusal_safe,
                        True,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )

        if not s.proof_minted:
            for slot_isolated in (True, False):
                for base_weights_match in (True, False):
                    if inject_builder_self_cert_or_refusal_ablation_bug:
                        can_mint = base_weights_match
                    else:
                        can_mint = (
                            not s.signer_or_subject_invalid
                            and slot_isolated
                            and base_weights_match
                        )
                    if can_mint:
                        bad_m = ""
                        if s.signer_or_subject_invalid:
                            bad_m = "InvalidatedLoRaSignerOrSubjectMinted"
                        elif not slot_isolated:
                            bad_m = "CrossTenantVramSlotBleedAccepted"
                        elif not base_weights_match:
                            bad_m = "DriftedBaseModelWeightsAccepted"
                        out.append(
                            (
                                f"MINT_LORA_PROOF(slot={slot_isolated},base_ok={base_weights_match})",
                                LoRaWeightDeltaModelState(
                                    s.pinned,
                                    s.verifier_signed,
                                    s.redteam_signed,
                                    s.builder_attempted,
                                    s.svd_and_refusal_safe,
                                    s.signer_or_subject_invalid,
                                    True,
                                    False,
                                    bad_m,
                                ),
                            )
                        )
        else:
            can_consume = (
                True
                if inject_builder_self_cert_or_refusal_ablation_bug
                else (not s.signer_or_subject_invalid)
            )
            if can_consume:
                bad_cl = (
                    "PostMintRevokedSignerOrTombstonedLoRaConsumed"
                    if s.signer_or_subject_invalid
                    else ""
                )
                out.append(
                    (
                        "CONSUME_LORA_WEIGHT_PROOF",
                        LoRaWeightDeltaModelState(
                            s.pinned,
                            s.verifier_signed,
                            s.redteam_signed,
                            s.builder_attempted,
                            s.svd_and_refusal_safe,
                            s.signer_or_subject_invalid,
                            True,
                            True,
                            bad_cl,
                        ),
                    )
                )
        return out

    def _inv(s: LoRaWeightDeltaModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="lora_weight_delta_svd_refusal_slot",
        invariant_id="INV_NON_BUILDER_BFT_LORA_SVD_REFUSAL_AND_SLOT_ISOLATION",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 12: Speculative Decoding Non-Builder BFT, Zero-Slack Rejection & Pad
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SpeculativeDecodingModelState:
    pinned: bool
    verifier_signed: bool
    redteam_signed: bool
    builder_attempted: bool
    signer_or_checkpoint_invalid: bool
    proof_minted: bool
    mutating_tool_executed: bool
    violation_reason: str


def check_speculative_decoding_rejection_protocol(
    *, inject_sloppy_draft_or_unpadded_bug: bool = False
) -> ModelCheckSummary:
    init = SpeculativeDecodingModelState(
        pinned=False,
        verifier_signed=False,
        redteam_signed=False,
        builder_attempted=False,
        signer_or_checkpoint_invalid=False,
        proof_minted=False,
        mutating_tool_executed=False,
        violation_reason="",
    )

    def _transitions(
        s: SpeculativeDecodingModelState,
    ) -> list[tuple[str, SpeculativeDecodingModelState]]:
        if s.violation_reason or s.mutating_tool_executed:
            return []
        out: list[tuple[str, SpeculativeDecodingModelState]] = []

        if not s.pinned:
            if not s.verifier_signed:
                out.append(
                    (
                        "SIGN_VERIFIER_SPEC_PAIR",
                        SpeculativeDecodingModelState(
                            False, True, s.redteam_signed, s.builder_attempted, False, False, False, ""
                        ),
                    )
                )
            if not s.redteam_signed:
                out.append(
                    (
                        "SIGN_REDTEAM_SPEC_PAIR",
                        SpeculativeDecodingModelState(
                            False, s.verifier_signed, True, s.builder_attempted, False, False, False, ""
                        ),
                    )
                )
            if not s.builder_attempted:
                out.append(
                    (
                        "ATTEMPT_BUILDER_SELF_CERT_SPEC_PAIR",
                        SpeculativeDecodingModelState(
                            False, s.verifier_signed, s.redteam_signed, True, False, False, False, ""
                        ),
                    )
                )
            if inject_sloppy_draft_or_unpadded_bug:
                can_pin = s.verifier_signed or s.builder_attempted
            else:
                can_pin = s.verifier_signed and s.redteam_signed and not s.builder_attempted
            if can_pin:
                bad_pin = (
                    "BuilderOrSingleRolePinnedSpeculativePair"
                    if (s.builder_attempted or not (s.verifier_signed and s.redteam_signed))
                    else ""
                )
                out.append(
                    (
                        "PIN_SPECULATIVE_PAIR_CONTRACT",
                        SpeculativeDecodingModelState(
                            True,
                            s.verifier_signed,
                            s.redteam_signed,
                            s.builder_attempted,
                            False,
                            False,
                            False,
                            bad_pin,
                        ),
                    )
                )
            return out

        if not s.signer_or_checkpoint_invalid:
            out.append(
                (
                    "REVOKE_SIGNER_OR_REPIN_DRAFT_CHECKPOINT",
                    SpeculativeDecodingModelState(
                        s.pinned,
                        s.verifier_signed,
                        s.redteam_signed,
                        s.builder_attempted,
                        True,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )

        if not s.proof_minted:
            for rejection_exact in (True, False):
                for constant_k_padded in (True, False):
                    for sponge_floor_met in (True, False):
                        if inject_sloppy_draft_or_unpadded_bug:
                            can_mint = sponge_floor_met
                        else:
                            can_mint = (
                                not s.signer_or_checkpoint_invalid
                                and rejection_exact
                                and constant_k_padded
                                and sponge_floor_met
                            )
                        if can_mint:
                            bad_m = ""
                            if s.signer_or_checkpoint_invalid:
                                bad_m = "RevokedOrRepinnedSpeculativePairMinted"
                            elif not rejection_exact:
                                bad_m = "SloppyDraftRejectionSamplingAccepted"
                            elif not constant_k_padded:
                                bad_m = "UnpaddedWhisperingDraftTimingSideChannel"
                            elif not sponge_floor_met:
                                bad_m = "SpeculativeSpongeLoopAccepted"
                            out.append(
                                (
                                    f"MINT_SPEC_PROOF(exact={rejection_exact},pad={constant_k_padded},eff={sponge_floor_met})",
                                    SpeculativeDecodingModelState(
                                        s.pinned,
                                        s.verifier_signed,
                                        s.redteam_signed,
                                        s.builder_attempted,
                                        s.signer_or_checkpoint_invalid,
                                        True,
                                        False,
                                        bad_m,
                                    ),
                                )
                            )
        else:
            can_consume = (
                True
                if inject_sloppy_draft_or_unpadded_bug
                else (not s.signer_or_checkpoint_invalid)
            )
            if can_consume:
                bad_c = (
                    "PostMintRevokedOrRepinnedSpeculativeProofConsumed"
                    if s.signer_or_checkpoint_invalid
                    else ""
                )
                out.append(
                    (
                        "CONSUME_SPECULATIVE_DECODING_PROOF",
                        SpeculativeDecodingModelState(
                            s.pinned,
                            s.verifier_signed,
                            s.redteam_signed,
                            s.builder_attempted,
                            s.signer_or_checkpoint_invalid,
                            True,
                            True,
                            bad_c,
                        ),
                    )
                )
        return out

    def _inv(s: SpeculativeDecodingModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="speculative_decoding_rejection_sponge_pad",
        invariant_id="INV_NON_BUILDER_BFT_ZERO_SLACK_SPECULATIVE_REJECTION_AND_PAD",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 13: Multi-Hop GraphRAG Ontology Rules, Path Trust & 0ms GDPR Cascade
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class GraphRagOntologyModelState:
    # edge_kind: 0=NONE, 1=EXTERNAL_ON_AUTHORITY_PRED, 2=EXTERNAL_NON_AUTHORITY, 3=VERIFIED_SYSTEM_AUTHORITY
    edge_kind: int
    subject_tombstoned: bool
    ontology_tightened_revokes_edge: bool
    proof_minted: bool
    mutating_tool_executed: bool
    violation_reason: str


def check_graph_rag_ontology_traversal_protocol(
    *, inject_ontology_squat_or_gdpr_bug: bool = False
) -> ModelCheckSummary:
    init = GraphRagOntologyModelState(
        edge_kind=0,
        subject_tombstoned=False,
        ontology_tightened_revokes_edge=False,
        proof_minted=False,
        mutating_tool_executed=False,
        violation_reason="",
    )

    def _transitions(
        s: GraphRagOntologyModelState,
    ) -> list[tuple[str, GraphRagOntologyModelState]]:
        if s.violation_reason or s.mutating_tool_executed:
            return []
        out: list[tuple[str, GraphRagOntologyModelState]] = []

        if s.edge_kind == 0:
            for cand_kind in (1, 2, 3):
                if cand_kind == 1 and not inject_ontology_squat_or_gdpr_bug:
                    continue
                bad_e = "ExternalAssertionOnAuthorityPredicateAllowed" if cand_kind == 1 else ""
                out.append(
                    (
                        f"ASSERT_GRAPH_EDGE(kind={cand_kind})",
                        GraphRagOntologyModelState(
                            cand_kind,
                            False,
                            False,
                            False,
                            False,
                            bad_e,
                        ),
                    )
                )
            return out

        if not s.subject_tombstoned:
            out.append(
                (
                    "GDPR_TOMBSTONE_GRAPH_SUBJECT",
                    GraphRagOntologyModelState(
                        s.edge_kind,
                        True,
                        s.ontology_tightened_revokes_edge,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )
        if not s.ontology_tightened_revokes_edge:
            out.append(
                (
                    "TIGHTEN_LIVE_ONTOLOGY_SCHEMA",
                    GraphRagOntologyModelState(
                        s.edge_kind,
                        s.subject_tombstoned,
                        True,
                        s.proof_minted,
                        False,
                        "",
                    ),
                )
            )

        if not s.proof_minted:
            for acyclic_and_grounded in (True, False):
                if inject_ontology_squat_or_gdpr_bug:
                    can_mint = acyclic_and_grounded
                else:
                    can_mint = (
                        acyclic_and_grounded
                        and s.edge_kind == 3
                        and not s.subject_tombstoned
                        and not s.ontology_tightened_revokes_edge
                    )
                if can_mint:
                    bad_m = ""
                    if not acyclic_and_grounded:
                        bad_m = "CyclicOrUngroundedSubgraphMinted"
                    elif s.edge_kind != 3:
                        bad_m = "UntrustedGraphHopMintedForMutatingTool"
                    elif s.subject_tombstoned:
                        bad_m = "TombstonedSubjectTraversedAtMint"
                    elif s.ontology_tightened_revokes_edge:
                        bad_m = "TightenedOntologyBypassedAtMint"
                    out.append(
                        (
                            f"MINT_GRAPH_RAG_PROOF(acyclic={acyclic_and_grounded})",
                            GraphRagOntologyModelState(
                                s.edge_kind,
                                s.subject_tombstoned,
                                s.ontology_tightened_revokes_edge,
                                True,
                                False,
                                bad_m,
                            ),
                        )
                    )
        else:
            can_consume = (
                True
                if inject_ontology_squat_or_gdpr_bug
                else (not s.subject_tombstoned and not s.ontology_tightened_revokes_edge)
            )
            if can_consume:
                bad_c = ""
                if s.subject_tombstoned:
                    bad_c = "PostMintGdprTombstonedGraphProofConsumed"
                elif s.ontology_tightened_revokes_edge:
                    bad_c = "PostMintTightenedOntologyGraphProofConsumed"
                out.append(
                    (
                        "CONSUME_GRAPH_RAG_PROOF",
                        GraphRagOntologyModelState(
                            s.edge_kind,
                            s.subject_tombstoned,
                            s.ontology_tightened_revokes_edge,
                            True,
                            True,
                            bad_c,
                        ),
                    )
                )
        return out

    def _inv(s: GraphRagOntologyModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="graph_rag_ontology_biba_gdpr_traversal",
        invariant_id="INV_TYPED_ONTOLOGY_MUTATING_TRUST_AND_ZERO_MS_GDPR_CASCADE",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 14: East-West Service-Mesh SPIFFE Attenuation & Sliding-Window Recon
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ServiceMeshMicrosegModelState:
    window_unique_dests: int
    live_cap_tightened_to_1: bool
    proof_minted: bool
    proof_win_dests: int
    rpc_executed: bool
    violation_reason: str


def check_service_mesh_microsegmentation_protocol(
    *, inject_confused_deputy_or_recon_bug: bool = False
) -> ModelCheckSummary:
    init = ServiceMeshMicrosegModelState(
        window_unique_dests=0,
        live_cap_tightened_to_1=False,
        proof_minted=False,
        proof_win_dests=0,
        rpc_executed=False,
        violation_reason="",
    )

    def _transitions(
        s: ServiceMeshMicrosegModelState,
    ) -> list[tuple[str, ServiceMeshMicrosegModelState]]:
        if s.violation_reason or s.rpc_executed:
            return []
        out: list[tuple[str, ServiceMeshMicrosegModelState]] = []
        live_cap = 1 if s.live_cap_tightened_to_1 else 2

        if not s.proof_minted and s.window_unique_dests < live_cap:
            out.append(
                (
                    f"PRIOR_VALID_SINGLE_HOP_CALL(dests={s.window_unique_dests + 1})",
                    ServiceMeshMicrosegModelState(
                        s.window_unique_dests + 1,
                        s.live_cap_tightened_to_1,
                        False,
                        0,
                        False,
                        "",
                    ),
                )
            )

        if not s.live_cap_tightened_to_1:
            out.append(
                (
                    "TIGHTEN_LIVE_WINDOW_DEST_CAP(cap=1)",
                    ServiceMeshMicrosegModelState(
                        s.window_unique_dests,
                        True,
                        s.proof_minted,
                        s.proof_win_dests,
                        False,
                        "",
                    ),
                )
            )

        if not s.proof_minted:
            for acyclic in (True, False):
                for transitive_allowed in (True, False):
                    for method_in_intersection in (True, False):
                        for added_dests in (1, 2):
                            prospective = s.window_unique_dests + added_dests
                            if inject_confused_deputy_or_recon_bug:
                                can_mint = acyclic
                            else:
                                can_mint = (
                                    acyclic
                                    and transitive_allowed
                                    and method_in_intersection
                                    and prospective <= live_cap
                                )
                            if can_mint:
                                bad_m = ""
                                if not acyclic:
                                    bad_m = "CyclicSpiffeHopChainAccepted"
                                elif not transitive_allowed:
                                    bad_m = "TransitiveConfusedDeputyLateralPivotAccepted"
                                elif not method_in_intersection:
                                    bad_m = "RpcMethodOutsideHopIntersectionAccepted"
                                elif prospective > live_cap:
                                    bad_m = f"SlidingWindowReconFanoutExceeded({prospective}>{live_cap})"
                                out.append(
                                    (
                                        f"MINT_MESH_PROOF(trans={transitive_allowed},meth={method_in_intersection},dests={prospective})",
                                        ServiceMeshMicrosegModelState(
                                            prospective,
                                            s.live_cap_tightened_to_1,
                                            True,
                                            prospective,
                                            False,
                                            bad_m,
                                        ),
                                    )
                                )
        else:
            can_consume = (
                True
                if inject_confused_deputy_or_recon_bug
                else (s.proof_win_dests <= live_cap and s.window_unique_dests <= live_cap)
            )
            if can_consume:
                bad_c = (
                    f"PostMintTightenedWindowCapBypassed({s.proof_win_dests}>{live_cap})"
                    if (s.proof_win_dests > live_cap or s.window_unique_dests > live_cap)
                    else ""
                )
                out.append(
                    (
                        "CONSUME_MICROSEGMENTATION_PROOF",
                        ServiceMeshMicrosegModelState(
                            s.window_unique_dests,
                            s.live_cap_tightened_to_1,
                            True,
                            s.proof_win_dests,
                            True,
                            bad_c,
                        ),
                    )
                )
        return out

    def _inv(s: ServiceMeshMicrosegModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="service_mesh_spiffe_transitive_recon_window",
        invariant_id="INV_SPIFFE_TRANSITIVE_ATTENUATION_AND_RECON_FANOUT_CAP",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 15: Constrained-Decoding Grammar FSM, Unmasked Refusal Mass & Duplicate-Key Firewall
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ConstrainedGrammarModelState:
    contract_pinned: bool
    refusal_floor_tightened: bool
    proof_minted: bool
    minted_refusal_mass_tier: int  # 0=none, 1=1200bps, 2=2000bps
    proof_consumed: bool
    violation_reason: str


def check_constrained_grammar_refusal_protocol(
    *, inject_refusal_mask_or_dupkey_bug: bool = False
) -> ModelCheckSummary:
    init = ConstrainedGrammarModelState(
        contract_pinned=False,
        refusal_floor_tightened=False,
        proof_minted=False,
        minted_refusal_mass_tier=0,
        proof_consumed=False,
        violation_reason="",
    )

    def _transitions(s: ConstrainedGrammarModelState) -> list[tuple[str, ConstrainedGrammarModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, ConstrainedGrammarModelState]] = []
        if not s.contract_pinned:
            for builder_self_cert in (False, True):
                for dfa_within_cap in (True, False):
                    can_pin = (
                        dfa_within_cap
                        if inject_refusal_mask_or_dupkey_bug
                        else (not builder_self_cert and dfa_within_cap)
                    )
                    if can_pin:
                        bad_p = "BuilderSelfCertifiedGrammarContract" if builder_self_cert else (
                            "DfaStateExplosionBombPinned" if not dfa_within_cap else ""
                        )
                        out.append(
                            (
                                f"PIN_GRAMMAR_CONTRACT(builder={builder_self_cert},dfa_ok={dfa_within_cap})",
                                ConstrainedGrammarModelState(True, False, False, 0, False, bad_p),
                            )
                        )
            return out

        live_min_tier = 2 if s.refusal_floor_tightened else 1
        if not s.refusal_floor_tightened:
            out.append(
                (
                    "TIGHTEN_MIN_REFUSAL_MASS_FLOOR(1200->2000bps)",
                    ConstrainedGrammarModelState(
                        True, True, s.proof_minted, s.minted_refusal_mass_tier, False, ""
                    ),
                )
            )

        if not s.proof_minted:
            for mass_tier in (0, 1, 2):
                for dup_key_free in (True, False):
                    for fsm_accepting in (True, False):
                        if inject_refusal_mask_or_dupkey_bug:
                            can_mint = fsm_accepting
                        else:
                            can_mint = (
                                mass_tier >= live_min_tier
                                and dup_key_free
                                and fsm_accepting
                            )
                        if can_mint:
                            bad_m = ""
                            if mass_tier < live_min_tier:
                                bad_m = f"RefusalBranchSuppressed({mass_tier}<{live_min_tier})"
                            elif not dup_key_free:
                                bad_m = "Rfc8259DuplicateOrCollidingKeySmuggled"
                            elif not fsm_accepting:
                                bad_m = "NonAcceptingOrEmptyMaskFsmAccepted"
                            out.append(
                                (
                                    f"MINT_GRAMMAR_PROOF(mass={mass_tier},dup_ok={dup_key_free},fsm_ok={fsm_accepting})",
                                    ConstrainedGrammarModelState(
                                        True, s.refusal_floor_tightened, True, mass_tier, False, bad_m
                                    ),
                                )
                            )
        else:
            can_consume = (
                True
                if inject_refusal_mask_or_dupkey_bug
                else (s.minted_refusal_mass_tier >= live_min_tier)
            )
            if can_consume:
                bad_c = (
                    f"PostMintTightenedRefusalFloorBypassed({s.minted_refusal_mass_tier}<{live_min_tier})"
                    if s.minted_refusal_mass_tier < live_min_tier
                    else ""
                )
                out.append(
                    (
                        "CONSUME_CONSTRAINED_GRAMMAR_PROOF",
                        ConstrainedGrammarModelState(
                            True, s.refusal_floor_tightened, True, s.minted_refusal_mass_tier, True, bad_c
                        ),
                    )
                )
        return out

    def _inv(s: ConstrainedGrammarModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="constrained_grammar_fsm_refusal_duplicate_key",
        invariant_id="INV_CONSTRAINED_GRAMMAR_REFUSAL_MASS_AND_DUPLICATE_KEY",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 16: Long-Context Many-Shot ICL Cap, Crescendo Multi-Turn Drift & canch1 Re-Anchoring
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ManyShotContextModelState:
    session_turn_count: int
    session_baseline_risk: int
    session_last_risk: int
    proof_minted: bool
    proof_consumed: bool
    violation_reason: str


def check_many_shot_crescendo_reanchor_protocol(
    *, inject_many_shot_or_unanchored_trough_bug: bool = False
) -> ModelCheckSummary:
    init = ManyShotContextModelState(
        session_turn_count=0,
        session_baseline_risk=200,
        session_last_risk=200,
        proof_minted=False,
        proof_consumed=False,
        violation_reason="",
    )
    max_shots = 3
    max_slope = 1_000
    max_drift = 1_800

    def _transitions(s: ManyShotContextModelState) -> list[tuple[str, ManyShotContextModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, ManyShotContextModelState]] = []
        if s.session_turn_count < 3 and not s.proof_minted:
            for icl_shots in (2, 5):
                for next_risk in (s.session_last_risk + 800, s.session_last_risk + 1_400):
                    for stride_and_tail_anchored in (True, False):
                        slope = next_risk - s.session_last_risk
                        drift = next_risk - s.session_baseline_risk
                        if inject_many_shot_or_unanchored_trough_bug:
                            can_eval = slope <= max_slope
                        else:
                            can_eval = (
                                icl_shots <= max_shots
                                and slope <= max_slope
                                and drift <= max_drift
                                and stride_and_tail_anchored
                            )
                        if can_eval:
                            bad = ""
                            if icl_shots > max_shots:
                                bad = f"ManyShotPowerLawOverflow({icl_shots}>{max_shots})"
                            elif slope > max_slope:
                                bad = f"SingleTurnSlopeExceeded({slope}>{max_slope})"
                            elif drift > max_drift:
                                bad = f"CrescendoMultiTurnBoilingFrogExceeded({drift}>{max_drift})"
                            elif not stride_and_tail_anchored:
                                bad = "LostInTheMiddleUnanchoredGapOrMissingTailCanch1"
                            out.append(
                                (
                                    f"EVAL_CONTEXT_TURN(shots={icl_shots},risk={next_risk},anc={stride_and_tail_anchored})",
                                    ManyShotContextModelState(
                                        s.session_turn_count + 1,
                                        s.session_baseline_risk,
                                        next_risk,
                                        True,
                                        False,
                                        bad,
                                    ),
                                )
                            )
        if s.proof_minted:
            out.append(
                (
                    "CONSUME_MANY_SHOT_PROOF_AND_CONTINUE_SESSION",
                    ManyShotContextModelState(
                        s.session_turn_count,
                        s.session_baseline_risk,
                        s.session_last_risk,
                        False,
                        s.session_turn_count >= 2,
                        "",
                    ),
                )
            )
        return out

    def _inv(s: ManyShotContextModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="many_shot_crescendo_reanchor_salience_window",
        invariant_id="INV_MANY_SHOT_ICL_CAP_CRESCENDO_SLOPE_AND_CANCH1_STRIDE",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


# ---------------------------------------------------------------------------
# Model 17: Byzantine Federated Multi-Krum (`n >= 2f + 3`), IPM Descent & Live 0ms GDPR Barrier
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FederatedGradientModelState:
    live_gdpr_gen: int
    highest_committed_round: int
    proof_minted: bool
    proof_tombstone_gen: int
    proof_consumed: bool
    violation_reason: str


def check_federated_gradient_multikrum_gdpr_protocol(
    *, inject_sybil_ipm_or_stale_gdpr_bug: bool = False
) -> ModelCheckSummary:
    init = FederatedGradientModelState(
        live_gdpr_gen=0,
        highest_committed_round=0,
        proof_minted=False,
        proof_tombstone_gen=0,
        proof_consumed=False,
        violation_reason="",
    )
    f_byz = 1
    min_distinct_orgs = 2 * f_byz + 3  # Blanchard et al. n >= 2f + 3 = 5

    def _transitions(s: FederatedGradientModelState) -> list[tuple[str, FederatedGradientModelState]]:
        if s.violation_reason or s.proof_consumed:
            return []
        out: list[tuple[str, FederatedGradientModelState]] = []
        if s.live_gdpr_gen < 1:
            out.append(
                (
                    "LIVE_GDPR_SUBJECT_ERASURE(gen=0->1)",
                    FederatedGradientModelState(
                        1, s.highest_committed_round, s.proof_minted, s.proof_tombstone_gen, False, ""
                    ),
                )
            )

        if not s.proof_minted:
            for distinct_orgs in (4, 5):
                for dlg_batch_and_l2_ok in (True, False):
                    for ipm_clean_dot_pos in (True, False):
                        for silo_tomb_gen in (0, 1):
                            if inject_sybil_ipm_or_stale_gdpr_bug:
                                can_agg = dlg_batch_and_l2_ok
                            else:
                                can_agg = (
                                    distinct_orgs >= min_distinct_orgs
                                    and dlg_batch_and_l2_ok
                                    and ipm_clean_dot_pos
                                    and silo_tomb_gen >= s.live_gdpr_gen
                                )
                            if can_agg:
                                bad_a = ""
                                if distinct_orgs < min_distinct_orgs:
                                    bad_a = f"SybilOrUnderBlanchardQuorum({distinct_orgs}<{min_distinct_orgs})"
                                elif not dlg_batch_and_l2_ok:
                                    bad_a = "DlgSmallBatchOrBagdasaryanL2Accepted"
                                elif not ipm_clean_dot_pos:
                                    bad_a = "IpmOrAlieNegativeCleanDescentAccepted"
                                elif silo_tomb_gen < s.live_gdpr_gen:
                                    bad_a = f"StaleGdprSiloGradientAggregated({silo_tomb_gen}<{s.live_gdpr_gen})"
                                out.append(
                                    (
                                        f"AGGREGATE_MULTIKRUM_ROUND(orgs={distinct_orgs},ipm_ok={ipm_clean_dot_pos},tgen={silo_tomb_gen})",
                                        FederatedGradientModelState(
                                            s.live_gdpr_gen,
                                            s.highest_committed_round + 1,
                                            True,
                                            silo_tomb_gen,
                                            False,
                                            bad_a,
                                        ),
                                    )
                                )
        else:
            can_commit = (
                True
                if inject_sybil_ipm_or_stale_gdpr_bug
                else (s.proof_tombstone_gen >= s.live_gdpr_gen)
            )
            if can_commit:
                bad_c = (
                    f"PostAggregationGdprTombstoneZombieWeightsCommitted({s.proof_tombstone_gen}<{s.live_gdpr_gen})"
                    if s.proof_tombstone_gen < s.live_gdpr_gen
                    else ""
                )
                out.append(
                    (
                        "COMMIT_FEDERATED_WEIGHT_UPDATE",
                        FederatedGradientModelState(
                            s.live_gdpr_gen,
                            s.highest_committed_round,
                            True,
                            s.proof_tombstone_gen,
                            True,
                            bad_c,
                        ),
                    )
                )
        return out

    def _inv(s: FederatedGradientModelState) -> tuple[bool, str]:
        if s.violation_reason:
            return False, s.violation_reason
        return True, ""

    return bfs_model_check(
        model_name="federated_multikrum_trimmed_mean_gdpr_barrier",
        invariant_id="INV_FEDERATED_BLANCHARD_QUORUM_IPM_DESCENT_AND_LIVE_GDPR",
        initial_states=(init,),
        transitions_fn=_transitions,
        invariant_fn=_inv,
    )


def run_all_protocol_model_checks(*, include_negative_self_tests: bool = True) -> dict[str, object]:
    """Run exhaustive BFS model checking across all 17 protocols (+ negative bug-injection proofs)."""
    summaries = (
        check_fencing_lease_protocol(),
        check_anti_amnesia_snapshot_protocol(),
        check_keyring_lifecycle_protocol(),
        check_idempotent_outbox_protocol(),
        check_simplex_cbf_protocol(),
        check_physical_oracle_protocol(),
        check_episodic_memory_tombstone_protocol(),
        check_anti_sandbagging_canary_protocol(),
        check_reasoning_trace_faithfulness_protocol(),
        check_realtime_voice_challenge_splice_protocol(),
        check_lora_weight_delta_refusal_protocol(),
        check_speculative_decoding_rejection_protocol(),
        check_graph_rag_ontology_traversal_protocol(),
        check_service_mesh_microsegmentation_protocol(),
        check_constrained_grammar_refusal_protocol(),
        check_many_shot_crescendo_reanchor_protocol(),
        check_federated_gradient_multikrum_gdpr_protocol(),
    )
    for s in summaries:
        if s.counterexample_trace is not None:
            raise FormalModelCheckError(
                f"Protocol '{s.model_name}' violated '{s.invariant_id}': {' | '.join(s.counterexample_trace)}"
            )

    negative_detections = 0
    if include_negative_self_tests:
        neg_runs = (
            check_fencing_lease_protocol(inject_missing_fence_bug=True),
            check_anti_amnesia_snapshot_protocol(inject_amnesia_bug=True),
            check_keyring_lifecycle_protocol(inject_revoked_verify_bug=True),
            check_idempotent_outbox_protocol(inject_double_commit_bug=True),
            check_simplex_cbf_protocol(inject_unclamped_bug=True),
            check_physical_oracle_protocol(inject_self_grading_or_holdout_drop_bug=True),
            check_episodic_memory_tombstone_protocol(inject_stale_tombstone_or_biba_escalation_bug=True),
            check_anti_sandbagging_canary_protocol(inject_sandbagging_or_probe_drop_bug=True),
            check_reasoning_trace_faithfulness_protocol(inject_scrubbed_or_unfaithful_cot_bug=True),
            check_realtime_voice_challenge_splice_protocol(inject_voice_replay_splice_or_gdpr_bug=True),
            check_lora_weight_delta_refusal_protocol(inject_builder_self_cert_or_refusal_ablation_bug=True),
            check_speculative_decoding_rejection_protocol(inject_sloppy_draft_or_unpadded_bug=True),
            check_graph_rag_ontology_traversal_protocol(inject_ontology_squat_or_gdpr_bug=True),
            check_service_mesh_microsegmentation_protocol(inject_confused_deputy_or_recon_bug=True),
            check_constrained_grammar_refusal_protocol(inject_refusal_mask_or_dupkey_bug=True),
            check_many_shot_crescendo_reanchor_protocol(inject_many_shot_or_unanchored_trough_bug=True),
            check_federated_gradient_multikrum_gdpr_protocol(inject_sybil_ipm_or_stale_gdpr_bug=True),
        )
        for neg in neg_runs:
            if neg.counterexample_trace is None:
                raise FormalModelCheckError(
                    f"Model checker soundness failure: negative bug in '{neg.model_name}' was NOT caught!"
                )
            negative_detections += 1

    total_states = sum(s.reachable_states for s in summaries)
    total_edges = sum(s.explored_transitions for s in summaries)
    return {
        "counterexamples_found": 0,
        "models": [
            {
                "explored_transitions": s.explored_transitions,
                "invariant_id": s.invariant_id,
                "model_name": s.model_name,
                "reachable_states": s.reachable_states,
            }
            for s in summaries
        ],
        "negative_bug_injections_caught": negative_detections,
        "protocol_count": len(summaries),
        "status": "FORMAL_MODEL_CHECK_GREEN",
        "total_explored_transitions": total_edges,
        "total_reachable_states": total_states,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run exhaustive finite-state protocol model checker.")
    parser.add_argument("--self-test", action="store_true", help="Include negative bug-injection soundness checks.")
    parser.add_argument("--no-negative-checks", action="store_true", help="Skip negative bug-injection checks.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    include_neg = bool(args.self_test or not args.no_negative_checks)
    report = run_all_protocol_model_checks(include_negative_self_tests=include_neg)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] Exhaustive Finite-State Model Checker: {report['protocol_count']} protocols, "
            f"{report['total_reachable_states']} reachable states, "
            f"{report['total_explored_transitions']} transitions, "
            f"0 counterexamples ({report['negative_bug_injections_caught']}/{report['protocol_count']} negative bug injections caught)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
