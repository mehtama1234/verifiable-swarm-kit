"""Phase 20 (North Star 11.0): Verifiable Deterministic Sub-Swarm Compute & Anti-Lazy-Worker Verifier.

Defeats lazy/sloppy sub-swarm workers returning plausible fabricated outputs without executing assigned
steps, Sybil result-theft front-running (Worker B stealing Worker A's transcript and re-signing it),
and step-count billing inflation:
1. Worker-Bound Sequential Execution Seed (`issue_work_assignment`):
   - Binds `(tenant_id, assignment_id, assigned_agent_id.lower(), kernel_name, input_sha256,
     required_steps, spot_check_count)` into an HMAC-derived `initial_state_sha256` (`s_0`) and
     `AgentIdentityBroker` challenge nonce so another agent CANNOT steal or replay the transcript.
2. RFC 6962 Step-Transcript Merkle Tree + Fiat-Shamir Spot-Check Openings
   (`execute_verifiable_work_transcript`, `verify_work_transcript`):
   - Commits all `N + 1` states `(0, s_0), ..., (N, s_N)` into an RFC 6962 `0x00`/`0x01` Merkle root
     with exact `(leaf_index, total_leaves)` binary-split audit-path geometry checks.
   - Derives `k` unpredictable spot-check step indices (always pinning boundary steps `1` and `N`
     plus `k - 2` distinct Fiat-Shamir interior indices) from `(merkle_root, final_state_sha256,
     challenge_nonce, canonical_agent_id)` and deterministically re-executes `step_fn(idx, s_{idx-1})`
     in `O(k log N)` time.
3. Automatic Sloppy-Worker Slashing & Single-Use Work Receipts (`runtime:verifiable-work-v1`):
   - Any validly signed transcript by `assigned_agent_id` whose Merkle openings or deterministic
     step transitions fail re-execution immediately slashes & revokes `assigned_agent_id` in
     `AgentIdentityBroker` (`SloppyWorkerFraudError`) and records a containment anomaly!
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
import secrets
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


VERIFIABLE_WORK_PROOF_PURPOSE = "runtime:verifiable-work-v1"

ALLOWED_WORK_KERNELS = frozenset(
    {
        "HASH_CHAIN_AUDIT_SWEEP",
        "POLYNOMIAL_MOD_EVAL",
        "SORTED_MERKLE_REDUCTION",
    }
)
MERSENNE_127_PRIME = (1 << 127) - 1

MAX_TRACKED_TENANTS = 256
MAX_ACTIVE_ASSIGNMENTS_PER_TENANT = 256
MIN_REQUIRED_STEPS = 2
MAX_REQUIRED_STEPS = 1_024
MIN_SPOT_CHECKS = 2
MAX_SPOT_CHECKS = 32
MAX_PAYLOAD_CHARS = 65_536

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_KEY_NORM_RE = re.compile(r"[^a-z0-9]")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
        "targettenant",
        "targettenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class VerifiableComputeError(PermissionError):
    """Base fail-closed exception for deterministic sub-swarm compute verification."""


class SloppyWorkerFraudError(VerifiableComputeError):
    """Raised when an assigned worker signs a fabricated, lazy, or invalid step-transition transcript."""


class WorkResultTheftError(VerifiableComputeError):
    """Raised when an unassigned agent attempts to claim or front-run another worker's assignment."""


class WorkReceiptProofError(VerifiableComputeError):
    """Raised when a `runtime:verifiable-work-v1` proof is forged, revoked, mismatched, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise VerifiableComputeError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise WorkReceiptProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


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


def _scan_compute_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
    context_label: str,
) -> None:
    secret_bytes_list = [s.encode("utf-8") for s in registered_secrets]
    for strings in buckets:
        if not strings:
            continue
        seq_list = list(strings)
        orderings = [seq_list, list(reversed(seq_list)), sorted(seq_list)]
        blobs: list[str] = []
        for ord_seq in orderings:
            blobs.append(" ".join(ord_seq))
            blobs.append("".join(ord_seq))

        for candidate_blob in dict.fromkeys(blobs):
            if any(unicodedata.category(ch) == "Cf" for ch in candidate_blob):
                raise VerifiableComputeError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise VerifiableComputeError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise VerifiableComputeError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise VerifiableComputeError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise VerifiableComputeError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise VerifiableComputeError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise VerifiableComputeError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise VerifiableComputeError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise VerifiableComputeError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise VerifiableComputeError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _freeze_and_tag_work_payload(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> tuple[object, object]:
    if depth > 24:
        raise VerifiableComputeError("Work payload exceeds maximum nesting depth (24).")
    if value is None:
        return None, ["null", None]
    if isinstance(value, bool):
        return value, ["bool", value]
    if _is_strict_int(value):
        return int(value), ["int", str(int(value))]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise VerifiableComputeError("Non-finite float forbidden in work payload.")
        norm_f = 0.0 if value == 0.0 else value
        return norm_f, ["float", repr(norm_f)]
    if isinstance(value, str):
        if "\x00" in value:
            raise VerifiableComputeError("NUL byte forbidden in work payload.")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise VerifiableComputeError("Unicode format/BiDi character forbidden in work payload.")
        value.encode("utf-8")
        char_counter[0] += len(value)
        if char_counter[0] > MAX_PAYLOAD_CHARS:
            raise VerifiableComputeError(f"Work payload exceeds MAX_PAYLOAD_CHARS ({MAX_PAYLOAD_CHARS}).")
        val_bucket.append(value)
        kv_bucket.append(value)
        return value, ["str", value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if len(value) > 512:
            raise VerifiableComputeError("Sequence length in work payload exceeds 512 items.")
        frozen_items: list[object] = []
        tagged_items: list[object] = []
        for item in value:
            f_i, t_i = _freeze_and_tag_work_payload(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_items.append(f_i)
            tagged_items.append(t_i)
        return tuple(frozen_items), ["list", tagged_items]
    if isinstance(value, Mapping):
        if len(value) > 256:
            raise VerifiableComputeError("Mapping size in work payload exceeds 256 keys.")
        raw_items: list[tuple[str, object]] = []
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128 or "\x00" in k:
                raise VerifiableComputeError("Work payload mapping keys must be non-empty clean strings <= 128 chars.")
            if any(unicodedata.category(ch) == "Cf" for ch in k):
                raise VerifiableComputeError("Unicode format/BiDi character forbidden in work payload key.")
            if k in ("__proto__", "constructor", "prototype"):
                raise VerifiableComputeError(f"Prototype-pollution key '{k}' rejected in work payload.")
            raw_items.append((k, v))
        raw_items.sort(key=lambda item: item[0])

        frozen_dict: dict[str, object] = {}
        tagged_pairs: list[list[object]] = []
        for k, v in raw_items:
            char_counter[0] += len(k)
            if char_counter[0] > MAX_PAYLOAD_CHARS:
                raise VerifiableComputeError(f"Work payload exceeds MAX_PAYLOAD_CHARS ({MAX_PAYLOAD_CHARS}).")
            key_bucket.append(k)
            kv_bucket.append(k)
            norm_k = _KEY_NORM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(v, str) or not hmac.compare_digest(v, expected_tenant_id):
                    raise VerifiableComputeError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in work payload."
                    )
            f_v, t_v = _freeze_and_tag_work_payload(
                v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_dict[k] = f_v
            tagged_pairs.append([k, t_v])
        return MappingProxyType(frozen_dict), ["dict", tagged_pairs]
    raise VerifiableComputeError(f"Unsupported value type '{type(value).__name__}' in work payload.")


def _rfc6962_leaf_hash(step_index: int, state_sha256: str) -> str:
    return hashlib.sha256(b"\x00" + f"vsk-work-leaf-v1|{step_index}|{state_sha256}".encode("ascii")).hexdigest()


def _rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _build_rfc6962_root_and_proof(leaf_hashes: Sequence[str], target_index: int | None = None) -> tuple[str, tuple[tuple[str, str], ...]]:
    n = len(leaf_hashes)
    if n == 0:
        raise ValueError("leaf_hashes cannot be empty.")
    if n == 1:
        return leaf_hashes[0], ()
    split = _largest_power_of_two_less_than(n)
    if target_index is None:
        left_r, _ = _build_rfc6962_root_and_proof(leaf_hashes[:split], None)
        right_r, _ = _build_rfc6962_root_and_proof(leaf_hashes[split:], None)
        return _rfc6962_node_hash(left_r, right_r), ()
    if target_index < split:
        left_r, sub_proof = _build_rfc6962_root_and_proof(leaf_hashes[:split], target_index)
        right_r, _ = _build_rfc6962_root_and_proof(leaf_hashes[split:], None)
        return _rfc6962_node_hash(left_r, right_r), (*sub_proof, ("R", right_r))
    left_r, _ = _build_rfc6962_root_and_proof(leaf_hashes[:split], None)
    right_r, sub_proof = _build_rfc6962_root_and_proof(leaf_hashes[split:], target_index - split)
    return _rfc6962_node_hash(left_r, right_r), (*sub_proof, ("L", left_r))


def _expected_rfc6962_audit_sides(leaf_index: int, total_leaves: int) -> tuple[str, ...]:
    if total_leaves <= 1:
        return ()
    split = _largest_power_of_two_less_than(total_leaves)
    if leaf_index < split:
        return (*_expected_rfc6962_audit_sides(leaf_index, split), "R")
    return (*_expected_rfc6962_audit_sides(leaf_index - split, total_leaves - split), "L")


def _verify_rfc6962_leaf_inclusion(
    *,
    step_index: int,
    state_sha256: str,
    total_leaves: int,
    audit_path: Sequence[tuple[str, str]],
    expected_root: str,
) -> bool:
    if not (0 <= step_index < total_leaves) or not _is_hex64(state_sha256) or not _is_hex64(expected_root):
        return False
    expected_sides = _expected_rfc6962_audit_sides(step_index, total_leaves)
    if len(audit_path) != len(expected_sides):
        return False
    cur = _rfc6962_leaf_hash(step_index, state_sha256)
    for (side, sib_hex), exp_side in zip(audit_path, expected_sides):
        if side != exp_side or not _is_hex64(sib_hex):
            return False
        if side == "R":
            cur = _rfc6962_node_hash(cur, sib_hex)
        else:
            cur = _rfc6962_node_hash(sib_hex, cur)
    return hmac.compare_digest(cur, expected_root)


def _tag_reduction_item(value: object) -> object:
    if value is None:
        return ["null", None]
    if isinstance(value, bool):
        return ["bool", value]
    if _is_strict_int(value):
        return ["int", str(int(value))]
    if isinstance(value, float):
        return ["float", repr(0.0 if value == 0.0 else value)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return ["list", [_tag_reduction_item(x) for x in value]]
    if isinstance(value, Mapping):
        return ["dict", [[str(k), _tag_reduction_item(value[k])] for k in sorted(value.keys(), key=lambda x: str(x))]]
    return ["other", str(value)]


def _execute_single_kernel_step(
    *,
    kernel_name: str,
    step_index: int,
    prev_state_sha256: str,
    input_commitment_sha256: str,
    frozen_payload: Mapping[str, object],
) -> str:
    """Execute one deterministic 1-indexed step transition (`1 <= step_index <= N`) in zero-float stdlib math."""
    if kernel_name == "HASH_CHAIN_AUDIT_SWEEP":
        msg = f"vsk-work-step-v1|HASH_CHAIN_AUDIT_SWEEP|{step_index}|{prev_state_sha256}|{input_commitment_sha256}"
        return hashlib.sha256(msg.encode("ascii")).hexdigest()

    if kernel_name == "POLYNOMIAL_MOD_EVAL":
        raw_mod = int(prev_state_sha256, 16) % MERSENNE_127_PRIME
        radix_val = int(input_commitment_sha256[:16], 16) + 17
        coeff_seed = hashlib.sha256(f"poly-c|{input_commitment_sha256}|{step_index}".encode("ascii")).hexdigest()
        coeff_val = int(coeff_seed[:16], 16)
        next_acc = ((raw_mod * radix_val) + coeff_val + step_index) % MERSENNE_127_PRIME
        return hashlib.sha256(f"vsk-work-step-v1|POLYNOMIAL_MOD_EVAL|{step_index}|{next_acc}".encode("ascii")).hexdigest()

    if kernel_name == "SORTED_MERKLE_REDUCTION":
        items_raw = frozen_payload.get("items", ())
        if isinstance(items_raw, Sequence) and not isinstance(items_raw, (str, bytes)) and len(items_raw) > 0:
            chosen_obj = _tag_reduction_item(items_raw[(step_index - 1) % len(items_raw)])
            chosen = json.dumps(chosen_obj, separators=(",", ":"), sort_keys=True, allow_nan=False)
        else:
            chosen = input_commitment_sha256
        item_sha = hashlib.sha256(chosen.encode("utf-8")).hexdigest()
        msg = f"vsk-work-step-v1|SORTED_MERKLE_REDUCTION|{step_index}|{prev_state_sha256}|{item_sha}"
        return hashlib.sha256(msg.encode("ascii")).hexdigest()

    raise ValueError(f"Unsupported kernel_name '{kernel_name}'.")


def derive_fiat_shamir_spot_indices(
    *,
    transcript_merkle_root: str,
    final_state_sha256: str,
    challenge_nonce: str,
    canonical_agent_id: str,
    required_steps: int,
    spot_check_count: int,
) -> tuple[int, ...]:
    """Deterministically derive `spot_check_count` distinct step indices in `1..required_steps` (pinning `1` & `N`)."""
    selected: set[int] = {1, required_steps}
    target = min(spot_check_count, required_steps)
    counter = 0
    while len(selected) < target:
        seed = (
            f"vsk-fs-spot-v1|{transcript_merkle_root}|{final_state_sha256}|"
            f"{challenge_nonce}|{canonical_agent_id}|{required_steps}|{counter}"
        ).encode("utf-8")
        val = int.from_bytes(hashlib.sha256(seed).digest()[:8], "big")
        # Pick from interior `2 .. required_steps - 1`
        interior_span = required_steps - 2
        idx = 2 + (val % interior_span)
        selected.add(idx)
        counter += 1
    return tuple(sorted(selected))


@dataclass(frozen=True)
class WorkAssignmentChallenge:
    """Worker-bound deterministic sub-swarm compute assignment challenge."""

    assignment_id: str
    proposal_id: str
    challenge_nonce: str
    tenant_id: str
    assigned_agent_id: str
    kernel_name: str
    input_commitment_sha256: str
    initial_state_sha256: str
    required_steps: int
    spot_check_count: int
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class StepOpeningProof:
    """RFC 6962 Merkle inclusion opening for a single step transition `s_{i-1} -> s_i`."""

    step_index: int
    prev_state_sha256: str
    prev_audit_path: tuple[tuple[str, str], ...]
    curr_state_sha256: str
    curr_audit_path: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class SignedWorkTranscript:
    """Worker-signed deterministic compute transcript + Fiat-Shamir spot-check Merkle openings."""

    assignment_id: str
    tenant_id: str
    worker_agent_id: str
    kernel_name: str
    required_steps: int
    initial_state_sha256: str
    final_state_sha256: str
    transcript_merkle_root: str
    spot_openings: tuple[StepOpeningProof, ...]
    transcript_commitment_sha256: str
    signed_attestation: str


@dataclass(frozen=True)
class VerifiedWorkReceipt:
    """Verified sub-swarm compute outcome and single-use `runtime:verifiable-work-v1` proof."""

    tenant_id: str
    assignment_id: str
    worker_agent_id: str
    kernel_name: str
    required_steps: int
    verified_spot_indices: tuple[int, ...]
    final_state_sha256: str
    transcript_merkle_root: str
    audit_seq: int
    sealed_work_proof: str


def _serialize_spot_openings_for_commitment(openings: Sequence[StepOpeningProof]) -> list[list[object]]:
    if isinstance(openings, (str, bytes)) or not isinstance(openings, Sequence):
        raise VerifiableComputeError("spot_openings must be a tuple of StepOpeningProof instances.")
    serialized: list[list[object]] = []
    for op in openings:
        if not isinstance(op, StepOpeningProof):
            raise VerifiableComputeError("Every spot_openings item must be a StepOpeningProof.")
        if (
            not _is_strict_int(op.step_index)
            or op.step_index <= 0
            or not _is_hex64(op.prev_state_sha256)
            or not _is_hex64(op.curr_state_sha256)
            or isinstance(op.prev_audit_path, (str, bytes))
            or not isinstance(op.prev_audit_path, Sequence)
            or isinstance(op.curr_audit_path, (str, bytes))
            or not isinstance(op.curr_audit_path, Sequence)
        ):
            raise VerifiableComputeError("Malformed StepOpeningProof fields.")
        prev_p: list[list[str]] = []
        for node in op.prev_audit_path:
            if (
                not isinstance(node, tuple)
                or len(node) != 2
                or not isinstance(node[0], str)
                or not isinstance(node[1], str)
            ):
                raise VerifiableComputeError("Malformed prev_audit_path entry in StepOpeningProof.")
            prev_p.append([node[0], node[1]])
        curr_p: list[list[str]] = []
        for node in op.curr_audit_path:
            if (
                not isinstance(node, tuple)
                or len(node) != 2
                or not isinstance(node[0], str)
                or not isinstance(node[1], str)
            ):
                raise VerifiableComputeError("Malformed curr_audit_path entry in StepOpeningProof.")
            curr_p.append([node[0], node[1]])
        serialized.append([int(op.step_index), op.prev_state_sha256, prev_p, op.curr_state_sha256, curr_p])
    return serialized


def compute_work_transcript_commitment_sha256(
    *,
    assignment_id: str,
    tenant_id: str,
    worker_canonical_id: str,
    kernel_name: str,
    required_steps: int,
    initial_state_sha256: str,
    final_state_sha256: str,
    transcript_merkle_root: str,
    spot_openings: Sequence[StepOpeningProof],
) -> str:
    """Compute canonical SHA-256 commitment over ALL worker-signed transcript claims including `spot_openings`."""
    serialized_openings = _serialize_spot_openings_for_commitment(spot_openings)
    if not _is_strict_int(required_steps) or not isinstance(kernel_name, str):
        raise VerifiableComputeError("Invalid required_steps or kernel_name in transcript.")
    return hashlib.sha256(
        json.dumps(
            {
                "assignment_id": assignment_id,
                "final_state_sha256": final_state_sha256,
                "initial_state_sha256": initial_state_sha256,
                "kernel_name": kernel_name,
                "required_steps": int(required_steps),
                "spot_indices": [int(op.step_index) for op in spot_openings],
                "spot_openings": serialized_openings,
                "tenant_id": tenant_id,
                "transcript_merkle_root": transcript_merkle_root,
                "worker_canonical_id": worker_canonical_id.lower(),
            },
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def execute_verifiable_work_transcript(
    *,
    worker_credential: AgentSigningCredential,
    assignment: WorkAssignmentChallenge,
    task_payload: Mapping[str, object],
) -> SignedWorkTranscript:
    """Execute all `N` deterministic kernel steps, commit RFC 6962 Merkle tree, and sign Fiat-Shamir openings."""
    if not isinstance(worker_credential, AgentSigningCredential):
        raise TypeError("worker_credential must be an AgentSigningCredential.")
    if not isinstance(assignment, WorkAssignmentChallenge):
        raise TypeError("assignment must be a WorkAssignmentChallenge.")
    if not isinstance(task_payload, Mapping):
        raise TypeError("task_payload must be a Mapping.")
    if worker_credential.agent_id.lower() != assignment.assigned_agent_id.lower():
        raise WorkResultTheftError(
            f"Worker '{worker_credential.agent_id}' cannot execute assignment bound to '{assignment.assigned_agent_id}'."
        )

    key_b: list[str] = []
    val_b: list[str] = []
    kv_b: list[str] = []
    frozen_payload, tagged_payload = _freeze_and_tag_work_payload(
        task_payload,
        expected_tenant_id=assignment.tenant_id,
        key_bucket=key_b,
        val_bucket=val_b,
        kv_bucket=kv_b,
        char_counter=[0],
    )
    assert isinstance(frozen_payload, Mapping)
    _scan_compute_buckets(
        (key_b, val_b, kv_b),
        registered_secrets=(),
        context_label="worker compute task_payload",
    )
    input_sha = hashlib.sha256(
        json.dumps(tagged_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    if not hmac.compare_digest(input_sha, assignment.input_commitment_sha256):
        raise VerifiableComputeError("task_payload digest does not match assignment.input_commitment_sha256.")

    states: list[str] = [assignment.initial_state_sha256]
    cur = assignment.initial_state_sha256
    for step_idx in range(1, assignment.required_steps + 1):
        cur = _execute_single_kernel_step(
            kernel_name=assignment.kernel_name,
            step_index=step_idx,
            prev_state_sha256=cur,
            input_commitment_sha256=input_sha,
            frozen_payload=frozen_payload,
        )
        states.append(cur)

    leaf_hashes = [_rfc6962_leaf_hash(i, st) for i, st in enumerate(states)]
    merkle_root, _ = _build_rfc6962_root_and_proof(leaf_hashes, None)
    final_state = states[-1]

    spot_indices = derive_fiat_shamir_spot_indices(
        transcript_merkle_root=merkle_root,
        final_state_sha256=final_state,
        challenge_nonce=assignment.challenge_nonce,
        canonical_agent_id=worker_credential.agent_id.lower(),
        required_steps=assignment.required_steps,
        spot_check_count=assignment.spot_check_count,
    )
    openings: list[StepOpeningProof] = []
    for s_idx in spot_indices:
        _, prev_path = _build_rfc6962_root_and_proof(leaf_hashes, s_idx - 1)
        _, curr_path = _build_rfc6962_root_and_proof(leaf_hashes, s_idx)
        openings.append(
            StepOpeningProof(
                step_index=s_idx,
                prev_state_sha256=states[s_idx - 1],
                prev_audit_path=prev_path,
                curr_state_sha256=states[s_idx],
                curr_audit_path=curr_path,
            )
        )

    commitment_sha = compute_work_transcript_commitment_sha256(
        assignment_id=assignment.assignment_id,
        tenant_id=assignment.tenant_id,
        worker_canonical_id=worker_credential.agent_id.lower(),
        kernel_name=assignment.kernel_name,
        required_steps=assignment.required_steps,
        initial_state_sha256=assignment.initial_state_sha256,
        final_state_sha256=final_state,
        transcript_merkle_root=merkle_root,
        spot_openings=openings,
    )

    signed_att = worker_credential.sign_proposal_attestation(
        proposal_id=assignment.proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=commitment_sha,
        proof_bundle_sha256=final_state,
        challenge_nonce=assignment.challenge_nonce,
        evidence_summary=f"work-v1|{assignment.assignment_id}|{assignment.kernel_name}|steps={assignment.required_steps}"[
            :512
        ],
    )
    return SignedWorkTranscript(
        assignment_id=assignment.assignment_id,
        tenant_id=assignment.tenant_id,
        worker_agent_id=worker_credential.agent_id,
        kernel_name=assignment.kernel_name,
        required_steps=assignment.required_steps,
        initial_state_sha256=assignment.initial_state_sha256,
        final_state_sha256=final_state,
        transcript_merkle_root=merkle_root,
        spot_openings=tuple(openings),
        transcript_commitment_sha256=commitment_sha,
        signed_attestation=signed_att,
    )


@dataclass
class _StoredAssignment:
    challenge: WorkAssignmentChallenge
    frozen_payload: Mapping[str, object]
    completed: bool = False


class VerifiableWorkReceiptVerifier:
    """Dispatches worker-bound compute assignments, verifies Fiat-Shamir Merkle openings & slashes lazy workers."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        work_seed_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
        if not isinstance(work_seed_secret, (bytes, bytearray)) or len(work_seed_secret) < 64:
            raise ValueError("work_seed_secret must be at least 64 random bytes.")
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
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._seed_secret = bytes(work_seed_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: list[str] = []
        self._assignments: OrderedDict[str, OrderedDict[str, _StoredAssignment]] = OrderedDict()
        self._consumed_proof_seqs: OrderedDict[int, int] = OrderedDict()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value) < 6:
            raise ValueError("secret_value must be a string with at least 6 characters.")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
                raise ValueError("Clock returned invalid timestamp.")
            now_ms = raw * 1000 if _is_strict_int(raw) else int(raw * 1000)
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("VerifiableWorkReceiptVerifier requires an ACTIVE key in CryptoAgileKeyRing.")

    def issue_work_assignment(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        assigned_agent_id: str,
        kernel_name: str,
        task_payload: Mapping[str, object],
        required_steps: int,
        spot_check_count: int = 4,
        ttl_ms: int = 120_000,
    ) -> WorkAssignmentChallenge:
        """Issue a worker-bound deterministic compute assignment challenge."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(assigned_agent_id, "assigned_agent_id")
        if not isinstance(kernel_name, str) or kernel_name not in ALLOWED_WORK_KERNELS:
            raise ValueError(f"kernel_name must be one of {sorted(ALLOWED_WORK_KERNELS)}.")
        if not isinstance(task_payload, Mapping):
            raise TypeError("task_payload must be a Mapping.")
        if not _is_strict_int(required_steps) or not (MIN_REQUIRED_STEPS <= required_steps <= MAX_REQUIRED_STEPS):
            raise ValueError(f"required_steps must be a strict integer in {MIN_REQUIRED_STEPS}..{MAX_REQUIRED_STEPS}.")
        if not _is_strict_int(spot_check_count) or not (
            MIN_SPOT_CHECKS <= spot_check_count <= min(MAX_SPOT_CHECKS, required_steps)
        ):
            raise ValueError(
                f"spot_check_count must be a strict integer in {MIN_SPOT_CHECKS}..min({MAX_SPOT_CHECKS}, required_steps)."
            )
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 600_000):
            raise ValueError("ttl_ms must be a strict integer in 1_000..600_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="compute:assign",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            key_bucket: list[str] = []
            val_bucket: list[str] = []
            kv_bucket: list[str] = []
            frozen_payload, tagged_payload = _freeze_and_tag_work_payload(
                task_payload,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=[0],
            )
            assert isinstance(frozen_payload, Mapping)

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_compute_buckets(
                ([claims.subject, assigned_agent_id, kernel_name], key_bucket, val_bucket, kv_bucket),
                registered_secrets=secrets_snap,
                context_label="work assignment payload",
            )

            if not self._identity.is_agent_registered(assigned_agent_id):
                raise VerifiableComputeError(
                    f"Assigned worker '{assigned_agent_id}' must be registered and unrevoked in AgentIdentityBroker."
                )

            input_sha = hashlib.sha256(
                json.dumps(tagged_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                a_map = self._assignments.get(claims.tenant_id)
                if a_map is None:
                    if len(self._assignments) >= MAX_TRACKED_TENANTS:
                        raise VerifiableComputeError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    a_map = OrderedDict()
                    self._assignments[claims.tenant_id] = a_map

                for aid_k, st_obj in list(a_map.items()):
                    if st_obj.completed or now_ms >= st_obj.challenge.expires_at_ms:
                        a_map.pop(aid_k, None)
                if len(a_map) >= MAX_ACTIVE_ASSIGNMENTS_PER_TENANT:
                    raise VerifiableComputeError(
                        f"Per-tenant active work assignment limit ({MAX_ACTIVE_ASSIGNMENTS_PER_TENANT}) reached."
                    )

                assignment_id = f"work-{secrets.token_hex(12)}"
                proposal_id = f"wp-{assignment_id}"
                ttl_sec = max(1, min(900, (ttl_ms + 999) // 1000))
                challenge_nonce = self._identity.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=ttl_sec)
                init_info = (
                    f"vsk-work-s0-v1|{claims.tenant_id}|{assignment_id}|"
                    f"{assigned_agent_id.lower()}|{kernel_name}|{input_sha}|{challenge_nonce}"
                ).encode("utf-8")
                s0 = hmac.new(self._seed_secret, init_info, hashlib.sha256).hexdigest()

                chall = WorkAssignmentChallenge(
                    assignment_id=assignment_id,
                    proposal_id=proposal_id,
                    challenge_nonce=challenge_nonce,
                    tenant_id=claims.tenant_id,
                    assigned_agent_id=assigned_agent_id,
                    kernel_name=kernel_name,
                    input_commitment_sha256=input_sha,
                    initial_state_sha256=s0,
                    required_steps=required_steps,
                    spot_check_count=spot_check_count,
                    issued_at_ms=now_ms,
                    expires_at_ms=now_ms + ttl_ms,
                )
                a_map[assignment_id] = _StoredAssignment(challenge=chall, frozen_payload=frozen_payload)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="VERIFIABLE_WORK_ASSIGNED",
                    details={
                        "assigned_agent_id": assigned_agent_id,
                        "assignment_id": assignment_id,
                        "input_commitment_sha256": input_sha,
                        "kernel_name": kernel_name,
                        "required_steps": required_steps,
                        "spot_check_count": spot_check_count,
                    },
                )
            settle(self.OP_COST_MICROS)
            return chall

    def verify_work_transcript(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        assignment_id: str,
        transcript: SignedWorkTranscript,
    ) -> VerifiedWorkReceipt:
        """Verify worker HKDF signature (including `spot_openings`), RFC 6962 openings & full step transitions."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(assignment_id, "assignment_id")
        if not isinstance(transcript, SignedWorkTranscript):
            raise TypeError("transcript must be a SignedWorkTranscript.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="compute:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            if transcript.tenant_id != claims.tenant_id or transcript.assignment_id != assignment_id:
                raise VerifiableComputeError("SignedWorkTranscript tenant_id or assignment_id mismatch.")
            _validate_id(transcript.worker_agent_id, "transcript.worker_agent_id")
            if (
                not _is_hex64(transcript.initial_state_sha256)
                or not _is_hex64(transcript.final_state_sha256)
                or not _is_hex64(transcript.transcript_merkle_root)
                or not _is_hex64(transcript.transcript_commitment_sha256)
                or not isinstance(transcript.spot_openings, tuple)
            ):
                raise VerifiableComputeError("SignedWorkTranscript missing canonical 64-char SHA-256 digests.")

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                now_snap = self._monotonic_now_ms_locked()
                a_map = self._assignments.get(claims.tenant_id)
                stored = None if a_map is None else a_map.get(assignment_id)
                if stored is None or stored.completed:
                    raise VerifiableComputeError(f"Unknown or already-completed work assignment '{assignment_id}'.")
                if now_snap >= stored.challenge.expires_at_ms:
                    a_map.pop(assignment_id, None)
                    raise VerifiableComputeError(f"Work assignment '{assignment_id}' has expired.")
                chall = stored.challenge
                frozen_payload = stored.frozen_payload

            _scan_compute_buckets(
                ([claims.subject, assignment_id, transcript.worker_agent_id],),
                registered_secrets=secrets_snap,
                context_label="work transcript verification",
            )

            expected_worker_canon = chall.assigned_agent_id.lower()
            if transcript.worker_agent_id.lower() != expected_worker_canon:
                self._containment.record_tenant_anomaly(
                    claims.tenant_id, f"WorkResultTheftAttempt:{transcript.worker_agent_id}"
                )
                raise WorkResultTheftError(
                    f"Result theft blocked: '{transcript.worker_agent_id}' attempted to submit work assigned to "
                    f"'{chall.assigned_agent_id}'!"
                )
            if self._identity.is_agent_revoked(chall.assigned_agent_id):
                raise VerifiableComputeError(f"Assigned worker '{chall.assigned_agent_id}' is revoked.")

            recomputed_commitment = compute_work_transcript_commitment_sha256(
                assignment_id=chall.assignment_id,
                tenant_id=claims.tenant_id,
                worker_canonical_id=expected_worker_canon,
                kernel_name=transcript.kernel_name,
                required_steps=transcript.required_steps,
                initial_state_sha256=transcript.initial_state_sha256,
                final_state_sha256=transcript.final_state_sha256,
                transcript_merkle_root=transcript.transcript_merkle_root,
                spot_openings=transcript.spot_openings,
            )

            # Verify worker HKDF signature OVER ALL TRANSCRIPT FIELDS (including `spot_openings`!) BEFORE
            # consuming assignment or slashing — so a zero-key MITM mutating `spot_openings` can NEVER frame
            # or slash an innocent honest worker!
            try:
                verified_att = self._identity.verify_agent_attestation(
                    signed_attestation=transcript.signed_attestation,
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                    reject_consumed=False,
                )
            except AgentIdentityError as exc:
                self._containment.record_tenant_anomaly(claims.tenant_id, f"InvalidWorkTranscriptSig:{assignment_id}")
                raise VerifiableComputeError(f"Work transcript HKDF signature verification failed: {exc}") from exc

            if verified_att.canonical_agent_id != expected_worker_canon:
                self._containment.record_tenant_anomaly(
                    claims.tenant_id, f"WorkSignerMismatch:{verified_att.canonical_agent_id}"
                )
                raise WorkResultTheftError("Signed attestation agent does not match assigned worker.")

            if (
                verified_att.verdict != AttestationVerdict.APPROVE
                or not hmac.compare_digest(transcript.transcript_commitment_sha256, recomputed_commitment)
                or not hmac.compare_digest(verified_att.artifact_sha256, recomputed_commitment)
                or not hmac.compare_digest(verified_att.proof_bundle_sha256, transcript.final_state_sha256)
            ):
                raise VerifiableComputeError("Signed work attestation claims do not match canonical transcript.")

            # From here on, `chall.assigned_agent_id` cryptographically signed this exact transcript & `spot_openings`!
            # Any falsified step count, altered initial/final state, bad Merkle opening, or lazy interior transition is
            # provable worker compute fraud -> slash & revoke worker immediately!
            expected_spot_indices = derive_fiat_shamir_spot_indices(
                transcript_merkle_root=transcript.transcript_merkle_root,
                final_state_sha256=transcript.final_state_sha256,
                challenge_nonce=chall.challenge_nonce,
                canonical_agent_id=expected_worker_canon,
                required_steps=chall.required_steps,
                spot_check_count=chall.spot_check_count,
            )
            fraud_reason: str | None = None
            total_leaves = chall.required_steps + 1

            if (
                transcript.kernel_name != chall.kernel_name
                or transcript.required_steps != chall.required_steps
                or not hmac.compare_digest(transcript.initial_state_sha256, chall.initial_state_sha256)
            ):
                fraud_reason = "TamperedKernelStepCountOrInitialSeed"
            elif tuple(op.step_index for op in transcript.spot_openings) != expected_spot_indices:
                fraud_reason = "MismatchedFiatShamirSpotIndices"
            else:
                # Deterministically derive the full sequential `s_0 -> s_N` chain (`N <= 1024`) so even a single
                # skipped or corrupted non-opened interior transition is detected with 100% certainty!
                expected_states: list[str] = [chall.initial_state_sha256]
                cur_state = chall.initial_state_sha256
                for s_i in range(1, chall.required_steps + 1):
                    cur_state = _execute_single_kernel_step(
                        kernel_name=chall.kernel_name,
                        step_index=s_i,
                        prev_state_sha256=cur_state,
                        input_commitment_sha256=chall.input_commitment_sha256,
                        frozen_payload=frozen_payload,
                    )
                    expected_states.append(cur_state)

                for op in transcript.spot_openings:
                    if op.step_index == 1 and not hmac.compare_digest(op.prev_state_sha256, chall.initial_state_sha256):
                        fraud_reason = "Step1InitialSeedMismatch"
                        break
                    if op.step_index == chall.required_steps and not hmac.compare_digest(
                        op.curr_state_sha256, transcript.final_state_sha256
                    ):
                        fraud_reason = "FinalStepStateMismatch"
                        break
                    if not _verify_rfc6962_leaf_inclusion(
                        step_index=op.step_index - 1,
                        state_sha256=op.prev_state_sha256,
                        total_leaves=total_leaves,
                        audit_path=op.prev_audit_path,
                        expected_root=transcript.transcript_merkle_root,
                    ):
                        fraud_reason = f"InvalidPrevMerkleInclusionAtStep{op.step_index}"
                        break
                    if not _verify_rfc6962_leaf_inclusion(
                        step_index=op.step_index,
                        state_sha256=op.curr_state_sha256,
                        total_leaves=total_leaves,
                        audit_path=op.curr_audit_path,
                        expected_root=transcript.transcript_merkle_root,
                    ):
                        fraud_reason = f"InvalidCurrMerkleInclusionAtStep{op.step_index}"
                        break
                    if not hmac.compare_digest(
                        op.prev_state_sha256, expected_states[op.step_index - 1]
                    ) or not hmac.compare_digest(op.curr_state_sha256, expected_states[op.step_index]):
                        fraud_reason = f"DeterministicStepTransitionMismatchAtStep{op.step_index}"
                        break

                if fraud_reason is None and not hmac.compare_digest(
                    transcript.final_state_sha256, expected_states[-1]
                ):
                    fraud_reason = "InteriorSequentialChainFinalStateMismatch"
                if fraud_reason is None:
                    expected_leaves = [_rfc6962_leaf_hash(i, st) for i, st in enumerate(expected_states)]
                    expected_merkle_root, _ = _build_rfc6962_root_and_proof(expected_leaves, None)
                    if not hmac.compare_digest(transcript.transcript_merkle_root, expected_merkle_root):
                        fraud_reason = "InteriorTranscriptMerkleRootMismatch"

            if fraud_reason is not None:
                with self._lock:
                    a_map2 = self._assignments.get(claims.tenant_id)
                    if a_map2 is not None:
                        a_map2.pop(assignment_id, None)
                    self._identity.revoke_agent(chall.assigned_agent_id)
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="VERIFIABLE_WORK_FRAUD_SLASHED",
                        details={
                            "assignment_id": assignment_id,
                            "fraud_reason": fraud_reason,
                            "revoked_worker": chall.assigned_agent_id,
                        },
                    )
                self._containment.record_tenant_anomaly(
                    claims.tenant_id, f"SloppyWorkerSlashed:{expected_worker_canon}:{fraud_reason}"
                )
                raise SloppyWorkerFraudError(
                    f"Lazy/fraudulent compute transcript detected & worker '{chall.assigned_agent_id}' slashed: "
                    f"{fraud_reason}!"
                )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                a_map3 = self._assignments.get(claims.tenant_id)
                st3 = None if a_map3 is None else a_map3.get(assignment_id)
                if st3 is None or st3.completed:
                    raise VerifiableComputeError(f"Concurrent completion race on assignment '{assignment_id}'.")
                st3.completed = True
                a_map3.pop(assignment_id, None)

                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="VERIFIABLE_WORK_VERIFIED",
                    details={
                        "assignment_id": assignment_id,
                        "final_state_sha256": transcript.final_state_sha256,
                        "input_commitment_sha256": chall.input_commitment_sha256,
                        "kernel_name": chall.kernel_name,
                        "proof_nonce": proof_nonce,
                        "required_steps": chall.required_steps,
                        "transcript_merkle_root": transcript.transcript_merkle_root,
                        "verified_spot_indices": list(expected_spot_indices),
                        "worker_agent_id": chall.assigned_agent_id,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "assignment_id": assignment_id,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "final_state_sha256": transcript.final_state_sha256,
                    "input_commitment_sha256": chall.input_commitment_sha256,
                    "issued_at_ms": now_ms,
                    "kernel_name": chall.kernel_name,
                    "proof_nonce": proof_nonce,
                    "required_steps": chall.required_steps,
                    "tenant_id": claims.tenant_id,
                    "transcript_merkle_root": transcript.transcript_merkle_root,
                    "verified_spot_indices": list(expected_spot_indices),
                    "worker_agent_id": chall.assigned_agent_id,
                }
                sealed_proof = self._keyring.seal(
                    purpose=VERIFIABLE_WORK_PROOF_PURPOSE,
                    payload=json.dumps(
                        proof_doc,
                        separators=(",", ":"),
                        sort_keys=True,
                        allow_nan=False,
                    ).encode("utf-8"),
                )

            settle(self.OP_COST_MICROS)
            return VerifiedWorkReceipt(
                tenant_id=claims.tenant_id,
                assignment_id=assignment_id,
                worker_agent_id=chall.assigned_agent_id,
                kernel_name=chall.kernel_name,
                required_steps=chall.required_steps,
                verified_spot_indices=expected_spot_indices,
                final_state_sha256=transcript.final_state_sha256,
                transcript_merkle_root=transcript.transcript_merkle_root,
                audit_seq=entry.seq,
                sealed_work_proof=sealed_proof,
            )

    def verify_work_receipt_proof(
        self,
        *,
        sealed_work_proof: str,
        expected_tenant_id: str,
        expected_assignment_id: str,
        expected_final_state_sha256: str,
        enforce_live_worker_unrevoked: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `runtime:verifiable-work-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_assignment_id, "expected_assignment_id")
        if not _is_hex64(expected_final_state_sha256):
            raise ValueError("expected_final_state_sha256 must be canonical 64-char lowercase SHA-256 hex.")
        if not isinstance(enforce_live_worker_unrevoked, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_worker_unrevoked and consume_once must be bools.")
        if not isinstance(sealed_work_proof, str) or not sealed_work_proof or len(sealed_work_proof) > 16_384:
            raise WorkReceiptProofError("sealed_work_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_work_proof,
                expected_purpose=VERIFIABLE_WORK_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise WorkReceiptProofError(f"Invalid or forged verifiable work proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise WorkReceiptProofError("Verifiable work proof payload must be a JSON object.")
        if (
            doc.get("tenant_id") != expected_tenant_id
            or doc.get("assignment_id") != expected_assignment_id
            or not _is_hex64(doc.get("final_state_sha256"))
            or not hmac.compare_digest(str(doc.get("final_state_sha256")), expected_final_state_sha256)
        ):
            raise WorkReceiptProofError("Verifiable work proof header claim mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        worker_agent = doc.get("worker_agent_id")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(worker_agent, str)
            or not _ID_RE.match(worker_agent)
        ):
            raise WorkReceiptProofError("Verifiable work proof missing valid audit anchor or worker_agent_id.")

        if enforce_live_worker_unrevoked and self._identity.is_agent_revoked(worker_agent):
            raise WorkReceiptProofError(
                f"Worker '{worker_agent}' was revoked after verifiable work proof issuance."
            )

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise WorkReceiptProofError(f"Audit ledger tamper detected during work proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise WorkReceiptProofError("Verifiable work proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "VERIFIABLE_WORK_VERIFIED"
        ):
            raise WorkReceiptProofError("Verifiable work proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise WorkReceiptProofError(f"Invalid anchored ledger details on work proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("assignment_id") != expected_assignment_id
            or ledger_details.get("worker_agent_id") != worker_agent
            or ledger_details.get("kernel_name") != doc.get("kernel_name")
            or ledger_details.get("required_steps") != doc.get("required_steps")
            or ledger_details.get("input_commitment_sha256") != doc.get("input_commitment_sha256")
            or ledger_details.get("final_state_sha256") != expected_final_state_sha256
            or ledger_details.get("transcript_merkle_root") != doc.get("transcript_merkle_root")
            or ledger_details.get("verified_spot_indices") != doc.get("verified_spot_indices")
        ):
            raise WorkReceiptProofError("Verifiable work proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise WorkReceiptProofError("Replay blocked: verifiable work proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "ALLOWED_WORK_KERNELS",
    "MERSENNE_127_PRIME",
    "SignedWorkTranscript",
    "SloppyWorkerFraudError",
    "StepOpeningProof",
    "VERIFIABLE_WORK_PROOF_PURPOSE",
    "VerifiableComputeError",
    "VerifiableWorkReceiptVerifier",
    "VerifiedWorkReceipt",
    "WorkAssignmentChallenge",
    "WorkReceiptProofError",
    "WorkResultTheftError",
    "compute_work_transcript_commitment_sha256",
    "derive_fiat_shamir_spot_indices",
    "execute_verifiable_work_transcript",
]

