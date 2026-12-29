"""Zero-Shared-Secret Per-Agent Cryptographic Identity Broker (RFC 5869 HKDF-SHA512).

Eliminates shared-secret forgery across multi-agent swarms without custom asymmetric
math:
- Only `AgentIdentityBroker` holds the 64-byte root KMS key.
- Each spawned agent receives an opaque `AgentSigningCredential` containing ONLY its
  narrowly derived per-(agent_id, role, epoch) subkey (`HKDF-SHA512`).
- Compromising `builder-1`'s credential gives ZERO ability to forge signatures for
  `verifier-1` or `redteam-1`, ZERO ability for `builder-1` to re-bind to a different
  `SwarmRole` (even after credential expiry), and ZERO ability to replay approved
  ceremony nonces or smuggle unauthenticated JSON header fields.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from typing import Callable

from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole


_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_HEX_DIGITS = frozenset("0123456789abcdef")
_EXPECTED_HEADER_KEYS = frozenset(
    {
        "agent_id",
        "artifact_sha256",
        "b64_summary",
        "challenge_nonce",
        "epoch",
        "expires_at",
        "proof_bundle_sha256",
        "proposal_id",
        "role",
        "verdict",
    }
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_id(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{name} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_nonce(value: object) -> str:
    if not isinstance(value, str) or not _NONCE_RE.match(value):
        raise ValueError("challenge_nonce must match ^[A-Za-z0-9_-]{16,128}$.")
    return value


class AgentIdentityError(PermissionError):
    """Raised on any agent credential, signature, role-binding, nonce, or epoch failure."""


def _derive_agent_subkey(
    *,
    root_secret: bytes,
    canonical_agent_id: str,
    role: SwarmRole,
    epoch: int,
) -> bytes:
    """RFC 5869 HKDF-SHA512 deriving an isolated 64-byte per-(agent, role, epoch) signing key."""
    salt = b"verifiable-swarm-kit-agent-id-hkdf-sha512-v1"
    prk = hmac.new(salt, root_secret, hashlib.sha512).digest()
    parts = (canonical_agent_id, role.value, str(epoch))
    framed_info = "|".join(f"{len(p)}:{p}" for p in parts).encode("ascii") + b"\x01"
    return hmac.new(prk, framed_info, hashlib.sha512).digest()


def _canonical_statement_signing_input(
    *,
    b64_header: str,
    canonical_agent_id: str,
    role_val: str,
    epoch: int,
    expires_at: int,
    proposal_id: str,
    verdict_val: str,
    artifact_sha256: str,
    proof_bundle_sha256: str,
    challenge_nonce: str,
    b64_summary: str,
) -> bytes:
    fields = (
        "agent-sig-v1",
        b64_header,
        canonical_agent_id,
        role_val,
        str(epoch),
        str(expires_at),
        proposal_id,
        verdict_val,
        artifact_sha256,
        proof_bundle_sha256,
        challenge_nonce,
        b64_summary,
    )
    return "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")


class AgentSigningCredential:
    """Isolated per-agent signing handle (never holds the broker's root secret)."""

    MAX_SUMMARY_CHARS = 512

    def __init__(
        self,
        *,
        agent_id: str,
        role: SwarmRole,
        epoch: int,
        expires_at: int,
        derived_key: bytes,
    ) -> None:
        _validate_id(agent_id, "agent_id")
        if not isinstance(role, SwarmRole):
            raise TypeError("role must be a SwarmRole.")
        if not _is_strict_int(epoch) or epoch <= 0:
            raise ValueError("epoch must be a positive integer.")
        if not _is_strict_int(expires_at) or expires_at <= 0:
            raise ValueError("expires_at must be a positive integer.")
        if not isinstance(derived_key, (bytes, bytearray)) or len(derived_key) != 64:
            raise ValueError("derived_key must be exactly 64 bytes.")

        self._agent_id = agent_id
        self._canonical_id = agent_id.lower()
        self._role = role
        self._epoch = epoch
        self._expires_at = expires_at
        self._derived_key = bytes(derived_key)

    @property
    def agent_id(self) -> str:
        return self._agent_id

    @property
    def role(self) -> SwarmRole:
        return self._role

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def expires_at(self) -> int:
        return self._expires_at

    def sign_proposal_attestation(
        self,
        *,
        proposal_id: str,
        verdict: AttestationVerdict,
        artifact_sha256: str,
        proof_bundle_sha256: str,
        challenge_nonce: str,
        evidence_summary: str,
    ) -> str:
        """Sign an isolated role-bound attestation tied to a fresh verifier `challenge_nonce`."""
        _validate_id(proposal_id, "proposal_id")
        _validate_nonce(challenge_nonce)
        if not isinstance(verdict, AttestationVerdict):
            raise TypeError("verdict must be an AttestationVerdict.")
        if not _is_canonical_sha256_hex(artifact_sha256):
            raise ValueError("artifact_sha256 must be canonical 64-char lowercase hex.")
        if not _is_canonical_sha256_hex(proof_bundle_sha256):
            raise ValueError("proof_bundle_sha256 must be canonical 64-char lowercase hex.")
        if (
            not isinstance(evidence_summary, str)
            or "\x00" in evidence_summary
            or len(evidence_summary.strip()) < 10
            or len(evidence_summary) > self.MAX_SUMMARY_CHARS
        ):
            raise ValueError(f"evidence_summary must be 10..{self.MAX_SUMMARY_CHARS} clean chars.")
        try:
            summary_bytes = evidence_summary.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("evidence_summary contains invalid UTF-8 surrogates.") from exc

        b64_summary = base64.urlsafe_b64encode(summary_bytes).rstrip(b"=").decode("ascii")
        header_doc = {
            "agent_id": self._agent_id,
            "artifact_sha256": artifact_sha256,
            "b64_summary": b64_summary,
            "challenge_nonce": challenge_nonce,
            "epoch": self._epoch,
            "expires_at": self._expires_at,
            "proof_bundle_sha256": proof_bundle_sha256,
            "proposal_id": proposal_id,
            "role": self._role.value,
            "verdict": verdict.value,
        }
        b64_header = (
            base64.urlsafe_b64encode(
                json.dumps(header_doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        sig_input = _canonical_statement_signing_input(
            b64_header=b64_header,
            canonical_agent_id=self._canonical_id,
            role_val=self._role.value,
            epoch=self._epoch,
            expires_at=self._expires_at,
            proposal_id=proposal_id,
            verdict_val=verdict.value,
            artifact_sha256=artifact_sha256,
            proof_bundle_sha256=proof_bundle_sha256,
            challenge_nonce=challenge_nonce,
            b64_summary=b64_summary,
        )
        mac = hmac.new(self._derived_key, sig_input, hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"asig1.{b64_header}.{b64_mac}"


@dataclass(frozen=True)
class VerifiedAgentAttestation:
    agent_id: str
    canonical_agent_id: str
    role: SwarmRole
    verdict: AttestationVerdict
    epoch: int
    expires_at: int
    proposal_id: str
    artifact_sha256: str
    proof_bundle_sha256: str
    challenge_nonce: str
    evidence_summary: str


class AgentIdentityBroker:
    """Root KMS authority issuing isolated per-agent signing credentials and verifying fresh nonces."""

    MAX_CREDENTIAL_TTL_SECONDS = 900
    MAX_ISSUED_AGENTS = 4096
    MAX_ACTIVE_CHALLENGES = 1024

    def __init__(
        self,
        root_secret: bytes,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(root_secret, (bytes, bytearray)) or len(root_secret) < 64:
            raise ValueError("root_secret must be at least 64 random bytes for SHA-512 Grover margin.")
        self._root_secret = bytes(root_secret)
        self._clock = clock
        self._lock = threading.Lock()
        self._current_epoch = 1
        self._min_accepted_epoch = 1
        self._last_clock: float | None = None

        # Immutable permanent role bindings (never erased on credential TTL expiry!)
        self._permanent_roles: dict[str, SwarmRole] = {}
        # Active max credential expiration per canonical_agent_id
        self._max_issued_expires_at: dict[str, int] = {}
        self._revoked_agents: set[str] = set()
        # challenge_nonce -> (proposal_id, expires_at, consumed)
        self._challenges: dict[str, tuple[str, float, bool]] = {}

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        now = float(raw)
        if self._last_clock is not None and now < self._last_clock:
            now = self._last_clock
        else:
            self._last_clock = now
        return now

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self._current_epoch

    def rotate_epoch(self, *, invalidate_previous_epochs: bool = False) -> int:
        """Advance credential epoch; optionally revoke all credentials from prior epochs immediately."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise ValueError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._current_epoch += 1
            if invalidate_previous_epochs:
                self._min_accepted_epoch = self._current_epoch
            return self._current_epoch

    def revoke_agent(self, agent_id: str) -> None:
        _validate_id(agent_id, "agent_id")
        with self._lock:
            self._revoked_agents.add(agent_id.lower())

    def is_agent_revoked(self, agent_id: str) -> bool:
        _validate_id(agent_id, "agent_id")
        with self._lock:
            return agent_id.lower() in self._revoked_agents

    def is_agent_registered(self, agent_id: str) -> bool:
        """Return True iff `agent_id` has an issued permanent role binding and has not been revoked."""
        _validate_id(agent_id, "agent_id")
        folded = agent_id.lower()
        with self._lock:
            return folded in self._permanent_roles and folded not in self._revoked_agents

    def revoked_agents_snapshot(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._revoked_agents)

    def issue_challenge_nonce(self, *, proposal_id: str, ttl_seconds: int = 300) -> str:
        """Mint a fresh cryptographic challenge nonce bound to `proposal_id` (fails closed if table full)."""
        _validate_id(proposal_id, "proposal_id")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_CREDENTIAL_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer between 1 and {self.MAX_CREDENTIAL_TTL_SECONDS}.")

        nonce = secrets.token_urlsafe(24)
        with self._lock:
            now = self._monotonic_now_locked()
            expired = [n for n, (_, exp, _) in self._challenges.items() if now >= exp]
            for n in expired:
                del self._challenges[n]
            if len(self._challenges) >= self.MAX_ACTIVE_CHALLENGES:
                raise AgentIdentityError("Maximum active unexpired challenge nonces reached.")
            self._challenges[nonce] = (proposal_id, now + ttl_seconds, False)
        return nonce

    def is_challenge_nonce_active(
        self,
        *,
        challenge_nonce: str,
        expected_proposal_id: str,
    ) -> bool:
        """Return True iff `challenge_nonce` exists, matches `expected_proposal_id`, is unexpired, and is unconsumed."""
        try:
            _validate_id(expected_proposal_id, "expected_proposal_id")
            _validate_nonce(challenge_nonce)
        except ValueError:
            return False

        with self._lock:
            now = self._monotonic_now_locked()
            chall = self._challenges.get(challenge_nonce)
            if chall is None:
                return False
            chall_prop, chall_exp, already_consumed = chall
            return (not already_consumed) and (now < chall_exp) and (chall_prop == expected_proposal_id)

    def consume_challenge_nonce(
        self,
        *,
        expected_challenge_nonce: str,
        expected_proposal_id: str,
    ) -> None:
        """Atomically burn a one-time ceremony challenge nonce upon quorum release approval."""
        try:
            _validate_id(expected_proposal_id, "expected_proposal_id")
            _validate_nonce(expected_challenge_nonce)
        except ValueError as exc:
            raise AgentIdentityError(str(exc)) from exc

        with self._lock:
            now = self._monotonic_now_locked()
            chall = self._challenges.get(expected_challenge_nonce)
            if chall is None:
                raise AgentIdentityError("Unknown challenge_nonce.")
            chall_prop, chall_exp, already_consumed = chall
            if now >= chall_exp or chall_prop != expected_proposal_id:
                raise AgentIdentityError("Challenge nonce expired or bound to a different proposal_id.")
            if already_consumed:
                raise AgentIdentityError("Challenge nonce has already been consumed by an approved ceremony.")
            self._challenges[expected_challenge_nonce] = (chall_prop, chall_exp, True)

    def issue_credential(
        self,
        *,
        agent_id: str,
        role: SwarmRole,
        ttl_seconds: int = 300,
    ) -> AgentSigningCredential:
        """Issue an isolated HKDF-SHA512 credential permanently bound to `(agent_id, role)`."""
        _validate_id(agent_id, "agent_id")
        if not isinstance(role, SwarmRole):
            raise TypeError("role must be a SwarmRole.")
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_CREDENTIAL_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer between 1 and {self.MAX_CREDENTIAL_TTL_SECONDS}.")

        canon_id = agent_id.lower()
        with self._lock:
            now = self._monotonic_now_locked()
            if canon_id in self._revoked_agents:
                raise AgentIdentityError(f"Agent '{agent_id}' is revoked and cannot receive credentials.")

            bound_role = self._permanent_roles.get(canon_id)
            if bound_role is not None:
                if bound_role != role:
                    raise AgentIdentityError(
                        f"Agent '{agent_id}' is permanently bound to role '{bound_role.value}', cannot re-bind to '{role.value}'."
                    )
            else:
                if len(self._permanent_roles) >= self.MAX_ISSUED_AGENTS:
                    raise AgentIdentityError("Maximum permanently registered agent identities reached.")
                self._permanent_roles[canon_id] = role

            epoch = self._current_epoch
            expires_at = math.ceil(now) + ttl_seconds
            prev_max_exp = self._max_issued_expires_at.get(canon_id, 0)
            self._max_issued_expires_at[canon_id] = max(prev_max_exp, expires_at)

            derived = _derive_agent_subkey(
                root_secret=self._root_secret,
                canonical_agent_id=canon_id,
                role=role,
                epoch=epoch,
            )

        return AgentSigningCredential(
            agent_id=agent_id,
            role=role,
            epoch=epoch,
            expires_at=expires_at,
            derived_key=derived,
        )

    def verify_agent_attestation(
        self,
        *,
        signed_attestation: str,
        expected_proposal_id: str,
        expected_challenge_nonce: str,
        reject_consumed: bool = False,
    ) -> VerifiedAgentAttestation:
        """Cryptographically verify per-agent isolated MAC, canonical header, role binding, epoch, expiry, and nonce."""
        if not isinstance(reject_consumed, bool):
            raise TypeError("reject_consumed must be a bool.")
        try:
            _validate_id(expected_proposal_id, "expected_proposal_id")
            _validate_nonce(expected_challenge_nonce)
        except ValueError as exc:
            raise AgentIdentityError(str(exc)) from exc

        if not isinstance(signed_attestation, str) or not signed_attestation or not signed_attestation.isascii():
            raise AgentIdentityError("Signed attestation must be a non-empty ASCII string.")

        parts = signed_attestation.split(".")
        if len(parts) != 3 or parts[0] != "asig1" or not parts[1] or not parts[2]:
            raise AgentIdentityError("Malformed asig1 attestation envelope.")

        _, b64_header, b64_mac = parts

        def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            obj: dict[str, object] = {}
            for k, v in pairs:
                if k in obj:
                    raise AgentIdentityError(f"Duplicate JSON key '{k}' in asig1 header.")
                obj[k] = v
            return obj

        try:
            padded_hdr = b64_header + "=" * (-len(b64_header) % 4)
            raw_hdr = base64.urlsafe_b64decode(padded_hdr.encode("ascii"))
            if base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii") != b64_header:
                raise AgentIdentityError("Non-canonical base64url header encoding.")
            doc = json.loads(raw_hdr.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
        except AgentIdentityError:
            raise
        except Exception as exc:
            raise AgentIdentityError("Malformed attestation header JSON.") from exc

        if not isinstance(doc, dict) or set(doc.keys()) != _EXPECTED_HEADER_KEYS:
            raise AgentIdentityError("Attestation header contains unexpected or missing fields.")

        # Enforce strict canonical compact sorted JSON serialization (blocks whitespace malleability)
        canonical_hdr_bytes = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if canonical_hdr_bytes != raw_hdr:
            raise AgentIdentityError("Non-canonical JSON formatting in attestation header.")

        agent_id = doc.get("agent_id")
        role_val = doc.get("role")
        verdict_val = doc.get("verdict")
        epoch = doc.get("epoch")
        expires_at = doc.get("expires_at")
        proposal_id = doc.get("proposal_id")
        artifact_sha256 = doc.get("artifact_sha256")
        proof_bundle_sha256 = doc.get("proof_bundle_sha256")
        challenge_nonce = doc.get("challenge_nonce")
        b64_summary = doc.get("b64_summary")

        if (
            not isinstance(agent_id, str)
            or not _ID_RE.match(agent_id)
            or role_val not in {r.value for r in SwarmRole}
            or verdict_val not in {v.value for v in AttestationVerdict}
            or not _is_strict_int(epoch)
            or epoch <= 0
            or not _is_strict_int(expires_at)
            or expires_at <= 0
            or not isinstance(proposal_id, str)
            or not _ID_RE.match(proposal_id)
            or not _is_canonical_sha256_hex(artifact_sha256)
            or not _is_canonical_sha256_hex(proof_bundle_sha256)
            or not isinstance(challenge_nonce, str)
            or not _NONCE_RE.match(challenge_nonce)
            or not isinstance(b64_summary, str)
            or not b64_summary
            or not b64_summary.isascii()
        ):
            raise AgentIdentityError("Invalid field types inside attestation header.")
        assert isinstance(artifact_sha256, str) and isinstance(proof_bundle_sha256, str)

        canon_id = agent_id.lower()
        role_enum = SwarmRole(role_val)
        verdict_enum = AttestationVerdict(verdict_val)

        with self._lock:
            now = self._monotonic_now_locked()
            if canon_id in self._revoked_agents:
                raise AgentIdentityError(f"Agent '{agent_id}' has been revoked.")
            if epoch < self._min_accepted_epoch or epoch > self._current_epoch:
                raise AgentIdentityError(f"Attestation epoch {epoch} outside accepted range.")

            bound_role = self._permanent_roles.get(canon_id)
            max_exp = self._max_issued_expires_at.get(canon_id)
            if bound_role is None or max_exp is None:
                raise AgentIdentityError(f"Unknown or unissued agent identity '{agent_id}'.")
            if bound_role != role_enum:
                raise AgentIdentityError(f"Role mismatch for agent '{agent_id}'.")
            if now >= expires_at or expires_at > max_exp:
                raise AgentIdentityError("Agent credential expired or tampered expiration.")

            chall = self._challenges.get(expected_challenge_nonce)
            if chall is None:
                raise AgentIdentityError("Unknown or expired challenge_nonce.")
            chall_prop, chall_exp, already_consumed = chall
            if now >= chall_exp or chall_prop != expected_proposal_id:
                raise AgentIdentityError("Challenge nonce expired or bound to a different proposal_id.")
            if reject_consumed and already_consumed:
                raise AgentIdentityError("Challenge nonce has already been consumed.")

            expected_subkey = _derive_agent_subkey(
                root_secret=self._root_secret,
                canonical_agent_id=canon_id,
                role=role_enum,
                epoch=epoch,
            )

        if not hmac.compare_digest(proposal_id.encode("ascii"), expected_proposal_id.encode("ascii")):
            raise AgentIdentityError("Attestation proposal_id mismatch.")
        if not hmac.compare_digest(challenge_nonce.encode("ascii"), expected_challenge_nonce.encode("ascii")):
            raise AgentIdentityError("Attestation challenge_nonce mismatch.")

        sig_input = _canonical_statement_signing_input(
            b64_header=b64_header,
            canonical_agent_id=canon_id,
            role_val=role_val,
            epoch=epoch,
            expires_at=expires_at,
            proposal_id=proposal_id,
            verdict_val=verdict_val,
            artifact_sha256=artifact_sha256,
            proof_bundle_sha256=proof_bundle_sha256,
            challenge_nonce=challenge_nonce,
            b64_summary=b64_summary,
        )
        expected_mac = hmac.new(expected_subkey, sig_input, hashlib.sha512).digest()
        expected_b64_mac = base64.urlsafe_b64encode(expected_mac).rstrip(b"=")

        if not hmac.compare_digest(expected_b64_mac, b64_mac.encode("ascii")):
            raise AgentIdentityError("Per-agent cryptographic signature verification failed.")

        try:
            padded_sum = b64_summary + "=" * (-len(b64_summary) % 4)
            raw_sum = base64.urlsafe_b64decode(padded_sum.encode("ascii"))
            if base64.urlsafe_b64encode(raw_sum).rstrip(b"=").decode("ascii") != b64_summary:
                raise AgentIdentityError("Non-canonical summary encoding.")
            summary_text = raw_sum.decode("utf-8")
        except AgentIdentityError:
            raise
        except Exception as exc:
            raise AgentIdentityError("Malformed summary payload.") from exc

        if "\x00" in summary_text or len(summary_text.strip()) < 10 or len(summary_text) > AgentSigningCredential.MAX_SUMMARY_CHARS:
            raise AgentIdentityError("Invalid summary text bounds.")

        return VerifiedAgentAttestation(
            agent_id=agent_id,
            canonical_agent_id=canon_id,
            role=role_enum,
            verdict=verdict_enum,
            epoch=epoch,
            expires_at=expires_at,
            proposal_id=proposal_id,
            artifact_sha256=artifact_sha256,
            proof_bundle_sha256=proof_bundle_sha256,
            challenge_nonce=challenge_nonce,
            evidence_summary=summary_text,
        )
