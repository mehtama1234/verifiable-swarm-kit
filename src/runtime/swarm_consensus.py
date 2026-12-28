"""Multi-Agent Swarm Delegation Attenuation & BFT Separation-of-Powers Quorum Gate.

Solves two core multi-agent swarm failure modes:
1. `AttenuatedDelegationAuthority`: Prevents privilege escalation and sub-swarm
   budget amplification when a parent agent spawns parallel subagents—enforcing
   monotonic scope subsetting, sub-second-safe `<= parent_exp` TTL clamping,
   atomic parent-budget carving, bounded tree depth/fan-out, and both cascading
   and out-of-band `PolicyEngine` ancestor revocation checks.
2. `VerificationQuorumGate`: Cryptographically enforces North Star Separation of
   Powers across `BUILDER`, `INDEPENDENT_VERIFIER`, and `ADVERSARIAL_REDTEAM`
   swarms—blocking case-variant Sybil self-approval, TOCTOU artifact/proof-bundle
   swaps, volumetric batch floods, and granting highest-precedence unconditional
   security veto on any target-bound `REJECT` attestation.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
import hmac
import json
import math
import re
import threading
import time
from typing import Callable

from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


QUORUM_ATTESTATION_PURPOSE = "quorum:role-attestation-v1"
QUORUM_CERTIFICATE_PURPOSE = "quorum:release-certificate-v1"
_HEX_DIGITS = frozenset("0123456789abcdef")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_clean_utf8(value: object, name: str, *, min_len: int = 1, max_len: int = 256) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string.")
    stripped = value.strip()
    if len(stripped) < min_len or len(value) > max_len or "\x00" in value:
        raise ValueError(f"{name} length must be between {min_len} and {max_len} without null bytes.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return value


def _validate_identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{name} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


class SwarmConsensusError(PermissionError):
    """Base error for delegation attenuation or verification quorum violations."""


class DelegationAttenuationError(SwarmConsensusError):
    """Raised when a child delegation attempts to escalate scope, TTL, depth, or budget."""


class QuorumVetoError(SwarmConsensusError):
    """Raised when any Verifier or Red-Team agent issues a REJECT veto."""


class QuorumSybilError(SwarmConsensusError):
    """Raised when a single agent identity attempts to sign multiple roles or duplicate votes."""


class QuorumThresholdError(SwarmConsensusError):
    """Raised when required distinct Builder, Verifier, or Red-Team approvals are missing."""


class QuorumDigestMismatchError(SwarmConsensusError):
    """Raised when an attestation does not match the target proposal, artifact, or proof digest."""


@dataclass
class _GrantNode:
    token_id: str
    root_id: str
    parent_id: str | None
    tenant_id: str
    subject: str
    scopes: frozenset[str]
    expires_at: int
    depth: int
    initial_budget_micros: int
    remaining_budget_micros: int
    revoked: bool = False
    children: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DelegatedGrant:
    token: str
    token_id: str
    parent_token_id: str | None
    tenant_id: str
    subject: str
    scopes: frozenset[str]
    expires_at: int
    depth: int
    budget_micros: int


class AttenuatedDelegationAuthority:
    """Thread-safe hierarchical capability & micro-dollar budget attenuation tree."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        clock: Callable[[], float] | None = None,
        max_delegation_depth: int = 4,
        max_grants_per_root: int = 128,
        max_tracked_roots: int = 512,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not _is_strict_int(max_delegation_depth) or max_delegation_depth <= 0 or max_delegation_depth > 16:
            raise ValueError("max_delegation_depth must be an integer between 1 and 16.")
        if not _is_strict_int(max_grants_per_root) or max_grants_per_root < 2:
            raise ValueError("max_grants_per_root must be an integer >= 2.")
        if not _is_strict_int(max_tracked_roots) or max_tracked_roots <= 0:
            raise ValueError("max_tracked_roots must be a positive integer.")

        self._policy = policy_engine
        self._clock: Callable[[], float] = time.time if clock is None else clock
        self._max_depth = max_delegation_depth
        self._max_per_root = max_grants_per_root
        self._max_roots = max_tracked_roots

        self._lock = threading.Lock()
        self._last_clock: float | None = None
        self._nodes: dict[str, _GrantNode] = {}
        self._root_counts: dict[str, int] = {}

    def is_delegated_token(self, token_id: str) -> bool:
        """Return True if `token_id` is tracked in this attenuated delegation authority."""
        if not isinstance(token_id, str) or not token_id:
            return False
        with self._lock:
            return token_id in self._nodes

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

    def _verify_lineage_active_locked(self, leaf_node: _GrantNode) -> None:
        """Walk leaf -> parent -> ... -> root checking both internal and out-of-band PolicyEngine revocations."""
        cursor: _GrantNode | None = leaf_node
        while cursor is not None:
            if cursor.revoked or self._policy.is_token_revoked(cursor.token_id):
                cursor.revoked = True
                raise AuthorizationError(f"Grant '{cursor.token_id}' in delegation chain is revoked.")
            cursor = self._nodes.get(cursor.parent_id) if cursor.parent_id is not None else None

    def _evict_expired_roots_locked(self, now: float) -> None:
        expired_roots = [
            rid
            for rid in list(self._root_counts.keys())
            if rid in self._nodes and now >= self._nodes[rid].expires_at
        ]
        for rid in expired_roots:
            stack = [rid]
            while stack:
                cur = stack.pop()
                node = self._nodes.pop(cur, None)
                if node is not None:
                    stack.extend(node.children)
            self._root_counts.pop(rid, None)

    def create_root_grant(
        self,
        *,
        subject: str,
        tenant_id: str,
        scopes: set[str] | frozenset[str],
        ttl_seconds: int,
        token_id: str,
        budget_micros: int,
    ) -> DelegatedGrant:
        _validate_clean_utf8(subject, "subject", max_len=128)
        _validate_clean_utf8(tenant_id, "tenant_id", max_len=128)
        _validate_identifier(token_id, "token_id")
        if not _is_strict_int(budget_micros) or budget_micros <= 0:
            raise ValueError("budget_micros must be a positive integer.")
        if not isinstance(scopes, (set, frozenset)) or not scopes:
            raise ValueError("scopes must be a non-empty set or frozenset.")

        frozen_scopes = frozenset(scopes)

        with self._lock:
            now = self._monotonic_now_locked()
            self._evict_expired_roots_locked(now)
            if token_id in self._nodes:
                raise ValueError(f"Grant token_id '{token_id}' already exists.")
            if len(self._root_counts) >= self._max_roots:
                raise DelegationAttenuationError("Maximum active root delegation trees reached.")

            token = self._policy.mint_scoped_token(
                subject=subject,
                tenant_id=tenant_id,
                scopes=frozen_scopes,
                ttl_seconds=ttl_seconds,
                token_id=token_id,
            )
            claims = self._policy.authenticate_tenant(
                token=token,
                expected_tenant_id=tenant_id,
            )

            node = _GrantNode(
                token_id=token_id,
                root_id=token_id,
                parent_id=None,
                tenant_id=tenant_id,
                subject=subject,
                scopes=claims.scopes,
                expires_at=claims.expires_at,
                depth=0,
                initial_budget_micros=budget_micros,
                remaining_budget_micros=budget_micros,
            )
            self._nodes[token_id] = node
            self._root_counts[token_id] = 1

        return DelegatedGrant(
            token=token,
            token_id=token_id,
            parent_token_id=None,
            tenant_id=tenant_id,
            subject=subject,
            scopes=claims.scopes,
            expires_at=claims.expires_at,
            depth=0,
            budget_micros=budget_micros,
        )

    def delegate_subagent(
        self,
        *,
        parent_token: str,
        expected_tenant_id: str,
        child_subject: str,
        child_token_id: str,
        requested_scopes: set[str] | frozenset[str],
        requested_ttl_seconds: int,
        carved_budget_micros: int,
    ) -> DelegatedGrant:
        """Mint an attenuated child token with strict subset scopes, clamped TTL, and carved parent budget."""
        _validate_clean_utf8(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_utf8(child_subject, "child_subject", max_len=128)
        _validate_identifier(child_token_id, "child_token_id")
        if not isinstance(requested_scopes, (set, frozenset)) or not requested_scopes:
            raise DelegationAttenuationError("requested_scopes must be a non-empty set or frozenset.")
        if any(not isinstance(s, str) or not s or "*" in s for s in requested_scopes):
            raise DelegationAttenuationError("Invalid or wildcard scope in requested_scopes.")
        if not _is_strict_int(requested_ttl_seconds) or requested_ttl_seconds <= 0:
            raise DelegationAttenuationError("requested_ttl_seconds must be a positive integer.")
        if not _is_strict_int(carved_budget_micros) or carved_budget_micros <= 0:
            raise DelegationAttenuationError("carved_budget_micros must be a positive integer.")

        frozen_req_scopes = frozenset(requested_scopes)

        # Authenticate parent token signature, expiry, revocation & tenant isolation FIRST (hash-order independent!)
        parent_claims = self._policy.authenticate_tenant(
            token=parent_token,
            expected_tenant_id=expected_tenant_id,
        )

        # Deterministic scope-attenuation check regardless of PYTHONHASHSEED
        if not frozen_req_scopes.issubset(parent_claims.scopes):
            escalated = sorted(frozen_req_scopes - parent_claims.scopes)
            raise DelegationAttenuationError(
                f"Scope escalation blocked: child requested scopes not held by parent: {escalated}"
            )

        with self._lock:
            if child_token_id in self._nodes:
                raise DelegationAttenuationError(f"Child token_id '{child_token_id}' already exists.")

            parent_node = self._nodes.get(parent_claims.token_id)
            if parent_node is None:
                raise DelegationAttenuationError("Parent token is not registered in delegation authority.")

            # Verify parent AND every ancestor up to root is active (catches out-of-band PolicyEngine revocations)
            self._verify_lineage_active_locked(parent_node)

            next_depth = parent_node.depth + 1
            if next_depth > self._max_depth:
                raise DelegationAttenuationError(
                    f"Delegation depth {next_depth} exceeds max_delegation_depth ({self._max_depth})."
                )

            root_id = parent_node.root_id
            if self._root_counts.get(root_id, 0) >= self._max_per_root:
                raise DelegationAttenuationError(
                    f"Delegation fan-out exceeds max_grants_per_root ({self._max_per_root})."
                )

            now = self._monotonic_now_locked()
            # Use math.ceil(now) so sub-second fractional time never overestimates remaining whole seconds
            max_allowed_ttl = parent_node.expires_at - math.ceil(now)
            if max_allowed_ttl <= 0:
                raise AuthorizationError("Parent grant has expired or has <1s remaining.")
            if requested_ttl_seconds > max_allowed_ttl:
                raise DelegationAttenuationError(
                    f"TTL escalation blocked: requested {requested_ttl_seconds}s > parent remaining {max_allowed_ttl}s."
                )

            if carved_budget_micros > parent_node.remaining_budget_micros:
                raise DelegationAttenuationError(
                    f"Sub-swarm budget amplification blocked: requested {carved_budget_micros} > "
                    f"parent remaining {parent_node.remaining_budget_micros} micro-dollars."
                )

            child_token = self._policy.mint_scoped_token(
                subject=child_subject,
                tenant_id=parent_node.tenant_id,
                scopes=frozen_req_scopes,
                ttl_seconds=requested_ttl_seconds,
                token_id=child_token_id,
            )
            child_claims = self._policy.authenticate_tenant(
                token=child_token,
                expected_tenant_id=parent_node.tenant_id,
            )
            # Post-mint hard ceiling verification in case a clock ticked across a second boundary during minting
            if child_claims.expires_at > parent_node.expires_at:
                self._policy.revoke_token(child_token_id)
                raise DelegationAttenuationError(
                    "Sub-second clock tick pushed child expiration past parent expiration ceiling."
                )

            parent_node.remaining_budget_micros -= carved_budget_micros
            parent_node.children.append(child_token_id)
            self._nodes[child_token_id] = _GrantNode(
                token_id=child_token_id,
                root_id=root_id,
                parent_id=parent_node.token_id,
                tenant_id=parent_node.tenant_id,
                subject=child_subject,
                scopes=frozen_req_scopes,
                expires_at=child_claims.expires_at,
                depth=next_depth,
                initial_budget_micros=carved_budget_micros,
                remaining_budget_micros=carved_budget_micros,
            )
            self._root_counts[root_id] = self._root_counts.get(root_id, 0) + 1

        return DelegatedGrant(
            token=child_token,
            token_id=child_token_id,
            parent_token_id=parent_claims.token_id,
            tenant_id=parent_claims.tenant_id,
            subject=child_subject,
            scopes=frozen_req_scopes,
            expires_at=child_claims.expires_at,
            depth=next_depth,
            budget_micros=carved_budget_micros,
        )

    def consume_grant_budget(
        self,
        *,
        token: str,
        expected_tenant_id: str,
        required_scope: str,
        cost_micros: int,
    ) -> int:
        """Verify grant & full ancestor chain, atomically deduct `cost_micros`, and return remaining budget."""
        if not _is_strict_int(cost_micros) or cost_micros <= 0:
            raise ValueError("cost_micros must be a positive integer.")

        claims = self._policy.authorize(
            token=token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )

        with self._lock:
            node = self._nodes.get(claims.token_id)
            if node is None:
                raise AuthorizationError("Token is not tracked in delegation authority.")

            self._verify_lineage_active_locked(node)

            if cost_micros > node.remaining_budget_micros:
                raise DelegationAttenuationError(
                    f"Grant '{claims.token_id}' budget exhausted ({node.remaining_budget_micros} < {cost_micros})."
                )
            node.remaining_budget_micros -= cost_micros
            return node.remaining_budget_micros

    def remaining_budget(self, token_id: str) -> int:
        _validate_identifier(token_id, "token_id")
        with self._lock:
            node = self._nodes.get(token_id)
            if node is None:
                raise KeyError(f"Unknown grant token_id '{token_id}'.")
            return node.remaining_budget_micros

    def revoke_cascade(self, token_id: str) -> tuple[str, ...]:
        """Atomically revoke `token_id` and every transitive descendant in `PolicyEngine`."""
        _validate_identifier(token_id, "token_id")
        with self._lock:
            if token_id not in self._nodes:
                raise KeyError(f"Unknown grant token_id '{token_id}'.")
            revoked_ids: list[str] = []
            stack = [token_id]
            visited: set[str] = set()
            while stack:
                cur_id = stack.pop()
                if cur_id in visited:
                    continue
                visited.add(cur_id)
                node = self._nodes.get(cur_id)
                if node is None:
                    continue
                node.revoked = True
                node.remaining_budget_micros = 0
                revoked_ids.append(cur_id)
                self._policy.revoke_token(cur_id)
                for child_id in reversed(node.children):
                    stack.append(child_id)
            return tuple(revoked_ids)


class SwarmRole(str, Enum):
    BUILDER = "BUILDER"
    INDEPENDENT_VERIFIER = "INDEPENDENT_VERIFIER"
    ADVERSARIAL_REDTEAM = "ADVERSARIAL_REDTEAM"


class AttestationVerdict(str, Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"


@dataclass(frozen=True)
class QuorumReleaseDecision:
    proposal_id: str
    artifact_sha256: str
    proof_bundle_sha256: str
    builder_agents: tuple[str, ...]
    verifier_agents: tuple[str, ...]
    redteam_agents: tuple[str, ...]
    sealed_certificate: str


class VerificationQuorumGate:
    """Cryptographic BFT Separation-of-Powers release gate across Builder, Verifier & Red-Team swarms."""

    MAX_ATTESTATIONS_PER_QUORUM = 64

    def __init__(
        self,
        *,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog | None = None,
    ) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if audit_log is not None and not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog or None.")
        self._keyring = keyring
        self._audit = audit_log

    def sign_attestation(
        self,
        *,
        proposal_id: str,
        agent_id: str,
        role: SwarmRole,
        verdict: AttestationVerdict,
        artifact_sha256: str,
        proof_bundle_sha256: str,
        evidence_summary: str,
    ) -> str:
        _validate_identifier(proposal_id, "proposal_id")
        _validate_identifier(agent_id, "agent_id")
        if not isinstance(role, SwarmRole):
            raise TypeError("role must be a SwarmRole.")
        if not isinstance(verdict, AttestationVerdict):
            raise TypeError("verdict must be an AttestationVerdict.")
        if not _is_canonical_sha256_hex(artifact_sha256):
            raise ValueError("artifact_sha256 must be canonical 64-char lowercase hex.")
        if not _is_canonical_sha256_hex(proof_bundle_sha256):
            raise ValueError("proof_bundle_sha256 must be canonical 64-char lowercase hex.")
        _validate_clean_utf8(evidence_summary, "evidence_summary", min_len=10, max_len=512)

        payload = json.dumps(
            {
                "agent_id": agent_id,
                "artifact_sha256": artifact_sha256,
                "evidence_summary": evidence_summary,
                "proof_bundle_sha256": proof_bundle_sha256,
                "proposal_id": proposal_id,
                "role": role.value,
                "schema": "swarm-attestation-v1",
                "verdict": verdict.value,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return self._keyring.seal(payload=payload, purpose=QUORUM_ATTESTATION_PURPOSE)

    def evaluate_quorum(
        self,
        *,
        proposal_id: str,
        expected_artifact_sha256: str,
        expected_proof_bundle_sha256: str,
        sealed_attestations: Sequence[str],
        min_verifiers: int = 1,
        min_redteam: int = 1,
    ) -> QuorumReleaseDecision:
        """Verify cryptographic attestations, distinct agent identities, digest binding, and zero vetoes."""
        _validate_identifier(proposal_id, "proposal_id")
        if not _is_canonical_sha256_hex(expected_artifact_sha256):
            raise ValueError("expected_artifact_sha256 must be canonical 64-char lowercase hex.")
        if not _is_canonical_sha256_hex(expected_proof_bundle_sha256):
            raise ValueError("expected_proof_bundle_sha256 must be canonical 64-char lowercase hex.")
        if not _is_strict_int(min_verifiers) or min_verifiers <= 0:
            raise ValueError("min_verifiers must be a positive integer.")
        if not _is_strict_int(min_redteam) or min_redteam <= 0:
            raise ValueError("min_redteam must be a positive integer.")
        if not isinstance(sealed_attestations, Sequence) or isinstance(sealed_attestations, (str, bytes)):
            raise TypeError("sealed_attestations must be a Sequence of sealed attestation strings.")
        if not sealed_attestations:
            raise QuorumThresholdError("No attestations supplied for quorum evaluation.")
        if len(sealed_attestations) > self.MAX_ATTESTATIONS_PER_QUORUM:
            raise SwarmConsensusError(
                f"Attestation batch ({len(sealed_attestations)}) exceeds MAX_ATTESTATIONS_PER_QUORUM ({self.MAX_ATTESTATIONS_PER_QUORUM})."
            )

        # Pass 1: Cryptographically verify & parse every envelope first so injected noise cannot hide an authentic target REJECT veto
        parsed_docs: list[tuple[str, str, str, str, str, str, str]] = []
        target_vetoes: list[tuple[str, str, str]] = []
        digest_mismatch_detail: str | None = None

        for raw_att in sealed_attestations:
            try:
                decoded = self._keyring.open(envelope=raw_att, expected_purpose=QUORUM_ATTESTATION_PURPOSE)
                doc = json.loads(decoded.decode("utf-8"))
            except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SwarmConsensusError(f"Attestation cryptographic verification failed: {exc}") from exc

            if not isinstance(doc, dict) or doc.get("schema") != "swarm-attestation-v1":
                raise SwarmConsensusError("Malformed attestation schema.")

            att_proposal = doc.get("proposal_id")
            att_agent = doc.get("agent_id")
            att_role = doc.get("role")
            att_verdict = doc.get("verdict")
            att_artifact = doc.get("artifact_sha256")
            att_bundle = doc.get("proof_bundle_sha256")
            att_summary = doc.get("evidence_summary")

            if (
                not isinstance(att_proposal, str)
                or not _ID_RE.match(att_proposal)
                or not isinstance(att_agent, str)
                or not _ID_RE.match(att_agent)
                or att_role not in {r.value for r in SwarmRole}
                or att_verdict not in {v.value for v in AttestationVerdict}
                or not _is_canonical_sha256_hex(att_artifact)
                or not _is_canonical_sha256_hex(att_bundle)
                or not isinstance(att_summary, str)
                or len(att_summary.strip()) < 10
            ):
                raise SwarmConsensusError("Invalid claim types inside attestation.")
            assert isinstance(att_artifact, str) and isinstance(att_bundle, str)

            prop_ok = hmac.compare_digest(att_proposal.encode("ascii"), proposal_id.encode("ascii"))
            art_ok = hmac.compare_digest(att_artifact.encode("ascii"), expected_artifact_sha256.encode("ascii"))
            bun_ok = hmac.compare_digest(att_bundle.encode("ascii"), expected_proof_bundle_sha256.encode("ascii"))

            if prop_ok and art_ok and bun_ok:
                if att_verdict == AttestationVerdict.REJECT.value:
                    target_vetoes.append((att_role, att_agent, att_summary[:160]))
                parsed_docs.append(
                    (att_proposal, att_agent, att_role, att_verdict, att_artifact, att_bundle, att_summary)
                )
            elif digest_mismatch_detail is None:
                if not prop_ok:
                    digest_mismatch_detail = f"Attestation proposal_id mismatch: '{att_proposal}' != '{proposal_id}'."
                elif not art_ok:
                    digest_mismatch_detail = "Attestation artifact_sha256 mismatch (stale or swapped diff)."
                else:
                    digest_mismatch_detail = "Attestation proof_bundle_sha256 mismatch."

        # Priority 1: Unconditional target-bound security veto takes precedence over Sybil/stale noise!
        if target_vetoes:
            role_str, agent_str, why = target_vetoes[0]
            if self._audit is not None:
                self._audit.append(
                    tenant_id="system",
                    actor=agent_str,
                    action="QUORUM_RELEASE_VETOED",
                    details={
                        "proposal_id": proposal_id,
                        "veto_count": len(target_vetoes),
                        "veto_role": role_str,
                    },
                )
            raise QuorumVetoError(f"Release vetoed by {role_str} ('{agent_str}'): {why}")

        # Priority 2: Reject stale or cross-proposal attestations
        if digest_mismatch_detail is not None:
            raise QuorumDigestMismatchError(digest_mismatch_detail)

        # Priority 3: Case-insensitive 1-agent-1-role-1-vote anti-Sybil check
        seen_agents_lower: dict[str, tuple[str, str]] = {}
        builders: list[str] = []
        verifiers: list[str] = []
        redteamers: list[str] = []

        for _, att_agent, att_role, _, _, _, _ in parsed_docs:
            canon_agent = att_agent.lower()
            if canon_agent in seen_agents_lower:
                prev_raw, prev_role = seen_agents_lower[canon_agent]
                raise QuorumSybilError(
                    f"Agent identity '{att_agent}' collides with '{prev_raw}' across roles '{prev_role}' and '{att_role}'."
                )
            seen_agents_lower[canon_agent] = (att_agent, att_role)

            if att_role == SwarmRole.BUILDER.value:
                builders.append(att_agent)
            elif att_role == SwarmRole.INDEPENDENT_VERIFIER.value:
                verifiers.append(att_agent)
            elif att_role == SwarmRole.ADVERSARIAL_REDTEAM.value:
                redteamers.append(att_agent)

        if len(builders) < 1:
            raise QuorumThresholdError("Quorum requires at least 1 BUILDER attestation.")
        if len(verifiers) < min_verifiers:
            raise QuorumThresholdError(
                f"Quorum requires at least {min_verifiers} INDEPENDENT_VERIFIER approval(s), got {len(verifiers)}."
            )
        if len(redteamers) < min_redteam:
            raise QuorumThresholdError(
                f"Quorum requires at least {min_redteam} ADVERSARIAL_REDTEAM approval(s), got {len(redteamers)}."
            )

        sorted_builders = tuple(sorted(builders))
        sorted_verifiers = tuple(sorted(verifiers))
        sorted_redteam = tuple(sorted(redteamers))

        cert_payload = json.dumps(
            {
                "artifact_sha256": expected_artifact_sha256,
                "builder_agents": list(sorted_builders),
                "proof_bundle_sha256": expected_proof_bundle_sha256,
                "proposal_id": proposal_id,
                "redteam_agents": list(sorted_redteam),
                "schema": "quorum-release-certificate-v1",
                "verifier_agents": list(sorted_verifiers),
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        sealed_cert = self._keyring.seal(payload=cert_payload, purpose=QUORUM_CERTIFICATE_PURPOSE)

        if self._audit is not None:
            self._audit.append(
                tenant_id="system",
                actor="verification_quorum_gate",
                action="QUORUM_RELEASE_APPROVED",
                details={
                    "artifact_sha256": expected_artifact_sha256,
                    "builders": list(sorted_builders),
                    "proposal_id": proposal_id,
                    "redteam": list(sorted_redteam),
                    "verifiers": list(sorted_verifiers),
                },
            )

        return QuorumReleaseDecision(
            proposal_id=proposal_id,
            artifact_sha256=expected_artifact_sha256,
            proof_bundle_sha256=expected_proof_bundle_sha256,
            builder_agents=sorted_builders,
            verifier_agents=sorted_verifiers,
            redteam_agents=sorted_redteam,
            sealed_certificate=sealed_cert,
        )

    def verify_release_certificate(
        self,
        *,
        sealed_certificate: str,
        expected_proposal_id: str,
        expected_artifact_sha256: str,
        expected_proof_bundle_sha256: str,
    ) -> dict[str, object]:
        """Downstream deploy-time verification that an artifact passed multi-swarm BFT quorum."""
        _validate_identifier(expected_proposal_id, "expected_proposal_id")
        if not _is_canonical_sha256_hex(expected_artifact_sha256) or not _is_canonical_sha256_hex(
            expected_proof_bundle_sha256
        ):
            raise SwarmConsensusError("Expected digests must be canonical 64-char lowercase hex.")

        try:
            raw = self._keyring.open(envelope=sealed_certificate, expected_purpose=QUORUM_CERTIFICATE_PURPOSE)
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SwarmConsensusError(f"Release certificate verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "quorum-release-certificate-v1":
            raise SwarmConsensusError("Invalid release certificate schema.")

        cert_prop = doc.get("proposal_id")
        cert_art = doc.get("artifact_sha256")
        cert_bun = doc.get("proof_bundle_sha256")
        b_agents = doc.get("builder_agents")
        v_agents = doc.get("verifier_agents")
        rt_agents = doc.get("redteam_agents")

        if (
            not isinstance(cert_prop, str)
            or not _ID_RE.match(cert_prop)
            or not _is_canonical_sha256_hex(cert_art)
            or not _is_canonical_sha256_hex(cert_bun)
            or not isinstance(b_agents, list)
            or not b_agents
            or not isinstance(v_agents, list)
            or not v_agents
            or not isinstance(rt_agents, list)
            or not rt_agents
        ):
            raise SwarmConsensusError("Malformed or incomplete role lists inside release certificate.")
        assert isinstance(cert_art, str) and isinstance(cert_bun, str)

        seen_cert_agents: set[str] = set()
        for role_list in (b_agents, v_agents, rt_agents):
            for agent_name in role_list:
                if not isinstance(agent_name, str) or not _ID_RE.match(agent_name):
                    raise SwarmConsensusError("Invalid agent identifier in release certificate.")
                lowered = agent_name.lower()
                if lowered in seen_cert_agents:
                    raise QuorumSybilError(
                        f"Sybil role overlap detected inside release certificate for '{agent_name}'."
                    )
                seen_cert_agents.add(lowered)

        if not hmac.compare_digest(cert_prop.encode("ascii"), expected_proposal_id.encode("ascii")):
            raise QuorumDigestMismatchError("Certificate proposal_id mismatch.")
        if not hmac.compare_digest(cert_art.encode("ascii"), expected_artifact_sha256.encode("ascii")):
            raise QuorumDigestMismatchError("Certificate artifact_sha256 mismatch.")
        if not hmac.compare_digest(cert_bun.encode("ascii"), expected_proof_bundle_sha256.encode("ascii")):
            raise QuorumDigestMismatchError("Certificate proof_bundle_sha256 mismatch.")

        return doc
