"""Hermetic Signed Release Bundle Builder & Tar-Slip-Proof Air-Gapped Verifier.

Bridges BFT multi-swarm repository verification (`VerificationQuorumGate` &
`verify_release_quorum.py`) to verifiable artifact distribution:
1. Pre-Packaging Gate Enforcement: refuses to package any repository failing
   the AST policy gate, supply-chain gate, Proof-Bundle AST gate, untracked
   module drift check, symlink check, or 3-role BFT `QuorumReleaseDecision`
   certificate verification.
2. Deterministic Bit-for-Bit Reproducible PAX Tar Bundling: packages governed
   files in sorted POSIX path order with zeroed `mtime`/`uid`/`gid`/`uname`/
   `gname`, normalized permissions, per-file SHA-256 digests, and a detached
   `CryptoAgileKeyRing`-sealed `RELEASE_ATTESTATION_PURPOSE` envelope.
3. Authenticate-Before-Parse Offline Verifier: checks archive byte cap, opens
   the detached attestation envelope, checks anti-Sybil 3-role quorum metadata,
   and verifies `archive_sha256` in constant time *before* `tarfile.open` parses
   a single tar header (defeating parser exploits and `.gz`/`.xz` tar-bombs via
   uncompressed `mode="r:"`).
4. Defense-in-Depth Member & Extraction Verification: blocks non-regular tar
   entries (symlinks, hardlinks, devices, FIFOs, directories), duplicate tar
   member shadowing, path traversal, and non-empty/symlinked extraction targets,
   writing verified files exclusively via `O_CREAT | O_EXCL`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from types import MappingProxyType

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from scripts.verify_release_quorum import compute_governed_tree_sha256
from src.runtime.swarm_consensus import (
    QuorumReleaseDecision,
    SwarmConsensusError,
    VerificationQuorumGate,
)
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog


RELEASE_ATTESTATION_PURPOSE = "release:hermetic-bundle-v1"

_VERSION_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX_DIGITS = frozenset("0123456789abcdef")

_PACKAGED_TOP_FILES = ("AGENTS.md", "LICENSE", "PROOF_BUNDLE.json", "README.md", "SECURITY.md", "pyproject.toml")
_PACKAGED_GOVERNED_DIRS = (".github", "src", "scripts", "tests", "requirements")


class ReleaseAttestationError(PermissionError):
    """Base fail-closed exception for hermetic release bundling and verification."""


class ReleaseBundleBuildError(ReleaseAttestationError):
    """Raised when a repository fails pre-packaging gates, symlink checks, or quorum binding."""


class ReleaseBundleVerificationError(ReleaseAttestationError):
    """Raised when an archive or detached attestation fails offline cryptographic or tar-slip checks."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_release_version(version: object) -> str:
    if (
        not isinstance(version, str)
        or len(version) > 64
        or ".." in version
        or not _VERSION_RE.match(version)
    ):
        raise ValueError(
            "release_version must match canonical semver ^v?[0-9]+\\.[0-9]+\\.[0-9]+(?:-[A-Za-z0-9._-]+)?$."
        )
    return version


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    raw = Path(path)
    cur = raw if raw.is_absolute() else (Path.cwd() / raw)
    chain: list[Path] = [cur]
    parent = cur.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        if candidate.exists() or candidate.is_symlink():
            if candidate.is_symlink():
                raise ReleaseAttestationError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _validate_safe_member_path(rel_path: object) -> str:
    if not isinstance(rel_path, str) or not rel_path or len(rel_path) > 256:
        raise ReleaseBundleVerificationError("Invalid or oversized tar member path.")
    if (
        rel_path.startswith(("/", "~", "-"))
        or "\\" in rel_path
        or ";" in rel_path
        or ":" in rel_path
        or any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in rel_path)
    ):
        raise ReleaseBundleVerificationError(f"Unsafe characters or prefix in tar member path '{rel_path}'.")
    if "//" in rel_path:
        raise ReleaseBundleVerificationError(f"Empty '//' segment in tar member path '{rel_path}'.")
    segments = rel_path.split("/")
    if any(seg in ("", ".", "..") or seg == "__pycache__" for seg in segments):
        raise ReleaseBundleVerificationError(f"Traversal or forbidden '__pycache__' segment in '{rel_path}'.")
    return rel_path


def _collect_governed_package_files(safe_root: Path) -> dict[str, bytes]:
    """Collect sorted relative POSIX paths -> raw bytes, rejecting symlinks and rogue __pycache__ files."""
    collected: dict[str, bytes] = {}

    for top_name in _PACKAGED_TOP_FILES:
        top_path = safe_root / top_name
        try:
            st = os.lstat(top_path)
        except FileNotFoundError:
            if top_name in ("AGENTS.md", "PROOF_BUNDLE.json"):
                raise ReleaseBundleBuildError(f"Mandatory governed file missing: {top_name}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ReleaseBundleBuildError(f"Governed top-level path is a symlink or non-regular file: {top_name}")
        collected[top_name] = top_path.read_bytes()

    # Also include top-level pinned requirements*.txt if present
    for entry in sorted(os.listdir(safe_root)):
        if entry.startswith("requirements") and entry.endswith(".txt"):
            req_path = safe_root / entry
            st = os.lstat(req_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ReleaseBundleBuildError(f"Symlink or non-regular requirements file: {entry}")
            _validate_safe_member_path(entry)
            collected[entry] = req_path.read_bytes()

    for gov_dir in _PACKAGED_GOVERNED_DIRS:
        base = safe_root / gov_dir
        try:
            base_st = os.lstat(base)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(base_st.st_mode):
            raise ReleaseBundleBuildError(f"Governed directory '{gov_dir}' is a symlink.")
        if not stat.S_ISDIR(base_st.st_mode):
            raise ReleaseBundleBuildError(f"Governed path '{gov_dir}' is not a directory.")

        for cur_root, dirs, files in os.walk(base, topdown=True, followlinks=False):
            cur_path = Path(cur_root)
            kept_dirs: list[str] = []
            for d in sorted(dirs):
                d_path = cur_path / d
                d_st = os.lstat(d_path)
                if stat.S_ISLNK(d_st.st_mode):
                    raise ReleaseBundleBuildError(f"Symlinked directory forbidden inside release tree: {d_path}")
                if d == "__pycache__":
                    for pyc_root, pyc_dirs, pyc_files in os.walk(d_path, followlinks=False):
                        p_root = Path(pyc_root)
                        for pd in pyc_dirs:
                            if stat.S_ISLNK(os.lstat(p_root / pd).st_mode):
                                raise ReleaseBundleBuildError(f"Symlink inside __pycache__: {p_root / pd}")
                        for pf in pyc_files:
                            pf_path = p_root / pf
                            pf_st = os.lstat(pf_path)
                            if stat.S_ISLNK(pf_st.st_mode) or not pf.endswith(".pyc"):
                                raise ReleaseBundleBuildError(
                                    f"Rogue non-bytecode or symlink file inside __pycache__: {pf_path}"
                                )
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for fname in sorted(files):
                fpath = cur_path / fname
                fst = os.lstat(fpath)
                if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                    raise ReleaseBundleBuildError(f"Symlink or special file forbidden in release tree: {fpath}")
                if fname.endswith((".pyc", ".pyo")):
                    continue
                rel_posix = fpath.relative_to(safe_root).as_posix()
                _validate_safe_member_path(rel_posix)
                collected[rel_posix] = fpath.read_bytes()

    if not collected:
        raise ReleaseBundleBuildError("No governed files collected for release bundle.")
    return dict(sorted(collected.items()))


def _build_deterministic_pax_tar(files_by_rel_path: Mapping[str, bytes]) -> bytes:
    """Assemble a 100% reproducible uncompressed PAX tar archive in sorted path order."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for rel_posix in sorted(files_by_rel_path):
            raw = files_by_rel_path[rel_posix]
            info = tarfile.TarInfo(name=rel_posix)
            info.size = len(raw)
            info.mtime = 0
            info.mode = 0o755 if (rel_posix.startswith("scripts/") and rel_posix.endswith(".py")) else 0o644
            info.type = tarfile.REGTYPE
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.pax_headers = {}
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


@dataclass(frozen=True)
class HermeticReleaseBundle:
    """Deterministic tar archive + `CryptoAgileKeyRing`-sealed detached attestation."""

    release_version: str
    proposal_id: str
    governed_tree_sha256: str
    proof_bundle_sha256: str
    archive_sha256: str
    archive_bytes: bytes
    file_digests: Mapping[str, str]
    builder_agents: tuple[str, ...]
    verifier_agents: tuple[str, ...]
    redteam_agents: tuple[str, ...]
    detached_attestation: str


@dataclass(frozen=True)
class VerifiedReleaseContents:
    """Verified contents and metadata extracted from an attested hermetic release bundle."""

    release_version: str
    proposal_id: str
    governed_tree_sha256: str
    proof_bundle_sha256: str
    archive_sha256: str
    files: Mapping[str, bytes]
    builder_agents: tuple[str, ...]
    verifier_agents: tuple[str, ...]
    redteam_agents: tuple[str, ...]


class HermeticReleaseBundleAttester:
    """Builds and verifies BFT-quorum-bound hermetic release tar bundles."""

    MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
    MAX_BUNDLE_FILES = 4096

    def __init__(
        self,
        *,
        keyring: CryptoAgileKeyRing,
        quorum_gate: VerificationQuorumGate,
        audit_log: TamperEvidentAuditLog | None = None,
    ) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(quorum_gate, VerificationQuorumGate):
            raise TypeError("quorum_gate must be a VerificationQuorumGate.")
        if audit_log is not None and not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog or None.")

        self._keyring = keyring
        self._quorum_gate = quorum_gate
        self._audit = audit_log

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("HermeticReleaseBundleAttester requires an ACTIVE key in CryptoAgileKeyRing.")

    def build_attested_release_bundle(
        self,
        *,
        repo_root: Path,
        release_version: str,
        quorum_decision: QuorumReleaseDecision,
        bundle_rel_path: str = "PROOF_BUNDLE.json",
    ) -> HermeticReleaseBundle:
        """Run all 4 static/drift gates, verify BFT quorum certificate, and seal a deterministic tar bundle."""
        _validate_release_version(release_version)
        if not isinstance(quorum_decision, QuorumReleaseDecision):
            raise TypeError("quorum_decision must be a QuorumReleaseDecision.")
        if not isinstance(bundle_rel_path, str) or bundle_rel_path != "PROOF_BUNDLE.json":
            raise ValueError("bundle_rel_path must be 'PROOF_BUNDLE.json'.")

        self._ensure_active_signing_key()

        safe_root = _check_no_symlink_ancestors(repo_root, "repo_root").resolve()
        safe_bundle = _check_no_symlink_ancestors(safe_root / bundle_rel_path, "bundle_path").resolve()
        if not safe_bundle.is_relative_to(safe_root) or not safe_bundle.is_file():
            raise ReleaseBundleBuildError(f"Missing or invalid PROOF_BUNDLE.json in {safe_root}")

        # 1. Enforce all 4 static & architectural drift gates prior to bundling
        ast_targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
        ast_v = scan_paths(ast_targets)
        if ast_v:
            raise ReleaseBundleBuildError(f"AST policy gate failed at {ast_v[0].path}:{ast_v[0].line} [{ast_v[0].rule}].")

        sc_v = scan_supply_chain(safe_root)
        if sc_v:
            raise ReleaseBundleBuildError(f"Supply-chain gate failed at {sc_v[0].path}:{sc_v[0].line} [{sc_v[0].rule}].")

        pb_v = validate_proof_bundle(safe_bundle, safe_root)
        if pb_v:
            raise ReleaseBundleBuildError(f"Proof-Bundle gate failed [{pb_v[0].field}]: {pb_v[0].detail}")

        drift = detect_untracked_module_drift(safe_root, safe_bundle)
        if drift:
            raise ReleaseBundleBuildError(f"Untracked module drift detected: {drift[0]}")

        # 2. Compute live repository tree digest & proof bundle digest and verify BFT QuorumReleaseDecision
        try:
            live_tree_sha256 = compute_governed_tree_sha256(safe_root)
        except Exception as exc:
            raise ReleaseBundleBuildError(f"Governed tree hash failed: {exc}") from exc
        live_bundle_sha256 = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

        try:
            cert_doc = self._quorum_gate.verify_release_certificate(
                sealed_certificate=quorum_decision.sealed_certificate,
                expected_proposal_id=quorum_decision.proposal_id,
                expected_artifact_sha256=live_tree_sha256,
                expected_proof_bundle_sha256=live_bundle_sha256,
            )
        except (SwarmConsensusError, ValueError) as exc:
            raise ReleaseBundleBuildError(f"BFT quorum certificate verification failed: {exc}") from exc

        # Cross-verify dataclass fields against the cryptographically verified certificate
        if (
            tuple(cert_doc["builder_agents"]) != tuple(quorum_decision.builder_agents)  # type: ignore[arg-type]
            or tuple(cert_doc["verifier_agents"]) != tuple(quorum_decision.verifier_agents)  # type: ignore[arg-type]
            or tuple(cert_doc["redteam_agents"]) != tuple(quorum_decision.redteam_agents)  # type: ignore[arg-type]
            or quorum_decision.artifact_sha256 != live_tree_sha256
            or quorum_decision.proof_bundle_sha256 != live_bundle_sha256
        ):
            raise ReleaseBundleBuildError(
                "QuorumReleaseDecision dataclass fields diverge from sealed BFT release certificate!"
            )

        # 3. Collect governed files & build bit-for-bit reproducible PAX tar archive
        files_map = _collect_governed_package_files(safe_root)
        if len(files_map) > self.MAX_BUNDLE_FILES:
            raise ReleaseBundleBuildError(f"Release file count exceeds MAX_BUNDLE_FILES ({self.MAX_BUNDLE_FILES}).")

        archive_bytes = _build_deterministic_pax_tar(files_map)
        if len(archive_bytes) > self.MAX_ARCHIVE_BYTES:
            raise ReleaseBundleBuildError(f"Release tar archive exceeds MAX_ARCHIVE_BYTES ({self.MAX_ARCHIVE_BYTES}).")

        archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
        file_digests = {path: hashlib.sha256(content).hexdigest() for path, content in files_map.items()}

        b_agents = tuple(str(a) for a in cert_doc["builder_agents"])  # type: ignore[union-attr]
        v_agents = tuple(str(a) for a in cert_doc["verifier_agents"])  # type: ignore[union-attr]
        rt_agents = tuple(str(a) for a in cert_doc["redteam_agents"])  # type: ignore[union-attr]

        attestation_doc = {
            "archive_sha256": archive_sha256,
            "builder_agents": list(b_agents),
            "file_digests": file_digests,
            "governed_tree_sha256": live_tree_sha256,
            "proof_bundle_sha256": live_bundle_sha256,
            "proposal_id": quorum_decision.proposal_id,
            "redteam_agents": list(rt_agents),
            "release_version": release_version,
            "schema": "hermetic-release-attestation-v1",
            "verifier_agents": list(v_agents),
        }
        detached_attestation = self._keyring.seal(
            payload=json.dumps(attestation_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=RELEASE_ATTESTATION_PURPOSE,
        )

        if self._audit is not None:
            self._audit.append(
                tenant_id="system",
                actor="hermetic_release_attester",
                action="HERMETIC_RELEASE_ATTESTED",
                details={
                    "archive_sha256": archive_sha256,
                    "file_count": len(file_digests),
                    "governed_tree_sha256": live_tree_sha256,
                    "proposal_id": quorum_decision.proposal_id,
                    "release_version": release_version,
                },
            )

        return HermeticReleaseBundle(
            release_version=release_version,
            proposal_id=quorum_decision.proposal_id,
            governed_tree_sha256=live_tree_sha256,
            proof_bundle_sha256=live_bundle_sha256,
            archive_sha256=archive_sha256,
            archive_bytes=archive_bytes,
            file_digests=MappingProxyType(file_digests),
            builder_agents=b_agents,
            verifier_agents=v_agents,
            redteam_agents=rt_agents,
            detached_attestation=detached_attestation,
        )

    def verify_release_bundle(
        self,
        *,
        archive_bytes: bytes,
        detached_attestation: str,
        expected_release_version: str,
        expected_proposal_id: str | None = None,
        extract_to_dir: Path | None = None,
    ) -> VerifiedReleaseContents:
        """Verify detached attestation & archive digest BEFORE parsing tar headers; block tar-slip & bombs."""
        if not isinstance(archive_bytes, (bytes, bytearray)):
            raise TypeError("archive_bytes must be bytes (or bytearray).")
        raw_archive = bytes(archive_bytes)
        if len(raw_archive) == 0 or len(raw_archive) > self.MAX_ARCHIVE_BYTES:
            raise ReleaseBundleVerificationError(
                f"Archive size ({len(raw_archive)}B) outside allowed 1..{self.MAX_ARCHIVE_BYTES}B bounds."
            )
        if not isinstance(detached_attestation, str) or not detached_attestation:
            raise ReleaseBundleVerificationError("detached_attestation must be a non-empty string.")
        try:
            _validate_release_version(expected_release_version)
        except ValueError as exc:
            raise ReleaseBundleVerificationError(str(exc)) from exc
        if expected_proposal_id is not None and (
            not isinstance(expected_proposal_id, str) or not _ID_RE.match(expected_proposal_id)
        ):
            raise ReleaseBundleVerificationError("Invalid expected_proposal_id.")

        # Step 1: Authenticate detached attestation via CryptoAgileKeyRing BEFORE parsing tar headers
        try:
            att_raw = self._keyring.open(
                envelope=detached_attestation,
                expected_purpose=RELEASE_ATTESTATION_PURPOSE,
            )
            att_doc = json.loads(att_raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleaseBundleVerificationError(
                f"Detached release attestation cryptographic verification failed: {exc}"
            ) from exc

        if not isinstance(att_doc, dict) or att_doc.get("schema") != "hermetic-release-attestation-v1":
            raise ReleaseBundleVerificationError("Invalid detached release attestation schema.")

        att_ver = att_doc.get("release_version")
        att_prop = att_doc.get("proposal_id")
        att_arch_sha = att_doc.get("archive_sha256")
        att_tree_sha = att_doc.get("governed_tree_sha256")
        att_bun_sha = att_doc.get("proof_bundle_sha256")
        att_files = att_doc.get("file_digests")
        b_agents = att_doc.get("builder_agents")
        v_agents = att_doc.get("verifier_agents")
        rt_agents = att_doc.get("redteam_agents")

        if (
            not isinstance(att_ver, str)
            or not isinstance(att_prop, str)
            or not _ID_RE.match(att_prop)
            or not _is_canonical_sha256_hex(att_arch_sha)
            or not _is_canonical_sha256_hex(att_tree_sha)
            or not _is_canonical_sha256_hex(att_bun_sha)
            or not isinstance(att_files, dict)
            or len(att_files) == 0
            or len(att_files) > self.MAX_BUNDLE_FILES
            or not isinstance(b_agents, list)
            or not b_agents
            or not isinstance(v_agents, list)
            or not v_agents
            or not isinstance(rt_agents, list)
            or not rt_agents
        ):
            raise ReleaseBundleVerificationError("Malformed metadata fields in detached release attestation.")
        assert isinstance(att_arch_sha, str) and isinstance(att_tree_sha, str) and isinstance(att_bun_sha, str)

        # Verify anti-Sybil role disjointness inside attestation metadata
        seen_agents_lower: set[str] = set()
        for role_list in (b_agents, v_agents, rt_agents):
            for agent_id in role_list:
                if not isinstance(agent_id, str) or not _ID_RE.match(agent_id):
                    raise ReleaseBundleVerificationError("Invalid agent identifier in release attestation.")
                low = agent_id.lower()
                if low in seen_agents_lower:
                    raise ReleaseBundleVerificationError(
                        f"Sybil role overlap detected in release attestation for '{agent_id}'."
                    )
                seen_agents_lower.add(low)

        if not hmac.compare_digest(att_ver.encode("utf-8"), expected_release_version.encode("utf-8")):
            raise ReleaseBundleVerificationError(
                f"Release version mismatch: expected '{expected_release_version}', got '{att_ver}'."
            )
        if expected_proposal_id is not None and not hmac.compare_digest(
            att_prop.encode("ascii"), expected_proposal_id.encode("ascii")
        ):
            raise ReleaseBundleVerificationError("Release proposal_id mismatch.")

        validated_expected_digests: dict[str, str] = {}
        for fpath, fdigest in att_files.items():
            safe_rel = _validate_safe_member_path(fpath)
            if not _is_canonical_sha256_hex(fdigest):
                raise ReleaseBundleVerificationError(f"Non-canonical file SHA-256 in attestation for '{safe_rel}'.")
            assert isinstance(fdigest, str)
            validated_expected_digests[safe_rel] = fdigest

        _check_no_file_dir_path_collisions(validated_expected_digests.keys())
        for mandatory_gov_file in ("AGENTS.md", "PROOF_BUNDLE.json"):
            if mandatory_gov_file not in validated_expected_digests:
                raise ReleaseBundleVerificationError(
                    f"Release bundle is missing mandatory governed file '{mandatory_gov_file}'."
                )

        # Step 2: Verify archive_sha256 BEFORE invoking tarfile.open!
        actual_archive_sha256 = hashlib.sha256(raw_archive).hexdigest()
        if not hmac.compare_digest(actual_archive_sha256.encode("ascii"), att_arch_sha.encode("ascii")):
            raise ReleaseBundleVerificationError("Archive SHA-256 digest does not match detached attestation.")

        # Step 3: Uncompressed tar inspection (`mode="r:"` rejects compressed bombs) + tar-slip/bijection guard
        extracted_files: dict[str, bytes] = {}
        cumulative_bytes = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:") as tf:
                for member in tf.getmembers():
                    if (
                        not member.isfile()
                        or member.issym()
                        or member.islnk()
                        or member.isdir()
                        or member.isfifo()
                        or member.ischr()
                        or member.isblk()
                        or member.isdev()
                    ):
                        raise ReleaseBundleVerificationError(
                            f"Non-regular tar entry forbidden (symlink/hardlink/dir/device): '{member.name}'"
                        )
                    safe_name = _validate_safe_member_path(member.name)
                    if safe_name in extracted_files:
                        raise ReleaseBundleVerificationError(
                            f"Duplicate tar member shadowing detected for '{safe_name}'."
                        )
                    if not _is_strict_int(member.size) or member.size < 0:
                        raise ReleaseBundleVerificationError(f"Invalid member size for '{safe_name}'.")
                    cumulative_bytes += member.size
                    if cumulative_bytes > self.MAX_ARCHIVE_BYTES:
                        raise ReleaseBundleVerificationError("Cumulative extracted tar bytes exceed MAX_ARCHIVE_BYTES.")

                    reader = tf.extractfile(member)
                    if reader is None:
                        raise ReleaseBundleVerificationError(f"Unable to read regular tar member '{safe_name}'.")
                    data = reader.read(self.MAX_ARCHIVE_BYTES + 1)
                    if len(data) != member.size:
                        raise ReleaseBundleVerificationError(
                            f"Tar member '{safe_name}' byte length ({len(data)}) != header size ({member.size})."
                        )

                    expected_fsha = validated_expected_digests.get(safe_name)
                    if expected_fsha is None:
                        raise ReleaseBundleVerificationError(
                            f"Unattested extra file '{safe_name}' present in tar archive."
                        )
                    actual_fsha = hashlib.sha256(data).hexdigest()
                    if not hmac.compare_digest(actual_fsha.encode("ascii"), expected_fsha.encode("ascii")):
                        raise ReleaseBundleVerificationError(f"Per-file SHA-256 mismatch for '{safe_name}'.")
                    extracted_files[safe_name] = data
        except ReleaseBundleVerificationError:
            raise
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise ReleaseBundleVerificationError(f"Malformed tar archive stream: {exc}") from exc

        if set(extracted_files.keys()) != set(validated_expected_digests.keys()):
            missing = sorted(set(validated_expected_digests.keys()) - set(extracted_files.keys()))
            raise ReleaseBundleVerificationError(f"Tar archive is missing attested file(s): {missing}")

        _check_no_file_dir_path_collisions(extracted_files.keys())

        # Step 3b: Recompute PROOF_BUNDLE.json SHA-256 and governed_tree_sha256 over extracted files
        # so a forged attestation cannot pair legitimate quorum digests with trojanized archive contents!
        actual_proof_bundle_sha = hashlib.sha256(extracted_files["PROOF_BUNDLE.json"]).hexdigest()
        if not hmac.compare_digest(actual_proof_bundle_sha.encode("ascii"), att_bun_sha.encode("ascii")):
            raise ReleaseBundleVerificationError(
                "Extracted PROOF_BUNDLE.json SHA-256 diverges from attested proof_bundle_sha256!"
            )

        recomputed_tree_sha = _compute_governed_tree_sha256_from_extracted(extracted_files)
        if not hmac.compare_digest(recomputed_tree_sha.encode("ascii"), att_tree_sha.encode("ascii")):
            raise ReleaseBundleVerificationError(
                "Recomputed governed_tree_sha256 over extracted archive diverges from attested governed_tree_sha256!"
            )

        # Step 4: Optional safe extraction into a clean, non-symlinked directory using O_CREAT | O_EXCL
        if extract_to_dir is not None:
            safe_dest = _check_no_symlink_ancestors(extract_to_dir, "extract_to_dir")
            if safe_dest.exists():
                if not safe_dest.is_dir():
                    raise ReleaseBundleVerificationError("extract_to_dir exists and is not a directory.")
                if any(safe_dest.iterdir()):
                    raise ReleaseBundleVerificationError("extract_to_dir must be empty prior to extraction.")
            else:
                safe_dest.mkdir(parents=True, exist_ok=True)
            resolved_dest = safe_dest.resolve()

            nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
            for rel_posix, content in sorted(extracted_files.items()):
                out_file = resolved_dest / rel_posix
                if not out_file.resolve().is_relative_to(resolved_dest):
                    raise ReleaseBundleVerificationError(f"Path escape blocked during extraction: '{rel_posix}'.")
                out_file.parent.mkdir(parents=True, exist_ok=True)
                mode = 0o755 if (rel_posix.startswith("scripts/") and rel_posix.endswith(".py")) else 0o644
                fd = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow_flag, mode)
                try:
                    os.write(fd, content)
                finally:
                    os.close(fd)

        return VerifiedReleaseContents(
            release_version=att_ver,
            proposal_id=att_prop,
            governed_tree_sha256=att_tree_sha,
            proof_bundle_sha256=att_bun_sha,
            archive_sha256=actual_archive_sha256,
            files=MappingProxyType(extracted_files),
            builder_agents=tuple(str(a) for a in b_agents),
            verifier_agents=tuple(str(a) for a in v_agents),
            redteam_agents=tuple(str(a) for a in rt_agents),
        )


def _check_no_file_dir_path_collisions(rel_paths: object) -> None:
    """Reject archives where a regular file path collides with a directory prefix of another file."""
    path_set = set(rel_paths)  # type: ignore[arg-type]
    ancestor_dirs: set[str] = set()
    for rel in path_set:
        parts = str(rel).split("/")
        for idx in range(1, len(parts)):
            ancestor_dirs.add("/".join(parts[:idx]))
    collisions = sorted(path_set & ancestor_dirs)
    if collisions:
        raise ReleaseBundleVerificationError(
            f"File/directory path hierarchy collision in release archive: {collisions[0]!r}"
        )


def _compute_governed_tree_sha256_from_extracted(extracted_files: Mapping[str, bytes]) -> str:
    """Recompute `compute_governed_tree_sha256` directly over extracted archive files."""
    records: list[tuple[str, str]] = []
    for rel_posix, raw_bytes in extracted_files.items():
        if "/" not in rel_posix:
            is_gov = rel_posix in (
                "AGENTS.md",
                "LICENSE",
                "README.md",
                "SECURITY.md",
                "pyproject.toml",
            ) or (
                rel_posix.startswith("requirements") and rel_posix.endswith(".txt")
            )
            if is_gov:
                records.append((rel_posix, hashlib.sha256(raw_bytes).hexdigest()))
        else:
            top_dir = rel_posix.split("/", 1)[0]
            if top_dir in _PACKAGED_GOVERNED_DIRS:
                records.append((rel_posix, hashlib.sha256(raw_bytes).hexdigest()))

    if not records:
        raise ReleaseBundleVerificationError("No governed files present in extracted archive.")
    records.sort(key=lambda item: item[0])
    hasher = hashlib.sha256()
    hasher.update(b"governed-tree-v1\n")
    for rel_posix, sha_hex in records:
        hasher.update(f"{len(rel_posix)}:{rel_posix}={sha_hex}\n".encode("utf-8"))
    return hasher.hexdigest()
