"""SLSA-Style Governance Artifact Provenance Signer & Verifier.

Protects critical governance files (`AGENTS.md`, `.github/workflows/*.yml`,
`scripts/*_gate.py`, `PROOF_BUNDLE.json`) against silent tampering, deletion,
symlink substitution, or unauthorized workflow/pycache injection by patient attackers.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path, PurePosixPath

from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError


PROVENANCE_PURPOSE = "provenance:governance-manifest-v1"
_HEX_DIGITS = frozenset("0123456789abcdef")


class ProvenanceTamperError(PermissionError):
    """Raised when a governed file or directory fails cryptographic provenance verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_rel_posix_path(raw: object) -> bool:
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return False
    if raw.startswith(("/", "./", "~")) or "\\" in raw or "\x00" in raw:
        return False
    norm = PurePosixPath(raw)
    if ".." in norm.parts or "." in norm.parts:
        return False
    return norm.as_posix() == raw


def _resolve_regular_repo_file(repo_root: Path, rel_posix: str) -> Path:
    """Verify `rel_posix` and every ancestor inside `repo_root` is a real non-symlink entry."""
    if not _is_canonical_rel_posix_path(rel_posix):
        raise ProvenanceTamperError(f"Non-canonical relative artifact path: {rel_posix!r}")

    resolved_root = repo_root.resolve()
    cur = resolved_root
    for part in PurePosixPath(rel_posix).parts:
        cur = cur / part
        if not cur.exists():
            raise ProvenanceTamperError(f"Governed artifact missing: '{rel_posix}'.")
        if cur.is_symlink():
            raise ProvenanceTamperError(f"Symlink forbidden in governed path: '{rel_posix}'.")

    resolved_target = cur.resolve()
    if not resolved_target.is_relative_to(resolved_root) or not resolved_target.is_file():
        raise ProvenanceTamperError(f"Governed path is not a regular file inside repo_root: '{rel_posix}'.")
    return resolved_target


@dataclass(frozen=True)
class ArtifactDigestRecord:
    rel_path: str
    sha256: str
    size_bytes: int


class GovernanceProvenanceVerifier:
    """Seals and verifies cryptographic SHA-256 provenance manifests via `CryptoAgileKeyRing`."""

    def __init__(self, keyring: CryptoAgileKeyRing) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        self._keyring = keyring

    @staticmethod
    def compute_file_record(repo_root: Path, rel_posix: str) -> ArtifactDigestRecord:
        target = _resolve_regular_repo_file(repo_root, rel_posix)
        raw = target.read_bytes()
        return ArtifactDigestRecord(
            rel_path=rel_posix,
            sha256=hashlib.sha256(raw).hexdigest(),
            size_bytes=len(raw),
        )

    def sign_manifest(
        self,
        *,
        repo_root: Path,
        rel_paths: Iterable[str],
    ) -> str:
        if not isinstance(repo_root, Path):
            raise TypeError("repo_root must be a Path.")
        if isinstance(rel_paths, (str, bytes)):
            raise TypeError("rel_paths must be an iterable of path strings, not a bare string.")

        path_list = list(rel_paths)
        if not path_list:
            raise ValueError("rel_paths must be non-empty.")

        records: dict[str, dict[str, object]] = {}
        for rel in path_list:
            if not isinstance(rel, str):
                raise TypeError("All rel_paths entries must be strings.")
            if rel in records:
                raise ValueError(f"Duplicate path in provenance manifest: '{rel}'.")
            rec = self.compute_file_record(repo_root, rel)
            records[rec.rel_path] = {
                "sha256": rec.sha256,
                "size_bytes": rec.size_bytes,
            }

        payload_bytes = json.dumps(
            {
                "artifacts": records,
                "schema": "slsa-lite-governance-v1",
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return self._keyring.seal(payload=payload_bytes, purpose=PROVENANCE_PURPOSE)

    def verify_manifest(
        self,
        *,
        sealed_manifest: str,
        repo_root: Path,
        required_paths: Iterable[str] = (),
        governed_directories: Iterable[str] = (),
    ) -> tuple[ArtifactDigestRecord, ...]:
        """Verify cryptographic signature, exact file hashes/sizes, required files, and zero shadow files."""
        if not isinstance(repo_root, Path):
            raise TypeError("repo_root must be a Path.")
        if isinstance(required_paths, (str, bytes)) or isinstance(governed_directories, (str, bytes)):
            raise TypeError("required_paths and governed_directories must not be bare strings.")

        try:
            raw_bytes = self._keyring.open(envelope=sealed_manifest, expected_purpose=PROVENANCE_PURPOSE)
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProvenanceTamperError(f"Provenance envelope verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "slsa-lite-governance-v1":
            raise ProvenanceTamperError("Invalid provenance manifest schema.")

        artifacts = doc.get("artifacts")
        if not isinstance(artifacts, dict) or not artifacts:
            raise ProvenanceTamperError("Provenance manifest contains no artifacts.")

        verified_records: list[ArtifactDigestRecord] = []
        attested_paths: set[str] = set()

        for rel_path, meta in sorted(artifacts.items()):
            if not _is_canonical_rel_posix_path(rel_path) or not isinstance(meta, dict):
                raise ProvenanceTamperError(f"Malformed artifact entry in manifest: {rel_path!r}")
            expected_sha = meta.get("sha256")
            expected_size = meta.get("size_bytes")
            if (
                not isinstance(expected_sha, str)
                or len(expected_sha) != 64
                or not all(c in _HEX_DIGITS for c in expected_sha)
                or not _is_strict_int(expected_size)
                or expected_size < 0
            ):
                raise ProvenanceTamperError(f"Invalid digest/size metadata for '{rel_path}'.")

            live_rec = self.compute_file_record(repo_root, rel_path)
            if live_rec.size_bytes != expected_size:
                raise ProvenanceTamperError(
                    f"Size mismatch for '{rel_path}': expected {expected_size}, found {live_rec.size_bytes}."
                )
            if not hmac.compare_digest(live_rec.sha256.encode("ascii"), expected_sha.encode("ascii")):
                raise ProvenanceTamperError(f"SHA-256 digest mismatch for '{rel_path}'.")

            attested_paths.add(rel_path)
            verified_records.append(live_rec)

        for req in required_paths:
            if not _is_canonical_rel_posix_path(req):
                raise ProvenanceTamperError(f"Invalid required_path: {req!r}")
            if req not in attested_paths:
                raise ProvenanceTamperError(f"Required governed file '{req}' missing from provenance manifest.")

        # Detect unattested shadow files (including inside `__pycache__`!) in governed directories
        resolved_root = repo_root.resolve()
        for gov_dir_rel in governed_directories:
            if not _is_canonical_rel_posix_path(gov_dir_rel):
                raise ProvenanceTamperError(f"Invalid governed_directory path: {gov_dir_rel!r}")

            cur = resolved_root
            for part in PurePosixPath(gov_dir_rel).parts:
                cur = cur / part
                if not cur.exists():
                    raise ProvenanceTamperError(f"Governed directory missing: '{gov_dir_rel}'.")
                if cur.is_symlink():
                    raise ProvenanceTamperError(f"Symlinked governed directory forbidden: '{gov_dir_rel}'.")
            if not cur.is_dir():
                raise ProvenanceTamperError(f"Governed directory is not a directory: '{gov_dir_rel}'.")

            stack = [cur]
            while stack:
                d = stack.pop()
                for child in sorted(d.iterdir()):
                    rel_child = child.relative_to(resolved_root).as_posix()
                    if child.is_symlink():
                        raise ProvenanceTamperError(f"Unauthorized symlink inside governed directory: '{rel_child}'.")
                    if child.is_dir():
                        if d.name == "__pycache__":
                            raise ProvenanceTamperError(
                                f"Nested directory forbidden inside __pycache__: '{rel_child}'."
                            )
                        stack.append(child)
                    elif child.is_file():
                        # Inside `__pycache__`, only regular `.pyc` bytecode cache files are tolerated;
                        # any `.py`, `.sh`, or other shadow artifact is flagged immediately!
                        if d.name == "__pycache__" and child.suffix == ".pyc":
                            continue
                        if rel_child not in attested_paths:
                            raise ProvenanceTamperError(
                                f"Unattested shadow file detected in governed directory: '{rel_child}'."
                            )
                    else:
                        raise ProvenanceTamperError(
                            f"Special non-regular filesystem object forbidden in governed directory: '{rel_child}'."
                        )

        return tuple(verified_records)
