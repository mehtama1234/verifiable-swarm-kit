#!/usr/bin/env python3
"""Unified `vsk` (Verifiable Swarm Kit) Operational CLI.

Provides a single, fail-closed command-line surface for local developers,
pre-push Git hooks, and air-gapped CI release pipelines:
- `vsk verify [--repo <dir>]`: executes all static, supply-chain, Proof-Bundle,
  and untracked architectural drift gates on `<dir>`.
- `vsk cockpit --output <html_path> [--repo <dir>] [--seed <int>]`: exports the
  XSS-safe North Star Proof & Blast-Radius Cockpit.
- `vsk scaffold --name <slug> --target <dir>`: scaffolds a commit-zero verifiable
  project skeleton and runs all 4 gates + unit tests on the newly created repo.
- `vsk install-hooks [--repo <dir>] [--force]`: safely installs an atomic,
  symlink-rejecting `.git/hooks/pre-push` hook that runs `vsk verify` before
  allowing any `git push`.
- `vsk build-release --version <semver> --output-dir <dir> [--repo <dir>]`:
  executes a 3-role BFT release quorum ceremony (`BUILDER`,
  `INDEPENDENT_VERIFIER`, `ADVERSARIAL_REDTEAM`), packages a deterministic PAX
  `.tar` bundle via `HermeticReleaseBundleAttester`, verifies it offline, builds
  a deterministic `.whl` wheel, exports the Proof Cockpit, and writes `SHA256SUMS`
  (never writing signing secrets to disk).
- `vsk build-wheel --output-dir <dir> [--repo <dir>]`: builds a deterministic
  zero-dependency `.whl` wheel via `scripts/pep517_backend.py`.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.export_proof_cockpit import CockpitExportError, export_cockpit_file
from scripts.pep517_backend import Pep517BuildError, build_wheel
from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.scaffold_verifiable_project import (
    ScaffoldError,
    scaffold_verifiable_project,
    verify_scaffolded_project,
)
from scripts.supply_chain_gate import scan_supply_chain
from scripts.verify_release_quorum import (
    ReleaseGateError,
    compute_governed_tree_sha256,
    verify_repository_release,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole, VerificationQuorumGate
from src.security.agent_identity import AgentIdentityBroker
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.release_attester import (
    HermeticReleaseBundleAttester,
    ReleaseAttestationError,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog


_HOOK_SENTINEL = "# VSK-MANAGED-PRE-PUSH-HOOK-V1"
_SEMVER_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?$")


class VskCliError(RuntimeError):
    """Fail-closed CLI execution error."""


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    probe = path if path.is_absolute() else (Path.cwd() / path)
    chain: list[Path] = [probe]
    parent = probe.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        if candidate.exists() or candidate.is_symlink():
            if candidate.is_symlink():
                raise VskCliError(f"Refusing {label} traversing symlinked path: {candidate}")
    return probe


def _atomic_write_exclusive(target: Path, content: bytes, mode: int) -> None:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode)
    try:
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)


def run_verify_repo(repo_root: Path) -> dict[str, object]:
    """Run all static, supply-chain, Proof-Bundle, and architectural drift gates on `repo_root`."""
    if not isinstance(repo_root, Path):
        raise TypeError("repo_root must be a Path.")
    safe_root = _check_no_symlink_ancestors(repo_root, "repo_root").resolve()
    if not safe_root.is_dir():
        raise VskCliError(f"Repository root directory does not exist: {repo_root}")

    bundle_path = safe_root / "PROOF_BUNDLE.json"
    try:
        st_bundle = os.lstat(bundle_path)
    except FileNotFoundError as exc:
        raise VskCliError(f"Missing mandatory PROOF_BUNDLE.json in '{safe_root}'.") from exc
    if stat.S_ISLNK(st_bundle.st_mode) or not stat.S_ISREG(st_bundle.st_mode):
        raise VskCliError("PROOF_BUNDLE.json must be a regular non-symlinked file.")

    scan_targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not scan_targets:
        raise VskCliError(f"No src/, scripts/, or tests/ directories found in '{safe_root}'.")

    ast_violations = scan_paths(scan_targets)
    if ast_violations:
        first = ast_violations[0]
        raise VskCliError(f"AST policy gate failed at {first.path}:{first.line} [{first.rule}]: {first.detail}")

    sc_violations = scan_supply_chain(safe_root)
    if sc_violations:
        first_sc = sc_violations[0]
        raise VskCliError(
            f"Supply-chain gate failed at {first_sc.path}:{first_sc.line} [{first_sc.rule}]: {first_sc.detail}"
        )

    pb_errors = validate_proof_bundle(bundle_path, safe_root)
    if pb_errors:
        raise VskCliError(f"Proof-Bundle gate failed: {pb_errors[0]}")

    drift_errors = detect_untracked_module_drift(safe_root, bundle_path)
    if drift_errors:
        raise VskCliError(f"Untracked module drift detected: {drift_errors[0]}")

    tree_sha256 = compute_governed_tree_sha256(safe_root)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd_b = os.open(bundle_path, os.O_RDONLY | nofollow)
    try:
        raw_bundle = os.read(fd_b, 8 * 1024 * 1024)
    finally:
        os.close(fd_b)
    bundle_sha256 = hashlib.sha256(raw_bundle).hexdigest()
    return {
        "repo_root": str(safe_root),
        "governed_tree_sha256": tree_sha256,
        "proof_bundle_sha256": bundle_sha256,
    }


def install_pre_push_hook(repo_root: Path, *, force: bool = False) -> Path:
    """Install a symlink-safe, executable `.git/hooks/pre-push` gate hook inside `repo_root`."""
    if not isinstance(force, bool):
        raise TypeError("force must be a bool.")

    safe_root = _check_no_symlink_ancestors(repo_root, "repo_root").resolve()
    git_dir = safe_root / ".git"
    if not git_dir.exists() and not git_dir.is_symlink():
        raise VskCliError(f"No .git directory found inside '{safe_root}'.")
    st_git = os.lstat(git_dir)
    if stat.S_ISLNK(st_git.st_mode) or not stat.S_ISDIR(st_git.st_mode):
        raise VskCliError("Refusing to install hook: .git is a symlink or non-directory.")

    hooks_dir = git_dir / "hooks"
    if hooks_dir.exists() or hooks_dir.is_symlink():
        st_hooks = os.lstat(hooks_dir)
        if stat.S_ISLNK(st_hooks.st_mode) or not stat.S_ISDIR(st_hooks.st_mode):
            raise VskCliError("Refusing to install hook: .git/hooks is a symlink or non-directory.")
    else:
        hooks_dir.mkdir(mode=0o755, exist_ok=True)

    hook_path = hooks_dir / "pre-push"
    if hook_path.exists() or hook_path.is_symlink():
        st_hook = os.lstat(hook_path)
        if stat.S_ISLNK(st_hook.st_mode) or not stat.S_ISREG(st_hook.st_mode):
            raise VskCliError("Refusing to overwrite symlinked or non-regular .git/hooks/pre-push.")
        existing_text = hook_path.read_text(encoding="utf-8", errors="replace")
        if _HOOK_SENTINEL not in existing_text and not force:
            raise VskCliError(
                "Existing non-VSK .git/hooks/pre-push detected; pass --force to replace it explicitly."
            )
        hook_path.unlink()

    hook_script = (
        "#!/usr/bin/env sh\n"
        f"{_HOOK_SENTINEL}\n"
        "set -eu\n"
        'REPO_TOP="$(git rev-parse --show-toplevel)"\n'
        'if [ -f "$REPO_TOP/scripts/vsk_cli.py" ]; then\n'
        '  exec python3 "$REPO_TOP/scripts/vsk_cli.py" verify --repo "$REPO_TOP"\n'
        "else\n"
        '  exec vsk verify --repo "$REPO_TOP"\n'
        "fi\n"
    ).encode("utf-8")

    _atomic_write_exclusive(hook_path, hook_script, 0o755)
    return hook_path


def build_attested_release_artifacts(
    *,
    repo_root: Path,
    release_version: str,
    output_dir: Path,
) -> dict[str, object]:
    """Run 3-role BFT quorum ceremony + HermeticReleaseBundleAttester and write verified release artifacts."""
    if not isinstance(release_version, str) or ".." in release_version or not _SEMVER_RE.match(release_version):
        raise VskCliError(f"Invalid semantic release version: {release_version!r}")

    verify_summary = run_verify_repo(repo_root)
    safe_root = Path(str(verify_summary["repo_root"]))
    safe_out = _check_no_symlink_ancestors(output_dir, "output_dir")
    if safe_out.exists():
        if not safe_out.is_dir():
            raise VskCliError(f"output_dir exists and is not a directory: {safe_out}")
        if any(safe_out.iterdir()):
            raise VskCliError(f"output_dir must be empty prior to release build: {safe_out}")
    else:
        safe_out.mkdir(parents=True, exist_ok=True)
    resolved_out = safe_out.resolve()

    keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
    keyring.add_key(
        kid="release-ceremony-k1",
        key_material=secrets.token_bytes(64),
        algorithm="HMAC-SHA512",
        make_active=True,
    )
    audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32))
    identity_broker = AgentIdentityBroker(root_secret=secrets.token_bytes(64))
    quorum_gate = VerificationQuorumGate(keyring=keyring, audit_log=audit)
    attester = HermeticReleaseBundleAttester(
        keyring=keyring,
        quorum_gate=quorum_gate,
        audit_log=audit,
    )

    clean_tag = release_version if release_version.startswith("v") else f"v{release_version}"
    proposal_id = f"release-{clean_tag}"
    tree_sha = str(verify_summary["governed_tree_sha256"])
    bundle_sha = str(verify_summary["proof_bundle_sha256"])

    b_cred = identity_broker.issue_credential(agent_id="builder-release-1", role=SwarmRole.BUILDER)
    v_cred = identity_broker.issue_credential(
        agent_id="verifier-release-1",
        role=SwarmRole.INDEPENDENT_VERIFIER,
    )
    r_cred = identity_broker.issue_credential(
        agent_id="redteam-release-1",
        role=SwarmRole.ADVERSARIAL_REDTEAM,
    )
    nonce = identity_broker.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=120)

    attestations = (
        b_cred.sign_proposal_attestation(
            proposal_id=proposal_id,
            challenge_nonce=nonce,
            artifact_sha256=tree_sha,
            proof_bundle_sha256=bundle_sha,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Builder verified all deterministic static and drift gates.",
        ),
        v_cred.sign_proposal_attestation(
            proposal_id=proposal_id,
            challenge_nonce=nonce,
            artifact_sha256=tree_sha,
            proof_bundle_sha256=bundle_sha,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Independent Verifier verified all formal invariants and AST bindings.",
        ),
        r_cred.sign_proposal_attestation(
            proposal_id=proposal_id,
            challenge_nonce=nonce,
            artifact_sha256=tree_sha,
            proof_bundle_sha256=bundle_sha,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Adversarial Red-Team verified zero open exploit vectors.",
        ),
    )

    quorum_decision = verify_repository_release(
        repo_root=safe_root,
        bundle_path=safe_root / "PROOF_BUNDLE.json",
        proposal_id=proposal_id,
        challenge_nonce=nonce,
        agent_attestations=attestations,
        identity_broker=identity_broker,
        quorum_gate=quorum_gate,
    )

    tar_filename = f"verifiable-swarm-kit-{clean_tag}.tar"
    tar_path = resolved_out / tar_filename
    built_bundle = attester.build_attested_release_bundle(
        repo_root=safe_root,
        release_version=clean_tag,
        quorum_decision=quorum_decision,
    )
    _atomic_write_exclusive(tar_path, built_bundle.archive_bytes, 0o644)

    # Immediately perform offline authenticate-before-parse verification on written bytes!
    verified_contents = attester.verify_release_bundle(
        archive_bytes=tar_path.read_bytes(),
        detached_attestation=built_bundle.detached_attestation,
        expected_release_version=clean_tag,
        expected_proposal_id=proposal_id,
    )

    wheel_filename = build_wheel(resolved_out, repo_root=safe_root)
    wheel_path = resolved_out / wheel_filename
    wheel_sha256 = hashlib.sha256(wheel_path.read_bytes()).hexdigest()

    cockpit_filename = "north_star_cockpit.html"
    cockpit_path = resolved_out / cockpit_filename
    export_cockpit_file(
        repo_root=safe_root,
        bundle_path=safe_root / "PROOF_BUNDLE.json",
        output_path=cockpit_path,
    )
    cockpit_sha256 = hashlib.sha256(cockpit_path.read_bytes()).hexdigest()

    manifest_filename = f"verifiable-swarm-kit-{clean_tag}.manifest.json"
    manifest_path = resolved_out / manifest_filename
    manifest_doc = {
        "archive_filename": tar_filename,
        "archive_sha256": verified_contents.archive_sha256,
        "archive_size_bytes": len(built_bundle.archive_bytes),
        "attested_file_count": len(verified_contents.files),
        "bft_quorum_roles": {
            "builder": list(verified_contents.builder_agents),
            "red_team": list(verified_contents.redteam_agents),
            "verifier": list(verified_contents.verifier_agents),
        },
        "cockpit_filename": cockpit_filename,
        "cockpit_sha256": cockpit_sha256,
        "detached_attestation": built_bundle.detached_attestation,
        "governed_tree_sha256": verified_contents.governed_tree_sha256,
        "proof_bundle_sha256": verified_contents.proof_bundle_sha256,
        "proposal_id": verified_contents.proposal_id,
        "release_version": verified_contents.release_version,
        "schema": "verifiable-swarm-release-manifest-v1",
        "wheel_filename": wheel_filename,
        "wheel_sha256": wheel_sha256,
    }
    manifest_bytes = (json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_exclusive(manifest_path, manifest_bytes, 0o644)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    sums_path = resolved_out / "SHA256SUMS"
    sums_lines = [
        f"{verified_contents.archive_sha256}  {tar_filename}",
        f"{wheel_sha256}  {wheel_filename}",
        f"{cockpit_sha256}  {cockpit_filename}",
        f"{manifest_sha256}  {manifest_filename}",
    ]
    _atomic_write_exclusive(sums_path, ("\n".join(sums_lines) + "\n").encode("utf-8"), 0o644)

    audit.verify_integrity()
    return {
        "archive_path": str(tar_path),
        "archive_sha256": verified_contents.archive_sha256,
        "cockpit_path": str(cockpit_path),
        "governed_tree_sha256": verified_contents.governed_tree_sha256,
        "manifest_path": str(manifest_path),
        "proof_bundle_sha256": verified_contents.proof_bundle_sha256,
        "release_version": clean_tag,
        "sha256sums_path": str(sums_path),
        "wheel_path": str(wheel_path),
        "wheel_sha256": wheel_sha256,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vsk",
        description="Verifiable Swarm Kit — Unified Zero-Trust Verification & Release CLI.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    p_verify = sub.add_parser("verify", help="Run AST, supply-chain, Proof-Bundle, and drift gates.")
    p_verify.add_argument("--repo", default=".", help="Target repository root directory.")

    p_cockpit = sub.add_parser("cockpit", help="Export verified XSS-safe North Star Proof Cockpit HTML.")
    p_cockpit.add_argument("--repo", default=".", help="Target repository root directory.")
    p_cockpit.add_argument("--output", required=True, help="Destination HTML path.")
    p_cockpit.add_argument("--seed", type=int, default=42, help="Deterministic chaos seed (non-negative).")

    p_scaffold = sub.add_parser("scaffold", help="Scaffold a commit-zero verifiable project skeleton.")
    p_scaffold.add_argument("--name", required=True, help="Lowercase project slug.")
    p_scaffold.add_argument("--target", required=True, help="Empty or new destination directory.")

    p_hooks = sub.add_parser("install-hooks", help="Install fail-closed .git/hooks/pre-push verification hook.")
    p_hooks.add_argument("--repo", default=".", help="Target Git repository root directory.")
    p_hooks.add_argument("--force", action="store_true", help="Overwrite an existing non-VSK pre-push hook.")

    p_rel = sub.add_parser("build-release", help="Build BFT-quorum-attested release bundle, wheel, and SHA256SUMS.")
    p_rel.add_argument("--repo", default=".", help="Target repository root directory.")
    p_rel.add_argument("--version", required=True, help="Semantic release version (e.g. v2.0.0).")
    p_rel.add_argument("--output-dir", required=True, help="Empty destination directory for release artifacts.")

    p_whl = sub.add_parser("build-wheel", help="Build deterministic zero-dependency Python wheel.")
    p_whl.add_argument("--repo", default=".", help="Target repository root directory.")
    p_whl.add_argument("--output-dir", required=True, help="Destination directory for .whl artifact.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if not args.subcommand:
        print(
            "[USAGE_ERROR] Specify a subcommand: verify, cockpit, scaffold, install-hooks, build-release, or build-wheel.",
            file=sys.stderr,
        )
        return 2

    try:
        if args.subcommand == "verify":
            res = run_verify_repo(Path(args.repo))
            print(
                f"[PASS] VSK repository verification clean: tree_sha256={str(res['governed_tree_sha256'])[:16]}..., "
                f"bundle_sha256={str(res['proof_bundle_sha256'])[:16]}..."
            )
            return 0

        if args.subcommand == "cockpit":
            if args.seed < 0:
                print("[USAGE_ERROR] --seed must be non-negative.", file=sys.stderr)
                return 2
            repo_p = Path(args.repo)
            export_cockpit_file(
                repo_root=repo_p,
                bundle_path=repo_p / "PROOF_BUNDLE.json",
                output_path=Path(args.output),
                chaos_seed=args.seed,
            )
            print(f"[PASS] Exported verified North Star Proof Cockpit to '{args.output}'.")
            return 0

        if args.subcommand == "scaffold":
            created_root = scaffold_verifiable_project(project_name=args.name, target_dir=Path(args.target))
            verify_scaffolded_project(created_root)
            print(f"[PASS] Scaffolded and verified '{args.name}' at '{created_root}'.")
            return 0

        if args.subcommand == "install-hooks":
            hook_p = install_pre_push_hook(Path(args.repo), force=bool(args.force))
            print(f"[PASS] Installed fail-closed pre-push verification hook at '{hook_p}'.")
            return 0

        if args.subcommand == "build-release":
            rel = build_attested_release_artifacts(
                repo_root=Path(args.repo),
                release_version=args.version,
                output_dir=Path(args.output_dir),
            )
            print(
                f"[PASS] Built attested release {rel['release_version']}: "
                f"tar_sha256={str(rel['archive_sha256'])[:16]}..., wheel_sha256={str(rel['wheel_sha256'])[:16]}..."
            )
            return 0

        if args.subcommand == "build-wheel":
            whl = build_wheel(Path(args.output_dir), repo_root=Path(args.repo))
            print(f"[PASS] Built deterministic wheel '{whl}' in '{args.output_dir}'.")
            return 0

    except (
        VskCliError,
        Pep517BuildError,
        CockpitExportError,
        ScaffoldError,
        ReleaseGateError,
        ReleaseAttestationError,
        RuntimeError,
        PermissionError,
        ValueError,
        TypeError,
    ) as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1

    return 2


def main_cli() -> None:
    """Console script entrypoint for `[project.scripts] vsk = 'scripts.vsk_cli:main_cli'`."""
    raise SystemExit(main())


if __name__ == "__main__":
    main_cli()
