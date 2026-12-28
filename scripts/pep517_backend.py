#!/usr/bin/env python3
"""Deterministic Zero-Dependency PEP 517 & PEP 660 Build Backend.

Builds bit-for-bit reproducible `.whl` wheels, `.tar.gz` sdists, and PEP 660
editable `.pth` wheels using 100% Python 3.12 standard library (`tomllib`,
`zipfile`, `tarfile`, `gzip`, `hashlib`, `base64`, `os.lstat`).

Invariants:
- Zero external `build-system.requires` (works completely offline in air-gapped CI).
- Rejects symlinked `repo_root`, package files, `README.md`/`LICENSE` (`O_NOFOLLOW`),
  rogue non-`.pyc` files inside `__pycache__`, `..` version traversal, and RFC 822
  `METADATA` header-injection / unpinned dependencies.
- Enforces `scripts/policy_gate.py` (AST security gate) and
  `scripts/supply_chain_gate.py` prior to packaging any artifact.
- Deterministic archive metadata (`(2026, 1, 1, 0, 0, 0)` ZIP timestamps,
  `GzipFile(..., mtime=0)` + `mtime=0` PAX tar headers, sorted POSIX entry order).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tomllib
import zipfile

THIS_ROOT = Path(__file__).resolve().parents[1]
if str(THIS_ROOT) not in sys.path:
    sys.path.insert(0, str(THIS_ROOT))

from scripts.policy_gate import scan_paths
from scripts.supply_chain_gate import scan_supply_chain


_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?$")
_PINNED_DEP_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+-]+$"
)
_ENTRYPOINT_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ENTRYPOINT_TARGET_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_.]*$")


class Pep517BuildError(RuntimeError):
    """Fail-closed exception raised on invalid metadata, symlinks, AST backdoors, or unsafe build targets."""


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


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
                raise Pep517BuildError(f"Refusing {label} traversing symlink: {candidate}")
    return probe


def _read_regular_file_nofollow(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise Pep517BuildError(f"Missing required file: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise Pep517BuildError(f"Symlink or non-regular file forbidden: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | nofollow)
    except OSError as exc:
        raise Pep517BuildError(f"Failed opening regular file '{path}': {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise Pep517BuildError(f"Non-regular file descriptor rejected: {path}")
        if fst.st_size > max_bytes:
            raise Pep517BuildError(f"File '{path}' exceeds max_bytes ({max_bytes}B).")
        data = os.read(fd, max_bytes + 1)
        if len(data) > max_bytes:
            raise Pep517BuildError(f"File '{path}' read exceeded max_bytes.")
        return data
    finally:
        os.close(fd)


def _read_optional_regular_file_nofollow(path: Path) -> bytes | None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    return _read_regular_file_nofollow(path)


def _load_verified_pyproject(safe_root: Path) -> dict[str, object]:
    pyproject_bytes = _read_regular_file_nofollow(safe_root / "pyproject.toml")
    try:
        doc = tomllib.loads(pyproject_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise Pep517BuildError(f"Malformed pyproject.toml: {exc}") from exc

    project = doc.get("project")
    if not isinstance(project, dict):
        raise Pep517BuildError("pyproject.toml missing [project] table.")

    name = project.get("name")
    version = project.get("version")
    description = project.get("description", "")
    requires_python = project.get("requires-python", ">=3.12")
    dependencies = project.get("dependencies", [])
    scripts = project.get("scripts", {})

    if not isinstance(name, str) or _has_control_chars(name) or ".." in name or not _PKG_NAME_RE.match(name):
        raise Pep517BuildError(f"Invalid [project].name in pyproject.toml: {name!r}")
    if not isinstance(version, str) or _has_control_chars(version) or ".." in version or not _VERSION_RE.match(version):
        raise Pep517BuildError(f"Invalid [project].version in pyproject.toml: {version!r}")
    if not isinstance(description, str) or _has_control_chars(description):
        raise Pep517BuildError("Invalid [project].description in pyproject.toml (control chars forbidden).")
    if not isinstance(requires_python, str) or not requires_python or _has_control_chars(requires_python):
        raise Pep517BuildError("Invalid [project].requires-python in pyproject.toml.")
    if not isinstance(dependencies, list):
        raise Pep517BuildError("[project].dependencies must be a list of pinned requirement strings.")
    clean_deps: list[str] = []
    for dep in dependencies:
        if not isinstance(dep, str) or _has_control_chars(dep) or not _PINNED_DEP_RE.match(dep):
            raise Pep517BuildError(
                f"Invalid or unpinned dependency in [project].dependencies (header injection / floating version blocked): {dep!r}"
            )
        clean_deps.append(dep)

    if not isinstance(scripts, dict):
        raise Pep517BuildError("[project.scripts] must be a table.")
    for ep_name, ep_target in scripts.items():
        if not isinstance(ep_name, str) or not _ENTRYPOINT_NAME_RE.match(ep_name):
            raise Pep517BuildError(f"Invalid script entrypoint name: {ep_name!r}")
        if not isinstance(ep_target, str) or not _ENTRYPOINT_TARGET_RE.match(ep_target):
            raise Pep517BuildError(f"Invalid script entrypoint target: {ep_target!r}")

    return {
        "name": name,
        "norm_name": _normalize_dist_name(name),
        "version": version,
        "description": description,
        "requires_python": requires_python,
        "dependencies": clean_deps,
        "scripts": dict(scripts),
    }


def _verify_package_security_gates(safe_root: Path) -> None:
    """Enforce deterministic AST policy gate and supply-chain gate before building distributions."""
    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if targets:
        ast_violations = scan_paths(targets)
        if ast_violations:
            v = ast_violations[0]
            raise Pep517BuildError(f"Refusing to package AST policy violation at {v.path}:{v.line} [{v.rule}]: {v.detail}")
    sc_violations = scan_supply_chain(safe_root)
    if sc_violations:
        sv = sc_violations[0]
        raise Pep517BuildError(
            f"Refusing to package supply-chain violation at {sv.path}:{sv.line} [{sv.rule}]: {sv.detail}"
        )


def _collect_python_package_files(safe_root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for pkg_dir_name in ("src", "scripts"):
        pkg_dir = safe_root / pkg_dir_name
        if not pkg_dir.exists() and not pkg_dir.is_symlink():
            continue
        st_dir = os.lstat(pkg_dir)
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            raise Pep517BuildError(f"Package directory must be a real non-symlinked directory: {pkg_dir_name}")

        for cur_root_str, dirnames, filenames in os.walk(pkg_dir, followlinks=False):
            cur_root = Path(cur_root_str)
            dirnames.sort()
            kept: list[str] = []
            for dname in dirnames:
                dp = cur_root / dname
                st_sub = os.lstat(dp)
                if stat.S_ISLNK(st_sub.st_mode):
                    raise Pep517BuildError(f"Symlinked subdirectory forbidden during wheel build: {dp}")
                if dname == "__pycache__":
                    for pyc_name in sorted(os.listdir(dp)):
                        pyc_path = dp / pyc_name
                        st_pyc = os.lstat(pyc_path)
                        if (
                            stat.S_ISLNK(st_pyc.st_mode)
                            or not stat.S_ISREG(st_pyc.st_mode)
                            or not pyc_name.endswith(".pyc")
                        ):
                            raise Pep517BuildError(
                                f"Unauthorized non-bytecode or symlinked entry inside __pycache__: {pyc_path}"
                            )
                    continue
                kept.append(dname)
            dirnames[:] = kept

            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                fp = cur_root / fname
                raw_py = _read_regular_file_nofollow(fp)
                rel_posix = fp.relative_to(safe_root).as_posix()
                files[rel_posix] = raw_py
    if not files:
        raise Pep517BuildError("No Python package files found under src/ or scripts/.")
    return files


def _record_digest(data: bytes) -> str:
    b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={b64}"


def _write_deterministic_wheel(
    *,
    wheel_dir: Path,
    meta: Mapping[str, object],
    payload_files: Mapping[str, bytes],
    safe_root: Path,
) -> str:
    safe_out_dir = _check_no_symlink_ancestors(wheel_dir, "wheel_directory")
    safe_out_dir.mkdir(parents=True, exist_ok=True)
    resolved_out_dir = safe_out_dir.resolve()

    norm_name = str(meta["norm_name"])
    version = str(meta["version"])
    dist_info = f"{norm_name}-{version}.dist-info"
    wheel_filename = f"{norm_name}-{version}-py3-none-any.whl"
    wheel_path = resolved_out_dir / wheel_filename

    metadata_lines = [
        "Metadata-Version: 2.1",
        f"Name: {meta['name']}",
        f"Version: {version}",
        f"Summary: {meta['description']}",
        f"Requires-Python: {meta['requires_python']}",
    ]
    for dep in meta["dependencies"]:  # type: ignore[union-attr]
        metadata_lines.append(f"Requires-Dist: {dep}")
    readme_bytes = _read_optional_regular_file_nofollow(safe_root / "README.md")
    if readme_bytes is not None:
        metadata_lines.append("Description-Content-Type: text/markdown")
        metadata_lines.append("")
        metadata_lines.append(readme_bytes.decode("utf-8"))
    else:
        metadata_lines.append("")
    metadata_bytes = "\n".join(metadata_lines).encode("utf-8")

    wheel_meta_bytes = (
        "Wheel-Version: 1.0\n"
        "Generator: verifiable-swarm-kit-pep517\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")

    all_entries: dict[str, bytes] = dict(payload_files)
    all_entries[f"{dist_info}/METADATA"] = metadata_bytes
    all_entries[f"{dist_info}/WHEEL"] = wheel_meta_bytes

    license_bytes = _read_optional_regular_file_nofollow(safe_root / "LICENSE")
    if license_bytes is not None:
        all_entries[f"{dist_info}/LICENSE"] = license_bytes

    scripts_map: Mapping[str, str] = meta["scripts"]  # type: ignore[assignment]
    if scripts_map:
        ep_lines = ["[console_scripts]"]
        for ep_name, ep_target in sorted(scripts_map.items()):
            ep_lines.append(f"{ep_name} = {ep_target}")
        ep_lines.append("")
        all_entries[f"{dist_info}/entry_points.txt"] = "\n".join(ep_lines).encode("utf-8")

    record_path = f"{dist_info}/RECORD"
    record_lines: list[str] = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname in sorted(all_entries.keys()):
            raw = all_entries[arcname]
            zi = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o100644 & 0xFFFF) << 16
            zf.writestr(zi, raw)
            record_lines.append(f"{arcname},{_record_digest(raw)},{len(raw)}")

        record_lines.append(f"{record_path},,")
        record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")
        zi_rec = zipfile.ZipInfo(filename=record_path, date_time=_FIXED_ZIP_DT)
        zi_rec.compress_type = zipfile.ZIP_DEFLATED
        zi_rec.external_attr = (0o100644 & 0xFFFF) << 16
        zf.writestr(zi_rec, record_bytes)

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if wheel_path.exists() or wheel_path.is_symlink():
        if wheel_path.is_symlink():
            raise Pep517BuildError(f"Refusing to overwrite symlinked wheel: {wheel_path}")
        wheel_path.unlink()
    fd = os.open(wheel_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
    try:
        os.write(fd, buf.getvalue())
    finally:
        os.close(fd)
    return wheel_filename


def get_requires_for_build_wheel(config_settings: Mapping[str, object] | None = None) -> list[str]:
    _ = config_settings
    return []


def get_requires_for_build_editable(config_settings: Mapping[str, object] | None = None) -> list[str]:
    _ = config_settings
    return []


def get_requires_for_build_sdist(config_settings: Mapping[str, object] | None = None) -> list[str]:
    _ = config_settings
    return []


def build_wheel(
    wheel_directory: str | Path,
    config_settings: Mapping[str, object] | None = None,
    metadata_directory: str | Path | None = None,
    *,
    repo_root: Path | None = None,
) -> str:
    _ = (config_settings, metadata_directory)
    safe_root = _check_no_symlink_ancestors(repo_root or Path.cwd(), "repo_root").resolve()
    meta = _load_verified_pyproject(safe_root)
    payload = _collect_python_package_files(safe_root)
    _verify_package_security_gates(safe_root)
    return _write_deterministic_wheel(
        wheel_dir=Path(wheel_directory),
        meta=meta,
        payload_files=payload,
        safe_root=safe_root,
    )


def build_editable(
    wheel_directory: str | Path,
    config_settings: Mapping[str, object] | None = None,
    metadata_directory: str | Path | None = None,
    *,
    repo_root: Path | None = None,
) -> str:
    _ = (config_settings, metadata_directory)
    safe_root = _check_no_symlink_ancestors(repo_root or Path.cwd(), "repo_root").resolve()
    meta = _load_verified_pyproject(safe_root)
    _collect_python_package_files(safe_root)
    _verify_package_security_gates(safe_root)
    pth_name = f"{meta['norm_name']}.pth"
    root_str = str(safe_root)
    if any(ch in root_str for ch in ("\r", "\n", "\x00")):
        raise Pep517BuildError("Repository path contains newline or NUL forbidden in .pth file.")
    return _write_deterministic_wheel(
        wheel_dir=Path(wheel_directory),
        meta=meta,
        payload_files={pth_name: (root_str + "\n").encode("utf-8")},
        safe_root=safe_root,
    )


def build_sdist(
    sdist_directory: str | Path,
    config_settings: Mapping[str, object] | None = None,
    *,
    repo_root: Path | None = None,
) -> str:
    _ = config_settings
    safe_root = _check_no_symlink_ancestors(repo_root or Path.cwd(), "repo_root").resolve()
    meta = _load_verified_pyproject(safe_root)
    payload = _collect_python_package_files(safe_root)
    _verify_package_security_gates(safe_root)

    for top_name in ("AGENTS.md", "LICENSE", "PROOF_BUNDLE.json", "README.md", "SECURITY.md", "pyproject.toml"):
        opt_bytes = _read_optional_regular_file_nofollow(safe_root / top_name)
        if opt_bytes is not None:
            payload[top_name] = opt_bytes

    safe_out_dir = _check_no_symlink_ancestors(Path(sdist_directory), "sdist_directory")
    safe_out_dir.mkdir(parents=True, exist_ok=True)
    resolved_out_dir = safe_out_dir.resolve()

    base_prefix = f"{meta['norm_name']}-{meta['version']}"
    sdist_filename = f"{base_prefix}.tar.gz"
    sdist_path = resolved_out_dir / sdist_filename

    tar_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=tar_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for rel_posix in sorted(payload.keys()):
                raw = payload[rel_posix]
                ti = tarfile.TarInfo(name=f"{base_prefix}/{rel_posix}")
                ti.type = tarfile.REGTYPE
                ti.size = len(raw)
                ti.mtime = 0
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(raw))

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if sdist_path.exists() or sdist_path.is_symlink():
        if sdist_path.is_symlink():
            raise Pep517BuildError(f"Refusing to overwrite symlinked sdist: {sdist_path}")
        sdist_path.unlink()
    fd = os.open(sdist_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
    try:
        os.write(fd, tar_buf.getvalue())
    finally:
        os.close(fd)
    return sdist_filename
