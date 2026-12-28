#!/usr/bin/env python3
"""Zero-Dependency Supply-Chain & GitHub Actions Workflow Hardening Gate.

Scans `.github/workflows/*.yml` / `*.yaml`, top-level `requirements*.txt`, and
nested `requirements/**/*.txt` inside a repository to block persistent
supply-chain & CI takeover vectors:
- `NO_SYMLINK_MANIFEST`: Symlinked `.github/`, workflow files, or requirements files/dirs
- `NO_PULL_REQUEST_TARGET`: `pull_request_target` pwn-request triggers (block, flow, inline, or quoted)
- `NO_EXCESSIVE_PERMISSIONS`: Missing top-level `permissions:` block, `write-all`, or `*: write` (block, flow, or quoted)
- `NO_FLOATING_ACTION_REF`: `uses:` refs not pinned to a 40-char commit SHA or `vX[.Y[.Z]]` release tag
- `NO_REMOTE_PIPE_EXEC`: `curl`/`wget` piped, process-substituted `<(...)`, or command-substituted `$(...)` into shells
- `NO_WORKFLOW_SCRIPT_INJECTION`: Untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` (dot or bracket syntax) in `run:`
- `NO_UNPINNED_DEPENDENCY`: Unpinned, flag-spoofed (`-r`, `-c`, `--*`), invalid `--hash`, `http://`, or `git+` requirements
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
import tomllib


@dataclass(frozen=True)
class SupplyChainViolation:
    path: Path
    line: int
    rule: str
    detail: str


_IMMUTABLE_ACTION_REF_RE = re.compile(r"^(?:[0-9a-f]{40}|v[0-9]+(?:\.[0-9]+){0,2})$")
_PULL_REQUEST_TARGET_RE = re.compile(
    r"""(?:^|[\s,\[\{:'"])pull_request_target(?:$|[\s,:\]\}'"])"""
)
_WRITE_ALL_RE = re.compile(
    r"""['"]?permissions['"]?\s*:\s*['"]?write-all['"]?(?:\s|$)""",
    re.IGNORECASE,
)
_PERMISSION_SCOPES = (
    "actions|attestations|checks|contents|deployments|discussions|id-token|"
    "issues|models|packages|pages|pull-requests|repository-projects|security-events|statuses"
)
_SCOPE_WRITE_RE = re.compile(
    rf"""['"]?(?:{_PERMISSION_SCOPES})['"]?\s*:\s*['"]?write['"]?(?:$|[\s,\}}])""",
    re.IGNORECASE,
)
_SHELL_EXEC_BIN = r"(?:(?:sudo|env)\s+)*(?:/usr/local/bin/|/usr/bin/|/bin/)?(?:sh|bash|zsh|dash|ksh|python[0-9.]*)"
_REMOTE_PIPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\b(?:curl|wget)\b[^\n#]*\|\s*{_SHELL_EXEC_BIN}\b", re.IGNORECASE),
    re.compile(rf"\b(?:sh|bash|zsh|dash|ksh|source|\.)\b[^\n#]*<\(\s*(?:curl|wget)\b", re.IGNORECASE),
    re.compile(
        rf"(?:{_SHELL_EXEC_BIN}\s+-c|\beval\b)[^\n#]*(?:\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\b)",
        re.IGNORECASE,
    ),
)
_UNSAFE_EXPR_RE = re.compile(
    r"""\$\{\{[^}]*\bgithub\s*(?:\.\s*head_ref|\[\s*['"]head_ref['"]\s*\]"""
    r"""|(?:\.\s*event|\[\s*['"]event['"]\s*\])\s*(?:\.\s*|\[\s*['"])"""
    r"""(?:issue|pull_request|comment|review|discussion|commits|head_commit|workflow_run)\b)[^}]*\}\}""",
    re.IGNORECASE,
)
_PINNED_REQ_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+-]+$"
)
_SHA256_HASH_FLAG_RE = re.compile(r"^--hash=sha256:[0-9a-fA-F]{64}$")


def _strip_yaml_comment(line: str) -> str:
    """Strip trailing `# ...` YAML comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _join_backslash_continuations(raw_lines: list[str]) -> list[tuple[int, str]]:
    """Join trailing `\\` shell/pip line continuations while preserving starting line numbers."""
    logical: list[tuple[int, str]] = []
    acc_start = 1
    acc_parts: list[str] = []

    for lineno, raw in enumerate(raw_lines, start=1):
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not acc_parts:
            acc_start = lineno
        if cleaned.endswith("\\"):
            part = cleaned[:-1]
            if acc_parts:
                part = part.lstrip()
            acc_parts.append(part)
        else:
            if acc_parts:
                acc_parts.append(cleaned.lstrip())
                logical.append((acc_start, " ".join(acc_parts)))
                acc_parts = []
            else:
                logical.append((lineno, cleaned))

    if acc_parts:
        logical.append((acc_start, " ".join(acc_parts)))
    return logical


def _has_remote_exec(command_text: str) -> bool:
    return any(p.search(command_text) is not None for p in _REMOTE_PIPE_PATTERNS)


def _scan_workflow_file(wf_path: Path) -> list[SupplyChainViolation]:
    violations: list[SupplyChainViolation] = []
    raw_lines = wf_path.read_text(encoding="utf-8").splitlines()
    logical_lines = _join_backslash_continuations(raw_lines)

    has_top_level_permissions = False
    in_run_block = False
    run_block_indent = 0

    for lineno, cleaned in logical_lines:
        stripped = cleaned.strip()
        if not stripped:
            # Blank lines inside a YAML `run: |` block scalar do NOT terminate the block!
            continue

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if in_run_block:
            if indent > run_block_indent:
                if _has_remote_exec(cleaned):
                    violations.append(
                        SupplyChainViolation(wf_path, lineno, "NO_REMOTE_PIPE_EXEC", "Remote curl/wget execution in run block.")
                    )
                if _UNSAFE_EXPR_RE.search(cleaned):
                    violations.append(
                        SupplyChainViolation(
                            wf_path,
                            lineno,
                            "NO_WORKFLOW_SCRIPT_INJECTION",
                            "Untrusted GitHub event/ref expression interpolated directly inside run block.",
                        )
                    )
                continue
            in_run_block = False

        # 1. Pwn-request trigger check (block, scalar, flow sequence/map, or quoted)
        if _PULL_REQUEST_TARGET_RE.search(stripped):
            violations.append(
                SupplyChainViolation(
                    wf_path,
                    lineno,
                    "NO_PULL_REQUEST_TARGET",
                    "'pull_request_target' trigger is forbidden; use 'pull_request' with read-only permissions.",
                )
            )

        # 2. Permissions tracking & write-privilege ban (block, flow, or quoted)
        if re.match(r"^['\"]?permissions['\"]?\s*:", stripped):
            if indent == 0:
                has_top_level_permissions = True
            if _WRITE_ALL_RE.search(stripped):
                violations.append(
                    SupplyChainViolation(wf_path, lineno, "NO_EXCESSIVE_PERMISSIONS", "'permissions: write-all' is forbidden.")
                )
        if _SCOPE_WRITE_RE.search(stripped):
            violations.append(
                SupplyChainViolation(
                    wf_path,
                    lineno,
                    "NO_EXCESSIVE_PERMISSIONS",
                    f"Excessive workflow write permission in '{stripped}' is forbidden by default.",
                )
            )

        # 3. Third-party `uses:` immutable pinning allowlist
        uses_match = re.match(r"^(?:-\s*)?['\"]?uses['\"]?\s*:\s*(.+)$", stripped)
        if uses_match:
            ref_target = uses_match.group(1).strip().strip("'\"")
            if not ref_target.startswith("./"):
                if ref_target.startswith("docker://"):
                    if ":" not in ref_target[len("docker://") :] or ref_target.lower().endswith(":latest"):
                        violations.append(
                            SupplyChainViolation(
                                wf_path,
                                lineno,
                                "NO_FLOATING_ACTION_REF",
                                f"Unpinned or ':latest' container image in uses: '{ref_target}'.",
                            )
                        )
                elif "@" not in ref_target:
                    violations.append(
                        SupplyChainViolation(
                            wf_path,
                            lineno,
                            "NO_FLOATING_ACTION_REF",
                            f"Action '{ref_target}' must be pinned to a 40-char commit SHA or release tag.",
                        )
                    )
                else:
                    _, version_ref = ref_target.rsplit("@", 1)
                    if not _IMMUTABLE_ACTION_REF_RE.match(version_ref):
                        violations.append(
                            SupplyChainViolation(
                                wf_path,
                                lineno,
                                "NO_FLOATING_ACTION_REF",
                                f"Non-immutable or branch ref '@{version_ref}' in uses: '{ref_target}' is forbidden.",
                            )
                        )

        # 4. Inline & multiline `run:` checks
        run_match = re.match(r"^(?:-\s*)?['\"]?run['\"]?\s*:\s*(.*)$", stripped)
        if run_match:
            rhs = run_match.group(1).strip()
            run_block_indent = indent
            if rhs in ("|", "|+", "|-", ">", ">+", ">-", ""):
                in_run_block = True
            else:
                if _has_remote_exec(rhs):
                    violations.append(
                        SupplyChainViolation(wf_path, lineno, "NO_REMOTE_PIPE_EXEC", "Remote curl/wget execution in run step.")
                    )
                if _UNSAFE_EXPR_RE.search(rhs):
                    violations.append(
                        SupplyChainViolation(
                            wf_path,
                            lineno,
                            "NO_WORKFLOW_SCRIPT_INJECTION",
                            "Untrusted GitHub event/ref expression interpolated directly inside run step.",
                        )
                    )

    if not has_top_level_permissions:
        violations.append(
            SupplyChainViolation(
                wf_path,
                1,
                "NO_EXCESSIVE_PERMISSIONS",
                "Workflow is missing an explicit top-level 'permissions:' block.",
            )
        )

    return violations


def _scan_requirements_file(req_path: Path) -> list[SupplyChainViolation]:
    violations: list[SupplyChainViolation] = []
    raw_lines = req_path.read_text(encoding="utf-8").splitlines()
    logical_lines = _join_backslash_continuations(raw_lines)

    for lineno, cleaned in logical_lines:
        stripped = cleaned.strip()
        if not stripped:
            continue

        if ";" in stripped:
            violations.append(
                SupplyChainViolation(
                    req_path,
                    lineno,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Environment markers or compound statements require explicit review/pinning: '{stripped}'.",
                )
            )
            continue

        tokens = stripped.split()
        pkg_spec = tokens[0]
        extra_flags = tokens[1:]

        if pkg_spec.startswith("-"):
            violations.append(
                SupplyChainViolation(
                    req_path,
                    lineno,
                    "NO_UNPINNED_DEPENDENCY",
                    f"CLI/include/index option flag in requirements is forbidden: '{stripped}'.",
                )
            )
            continue

        if "://" in pkg_spec or pkg_spec.startswith("git+") or "@" in pkg_spec:
            violations.append(
                SupplyChainViolation(
                    req_path,
                    lineno,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Direct URL/VCS dependency is forbidden: '{pkg_spec}'.",
                )
            )
            continue

        if any(not _SHA256_HASH_FLAG_RE.match(flag) for flag in extra_flags):
            violations.append(
                SupplyChainViolation(
                    req_path,
                    lineno,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Invalid or non-64-hex '--hash=sha256:...' flag in requirements: '{stripped}'.",
                )
            )
            continue

        if not _PINNED_REQ_RE.match(pkg_spec):
            violations.append(
                SupplyChainViolation(
                    req_path,
                    lineno,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Dependency must use exact PEP 508 'package==version' pinning: '{pkg_spec}'.",
                )
            )

    return violations


def scan_supply_chain(repo_root: Path) -> list[SupplyChainViolation]:
    resolved_root = repo_root.resolve()
    violations: list[SupplyChainViolation] = []

    github_dir = resolved_root / ".github"
    if github_dir.is_symlink():
        violations.append(
            SupplyChainViolation(github_dir, 1, "NO_SYMLINK_MANIFEST", "'.github' must not be a symlink.")
        )
    elif github_dir.is_dir():
        wf_dir = github_dir / "workflows"
        if wf_dir.is_symlink():
            violations.append(
                SupplyChainViolation(wf_dir, 1, "NO_SYMLINK_MANIFEST", "'.github/workflows' must not be a symlink.")
            )
        elif wf_dir.is_dir():
            for child in sorted(wf_dir.iterdir()):
                if child.suffix not in (".yml", ".yaml"):
                    continue
                if child.is_symlink() or not child.resolve().is_relative_to(resolved_root):
                    violations.append(
                        SupplyChainViolation(child, 1, "NO_SYMLINK_MANIFEST", f"Symlinked workflow forbidden: {child.name}")
                    )
                    continue
                if child.is_file():
                    violations.extend(_scan_workflow_file(child))

    # Top-level `requirements*.txt`
    for item in sorted(resolved_root.iterdir()):
        if item.name.startswith("requirements") and item.suffix == ".txt":
            if item.is_symlink() or not item.resolve().is_relative_to(resolved_root):
                violations.append(
                    SupplyChainViolation(item, 1, "NO_SYMLINK_MANIFEST", f"Symlinked requirements file forbidden: {item.name}")
                )
                continue
            if item.is_file():
                violations.extend(_scan_requirements_file(item))

    # Nested `requirements/**/*.txt`
    req_dir = resolved_root / "requirements"
    if req_dir.is_symlink():
        violations.append(
            SupplyChainViolation(req_dir, 1, "NO_SYMLINK_MANIFEST", "'requirements/' directory must not be a symlink.")
        )
    elif req_dir.is_dir():
        for cur_root_str, dirnames, filenames in os.walk(req_dir, followlinks=False):
            cur_root = Path(cur_root_str)
            dirnames.sort()
            kept: list[str] = []
            for dname in dirnames:
                dp = cur_root / dname
                if dp.is_symlink():
                    violations.append(
                        SupplyChainViolation(dp, 1, "NO_SYMLINK_MANIFEST", f"Symlinked requirements subdir forbidden: {dname}")
                    )
                else:
                    kept.append(dname)
            dirnames[:] = kept

            for fname in sorted(filenames):
                if not fname.endswith(".txt"):
                    continue
                fp = cur_root / fname
                if fp.is_symlink() or not fp.resolve().is_relative_to(resolved_root):
                    violations.append(
                        SupplyChainViolation(fp, 1, "NO_SYMLINK_MANIFEST", f"Symlinked requirements file forbidden: {fname}")
                    )
                elif fp.is_file():
                    violations.extend(_scan_requirements_file(fp))

    # All 3 GitHub-honored `CODEOWNERS` locations (`CODEOWNERS`, `.github/CODEOWNERS`, `docs/CODEOWNERS`)
    docs_dir = resolved_root / "docs"
    if docs_dir.is_symlink():
        violations.append(
            SupplyChainViolation(docs_dir, 1, "NO_SYMLINK_MANIFEST", "'docs/' must not be a symlink.")
        )

    for co_rel in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):
        parent_rel = Path(co_rel).parent
        if str(parent_rel) != ".":
            parent_abs = resolved_root / parent_rel
            if parent_abs.is_symlink() or not parent_abs.exists():
                continue
        codeowners_path = resolved_root / co_rel
        if codeowners_path.is_symlink():
            violations.append(
                SupplyChainViolation(codeowners_path, 1, "NO_SYMLINK_MANIFEST", f"'{co_rel}' must not be a symlink.")
            )
        elif codeowners_path.exists():
            if not codeowners_path.resolve().is_relative_to(resolved_root) or not codeowners_path.is_file():
                violations.append(
                    SupplyChainViolation(
                        codeowners_path,
                        1,
                        "NO_SYMLINK_MANIFEST",
                        f"'{co_rel}' must be a regular file inside repo.",
                    )
                )
            else:
                violations.extend(_scan_codeowners_file(codeowners_path))

    # Top-level `pyproject.toml` symlink & dependency pinning validation (when present)
    pyproject_path = resolved_root / "pyproject.toml"
    if pyproject_path.is_symlink():
        violations.append(
            SupplyChainViolation(pyproject_path, 1, "NO_SYMLINK_MANIFEST", "'pyproject.toml' must not be a symlink.")
        )
    elif pyproject_path.exists():
        if not pyproject_path.resolve().is_relative_to(resolved_root) or not pyproject_path.is_file():
            violations.append(
                SupplyChainViolation(pyproject_path, 1, "NO_SYMLINK_MANIFEST", "'pyproject.toml' must be a regular file inside repo.")
            )
        else:
            violations.extend(_scan_pyproject_toml(pyproject_path))

    return violations


_CODEOWNER_TOKEN_RE = re.compile(r"^(?:@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$")


def _strip_codeowners_inline_comment(line: str) -> str:
    """Strip unescaped `# ...` comments in CODEOWNERS lines."""
    for idx, ch in enumerate(line):
        if ch == "#" and (idx == 0 or line[idx - 1] != "\\"):
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _scan_codeowners_file(codeowners_path: Path) -> list[SupplyChainViolation]:
    violations: list[SupplyChainViolation] = []
    raw_lines = codeowners_path.read_text(encoding="utf-8").splitlines()
    rule_count = 0
    has_global_catchall = False

    for lineno, line in enumerate(raw_lines, start=1):
        if any(ord(ch) < 0x20 and ch != "\t" for ch in line):
            violations.append(
                SupplyChainViolation(codeowners_path, lineno, "INVALID_CODEOWNERS", "Control characters forbidden in CODEOWNERS.")
            )
            continue
        cleaned = _strip_codeowners_inline_comment(line).strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        pattern = parts[0]
        if pattern.startswith("!"):
            violations.append(
                SupplyChainViolation(
                    codeowners_path,
                    lineno,
                    "INVALID_CODEOWNERS",
                    f"Negated CODEOWNERS pattern '{pattern}' is forbidden.",
                )
            )
            continue
        if len(parts) < 2:
            violations.append(
                SupplyChainViolation(
                    codeowners_path,
                    lineno,
                    "INVALID_CODEOWNERS",
                    f"CODEOWNERS pattern '{pattern}' has no assigned owner (silent unowned-path bypass).",
                )
            )
            continue
        owners = parts[1:]
        valid_owners = True
        for owner in owners:
            if not _CODEOWNER_TOKEN_RE.match(owner):
                valid_owners = False
                violations.append(
                    SupplyChainViolation(
                        codeowners_path,
                        lineno,
                        "INVALID_CODEOWNERS",
                        f"Invalid CODEOWNERS handle '{owner}' (expected @user, @org/team, or email).",
                    )
                )
        if pattern == "*" and valid_owners:
            has_global_catchall = True
        rule_count += 1

    if rule_count == 0:
        violations.append(
            SupplyChainViolation(codeowners_path, 1, "INVALID_CODEOWNERS", "CODEOWNERS must define at least one ownership rule.")
        )
    elif not has_global_catchall:
        violations.append(
            SupplyChainViolation(
                codeowners_path,
                1,
                "INVALID_CODEOWNERS",
                "CODEOWNERS must define a global '*' catch-all ownership rule so no governed path falls through unowned.",
            )
        )
    return violations


def _validate_pyproject_dep_list(
    pyproject_path: Path,
    section_label: str,
    raw_list: object,
) -> list[SupplyChainViolation]:
    violations: list[SupplyChainViolation] = []
    if not isinstance(raw_list, list):
        violations.append(
            SupplyChainViolation(
                pyproject_path,
                1,
                "NO_UNPINNED_DEPENDENCY",
                f"'{section_label}' in pyproject.toml must be a list of pinned requirement strings.",
            )
        )
        return violations
    for item in raw_list:
        if not isinstance(item, str):
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Non-string dependency entry in '{section_label}'.",
                )
            )
            continue
        spec = item.strip()
        if not spec or spec.startswith("-") or ";" in spec or "://" in spec or spec.startswith("git+") or "@" in spec:
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Direct URL/VCS/marker/flag dependency forbidden in '{section_label}': '{item}'.",
                )
            )
            continue
        if not _PINNED_REQ_RE.match(spec):
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    f"Dependency in '{section_label}' must use exact 'package==version' pinning: '{item}'.",
                )
            )
    return violations


def _scan_pyproject_toml(pyproject_path: Path) -> list[SupplyChainViolation]:
    violations: list[SupplyChainViolation] = []
    try:
        doc = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        violations.append(
            SupplyChainViolation(pyproject_path, 1, "INVALID_PYPROJECT", f"Malformed pyproject.toml: {exc}")
        )
        return violations

    build_sys = doc.get("build-system")
    if build_sys is not None:
        if not isinstance(build_sys, dict):
            violations.append(
                SupplyChainViolation(pyproject_path, 1, "INVALID_PYPROJECT", "[build-system] must be a TOML table.")
            )
        elif "requires" in build_sys:
            violations.extend(
                _validate_pyproject_dep_list(pyproject_path, "build-system.requires", build_sys["requires"])
            )

    project = doc.get("project")
    if project is not None:
        if not isinstance(project, dict):
            violations.append(
                SupplyChainViolation(pyproject_path, 1, "INVALID_PYPROJECT", "[project] must be a TOML table.")
            )
        else:
            dynamic_fields = project.get("dynamic")
            if dynamic_fields is not None:
                if not isinstance(dynamic_fields, list) or any(not isinstance(x, str) for x in dynamic_fields):
                    violations.append(
                        SupplyChainViolation(
                            pyproject_path,
                            1,
                            "INVALID_PYPROJECT",
                            "[project].dynamic must be a list of field name strings.",
                        )
                    )
                elif any(f in ("dependencies", "optional-dependencies") for f in dynamic_fields):
                    violations.append(
                        SupplyChainViolation(
                            pyproject_path,
                            1,
                            "NO_UNPINNED_DEPENDENCY",
                            "Dynamic 'dependencies' or 'optional-dependencies' in [project].dynamic are forbidden.",
                        )
                    )

            if "dependencies" in project:
                violations.extend(
                    _validate_pyproject_dep_list(pyproject_path, "project.dependencies", project["dependencies"])
                )
            opt_deps = project.get("optional-dependencies")
            if opt_deps is not None:
                if not isinstance(opt_deps, dict):
                    violations.append(
                        SupplyChainViolation(
                            pyproject_path,
                            1,
                            "INVALID_PYPROJECT",
                            "[project.optional-dependencies] must be a TOML table.",
                        )
                    )
                else:
                    for group_name, group_reqs in sorted(opt_deps.items()):
                        violations.extend(
                            _validate_pyproject_dep_list(
                                pyproject_path,
                                f"project.optional-dependencies.{group_name}",
                                group_reqs,
                            )
                        )

    # PEP 735 `[dependency-groups]`
    dep_groups = doc.get("dependency-groups")
    if dep_groups is not None:
        if not isinstance(dep_groups, dict):
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "INVALID_PYPROJECT",
                    "[dependency-groups] must be a TOML table.",
                )
            )
        else:
            known_groups = set(dep_groups.keys())
            for gname, items in sorted(dep_groups.items()):
                label = f"dependency-groups.{gname}"
                if not isinstance(items, list):
                    violations.append(
                        SupplyChainViolation(
                            pyproject_path,
                            1,
                            "NO_UNPINNED_DEPENDENCY",
                            f"'{label}' must be a list of pinned requirements or include-group tables.",
                        )
                    )
                    continue
                str_reqs: list[object] = []
                for entry in items:
                    if isinstance(entry, dict) and set(entry.keys()) == {"include-group"}:
                        target_grp = entry.get("include-group")
                        if not isinstance(target_grp, str) or target_grp not in known_groups or target_grp == gname:
                            violations.append(
                                SupplyChainViolation(
                                    pyproject_path,
                                    1,
                                    "INVALID_PYPROJECT",
                                    f"Invalid or self-referential include-group '{target_grp}' in '{label}'.",
                                )
                            )
                    else:
                        str_reqs.append(entry)
                violations.extend(_validate_pyproject_dep_list(pyproject_path, label, str_reqs))

    # Block shadow tool-specific dependency tables (`[tool.poetry.*dependencies]`, `[tool.uv.sources]`, `[tool.pdm]`, `[tool.hatch]`, `[tool.setuptools.dynamic]`)
    tool_tbl = doc.get("tool")
    if isinstance(tool_tbl, dict):
        poetry_tbl = tool_tbl.get("poetry")
        if isinstance(poetry_tbl, dict) and any("dependencies" in k for k in poetry_tbl.keys()):
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    "Tool-specific [tool.poetry.*dependencies] are forbidden; declare exact '==' pins in [project].dependencies.",
                )
            )
        uv_tbl = tool_tbl.get("uv")
        if isinstance(uv_tbl, dict) and ("sources" in uv_tbl or "dev-dependencies" in uv_tbl):
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    "[tool.uv.sources] / [tool.uv.dev-dependencies] are forbidden; use exact '==' pins in [project].",
                )
            )
        pdm_tbl = tool_tbl.get("pdm")
        if isinstance(pdm_tbl, dict) and "dev-dependencies" in pdm_tbl:
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    "[tool.pdm.dev-dependencies] is forbidden; use exact '==' pins in [project].",
                )
            )
        hatch_tbl = tool_tbl.get("hatch")
        if isinstance(hatch_tbl, dict) and "envs" in hatch_tbl:
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    "[tool.hatch.envs] shadow dependencies are forbidden; use exact '==' pins in [project].",
                )
            )
        setuptools_tbl = tool_tbl.get("setuptools")
        if isinstance(setuptools_tbl, dict) and "dynamic" in setuptools_tbl:
            violations.append(
                SupplyChainViolation(
                    pyproject_path,
                    1,
                    "NO_UNPINNED_DEPENDENCY",
                    "[tool.setuptools.dynamic] dependency indirection is forbidden.",
                )
            )

    return violations


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print("Usage: supply_chain_gate.py [<repo_root>]", file=sys.stderr)
        return 2

    target_root = Path(argv[1]) if len(argv) == 2 else Path.cwd()
    if not target_root.is_dir():
        print(f"Usage error: directory not found: {target_root}", file=sys.stderr)
        return 2

    violations = scan_supply_chain(target_root)
    if violations:
        for v in violations:
            print(f"[BLOCKED] {v.path}:{v.line} [{v.rule}] {v.detail}", file=sys.stderr)
        return 1

    print(f"[PASS] Supply-chain & workflow hardening gate passed for '{target_root}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
