#!/usr/bin/env python3
"""Deterministic AST Policy Gate for AI-Generated Code.

Blocks dangerous primitives and common import-alias / reflection bypasses:
- Dynamic code execution & dynamic imports (`eval`, `exec`, `compile`, `__import__`,
  `importlib.import_module`, `builtins.eval`, `getattr` on dangerous targets)
- Unsafe deserialization (`pickle` / `_pickle` load/loads, `yaml.load` without `SafeLoader`/`CSafeLoader`, `yaml.unsafe_load`)
- Shell execution & injection (`os.system`, `os.popen`, `os.exec*`, any call with `shell=True`)
- Weak/broken hashes (`hashlib.md5`, `hashlib.sha1`, `hashlib.new("md5" | "sha1")`)
- Non-cryptographic randomness (`import random`, `from random import ...`)
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import sys


@dataclass(frozen=True)
class Violation:
    path: Path
    line: int
    rule: str
    detail: str


BANNED_BUILTINS = {"eval", "exec", "compile", "__import__"}
WEAK_HASHES = {"md5", "sha1"}
UNSAFE_PICKLE_MODULES = {"pickle", "_pickle"}
UNSAFE_PICKLE_FUNCS = {"load", "loads", "Unpickler"}
OS_SHELL_FUNCS = {
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader"}
REFLECTION_DANGEROUS_ATTRS = (
    BANNED_BUILTINS
    | WEAK_HASHES
    | UNSAFE_PICKLE_FUNCS
    | OS_SHELL_FUNCS
    | {"unsafe_load", "unsafe_load_all", "import_module"}
)


class SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.violations: list[Violation] = []
        # local_alias -> canonical_module (e.g. "o" -> "os")
        self._module_aliases: dict[str, str] = {}
        # local_symbol -> (canonical_module, original_symbol) (e.g. "s1" -> ("hashlib", "sha1"))
        self._symbol_aliases: dict[str, tuple[str, str]] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self._module_aliases[local_name] = alias.name
            if alias.name == "random" or alias.name.startswith("random."):
                self.violations.append(
                    Violation(
                        self.path,
                        node.lineno,
                        "NO_INSECURE_RANDOM",
                        "Import of non-cryptographic 'random' is banned; use 'secrets' instead.",
                    )
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod == "random" or mod.startswith("random."):
            self.violations.append(
                Violation(
                    self.path,
                    node.lineno,
                    "NO_INSECURE_RANDOM",
                    "Import from non-cryptographic 'random' is banned; use 'secrets' instead.",
                )
            )
        for alias in node.names:
            local_name = alias.asname or alias.name
            self._symbol_aliases[local_name] = (mod, alias.name)
        self.generic_visit(node)

    def _is_safe_yaml_loader(self, expr: ast.AST) -> bool:
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            owner_mod = self._module_aliases.get(expr.value.id, expr.value.id)
            return owner_mod == "yaml" and expr.attr in SAFE_YAML_LOADERS
        if isinstance(expr, ast.Name):
            bound = self._symbol_aliases.get(expr.id)
            return bound is not None and bound[0] == "yaml" and bound[1] in SAFE_YAML_LOADERS
        return False

    def _check_resolved_call(
        self,
        node: ast.Call,
        owner_mod: str,
        attr_name: str,
    ) -> None:
        if owner_mod in {"builtins", "__builtins__"} and attr_name in (BANNED_BUILTINS | {"getattr"}):
            self.violations.append(
                Violation(
                    self.path,
                    node.lineno,
                    "NO_DYNAMIC_EXEC",
                    f"Call to '{owner_mod}.{attr_name}()' is forbidden.",
                )
            )
        elif owner_mod == "importlib" and attr_name == "import_module":
            self.violations.append(
                Violation(
                    self.path,
                    node.lineno,
                    "NO_DYNAMIC_EXEC",
                    "Dynamic module loading via 'importlib.import_module()' is forbidden.",
                )
            )
        elif owner_mod == "os" and attr_name in OS_SHELL_FUNCS:
            self.violations.append(
                Violation(
                    self.path,
                    node.lineno,
                    "NO_SHELL_EXEC",
                    f"Call to 'os.{attr_name}()' is forbidden.",
                )
            )
        elif owner_mod == "hashlib":
            if attr_name in WEAK_HASHES:
                self.violations.append(
                    Violation(
                        self.path,
                        node.lineno,
                        "NO_WEAK_CRYPTO",
                        f"Weak hash 'hashlib.{attr_name}()' is forbidden.",
                    )
                )
            elif attr_name == "new":
                if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                    self.violations.append(
                        Violation(
                            self.path,
                            node.lineno,
                            "NO_WEAK_CRYPTO",
                            "Dynamic algorithm in 'hashlib.new()' is forbidden; use explicit strong constructors (e.g. sha256).",
                        )
                    )
                else:
                    algo = node.args[0].value.lower().replace("-", "")
                    if algo in WEAK_HASHES:
                        self.violations.append(
                            Violation(
                                self.path,
                                node.lineno,
                                "NO_WEAK_CRYPTO",
                                f"Weak hash 'hashlib.new({node.args[0].value!r})' is forbidden.",
                            )
                        )
        elif owner_mod in UNSAFE_PICKLE_MODULES and attr_name in UNSAFE_PICKLE_FUNCS:
            self.violations.append(
                Violation(
                    self.path,
                    node.lineno,
                    "NO_UNSAFE_DESERIALIZE",
                    f"Untrusted deserialization '{owner_mod}.{attr_name}()' is forbidden.",
                )
            )
        elif owner_mod == "yaml":
            if attr_name in {"unsafe_load", "unsafe_load_all", "full_load", "full_load_all"}:
                self.violations.append(
                    Violation(
                        self.path,
                        node.lineno,
                        "NO_UNSAFE_DESERIALIZE",
                        f"Unsafe YAML deserialization 'yaml.{attr_name}()' is forbidden.",
                    )
                )
            elif attr_name in {"load", "load_all"}:
                loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                if loader_kw is None or not self._is_safe_yaml_loader(loader_kw):
                    self.violations.append(
                        Violation(
                            self.path,
                            node.lineno,
                            "NO_UNSAFE_DESERIALIZE",
                            f"'yaml.{attr_name}()' without SafeLoader/CSafeLoader is forbidden.",
                        )
                    )

    def visit_Call(self, node: ast.Call) -> None:
        # 1. Check shell=True across ALL calls (both module.func(...) and imported func(...))
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.violations.append(
                    Violation(
                        self.path,
                        node.lineno,
                        "NO_SHELL_TRUE",
                        "Call with 'shell=True' is forbidden.",
                    )
                )

        func = node.func
        # 2. Direct Name calls: eval(...), __import__(...), getattr(...), or from-imported aliases
        if isinstance(func, ast.Name):
            if func.id in BANNED_BUILTINS:
                self.violations.append(
                    Violation(
                        self.path,
                        node.lineno,
                        "NO_DYNAMIC_EXEC",
                        f"Call to '{func.id}()' is forbidden.",
                    )
                )
            elif func.id == "getattr":
                if (
                    len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)
                    and node.args[1].value in REFLECTION_DANGEROUS_ATTRS
                ):
                    self.violations.append(
                        Violation(
                            self.path,
                            node.lineno,
                            "NO_DYNAMIC_EXEC",
                            f"Reflective access via getattr(..., {node.args[1].value!r}) is forbidden.",
                        )
                    )
            elif func.id in self._symbol_aliases:
                mod, orig_name = self._symbol_aliases[func.id]
                self._check_resolved_call(node, mod, orig_name)

        # 3. Attribute calls: mod.func(...) or aliased_mod.func(...)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            raw_owner = func.value.id
            owner_mod = self._module_aliases.get(raw_owner, raw_owner)
            self._check_resolved_call(node, owner_mod, func.attr)

        self.generic_visit(node)


def scan_paths(targets: list[Path]) -> list[Violation]:
    violations: list[Violation] = []
    for target in targets:
        files = [target] if target.is_file() else sorted(target.rglob("*.py"))
        for py_file in files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            visitor = SecurityASTVisitor(py_file)
            visitor.visit(tree)
            violations.extend(visitor.violations)
    return violations


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: policy_gate.py <path> [<path>...]", file=sys.stderr)
        return 2

    targets = [Path(arg) for arg in argv[1:]]
    violations = scan_paths(targets)
    if violations:
        for v in violations:
            print(f"[BLOCKED] {v.path}:{v.line} [{v.rule}] {v.detail}", file=sys.stderr)
        return 1

    print(f"[PASS] Deterministic AST policy gate passed across {len(targets)} target(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
