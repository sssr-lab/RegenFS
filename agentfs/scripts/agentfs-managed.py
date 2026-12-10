#!/usr/bin/env python3
"""Managed AgentFS sidecar planning, checkpoint, and restore.

This userspace helper keeps replay contracts out of the kernel. The kernel
still only provides overlay checkpoint/restore and sidecar classification.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
DEFAULT_BASE = "/mnt/fs/workspace"
DEFAULT_MNT = "/mnt/overlay"
SAFE_PROOF_PREFIXES = ("safe-template:", "declared-contract:")
DEFAULT_CONTRACT_ORDER = 30
PROOF_ORDER_PREFIXES = (
    ("safe-template:npm-ci", 10),
    ("safe-template:pnpm-install", 10),
    ("safe-template:yarn-install", 10),
    ("safe-template:yarn-berry-install", 10),
    ("safe-template:bun-install", 10),
    ("safe-template:pip-venv", 10),
    ("safe-template:poetry-install", 10),
    ("safe-template:uv-sync", 10),
    ("safe-template:pipenv-sync", 10),
    ("safe-template:bundler-install", 10),
    ("safe-template:composer-install", 10),
    ("safe-template:mix-deps", 10),
    ("safe-template:renv-restore", 10),
    ("safe-template:julia-instantiate", 10),
    ("safe-template:cmake-configure", 20),
    ("declared-contract:codegen", 20),
    ("safe-template:make-build", 30),
    ("safe-template:cmake-build", 30),
    ("safe-template:meson-build", 30),
    ("safe-template:cargo-build", 30),
    ("safe-template:go-build", 30),
    ("safe-template:maven-package", 30),
    ("safe-template:gradle-build", 30),
    ("safe-template:dotnet-build", 30),
    ("safe-template:swift-build", 30),
    ("safe-template:mix-compile", 30),
    ("safe-template:web-build", 30),
    ("declared-contract:web-build", 30),
    ("declared-contract:test-artifacts", 40),
    ("declared-contract:package-artifacts", 50),
)

PRUNE_DIRS = {
    ".agentfs",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "target",
    "build",
    "dist",
    ".cache",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".vite",
    "__pycache__",
    "vendor",
    ".gradle",
}

AGGRESSIVE_PATTERNS = [
    "**/node_modules",
    "**/.venv",
    "**/vendor",
    "**/dist",
    "**/build",
    "**/target",
    "**/out",
    "**/.cache",
    "**/.pytest_cache",
    "**/.mypy_cache",
    "**/.ruff_cache",
    "**/.next",
    "**/.nuxt",
    "**/.svelte-kit",
    "**/.vite",
    "**/__pycache__",
    "**/*.pyc",
    "**/*.o",
    "**/*.class",
    "**/coverage",
    "**/.coverage",
    "**/htmlcov",
]

DEFAULT_AGGRESSIVE_PRESERVE_PATTERNS = [
    ".agentfs",
    ".agentfs/**",
    ".git",
    ".git/**",
    "AGENTS.md",
    "DEV.md",
    "README",
    "README.md",
    "LICENSE",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lockb",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "poetry.lock",
    "uv.lock",
    "Pipfile",
    "Pipfile.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "composer.json",
    "composer.lock",
    "Gemfile",
    "Gemfile.lock",
    "mix.exs",
    "mix.lock",
    "deno.json",
    "deno.lock",
    "tsconfig.json",
    "vite.config.js",
    "vite.config.ts",
    "next.config.js",
    "next.config.mjs",
    "nuxt.config.ts",
    "turbo.json",
    "nx.json",
    "Makefile",
    "CMakeLists.txt",
    "meson.build",
]


class AgentFSError(RuntimeError):
    pass


def rel_posix(path: Path, root: Path) -> str:
    rel = path.relative_to(root).as_posix()
    return "" if rel == "." else rel


def join_rel(prefix: str, child: str) -> str:
    return child if not prefix else f"{prefix}/{child}"


def validate_rel_path(path: str, field: str) -> None:
    if not path or path.startswith("/"):
        raise AgentFSError(f"{field} must be a non-empty relative path: {path!r}")
    parts = Path(path).parts
    if any(part in ("", ".", "..") for part in parts):
        raise AgentFSError(f"{field} must not contain '.', '..', or empty components: {path!r}")


def validate_classify_pattern(pattern: str, field: str) -> None:
    if not pattern or pattern.startswith("/"):
        raise AgentFSError(f"{field} must be a non-empty relative classify pattern: {pattern!r}")
    parts = pattern.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise AgentFSError(f"{field} must not contain '.', '..', or empty components: {pattern!r}")
    for part in parts:
        if part in ("*", "**"):
            continue
        if part.startswith("*.") and part.count("*") == 1:
            continue
        if "*" in part:
            raise AgentFSError(f"{field} uses unsupported wildcard component: {pattern!r}")


def safe_join(root: Path, rel: str, field: str) -> Path:
    validate_rel_path(rel, field)
    root_resolved = root.resolve()
    candidate = (root_resolved / rel).resolve(strict=False)
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise AgentFSError(f"{field} escapes root: {rel!r}") from exc
    return candidate


def unique_preserve_patterns(patterns: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for raw in patterns:
        if not isinstance(raw, str):
            raise AgentFSError("preserve patterns must be strings")
        pattern = raw.strip().strip("/")
        validate_classify_pattern(pattern, "preserve pattern")
        if pattern not in seen:
            seen.add(pattern)
            unique.append(pattern)
    return unique


def load_preserve_patterns(base: Path, preserve_file: str | None = None,
                           extra_patterns: list[str] | None = None) -> list[str]:
    patterns = list(DEFAULT_AGGRESSIVE_PRESERVE_PATTERNS)
    path = Path(preserve_file) if preserve_file else base / ".agentfs" / "preserve.json"
    if path.is_file():
        data = load_json(path)
        items = data.get("preserve", [])
        if not isinstance(items, list):
            raise AgentFSError("preserve.preserve must be a list")
        patterns.extend(items)
    if extra_patterns:
        patterns.extend(extra_patterns)
    return unique_preserve_patterns(patterns)


def read_optional_text(value: str | None, path: str | None, field: str) -> str | None:
    if value and path:
        raise AgentFSError(f"use either {field} or {field}-file, not both")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    if value:
        return value.strip()
    return None


def task_metadata_from_args(args: argparse.Namespace) -> dict[str, str]:
    task: dict[str, str] = {}
    if getattr(args, "task_id", None):
        task["id"] = args.task_id
    prompt = read_optional_text(
        getattr(args, "task_prompt", None),
        getattr(args, "task_prompt_file", None),
        "--task-prompt",
    )
    summary = read_optional_text(
        getattr(args, "task_summary", None),
        getattr(args, "task_summary_file", None),
        "--task-summary",
    )
    if prompt:
        task["original_prompt"] = prompt
    if summary:
        task["summary"] = summary
    return task


def default_order_for_proof(proof: str) -> int:
    for prefix, order in PROOF_ORDER_PREFIXES:
        if proof.startswith(prefix):
            return order
    return DEFAULT_CONTRACT_ORDER


def default_contract_id(outputs: list[str]) -> str:
    return "\0".join(outputs)


def normalize_order(value: Any, proof: str) -> int:
    if value is None:
        return default_order_for_proof(proof)
    if isinstance(value, bool) or not isinstance(value, int):
        raise AgentFSError("contract.order must be an integer")
    if value < 0:
        raise AgentFSError("contract.order must be non-negative")
    return value


def normalize_contract(contract: dict[str, Any]) -> dict[str, Any]:
    outputs = contract.get("outputs")
    actions = contract.get("actions")
    proof = contract.get("proof")
    if not isinstance(outputs, list) or not outputs:
        raise AgentFSError("contract.outputs must be a non-empty list")
    if not isinstance(actions, list) or not actions:
        raise AgentFSError("contract.actions must be a non-empty list")
    if not isinstance(proof, str) or not proof:
        raise AgentFSError("contract.proof must be a non-empty string")

    norm_outputs: list[str] = []
    for output in outputs:
        if not isinstance(output, str):
            raise AgentFSError("contract output must be a string")
        validate_rel_path(output, "contract output")
        norm_outputs.append(output.rstrip("/"))

    norm_actions: list[dict[str, str]] = []
    for action in actions:
        if not isinstance(action, dict):
            raise AgentFSError("contract action must be an object")
        cwd = action.get("cwd", ".")
        run = action.get("run")
        if not isinstance(cwd, str) or cwd == "":
            raise AgentFSError("contract action cwd must be a non-empty string")
        if cwd != ".":
            validate_rel_path(cwd, "contract action cwd")
        if not isinstance(run, str) or run == "":
            raise AgentFSError("contract action run must be a non-empty string")
        norm_actions.append({"cwd": cwd, "run": run})

    contract_id = contract.get("id")
    if contract_id is None:
        contract_id = default_contract_id(norm_outputs)
    if not isinstance(contract_id, str) or not contract_id:
        raise AgentFSError("contract.id must be a non-empty string")

    return {
        "id": contract_id,
        "outputs": norm_outputs,
        "actions": norm_actions,
        "proof": proof,
        "order": normalize_order(contract.get("order"), proof),
    }


def contract_key(contract: dict[str, Any]) -> str:
    outputs = [str(item) for item in contract["outputs"]]
    return "\0".join(outputs)


def contract_fingerprint(contracts: list[dict[str, Any]]) -> str:
    normalized = [normalize_contract(contract) for contract in contracts]
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"))


def add_contract(
    contracts: list[dict[str, Any]],
    seen_outputs: set[str],
    output: str,
    cwd: str,
    run: str,
    proof: str,
    order: int | None = None,
) -> None:
    validate_rel_path(output, "output")
    key = output.rstrip("/")
    if key in seen_outputs:
        return
    seen_outputs.add(key)
    contracts.append({
        "id": key,
        "outputs": [key],
        "actions": [{"cwd": cwd or ".", "run": run}],
        "proof": proof,
        "order": default_order_for_proof(proof) if order is None else order,
    })


def add_multi_output_contract(
    contracts: list[dict[str, Any]],
    seen_outputs: set[str],
    contract_id: str,
    outputs: list[str],
    cwd: str,
    run: str,
    proof: str,
    order: int | None = None,
) -> None:
    norm_outputs: list[str] = []
    for output in outputs:
        validate_rel_path(output, "output")
        key = output.rstrip("/")
        if key in seen_outputs:
            continue
        seen_outputs.add(key)
        norm_outputs.append(key)
    if not norm_outputs:
        return
    contracts.append({
        "id": contract_id,
        "outputs": norm_outputs,
        "actions": [{"cwd": cwd or ".", "run": run}],
        "proof": proof,
        "order": default_order_for_proof(proof) if order is None else order,
    })


def has_file(path: Path, name: str) -> bool:
    return (path / name).is_file()


def read_package_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def package_workspaces(package_json: dict[str, Any]) -> list[str]:
    workspaces = package_json.get("workspaces")
    if isinstance(workspaces, list):
        return [item for item in workspaces if isinstance(item, str)]
    if isinstance(workspaces, dict):
        packages = workspaces.get("packages")
        if isinstance(packages, list):
            return [item for item in packages if isinstance(item, str)]
    return []


def pnpm_workspace_patterns(path: Path) -> list[str]:
    patterns: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return patterns

    in_packages = False
    package_indent: int | None = None
    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if re.match(r"^packages\s*:\s*$", stripped):
            in_packages = True
            package_indent = indent
            continue
        if in_packages and package_indent is not None and indent <= package_indent and not stripped.startswith("-"):
            break
        if in_packages:
            match = re.match(r"^-\s*['\"]?([^'\"]+)['\"]?\s*$", stripped)
            if match:
                value = match.group(1).strip()
                if value and not value.startswith("!"):
                    patterns.append(value)
    return patterns


def workspace_package_dirs(root: Path, patterns: list[str]) -> list[Path]:
    dirs: list[Path] = []
    seen: set[Path] = set()
    for pattern in patterns:
        if pattern.startswith("/") or ".." in Path(pattern).parts:
            continue
        matches = sorted(root.glob(pattern))
        for match in matches:
            if not match.is_dir() or not (match / "package.json").is_file():
                continue
            rel_parts = match.relative_to(root).parts
            if any(part in PRUNE_DIRS for part in rel_parts):
                continue
            key = match.resolve(strict=False)
            if key in seen:
                continue
            seen.add(key)
            dirs.append(match)
    return sorted(dirs, key=lambda path: path.relative_to(root).as_posix())


def is_js_workspace_root(current_path: Path, package_json: dict[str, Any], file_set: set[str]) -> bool:
    return (
        "pnpm-workspace.yaml" in file_set
        or bool(package_workspaces(package_json))
    )


def package_build_output(package_json: dict[str, Any], current_path: Path) -> str | None:
    scripts = package_json.get("scripts")
    build = scripts.get("build") if isinstance(scripts, dict) else None
    if not isinstance(build, str) or not build.strip():
        return None

    exports = package_json.get("exports")
    main = package_json.get("main")
    files = package_json.get("files")
    has_dist_signal = (
        (isinstance(main, str) and (main == "dist" or main.startswith("dist/") or main.startswith("./dist/")))
        or (isinstance(exports, str) and "dist/" in exports)
        or (isinstance(exports, dict) and "dist/" in json.dumps(exports, sort_keys=True))
        or (isinstance(files, list) and any(item == "dist" for item in files if isinstance(item, str)))
    )
    has_framework_signal = any(
        (current_path / name).exists()
        for name in (
            "vite.config.js",
            "vite.config.mjs",
            "vite.config.ts",
            "next.config.js",
            "next.config.mjs",
            "next.config.ts",
            "nuxt.config.js",
            "nuxt.config.ts",
            "svelte.config.js",
            "svelte.config.ts",
            "angular.json",
        )
    )

    if re.search(r"\bnext\s+build\b", build):
        return ".next"
    if re.search(r"\bnuxt\s+build\b", build):
        return ".output"
    if re.search(r"\bsvelte-kit\b", build):
        return ".svelte-kit"
    if re.search(r"\bng\s+build\b", build):
        return "dist"
    if has_dist_signal or has_framework_signal or re.search(r"\b(vite|tsc|rollup|webpack|rspack|parcel|tsup|tsdown|esbuild)\b", build):
        return "dist"
    return None


def package_manager_install_contract(
    file_set: set[str],
    package_json: dict[str, Any],
) -> tuple[str, str, str] | None:
    if "package-lock.json" in file_set:
        return ("npm ci", "safe-template:npm-ci", "node_modules")
    if "pnpm-lock.yaml" in file_set:
        return ("pnpm install --frozen-lockfile", "safe-template:pnpm-install", "node_modules")
    if "yarn.lock" in file_set:
        if ".yarnrc.yml" in file_set:
            return ("yarn install --immutable", "safe-template:yarn-berry-install", ".yarn/cache")
        return ("yarn install --frozen-lockfile", "safe-template:yarn-install", "node_modules")
    if "bun.lockb" in file_set or "bun.lock" in file_set:
        return ("bun install --frozen-lockfile", "safe-template:bun-install", "node_modules")
    return None


def scan_safe_contracts(root: Path) -> list[dict[str, Any]]:
    contracts: list[dict[str, Any]] = []
    seen_outputs: set[str] = set()

    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        dirs[:] = [
            d for d in dirs
            if d not in PRUNE_DIRS and not d.startswith(".agentfs")
        ]
        file_set = set(files)
        rel = rel_posix(current_path, root)
        cwd = rel or "."
        package_json = read_package_json(current_path / "package.json") if "package.json" in file_set else {}

        def add(output_name: str, run: str, proof: str) -> None:
            add_contract(
                contracts,
                seen_outputs,
                join_rel(rel, output_name),
                cwd,
                run,
                proof,
            )

        install = package_manager_install_contract(file_set, package_json) if "package.json" in file_set else None
        if install is not None:
            run, proof, output_name = install
            workspace_patterns = []
            if "pnpm-workspace.yaml" in file_set:
                workspace_patterns.extend(pnpm_workspace_patterns(current_path / "pnpm-workspace.yaml"))
            workspace_patterns.extend(package_workspaces(package_json))
            package_dirs = workspace_package_dirs(current_path, workspace_patterns)

            if package_dirs and is_js_workspace_root(current_path, package_json, file_set):
                outputs = [join_rel(rel, output_name)]
                for package_dir in package_dirs:
                    package_rel = rel_posix(package_dir, root)
                    outputs.append(join_rel(package_rel, output_name))
                add_multi_output_contract(
                    contracts,
                    seen_outputs,
                    join_rel(rel, f"workspace-{proof.removeprefix('safe-template:')}"),
                    outputs,
                    cwd,
                    run,
                    proof,
                )
            else:
                add(output_name, run, proof)

        if "package.json" in file_set:
            output_name = package_build_output(package_json, current_path)
            if output_name is not None:
                scripts = package_json.get("scripts")
                build = scripts.get("build") if isinstance(scripts, dict) else "build"
                run = "npm run build"
                if "pnpm-lock.yaml" in file_set or (root / "pnpm-lock.yaml").is_file():
                    run = "pnpm run build"
                elif "yarn.lock" in file_set or (root / "yarn.lock").is_file():
                    run = "yarn build"
                elif "bun.lockb" in file_set or "bun.lock" in file_set or (root / "bun.lock").is_file() or (root / "bun.lockb").is_file():
                    run = "bun run build"
                elif "package-lock.json" in file_set or (root / "package-lock.json").is_file():
                    run = "npm run build"
                if isinstance(build, str) and re.search(r"\bpnpm\s+--recursive\b|\bpnpm\s+-r\b", build):
                    # Root recursive builds are orchestration commands; package
                    # outputs get their own package-local build contracts below.
                    pass
                else:
                    add_contract(
                        contracts,
                        seen_outputs,
                        join_rel(rel, output_name),
                        cwd,
                        run,
                        "safe-template:web-build",
                    )

        if "requirements.txt" in file_set:
            add(
                ".venv",
                "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt",
                "safe-template:pip-venv",
            )
        if "pyproject.toml" in file_set and "poetry.lock" in file_set:
            add(".venv", "poetry install --no-root --sync", "safe-template:poetry-install")
        if "pyproject.toml" in file_set and "uv.lock" in file_set:
            add(".venv", "uv sync --frozen", "safe-template:uv-sync")
        if "Pipfile" in file_set and "Pipfile.lock" in file_set:
            add(".venv", "PIPENV_VENV_IN_PROJECT=1 pipenv sync", "safe-template:pipenv-sync")

        if "Cargo.toml" in file_set and "Cargo.lock" in file_set:
            add("target", "cargo build --locked", "safe-template:cargo-build")

        if "go.mod" in file_set and "go.sum" in file_set:
            add(".gocache", "GOCACHE=.gocache GOMODCACHE=.gomodcache go build ./...", "safe-template:go-build")
            add(".gomodcache", "GOCACHE=.gocache GOMODCACHE=.gomodcache go build ./...", "safe-template:go-build")

        if "CMakeLists.txt" in file_set:
            add("build", "cmake -S . -B build && cmake --build build", "safe-template:cmake-build")
        if "meson.build" in file_set:
            add("builddir", "meson setup builddir && meson compile -C builddir", "safe-template:meson-build")
        if "Makefile" in file_set and (has_file(current_path, "Makefile") or has_file(current_path, "makefile")):
            makefile = (current_path / "Makefile").read_text(errors="ignore") if has_file(current_path, "Makefile") else ""
            if re.search(r"(^|[^A-Za-z0-9_./-])(build|out)/", makefile):
                output = "build" if "build/" in makefile else "out"
                add(output, "make", "safe-template:make-build")

        if "pom.xml" in file_set:
            add("target", "mvn package", "safe-template:maven-package")
        if "build.gradle" in file_set or "build.gradle.kts" in file_set:
            gradle_cmd = "./gradlew build" if "gradlew" in file_set else "gradle build"
            add("build", gradle_cmd, "safe-template:gradle-build")
            add(".gradle", gradle_cmd, "safe-template:gradle-build")

        if any(name.endswith(".csproj") for name in file_set) or any(name.endswith(".sln") for name in file_set):
            add("bin", "dotnet restore && dotnet build", "safe-template:dotnet-build")
            add("obj", "dotnet restore && dotnet build", "safe-template:dotnet-build")

        if "Gemfile" in file_set and "Gemfile.lock" in file_set:
            add("vendor/bundle", "bundle config set path vendor/bundle && bundle install", "safe-template:bundler-install")
        if "composer.json" in file_set and "composer.lock" in file_set:
            add("vendor", "composer install --no-interaction --prefer-dist", "safe-template:composer-install")
        if "Package.swift" in file_set:
            add(".build", "swift build", "safe-template:swift-build")
        if "mix.exs" in file_set and "mix.lock" in file_set:
            add("deps", "mix deps.get", "safe-template:mix-deps")
            add("_build", "mix deps.get && mix compile", "safe-template:mix-compile")
        if "renv.lock" in file_set:
            add("renv/library", "Rscript -e 'renv::restore(prompt = FALSE)'", "safe-template:renv-restore")
        if "Project.toml" in file_set and "Manifest.toml" in file_set:
            add(".julia", "JULIA_DEPOT_PATH=.julia julia --project=. -e 'using Pkg; Pkg.instantiate()'", "safe-template:julia-instantiate")

    return contracts


def classify_pattern_covers(pattern: str, output: str) -> bool:
    p_parts = pattern.split("/")
    o_parts = output.split("/")
    if len(p_parts) != len(o_parts):
        return False
    return all(p == "*" or p == o for p, o in zip(p_parts, o_parts))


def compressed_classify_patterns(outputs: list[str]) -> list[str]:
    remaining = list(dict.fromkeys(outputs))
    compressed: list[str] = []

    def apply_pattern(pattern: str, minimum: int) -> None:
        nonlocal remaining
        covered = [output for output in remaining if classify_pattern_covers(pattern, output)]
        if len(covered) < minimum:
            return
        compressed.append(pattern)
        remaining = [output for output in remaining if output not in covered]

    # Workspace-heavy repositories can easily exceed the kernel's compact
    # classify-state budget if every package output is emitted literally.
    # Keep contracts concrete, but compress mount-time routing rules by
    # component shape.
    for prefix in ("packages", "tests", "apps", "libs", "crates"):
        apply_pattern(f"{prefix}/*/node_modules", 2)
        apply_pattern(f"{prefix}/*/dist", 2)

    return compressed + remaining


def build_classify(contracts: list[dict[str, Any]], mode: str,
                   preserve_patterns: list[str] | None = None) -> str:
    outputs: list[str] = []
    seen_outputs: set[str] = set()
    for contract in contracts:
        norm = normalize_contract(contract)
        for output in norm["outputs"]:
            if output not in seen_outputs:
                seen_outputs.add(output)
                outputs.append(output)
    if mode == "aggressive":
        rules = ["**:reproducible"]
        seen = {"**"}
    else:
        rules = []
        seen = set()
    for pattern in compressed_classify_patterns(outputs):
        if pattern not in seen:
            seen.add(pattern)
            rules.append(f"{pattern}:reproducible")
    if mode == "aggressive":
        for pattern in preserve_patterns or []:
            if pattern not in seen:
                seen.add(pattern)
                rules.append(f"{pattern}:persistent")
    return ";".join(rules)


def default_plan_path(base: Path) -> Path:
    return base / ".agentfs" / "plan.json"


def load_json(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise AgentFSError(f"missing JSON file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise AgentFSError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AgentFSError(f"JSON root must be an object: {path}")
    return data


def load_plan(path: Path) -> dict[str, Any]:
    plan = load_json(path)
    contracts = plan.get("contracts", [])
    if not isinstance(contracts, list):
        raise AgentFSError("plan.contracts must be a list")
    plan["contracts"] = [normalize_contract(contract) for contract in contracts]
    return plan


def load_plan_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    return load_plan(path)


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    tmp.replace(path)


def cmd_plan(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if not root.is_dir():
        raise AgentFSError(f"root is not a directory: {root}")
    base = Path(args.base)
    out = Path(args.output) if args.output else default_plan_path(base)

    contracts = scan_safe_contracts(root)
    preserve_patterns: list[str] = []
    if args.mode == "aggressive":
        preserve_patterns = load_preserve_patterns(base, args.preserve_file, args.preserve)
    classify = build_classify(contracts, args.mode, preserve_patterns)
    plan: dict[str, Any] = {
        "v": SCHEMA_VERSION,
        "mode": args.mode,
        "root": str(root),
        "classify": classify,
        "contracts": contracts,
    }
    if args.mode == "aggressive":
        task = task_metadata_from_args(args)
        if task:
            plan["task"] = task
        plan["aggressive"] = {
            "semantics": "task-resumability",
            "preserve": preserve_patterns,
            "disposable_default": "non-preserved mutable workspace state",
            "explain_patterns": AGGRESSIVE_PATTERNS,
        }
        plan["resume"] = {
            "context": "original task plus AgentFS restore summary",
            "records_prompt_timeline": False,
        }
    write_json(out, plan)

    if args.print_classify:
        print(classify)
    else:
        print(f"[agentfs] wrote plan: {out}")
        print(f"[agentfs] contracts: {len(contracts)}")
        print(f"[agentfs] classify: {classify}")
    return 0


def cmd_classify(args: argparse.Namespace) -> int:
    plan = load_plan(Path(args.plan))
    print(plan.get("classify", ""))
    return 0


def next_numbered_file(directory: Path, suffix: str = ".json") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    max_num = 0
    for child in directory.iterdir():
        if child.is_file() and child.name.endswith(suffix):
            stem = child.name[:-len(suffix)]
            if stem.isdigit():
                max_num = max(max_num, int(stem))
    return directory / f"{max_num + 1:06d}{suffix}"


def output_present(mnt: Path, rel_output: str) -> bool:
    target = safe_join(mnt, rel_output, "contract output")
    return target.exists() or target.is_symlink()


def materialization_outputs(mnt: Path, contracts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    seen: set[str] = set()
    for contract in contracts:
        norm = normalize_contract(contract)
        for output in norm["outputs"]:
            if output in seen:
                continue
            seen.add(output)
            states.append({
                "path": output,
                "contract": norm["id"],
                "present": output_present(mnt, output),
            })
    return states


def restore_hint_fingerprint(contracts: list[dict[str, Any]], outputs: list[dict[str, Any]]) -> str:
    normalized = {
        "contracts": [normalize_contract(contract) for contract in contracts],
        "outputs": normalize_output_states(outputs),
    }
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"))


def normalize_output_states(outputs: Any) -> list[dict[str, Any]]:
    if outputs is None:
        return []
    if not isinstance(outputs, list):
        raise AgentFSError("restore hint outputs must be a list")
    normalized: list[dict[str, Any]] = []
    for item in outputs:
        if not isinstance(item, dict):
            raise AgentFSError("restore hint output must be an object")
        path = item.get("path")
        contract = item.get("contract")
        present = item.get("present")
        if not isinstance(path, str):
            raise AgentFSError("restore hint output.path must be a string")
        validate_rel_path(path, "restore hint output path")
        if contract is None:
            contract = path.rstrip("/")
        if not isinstance(contract, str) or not contract:
            raise AgentFSError("restore hint output.contract must be a non-empty string")
        if not isinstance(present, bool):
            raise AgentFSError("restore hint output.present must be a boolean")
        normalized.append({
            "path": path.rstrip("/"),
            "contract": contract,
            "present": present,
        })
    return normalized


def hint_paths(mnt: Path) -> list[Path]:
    return [
        mnt / ".agentfs" / "restore",
        mnt / ".agentfs" / "replay",
    ]


def iter_hint_files(mnt: Path) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for directory in hint_paths(mnt):
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            try:
                key = path.resolve(strict=False)
            except OSError:
                key = path
            if key in seen:
                continue
            seen.add(key)
            files.append(path)
    return sorted(files, key=lambda path: (path.name, str(path)))


def normalize_hint(data: dict[str, Any]) -> dict[str, Any]:
    items = data.get("contracts", [])
    if not isinstance(items, list):
        raise AgentFSError("restore hint contracts must be a list")
    contracts = [normalize_contract(item) for item in items]
    outputs = normalize_output_states(data.get("outputs"))
    if not outputs:
        # Backward compatibility for older replay JSON: all contract outputs were
        # implicitly considered materialized.
        outputs = [
            {"path": output, "contract": contract["id"], "present": True}
            for contract in contracts
            for output in contract["outputs"]
        ]
    return {
        "v": data.get("v", SCHEMA_VERSION),
        "contracts": contracts,
        "outputs": outputs,
    }


def latest_visible_hint(mnt: Path) -> dict[str, Any] | None:
    latest: dict[str, Any] | None = None
    for path in iter_hint_files(mnt):
        try:
            latest = normalize_hint(load_json(path))
        except AgentFSError:
            continue
    return latest


def visible_contracts(replay_dir: Path) -> list[dict[str, Any]]:
    contracts: list[dict[str, Any]] = []
    if not replay_dir.is_dir():
        return contracts
    for path in sorted(replay_dir.glob("*.json")):
        try:
            data = load_json(path)
        except AgentFSError:
            continue
        items = data.get("contracts", [])
        if not isinstance(items, list):
            continue
        for item in items:
            try:
                contracts.append(normalize_contract(item))
            except AgentFSError:
                continue
    return contracts


def latest_visible_contracts(replay_dir: Path) -> list[dict[str, Any]]:
    if not replay_dir.is_dir():
        return []
    latest: list[dict[str, Any]] = []
    for path in sorted(replay_dir.glob("*.json")):
        try:
            data = load_json(path)
        except AgentFSError:
            continue
        items = data.get("contracts", [])
        if not isinstance(items, list):
            continue
        parsed: list[dict[str, Any]] = []
        for item in items:
            try:
                parsed.append(normalize_contract(item))
            except AgentFSError:
                parsed = []
                break
        latest = parsed
    return latest


def read_state(path: Path) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError as exc:
        raise AgentFSError(f"state file not found: {path}") from exc
    if not value:
        raise AgentFSError(f"state file is empty: {path}")
    return value


def next_layer_dirs(base: Path, prefix: str) -> tuple[Path, Path]:
    max_num = 0
    for child in base.iterdir() if base.exists() else []:
        name = child.name
        if name.startswith(prefix):
            rest = name[len(prefix):]
            if rest.isdigit():
                max_num = max(max_num, int(rest))
    idx = max_num + 1
    return base / f"{prefix}{idx}", base / f"{prefix}w{idx}"


def run_checked(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(argv, text=True, capture_output=True, **kwargs)
    if proc.returncode != 0:
        raise AgentFSError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout:\n{proc.stdout}\n"
            f"stderr:\n{proc.stderr}"
        )
    return proc


def new_layer_pair(base: Path, prefix: str, root: os.stat_result | None):
    upper, work = next_layer_dirs(base, prefix)
    created = []
    try:
        for directory in (upper, work):
            directory.mkdir(parents=True)
            created.append(directory)
        if root is not None:
            os.chown(upper, root.st_uid, root.st_gid)
            os.chmod(upper, stat.S_IMODE(root.st_mode))
    except BaseException:
        for directory in reversed(created):
            directory.rmdir()
        raise
    return upper, work


def cmd_checkpoint(args: argparse.Namespace) -> int:
    base = Path(args.base)
    mnt = Path(args.mnt)
    state = Path(args.state) if args.state else base / ".agentfs-state"
    plan_path = Path(args.plan) if args.plan else default_plan_path(base)
    plan = load_plan(plan_path)

    restore_dir = mnt / ".agentfs" / "restore"
    outputs = materialization_outputs(mnt, plan["contracts"])
    current_fingerprint = restore_hint_fingerprint(plan["contracts"], outputs)
    latest_hint = latest_visible_hint(mnt)
    latest_fingerprint = (
        restore_hint_fingerprint(latest_hint["contracts"], latest_hint["outputs"])
        if latest_hint is not None
        else None
    )
    restore_file: str | None = None
    if current_fingerprint != latest_fingerprint:
        restore_path = next_numbered_file(restore_dir)
        write_json(restore_path, {
            "v": SCHEMA_VERSION,
            "contracts": plan["contracts"],
            "outputs": outputs,
        })
        restore_file = restore_path.relative_to(mnt).as_posix()

    current_upper = read_state(state)
    root = mnt.lstat()
    if not stat.S_ISDIR(root.st_mode):
        raise AgentFSError("checkpoint root must be a real directory")
    new_upper, new_work = new_layer_pair(base, "u", root)

    proc = run_checked([
        args.checkpoint_bin,
        str(mnt),
        str(new_upper),
        str(new_work),
        current_upper,
    ])
    gen = proc.stdout.strip()
    state.write_text(str(new_upper) + "\n", encoding="utf-8")

    gen_path = base / ".agentfs" / "generations" / f"{gen}.json"
    write_json(gen_path, {
        "v": SCHEMA_VERSION,
        "generation": gen,
        "frozen_upper_path": current_upper,
        "root_metadata": dict(uid=root.st_uid, gid=root.st_gid, mode=stat.S_IMODE(root.st_mode)),
        "upper": str(new_upper),
        "work": str(new_work),
        "restore": restore_file,
        "replay": restore_file,
    })
    print(gen)
    return 0


def safe_delete_output(sidecar_root: Path, rel_output: str) -> None:
    target = safe_join(sidecar_root, rel_output, "contract output")
    if not target.exists() and not target.is_symlink():
        return
    if target.is_dir() and not target.is_symlink():
        shutil.rmtree(target)
    else:
        target.unlink()


def clean_sidecar_root(sidecar_root: Path) -> dict[str, int]:
    stats = {"removed_entries": 0}
    if not sidecar_root.exists():
        return stats
    if sidecar_root.is_symlink() or not sidecar_root.is_dir():
        raise AgentFSError(f"sidecar root is not a directory: {sidecar_root}")
    for child in sidecar_root.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
        stats["removed_entries"] += 1
    return stats


def merged_contracts_for_restore(replay_dir: Path, mode: str) -> list[dict[str, Any]]:
    by_output: dict[str, dict[str, Any]] = {}
    for contract in latest_visible_contracts(replay_dir):
        proof = contract["proof"]
        if mode == "safe" and not proof.startswith(SAFE_PROOF_PREFIXES):
            continue
        by_output[contract_key(contract)] = contract
    return list(by_output.values())


def restore_plan_for_mode(mnt: Path, mode: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    hint = latest_visible_hint(mnt)
    if hint is None:
        return [], []

    indexed_contracts: list[tuple[int, dict[str, Any]]] = []
    allowed_ids: set[str] = set()
    for index, contract in enumerate(hint["contracts"]):
        proof = contract["proof"]
        if mode == "safe" and not proof.startswith(SAFE_PROOF_PREFIXES):
            continue
        indexed_contracts.append((index, contract))
        allowed_ids.add(contract["id"])

    tracked_outputs = [
        output
        for output in hint["outputs"]
        if output["contract"] in allowed_ids
    ]
    present_contracts = {
        output["contract"]
        for output in tracked_outputs
        if output["present"]
    }
    contracts_to_run = [
        (index, contract)
        for index, contract in indexed_contracts
        if contract["id"] in present_contracts
    ]
    contracts_to_run.sort(key=lambda item: (item[1]["order"], item[0]))
    return tracked_outputs, [contract for _, contract in contracts_to_run]


def execute_action(mnt: Path, action: dict[str, str]) -> None:
    cwd_rel = action.get("cwd", ".")
    cwd = mnt if cwd_rel == "." else safe_join(mnt, cwd_rel, "contract action cwd")
    if not cwd.is_dir():
        raise AgentFSError(f"action cwd does not exist: {cwd}")
    proc = subprocess.run(
        ["bash", "-lc", action["run"]],
        cwd=str(cwd),
        text=True,
    )
    if proc.returncode != 0:
        raise AgentFSError(f"replay action failed ({proc.returncode}) in {cwd}: {action['run']}")


def latest_resume_context(base: Path) -> dict[str, Any]:
    resume_dir = base / ".agentfs" / "resume"
    if not resume_dir.is_dir():
        raise AgentFSError(f"resume context directory does not exist: {resume_dir}")
    files = sorted(resume_dir.glob("*.json"))
    if not files:
        raise AgentFSError(f"no resume context files in: {resume_dir}")
    return load_json(files[-1])


def render_resume_prompt(context: dict[str, Any]) -> str:
    task = context.get("task", {})
    lines = [
        "You are resuming after an AgentFS aggressive restore.",
        "",
        "AgentFS restored persistent anchors to the requested checkpoint and replayed available safe contracts.",
        "Non-preserved mutable workspace state was treated as disposable and may have been discarded.",
    ]
    if isinstance(task, dict):
        task_id = task.get("id")
        summary = task.get("summary")
        prompt = task.get("original_prompt")
        if task_id:
            lines.extend(["", f"Task id: {task_id}"])
        if summary:
            lines.extend(["", "Task summary:", str(summary)])
        if prompt:
            lines.extend(["", "Original task prompt:", str(prompt)])
    preserve = context.get("preserve", [])
    if isinstance(preserve, list) and preserve:
        lines.extend(["", "Persistent preserve rules:"])
        lines.extend(f"- {pattern}" for pattern in preserve[:80])
        if len(preserve) > 80:
            lines.append(f"- ... {len(preserve) - 80} more")
    replayed = context.get("safe_contracts_replayed", [])
    if isinstance(replayed, list) and replayed:
        lines.extend(["", "Safe contracts replayed:"])
        for item in replayed[:80]:
            if isinstance(item, dict):
                lines.append(f"- {item.get('id', '<unknown>')}: {', '.join(item.get('outputs', []))}")
        if len(replayed) > 80:
            lines.append(f"- ... {len(replayed) - 80} more")
    lines.extend([
        "",
        "Continue the original task from this restored workspace.",
        "If an intermediate file is missing, regenerate it instead of assuming it was meant to be preserved.",
    ])
    return "\n".join(lines) + "\n"


def restore_route_payload(manifest: dict[str, Any]) -> bytes:
    """Serialize the controller's validated target snapshot, never live routes."""
    try:
        if not isinstance(manifest.get("committed_routes"), list):
            raise ValueError("missing target routing snapshot")
        records = []
        paths = set()
        for route in manifest["committed_routes"]:
            operation = route["operation"]
            scope = {"file": 1, "subtree": 2}[route["scope"]]
            path = route["path"]
            validate_rel_path(path, "restore route")
            encoded = os.fsencode(path) + b"\0"
            if len(encoded) > 256 or path in paths:
                raise ValueError("invalid or duplicate restore route path")
            paths.add(path)
            owner = "sidecar" if operation == "add" else "upper"
            if route["owner"] != owner:
                raise ValueError("restore route owner mismatch")
            op = {"add": 1, "remove": 2, "pin": 3}[operation]
            if op == 2:
                continue  # REMOVE is an outcome, not an installed route.
            records.append(struct.pack("=IIII256s", op, scope, len(encoded), 0, encoded))
        if len(records) > 128:
            raise ValueError("too many restore routes")
        return b"".join(records)
    except (KeyError, TypeError, ValueError) as exc:
        raise AgentFSError(f"invalid target generation routes: {exc}") from exc


def resident_restore_root(base: Path, generation: int) -> os.stat_result:
    """Use the existing Pi resident receipt, never the newer live root."""
    metrics = os.environ.get("AGENTFS_METRICS_FILE")
    if metrics is None:
        receipt = base / ".agentfs" / "generations" / f"{generation}.json"
        if not receipt.exists():
            raise AgentFSError("restore requires its target checkpoint root receipt")
        event = load_json(receipt)
        if "frozen_upper_path" not in event:
            raise AgentFSError("restore checkpoint does not bind its target root")
        if str(event.get("generation")) != str(generation):
            raise AgentFSError("restore checkpoint generation differs")
    else:
        event = resident_restore_event(Path(metrics), generation)
    if not isinstance(event.get("frozen_upper_path"), str):
        raise AgentFSError("restore target root path is invalid")
    frozen = Path(event["frozen_upper_path"])
    if (frozen.parent != base or frozen.name in (".", "..") or
            str(frozen) != event["frozen_upper_path"]):
        raise AgentFSError("resident restore target root is outside its owned base")
    root = frozen.lstat()
    if not stat.S_ISDIR(root.st_mode):
        raise AgentFSError("resident restore target root must be a real directory")
    if "root_metadata" in event and event["root_metadata"] != dict(
            uid=root.st_uid, gid=root.st_gid, mode=stat.S_IMODE(root.st_mode)):
        raise AgentFSError("restore checkpoint root metadata changed")
    return root


def resident_metrics_events(metrics_path: Path) -> Any:
    """The resident owner's checkpoint events: metrics.json as its last close
    wrote it whole, then the journal of the saves since (metrics.jsonl, one
    complete line per save), as agentfs_checkpoint.read_metrics."""
    events = load_json(metrics_path).get("checkpoint_events")
    journal = metrics_path.with_suffix(".jsonl")
    try:
        if journal.is_symlink():
            raise AgentFSError("resident restore metrics journal is invalid")
        data = journal.read_bytes()
    except FileNotFoundError:
        return events
    if events is None:
        events = []  # No whole write yet: the first owner has not closed.
    if not isinstance(events, list):
        raise AgentFSError("resident restore checkpoint events are invalid")
    for line in data[:data.rfind(b"\n") + 1].splitlines():
        try:
            event = json.loads(line)
        except ValueError as exc:
            raise AgentFSError("resident restore metrics journal is invalid") from exc
        index = event.get("index") if isinstance(event, dict) else None
        if type(index) is not int or index > len(events) + 1:
            raise AgentFSError("resident restore metrics journal skips a checkpoint")
        if index == len(events) + 1:
            events.append(event)
    return events


def resident_restore_event(metrics_path: Path, generation: int):
    if metrics_path.is_symlink() or not metrics_path.is_file():
        raise AgentFSError("resident restore requires its checkpoint metrics")
    events = resident_metrics_events(metrics_path)
    if not isinstance(events, list):
        raise AgentFSError("resident restore checkpoint events are invalid")
    matches = [row for row in events if isinstance(row, dict) and row.get("generation") == generation]
    if len(matches) != 1:
        raise AgentFSError("resident restore requires one exact target checkpoint")
    event = matches[0]
    if (type(event["generation"]) is not int or event.get("hot_success") is not True or
            event.get("executor") != "resident" or not isinstance(event.get("frozen_upper_path"), str)):
        raise AgentFSError("resident restore target checkpoint is invalid")
    return event


def open_sidecar_controller(path: str, state_dir: str) -> Any:
    """Open the resident controller's state with its own module, in this process.

    restore-begin and recover were two runs of the same script, each a new
    interpreter that compiled it and replayed the journal. One Controller now
    runs both calls in their original order on the same state directory.
    """
    spec = importlib.util.spec_from_file_location("agentfs_restore_controller", path)
    if spec is None or spec.loader is None:
        raise AgentFSError(f"cannot load sidecar controller: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # Its dataclasses resolve their module.
    try:
        spec.loader.exec_module(module)
        return module.Controller(
            state_dir, mode=os.environ.get("AGENTFS_DYNAMIC_POLICY_MODE", "dynamic")
        )
    except Exception as exc:
        raise AgentFSError(f"sidecar controller unavailable: {exc}") from exc


def controller_step(name: str, step: Any, *args: Any, **kwargs: Any) -> Any:
    """A controller refusal fails the restore as its CLI's nonzero exit did."""
    try:
        return step(*args, **kwargs)
    except Exception as exc:
        raise AgentFSError(f"sidecar controller {name} failed: {exc}") from exc


def write_restore_timeline(path: str | None, marks: list[list[Any]], costs: dict[str, Any]) -> None:
    """The restore's own marks for its caller. Timing only: no fsync,
    and a write that fails costs the marks, never the restore."""
    if not path:
        return
    try:
        Path(path).write_text(json.dumps({"marks": marks, "costs": costs}), encoding="utf-8")
    except OSError:
        pass


def cmd_restore(args: argparse.Namespace) -> int:
    marks = [["entered", time.monotonic_ns()]]
    costs: dict[str, Any] = {}

    def mark(name: str, controller_costs: Any = None) -> None:
        marks.append([name, time.monotonic_ns()])
        take = getattr(controller_costs, "take_costs", None)
        if take is not None:
            costs[name] = take()

    base = Path(args.base)
    mnt = Path(args.mnt)
    state = Path(args.state) if args.state else base / ".agentfs-state"
    plan = load_plan_if_exists(default_plan_path(base)) if args.mode == "aggressive" else None
    controller = os.environ.get("AGENTFS_SIDECAR_CONTROLLER")
    controller_state = os.environ.get("AGENTFS_SIDECAR_CONTROLLER_STATE")
    dynamic_policy = os.environ.get("AGENTFS_DYNAMIC_POLICY") == "1"
    root = resident_restore_root(base, int(args.target_gen))
    if dynamic_policy:
        if not controller or not controller_state or not Path(controller).is_file():
            raise AgentFSError(
                "dynamic restore requires the sidecar controller and state directory"
            )
    new_upper, new_work = new_layer_pair(base, "r", root)
    mark("prepared")
    sidecar = None
    if dynamic_policy:
        sidecar = open_sidecar_controller(controller, controller_state)
        mark("controller_opened", sidecar)
        # This durable marker prevents a crash after the persistent rewind
        # from accidentally recovering the controller's newer routing state.
        routes = restore_route_payload(controller_step(
            "restore-begin", sidecar.begin_restore, int(args.target_gen)))
        mark("restore_begun", sidecar)
    restore_command = [
        args.restore_bin,
        str(mnt),
        str(args.target_gen),
        str(new_upper),
        str(new_work),
    ]
    if dynamic_policy:
        # Keep the snapshot private and alive for the synchronous ioctl only.
        # Even an empty file sets TARGET_ROUTES, so no live-table fallback.
        with tempfile.NamedTemporaryFile(prefix="agentfs-restore-routes-") as stream:
            stream.write(routes)
            stream.flush()
            proc = run_checked(restore_command + ["--routes-file", stream.name])
    else:
        proc = run_checked(restore_command)
    mark("layers_switched")
    new_epoch = proc.stdout.strip()
    state.write_text(str(new_upper) + "\n", encoding="utf-8")

    tracked_outputs, contracts = restore_plan_for_mode(mnt, args.mode)
    mark("state_written")
    sidecar_root = base / "sidecar"
    disposable_stats = {"removed_entries": 0}
    if args.mode == "aggressive" or os.environ.get("AGENTFS_DYNAMIC_POLICY") == "1":
        disposable_stats = clean_sidecar_root(sidecar_root)
    else:
        for output in tracked_outputs:
            safe_delete_output(sidecar_root, output["path"])
    mark("sidecar_cleaned")

    # The persistent rewind has already cleared the kernel's run-local policy,
    # and the unversioned sidecar is now empty.  Restore exactly the routing
    # snapshot bound to target_gen before any regeneration action can run.
    if dynamic_policy:
        controller_step("recover", sidecar.recover_mount, str(mnt),
                        generation=int(args.target_gen))
        mark("recovered", sidecar)
    replayed: list[dict[str, Any]] = []
    for contract in contracts:
        for action in contract["actions"]:
            execute_action(mnt, action)
        replayed.append({
            "id": contract["id"],
            "outputs": contract["outputs"],
            "order": contract["order"],
        })

    if args.mode == "aggressive":
        aggressive = plan.get("aggressive", {}) if plan else {}
        task = plan.get("task", {}) if plan else {}
        context = {
            "v": SCHEMA_VERSION,
            "mode": "aggressive",
            "semantics": "task-resumability",
            "target_gen": str(args.target_gen),
            "new_epoch": new_epoch,
            "task": task if isinstance(task, dict) else {},
            "preserve": aggressive.get("preserve", []) if isinstance(aggressive, dict) else [],
            "safe_contracts_replayed": replayed,
            "tracked_outputs": tracked_outputs,
            "disposable_invalidated": True,
            "disposable_stats": disposable_stats,
            "records_prompt_timeline": False,
            "message": "Persistent anchors were restored, safe contracts were replayed when present, and non-preserved sidecar state was invalidated. Resume the original task with this context.",
        }
        write_json(base / ".agentfs" / "resume" / f"{new_epoch}.json", context)

    mark("contracts_replayed")
    write_restore_timeline(getattr(args, "timeline_file", None), marks, costs)
    print(new_epoch)
    return 0


def cmd_resume_prompt(args: argparse.Namespace) -> int:
    context = load_json(Path(args.context)) if args.context else latest_resume_context(Path(args.base))
    print(render_resume_prompt(context), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=os.environ.get("AGENTFS_BASE", DEFAULT_BASE))
    parser.add_argument("--mnt", default=os.environ.get("AGENTFS_MNT", DEFAULT_MNT))
    sub = parser.add_subparsers(dest="cmd", required=True)

    plan = sub.add_parser("plan", help="scan a project and write an AgentFS plan")
    plan.add_argument("--root", required=True)
    plan.add_argument("--mode", choices=("safe", "aggressive"), default=os.environ.get("AGENTFS_MODE", "safe"))
    plan.add_argument("--output")
    plan.add_argument("--print-classify", action="store_true")
    plan.add_argument("--preserve-file", default=os.environ.get("AGENTFS_PRESERVE_FILE"))
    plan.add_argument("--preserve", action="append", default=[])
    plan.add_argument("--task-id", default=os.environ.get("AGENTFS_TASK_ID"))
    plan.add_argument("--task-prompt", default=os.environ.get("AGENTFS_TASK_PROMPT"))
    plan.add_argument("--task-prompt-file", default=os.environ.get("AGENTFS_TASK_PROMPT_FILE"))
    plan.add_argument("--task-summary", default=os.environ.get("AGENTFS_TASK_SUMMARY"))
    plan.add_argument("--task-summary-file", default=os.environ.get("AGENTFS_TASK_SUMMARY_FILE"))
    plan.set_defaults(func=cmd_plan)

    classify = sub.add_parser("classify", help="print classify string from a plan")
    classify.add_argument("--plan", required=True)
    classify.set_defaults(func=cmd_classify)

    checkpoint = sub.add_parser("checkpoint", help="write replay metadata and call agentfs-checkpoint")
    checkpoint.add_argument("--plan")
    checkpoint.add_argument("--state")
    checkpoint.add_argument("--checkpoint-bin", default=os.environ.get("AGENTFS_CHECKPOINT_BIN", "agentfs-checkpoint"))
    checkpoint.set_defaults(func=cmd_checkpoint)

    restore = sub.add_parser("restore", help="call agentfs-restore and replay contracts")
    restore.add_argument("--target-gen", required=True)
    restore.add_argument("--mode", choices=("safe", "aggressive"), default=os.environ.get("AGENTFS_MODE", "safe"))
    restore.add_argument("--state")
    restore.add_argument("--timeline-file", help="write this restore's monotonic marks here (no fsync)")
    restore.add_argument("--restore-bin", default=os.environ.get("AGENTFS_RESTORE_BIN", "agentfs-restore"))
    restore.set_defaults(func=cmd_restore)

    resume_prompt = sub.add_parser("resume-prompt", help="render the latest aggressive resume context as an agent prompt")
    resume_prompt.add_argument("--context")
    resume_prompt.set_defaults(func=cmd_resume_prompt)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AgentFSError as exc:
        print(f"agentfs-managed: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
