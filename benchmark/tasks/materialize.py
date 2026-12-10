#!/usr/bin/env python3
"""Acquire checksum-pinned standard definitions; never run a solution or model."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import urllib.request
import uuid

from scoring_contract import discover_scoring, parse_task_toml, load_runner_contract, resolve_execution_contract

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".cache/task-sources"
# First-party W4 tasks live in this repository with their own catalog.
W4 = HERE.parent / "w4"

def hash_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def tree_fingerprint(directory):
    """Stable original-verifier identity, including names, modes and symlinks."""
    directory = Path(directory)
    digest = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory).as_posix()
        digest.update(relative.encode() + b"\0" + str(path.lstat().st_mode & 0o777).encode() + b"\0")
        if path.is_symlink():
            digest.update(b"symlink\0" + os.readlink(path).encode())
        elif path.is_file():
            digest.update(b"file\0" + hash_file(path).encode())
        else:
            digest.update(b"directory")
        digest.update(b"\n")
    return digest.hexdigest()

def acquire(artifact, cache=CACHE, offline=False):
    cache = Path(cache)
    name = Path(artifact["cache_filename"])
    if name.name != str(name):
        raise ValueError("source artifact cache name must be a basename")
    destination = cache / name
    if destination.exists():
        if hash_file(destination) != artifact["sha256"]:
            raise ValueError("cached source checksum differs; preserve and investigate it")
        return destination
    if offline:
        raise FileNotFoundError("checksum-pinned source artifact is not cached")
    # Only a download creates the cache: an offline miss leaves no empty directory behind.
    cache.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".download-" + uuid.uuid4().hex)
    try:
        with urllib.request.urlopen(artifact["url"], timeout=120) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        if hash_file(temporary) != artifact["sha256"]:
            raise ValueError("downloaded source checksum differs from source-lock")
        temporary.replace(destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination

def copy_git_task(archive, task_path, destination):
    """Separate public build context from tests/oracle; preserve regular modes."""
    destination = Path(destination)
    source_prefix = PurePosixPath(task_path)
    directory_modes = []
    with tarfile.open(archive, "r|gz") as source:
        for member in source:
            raw = PurePosixPath(member.name)
            if raw.is_absolute() or ".." in raw.parts:
                raise ValueError("unsafe archive path")
            relative = PurePosixPath(*raw.parts[1:])
            try:
                remainder = relative.relative_to(source_prefix)
            except ValueError:
                continue
            if not remainder.parts:
                continue
            first = remainder.parts[0]
            if first in ("instruction.md", "task.toml", "environment"):
                section = "public"
            elif first in ("tests", "solution"):
                section = "private"
            else:
                section = "private/source-extra"
            target = destination / section / str(remainder)
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.isdir():
                if target.is_symlink():
                    raise ValueError("archive directory follows a previously created symlink")
                target.mkdir(exist_ok=True)
                # Apply archive modes after extracting children so readonly
                # directories remain extractable and host umask is immaterial.
                directory_modes.append((target, member.mode & 0o777))
            elif member.isfile():
                if target.is_symlink():
                    raise ValueError("archive file follows a previously created symlink")
                with source.extractfile(member) as content, target.open("wb") as output:
                    shutil.copyfileobj(content, output)
                target.chmod(member.mode & 0o777)
            elif member.issym():
                link = PurePosixPath(member.linkname)
                boundary = (destination / section / ("environment" if first == "environment" else first)).resolve()
                resolved = (target.parent / str(link)).resolve()
                if link.is_absolute() or (resolved != boundary and boundary not in resolved.parents):
                    raise ValueError("archive symlink escapes its isolated section")
                os.symlink(member.linkname, target)
            else:
                raise ValueError("unsupported source archive member type")
    for target, mode in reversed(directory_modes):
        target.chmod(mode)
    if not (destination / "public/instruction.md").is_file() or not (destination / "private/tests/test.sh").is_file():
        raise ValueError("original instruction or private verifier entrypoint is absent")

def copy_repository_task(task_dir, destination):
    """The first-party layout, split like copy_git_task; script.json is the model's."""
    task_dir, destination = Path(task_dir), Path(destination)
    for path in sorted(task_dir.rglob("*")):
        remainder = path.relative_to(task_dir)
        first = remainder.parts[0]
        if first in ("instruction.md", "task.toml", "environment"):
            section = "public"
        elif first in ("tests", "solution", "script.json"):
            section = "private"
        else:
            section = "private/source-extra"
        target = destination / section / remainder
        if path.is_symlink():
            raise ValueError("first-party task trees hold no symlinks")
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            target.chmod(0o755)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            # Git records only the executable bit; the checkout umask is immaterial.
            target.chmod(0o755 if path.stat().st_mode & 0o100 else 0o644)
    if not (destination / "public/instruction.md").is_file() or not (destination / "private/tests/test.sh").is_file():
        raise ValueError("original instruction or private verifier entrypoint is absent")


def repository_fingerprint(directory):
    """Names, executable bits and contents of a checked-out tree, as Git records them."""
    directory, digest = Path(directory), hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or path.is_file():
            executable = b"-" if path.is_symlink() or not path.stat().st_mode & 0o100 else b"x"
            content = os.readlink(path).encode() if path.is_symlink() else hash_file(path).encode()
            digest.update(path.relative_to(directory).as_posix().encode() + b"\0" + executable + b"\0" + content + b"\n")
    return digest.hexdigest()


def registered_task(identity):
    """The pinned catalog row and source of one task identity."""
    if identity.split(":", 1)[0] == "w4":
        catalog = json.loads((W4 / "catalog.json").read_text())
        if repository_fingerprint(W4 / "tasks") != catalog["source"]["artifact"]["sha256"]:
            raise ValueError("first-party W4 tasks differ from their catalog; regenerate it")
        sources = dict(w4=catalog["source"])
    else:
        catalog = json.loads((HERE / "catalog.json").read_text())
        if hash_file(HERE / "source-lock.json") != catalog["source_lock_sha256"]:
            raise ValueError("catalog/source-lock identity mismatch")
        sources = json.loads((HERE / "source-lock.json").read_text())["sources"]
    candidates = [item for item in catalog["tasks"] if item["identity"] == identity]
    if len(candidates) != 1:
        raise ValueError("unknown or ambiguous suite-qualified standard task identity")
    return candidates[0], sources[candidates[0]["suite"]]


def execution_public_task(metadata, document):
    """Public immutable inputs shared by materialization, image and backend setup."""
    return {'identity': metadata['identity'], 'suite': metadata['identity'].split(':', 1)[0],
            'document': document, 'source': {key: metadata.get(key) for key in (
                'source_version', 'source_artifact_sha256', 'definition_checksums',
                'environment_tree_sha256', 'instruction_sha256')}}


def materialize(identity, output_parent, cache=CACHE, offline=False):
    task, source = registered_task(identity)
    artifact = acquire(source["artifact"], cache, offline) if source["kind"] != "repository_task_tree" else None
    parent = Path(output_parent).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix="task-" + task["task_id"] + "-", dir=parent))
    report = {"identity": identity, "source_version": source["dataset_version"], "source_artifact_sha256": source["artifact"]["sha256"],
              "task_manifest_path": str(destination / "materialized-task.json"),
              "runtime_status": "unvalidated", "image_reference": task["image_reference"], "image_digest": None,
              "public_dir": str(destination / "public"), "private_verifier_dir": str(destination / "private/tests"),
              "oracle_solution_dir": str(destination / "private/solution"), "execution_gates": task["execution_gates"],
              "definition_checksums": task["definition_checksums"], "instruction_sha256": task.get("instruction_sha256"),
              "declared_resources": task["declared_resources"], "agent_timeout_sec": task.get("agent_timeout_sec"),
              "verifier_timeout_sec": task.get("verifier_timeout_sec"), "build_timeout_sec": task.get("build_timeout_sec")}
    try:
        if source["kind"] in ("git_task_tree", "repository_task_tree"):
            if artifact is None:
                copy_repository_task(W4 / task["source_task_path"], destination)
            else:
                copy_git_task(artifact, task["source_task_path"], destination)
            for relative, expected in task["definition_checksums"].items():
                if hash_file(destination / "public" / relative) != expected:
                    raise ValueError("materialized original definition checksum differs: " + relative)
            if hash_file(destination / "private/tests/test.sh") != task["verifier_entry_sha256"]:
                raise ValueError("original verifier entrypoint checksum differs")
            report["original_verifier_entry_sha256"] = task["verifier_entry_sha256"]
            report["verifier_tree_sha256"] = tree_fingerprint(destination / "private/tests")
            dockerfile = destination / "public/environment/Dockerfile"
            workdirs = re.findall(r"^\s*WORKDIR\s+([^\n#]+)", dockerfile.read_text(), re.MULTILINE)
            report["declared_workdir"] = workdirs[-1].strip() if workdirs and workdirs[-1].strip().startswith("/") and "$" not in workdirs[-1] else None
            report["environment_dir"] = str(dockerfile.parent)
            report["environment_tree_sha256"] = tree_fingerprint(dockerfile.parent)
            document = parse_task_toml((destination / "public/task.toml").read_text())
            report["scoring_contract"] = discover_scoring(document, task["suite"])
            report["declared_environment_names"] = report["scoring_contract"]["environment_names"]
        elif source["kind"] == "huggingface_parquet":
            try:
                import pyarrow.parquet as parquet
            except ImportError as exc:
                raise RuntimeError("SWE materialization requires pyarrow to read the locked Parquet; no unpinned API fallback") from exc
            rows = [row for row in parquet.read_table(artifact).to_pylist() if row["instance_id"] == task["task_id"]]
            if len(rows) != 1:
                raise ValueError("SWE instance absent/ambiguous in pinned artifact")
            row = rows[0]
            public, private = destination / "public", destination / "private"
            public.mkdir(); private.mkdir()
            (public / "instruction.md").write_text(row["problem_statement"])
            if hash_file(public / "instruction.md") != task["instruction_sha256"]:
                raise ValueError("SWE original problem statement checksum differs")
            fields = ("instance_id", "repo", "base_commit", "environment_setup_commit", "version")
            (public / "task.json").write_text(json.dumps({key: row[key] for key in fields}, indent=2) + "\n")
            (private / "official-record.json").write_text(json.dumps(row, indent=2) + "\n")
            document = {}
            report.update(declared_workdir=None, environment_dir=None, private_verifier_dir=str(private), oracle_solution_dir=None,
                          scoring_contract=discover_scoring({}, task["suite"]), declared_environment_names=[])
        else:
            raise ValueError("unsupported official source kind")
        report['public_execution_input'] = execution_public_task(report, document)
        report['execution_contract'] = resolve_execution_contract(report['public_execution_input'], None, load_runner_contract(task['suite']))
        report["source_materialized"] = True
    except Exception as exc:
        report.update(source_materialized=False, error=f"{type(exc).__name__}: {exc}")
        (destination / "materialized-task.json").write_text(json.dumps(report, indent=2) + "\n")
        raise
    (destination / "materialized-task.json").write_text(json.dumps(report, indent=2) + "\n")
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True, help="suite:official-task-id")
    parser.add_argument("--output", type=Path, default=HERE.parent / ".cache/materialized-tasks")
    parser.add_argument("--cache", type=Path, default=CACHE)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    print(json.dumps(materialize(args.task, args.output, args.cache, args.offline), sort_keys=True))

if __name__ == "__main__":
    main()
