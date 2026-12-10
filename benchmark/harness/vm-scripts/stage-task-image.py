#!/usr/bin/env python3
"""Load a benchmark image and copy its workdir into an AgentFS lower tree."""

from __future__ import annotations

import argparse
import json
import hashlib
import re
import subprocess
import tempfile
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from workspace_metadata import root_metadata


def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, **kwargs)


def read_metadata(artifact_dir: Path) -> dict[str, object]:
    path = artifact_dir / "metadata.json"
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit(f"task image metadata not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid task image metadata: {exc}") from exc
    if not isinstance(metadata, dict) or metadata.get("schema_version") != 2:
        raise SystemExit("unsupported task image metadata schema")
    for key in ("image_id", "image_ref"):
        if not isinstance(metadata.get(key), str) or not metadata[key]:
            raise SystemExit(f"task image metadata is missing {key}")
    if re.fullmatch(r'sha256:[0-9a-f]{64}', metadata['image_id']) is None:
        raise ValueError('task image ID must be immutable SHA256')
    if metadata.get('os', 'linux') != 'linux' or metadata.get('architecture', 'amd64') != 'amd64':
        raise ValueError('task image artifact platform must be linux/amd64')
    expected = metadata.get('archive_sha256')
    if not isinstance(expected, str) or re.fullmatch('[0-9a-f]{64}', expected) is None:
        raise ValueError('task image archive checksum absent; prepare a new qualified artifact')
    digest = hashlib.sha256()
    archive = artifact_dir / 'image.tar.gz'
    if archive.is_symlink():
        raise ValueError('task image archive must not be symlinked')
    with archive.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError('task image archive checksum differs')
    return metadata


def validate_workdir(value: object) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        raise SystemExit("task image must declare an absolute Docker WORKDIR")
    path = PurePosixPath(value)
    if path == PurePosixPath("/") or ".." in path.parts:
        raise SystemExit("task image Docker WORKDIR must be below /, not / itself")
    return str(path)


def stage(args: argparse.Namespace) -> dict[str, object]:
    artifact_dir = args.artifact_dir.resolve()
    baseline_root = args.baseline_root.resolve()
    archive = artifact_dir / "image.tar.gz"
    if not archive.is_file():
        raise SystemExit(f"task image archive not found: {archive}")
    metadata = read_metadata(artifact_dir)
    image_id = str(metadata["image_id"])
    image_ref = str(metadata["image_ref"])

    run(
        [args.docker_bin, "image", "load", "--input", str(archive)],
        text=True,
        capture_output=True,
    )
    inspect = run(
        [args.docker_bin, "image", "inspect", "--format", "{{json .}}", image_id],
        text=True,
        capture_output=True,
    )
    try:
        inspected = json.loads(inspect.stdout)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"docker image inspect returned invalid config JSON: {exc}") from exc
    if not isinstance(inspected, dict) or inspected.get('Id') != image_id:
        raise ValueError('loaded task image identity differs')
    if inspected.get('Os') != 'linux' or inspected.get('Architecture') != 'amd64':
        raise ValueError('loaded task image must be linux/amd64')
    config = inspected.get('Config')
    if not isinstance(config, dict):
        raise SystemExit("docker image inspect config is not an object")
    workdir = validate_workdir(config.get("WorkingDir"))
    # Docker must bind the merged mount root, not a child dentry. Stage the
    # WORKDIR contents directly into lower so container paths stay unchanged.
    destination = baseline_root
    if args.baseline_root.is_symlink():
        raise SystemExit(f"refusing symlink baseline destination: {args.baseline_root}")
    if destination.exists() and any(destination.iterdir()):
        raise SystemExit(f"baseline destination must be empty: {destination}")
    destination.mkdir(parents=True, exist_ok=True)

    container = run(
        [args.docker_bin, "create", image_id], text=True, capture_output=True
    ).stdout.strip()
    if not container:
        raise SystemExit("docker create did not return a container ID")
    try:
        # Copy the directory itself with archive ownership. Copying only its
        # contents leaves the mount root at the supervisor's umask (often 077).
        # The temporary host parent remains private and is never mounted.
        with tempfile.TemporaryDirectory(prefix=".workdir-stage-", dir=destination.parent) as staging:
            run([args.docker_bin, "cp", "-a", f"{container}:{workdir}", staging])
            original = Path(staging) / PurePosixPath(workdir).name
            attributes = root_metadata(original)
            destination.rmdir()  # Checked empty above; never merge or overwrite.
            original.rename(destination)
            if root_metadata(destination) != attributes:
                raise ValueError('staged original WORKDIR root metadata differs')
    finally:
        run(
            [args.docker_bin, "rm", "-f", container],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    return {
        "image_id": image_id,
        "image_ref": image_ref,
        "workdir": workdir,
        "workspace_host_path": str(destination),
        "workspace_metadata": dict(schema_version=1, image_id=image_id, workdir=workdir, **attributes),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_dir", type=Path)
    parser.add_argument("baseline_root", type=Path)
    parser.add_argument("--docker-bin", default="docker", help=argparse.SUPPRESS)
    return parser.parse_args()


def main() -> None:
    print(json.dumps(stage(parse_args()), indent=2))


if __name__ == "__main__":
    main()
