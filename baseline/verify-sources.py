#!/usr/bin/env python3
"""Read-only check of pinned baseline sources; this is not runtime preflight."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent


def git(directory, *args):
    return subprocess.check_output(
        ["git", "-C", str(directory), *args], text=True, stderr=subprocess.PIPE
    ).strip()


def manifest_reference_errors(manifest, root=ROOT):
    """Check current RegenFS paths without rewriting historical run manifests."""
    root = Path(root).resolve()
    errors = []
    def patch_identity(relative, expected_sha, label):
        path = root / relative
        if not path.is_file():
            errors.append(f"{label}: referenced patch is missing: {relative}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected_sha:
            errors.append(f"{label}: referenced patch SHA-256 differs")
    for project in manifest.get("projects", []):
        for patch in project.get("patches", []):
            relative = patch["path"]
            if not relative.startswith(f"patches/baseline/{project['id']}/"):
                errors.append(f"{project['id']}: patch path is outside canonical patches/baseline/<project>/")
            patch_identity(relative, patch["sha256"], project["id"])
    for implementation in manifest.get("implementations", []):
        reuse = implementation.get("candidate_reuse")
        if not reuse:
            continue
        if reuse.get("repository_path") != ".":
            errors.append(f"{implementation['id']}: candidate_reuse.repository_path must be '.' for the current RegenFS root")
        patch_identity(reuse["patch"], reuse["sha256"], implementation["id"])
    return errors


def main():
    manifest = json.loads((ROOT / "baseline/manifest.json").read_text())
    reference_errors = manifest_reference_errors(manifest)
    failed = bool(reference_errors)
    for error in reference_errors:
        print("FAIL manifest reference: " + error)
    if not reference_errors:
        print("OK   current RegenFS manifest paths and referenced patch SHA-256 identities")
    for project in manifest["projects"]:
        path = project["path"]
        checkout = ROOT / path
        errors = []
        try:
            url = git(ROOT, "config", "--file", ".gitmodules", "--get",
                      f"submodule.{path}.url")
            if url != project["url"]:
                errors.append(".gitmodules URL differs from manifest")
            configured_path = git(ROOT, "config", "--file", ".gitmodules", "--get",
                                  f"submodule.{path}.path")
            if configured_path != path:
                errors.append(".gitmodules path differs from manifest")
            expected = f"160000 {project['commit']} 0\t{path}"
            if git(ROOT, "ls-files", "--stage", "--", path) != expected:
                errors.append("indexed gitlink differs from manifest")
            if not (checkout / ".git").exists():
                errors.append("submodule is not initialized")
            else:
                if git(checkout, "rev-parse", "HEAD") != project["commit"]:
                    errors.append("checkout HEAD differs from manifest")
                if git(checkout, "status", "--porcelain", "--untracked-files=all"):
                    errors.append("upstream checkout contains changes")
                if project["license_file"] and not (checkout / project["license_file"]).is_file():
                    errors.append("declared license file is missing")
        except subprocess.CalledProcessError as exc:
            errors.append(f"Git inspection failed: {exc.stderr.strip()}")
        if errors:
            failed = True
            print(f"FAIL {path}: {'; '.join(errors)}")
        else:
            print(f"OK   {path} {project['commit'][:12]} ({project['qualification']})")
    print("Source and referenced patch identities only; this check does not qualify builds, adapters or recovery.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
