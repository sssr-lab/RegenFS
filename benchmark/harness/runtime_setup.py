"""Pinned Pi source build and immutable, platform-specific runtime preparation.

Only setup performs downloads/install/build. inspect_runtime is a fail-closed
read-only preflight; a benchmark must never repair its runtime while timed.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
try:
    from patch_series import replay_tree, series_paths
finally:
    sys.path.pop(0)

PI_COMMIT = "06a466935536f8c9bcacb2d5efc0fc021be1bdff"
PI_TREE = "e8872645392bc4d214e3153104864e4b69d99ed0"
PI_PACKAGES = {"@earendil-works/" + name for name in (
    "chord", "pi-agent-core", "pi-ai", "pi-codemode", "pi-coding-agent",
    "pi-durable", "pi-env", "pi-mcp", "pi-telemetry", "pi-tui")}
WORKER_PI_PACKAGES = PI_PACKAGES - {"@earendil-works/chord", "@earendil-works/pi-durable", "@earendil-works/pi-env"}
BASELINE_COMMITS = {
    "baseline/branchfs": "a4b6592d31aacb4d2f94d0c80f43d47d38063fa9",
    "baseline/contextfs": "5daff08f620cfcd04384e16f5fe34829a874bba9",
    "baseline/crab": "9607d61a41dc44358cf078c4b438bfd971c8ee9d",
    "baseline/deltabox": "7bf5dd3787b350c0b424d0d4499e9a02f42a0544",
}


class RuntimeSetupError(ValueError):
    """A pinned input, build, or artifact failed validation."""


def _json(path):
    return json.loads(Path(path).read_text())


def _sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _integrity(path):
    return "sha512-" + base64.b64encode(hashlib.sha512(Path(path).read_bytes()).digest()).decode()


def _git(root, *args, env=None):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, env=env).strip()


def load_lock(root):
    lock = _json(Path(root) / "configs/pi/runtime.lock.json")
    if (lock.get("schema_version") != 1 or lock["pi"]["commit"] != PI_COMMIT
            or lock["pi"]["tree"] != PI_TREE or lock["pi"]["patches"] != []):
        raise RuntimeSetupError("Pi lock differs from approved unmodified public release")
    if {p: v["commit"] for p, v in lock["baselines"].items()} != BASELINE_COMMITS:
        raise RuntimeSetupError("baseline source lock differs from frozen pins")
    packages_lock = Path(root) / "configs/pi/source-packages.lock.json"
    if _sha(packages_lock) != lock["pi"]["source_packages_lock_sha256"]:
        raise RuntimeSetupError("Pi source-package output lock digest mismatch")
    _package_identity(Path(root), lock)
    return lock


def _package_identity(root, lock=None):
    """Bind the fixed common compressed cohort and complete raw tar identities."""
    root = Path(root)
    lock = load_lock(root) if lock is None else lock
    cohort = _json(root / "configs/pi/source-packages.lock.json")
    if (cohort.get("schemaVersion") != 2 or cohort.get("source") !=
            {"commit": PI_COMMIT, "tree": PI_TREE, "dirty": False}):
        raise RuntimeSetupError("Pi package cohort source/schema differs from fixed release")
    packages = cohort.get("packages", [])
    if len(packages) != 10 or {p.get("name") for p in packages} != PI_PACKAGES:
        raise RuntimeSetupError("Pi package cohort must contain the exact ten public packages")
    common = cohort.get("tar_sha256", {})
    if set(common) != PI_PACKAGES or any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in common.values()):
        raise RuntimeSetupError("Pi common whole-tar hashes are missing or invalid")
    path = root / "benchmark/harness/pi/package-lock.json"
    if not path.is_file() or path.is_symlink() or _sha(path) != cohort.get("worker_lock_sha256"):
        raise RuntimeSetupError("Pi fixed worker lock digest mismatch")
    expected = []
    for package in packages:
        name = package["name"]
        tarball = "packages/" + name.removeprefix("@").replace("/", "-") + "-1.2.0.tgz"
        if (package.get("version") != "1.2.0" or package.get("tarball") != tarball or
                not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package.get("integrity", ""))):
            raise RuntimeSetupError("Pi package cohort version/path differs: " + name)
        expected.append({"name": name, "version": "1.2.0", "tarball": tarball,
                         "integrity": package["integrity"], "tar_sha256": common[name]})
    return {"source_packages_lock_sha256": lock["pi"]["source_packages_lock_sha256"],
            "worker_lock_sha256": cohort["worker_lock_sha256"],
            "packages": expected}


def verify_sources(root, *, snapshot=None):
    """Verify source HEAD/tree/index and cleanliness, without changing any source.

    snapshot supplies staged configuration bytes for the commit hook. Source
    checkouts and index remain those of root, never a staged-copy baseline.
    """
    root = Path(root).resolve()
    lock = load_lock(snapshot or root)
    links = {line.split("\t")[1]: line.split()[1]
             for line in _git(root, "ls-files", "--stage").splitlines()
             if line.startswith("160000 ")}
    # Keep the hook's selected parent index above, but let each source discover
    # its own repository, index and objects instead of inheriting the hook's.
    source_env = dict(os.environ)
    for name in _git(root, "rev-parse", "--local-env-vars").splitlines():
        source_env.pop(name, None)
    source_env.pop("GIT_NAMESPACE", None)
    expected = {"pi": lock["pi"], **lock["baselines"]}
    result = {}
    for name, pin in expected.items():
        source = root / name
        if links.get(name) != pin["commit"]:
            raise RuntimeSetupError(f"{name}: staged gitlink differs from frozen source")
        if not (source / ".git").exists():
            raise RuntimeSetupError(f"{name}: initialize the pinned submodule before setup")
        if _git(source, "status", "--porcelain", "--untracked-files=all", env=source_env):
            raise RuntimeSetupError(f"{name}: source must remain pinned-unmodified and clean")
        if _git(source, "rev-parse", "HEAD", env=source_env) != pin["commit"]:
            # A repair stack is applied in its submodule: pin plus exactly its series.
            series = root / "patches" / Path(name).name
            if not series.is_dir() or _git(source, "rev-parse", "HEAD^{tree}", env=source_env) != \
                    replay_tree(source, pin["commit"], series_paths(series)):
                raise RuntimeSetupError(f"{name}: HEAD differs from frozen source")
        elif _git(source, "rev-parse", "HEAD^{tree}", env=source_env) != pin["tree"]:
            raise RuntimeSetupError(f"{name}: tree differs from frozen source")
        if name != "pi" and (pin.get("patches") != [] or pin.get("policy") != "pinned-unmodified"):
            raise RuntimeSetupError(f"{name}: patched baseline build is forbidden")
        result[name] = {"commit": pin["commit"], "tree": pin["tree"], "patches": []}
    if _sha(root / "pi/package-lock.json") != lock["pi"]["package_lock_sha256"]:
        raise RuntimeSetupError("Pi upstream dependency lock digest mismatch")
    return result


def _platform_key():
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "AMD64": "x64"}.get(platform.machine())
    if not system or not arch:
        raise RuntimeSetupError("unsupported Pi runtime platform")
    return system + "-" + arch


def _inputs(root):
    worker = root / "benchmark/harness/pi"
    files = [root / "configs/pi/runtime.lock.json", root / "configs/pi/source-packages.lock.json", root / "pi/package-lock.json",
             worker / "package.json", worker / "package-lock.json", worker / "tsconfig.json",
             Path(__file__)]
    files += sorted((worker / "src").rglob("*.ts"))
    # Public method-tool factories execute in this worker's host SDK. Bind
    # their JS/TS closure even though native Python/controller state is kept
    # outside the immutable worker artifact and separately source-attested.
    method_tools = root / "benchmark/harness/agentsfs"
    files += sorted(method_tools.glob("*.ts"))
    files += sorted(method_tools.glob("*.mjs"))
    files += sorted((root / "benchmark/harness/methods").glob("*.ts"))
    files += sorted((root / "benchmark/harness/methods").glob("*.mjs"))
    if not files[-1].is_file():
        raise RuntimeSetupError("worker source is unavailable")
    try:
        return {str(p.relative_to(root)): _sha(p) for p in files}
    except FileNotFoundError as error:
        raise RuntimeSetupError(f"missing fixed build input: {error.filename}") from error


def _identity(root):
    inputs = _inputs(root)
    key = _platform_key()
    digest = hashlib.sha256(json.dumps({"platform": key, "inputs": inputs}, sort_keys=True).encode()).hexdigest()
    return key + "-" + digest[:24], inputs


def _download(url, path, *, sha256=None, integrity=None, offline=False):
    def valid():
        return path.is_file() and (not sha256 or _sha(path) == sha256) and (not integrity or _integrity(path) == integrity)
    if valid():
        return
    if offline:
        raise RuntimeSetupError(f"offline cache missing or corrupt: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".download")
    try:
        with urlopen(Request(url, headers={"User-Agent": "agentsfs-runtime-setup"}), timeout=120) as response, temporary.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        if (sha256 and _sha(temporary) != sha256) or (integrity and _integrity(temporary) != integrity):
            raise RuntimeSetupError(f"download digest mismatch: {url}")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _extract(archive, destination):
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as bundle:
        for member in bundle.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(destination.resolve()):
                raise RuntimeSetupError("archive member escapes destination")
            if member.issym() or member.islnk():
                linked = (target.parent / member.linkname).resolve() if member.issym() else (destination / member.linkname).resolve()
                if not linked.is_relative_to(destination.resolve()):
                    raise RuntimeSetupError("archive link escapes destination")
            if member.isdev():
                raise RuntimeSetupError("archive contains a device")
        # Compatible with system Python 3.9; member/link containment checked above.
        bundle.extractall(destination)


def _toolchain(root, lock, offline):
    cache = root / "benchmark/.cache/pi-runtime/toolchain"
    key = _platform_key()
    node_pin = lock["toolchain"]["platforms"][key]
    archive = cache / f"node-v{lock['toolchain']['node']}-{key}.tar.gz"
    _download(node_pin["url"], archive, sha256=node_pin["sha256"], offline=offline)
    node = cache / archive.name.removesuffix(".tar.gz") / "bin/node"
    # Rehydrate from the digest-verified distribution, never trust an old
    # executable solely because it reports the requested version.
    _extract(archive, cache)
    npm_pin = lock["toolchain"]["npm_archive"]
    npm_archive = cache / f"npm-{lock['toolchain']['npm']}.tgz"
    _download(npm_pin["url"], npm_archive, integrity=npm_pin["integrity"], offline=offline)
    npm = cache / "npm/package/bin/npm-cli.js"
    _extract(npm_archive, cache / "npm")
    bins = cache / "bin"
    bins.mkdir(exist_ok=True)
    for name, target in {"node": node, "npm": npm}.items():
        link = bins / name
        if link.is_symlink() and link.resolve() == target.resolve():
            continue
        if link.exists() or link.is_symlink():
            raise RuntimeSetupError(f"managed toolchain path already occupied: {link}")
        link.symlink_to(os.path.relpath(target, bins))
    env = dict(os.environ, PATH=str(bins) + os.pathsep + os.environ.get("PATH", ""),
               npm_config_cache=str(cache.parent / "npm-cache"), npm_config_update_notifier="false",
               npm_config_audit="false", npm_config_fund="false", HUSKY="0")
    if offline:
        env["npm_config_offline"] = "true"
    _verify_toolchain(node, npm, lock)
    return node, npm, env


def _verify_toolchain(node, npm, lock):
    node_version = subprocess.check_output([str(node), "--version"], text=True).strip()
    npm_version = subprocess.check_output([str(node), str(npm), "--version"], text=True).strip()
    if node_version != "v" + lock["toolchain"]["node"] or npm_version != lock["toolchain"]["npm"]:
        raise RuntimeSetupError("actual managed Node/npm versions differ from lock")


def _run(command, cwd, env):
    # All build output goes to stderr; stdout is reserved for runner JSON.
    # These fixed public build children must not inherit a private guard's 0077.
    import sys
    subprocess.run([str(c) for c in command], cwd=cwd, env=env, check=True,
                   stdout=sys.stderr, stderr=sys.stderr, umask=0o022)


def _package_hashes(path):
    digest = hashlib.sha256()
    try:
        with gzip.open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except (OSError, EOFError) as error:
        raise RuntimeSetupError("invalid Pi package gzip: " + str(path)) from error
    return {"integrity": _integrity(path), "tar_sha256": digest.hexdigest()}


def _validate_package_outputs(output, manifest, identity):
    evidence = {"status": "failed", "package_identity": identity, "observations": []}
    try:
        if manifest.get("source") != {"commit": PI_COMMIT, "dirty": False}:
            raise RuntimeSetupError("Pi pack source provenance is dirty or incorrect")
        packages = manifest.get("packages", [])
        if len(packages) != 10 or {p.get("name") for p in packages} != PI_PACKAGES:
            raise RuntimeSetupError("Pi pack must contain the exact ten public packages")
        actual = {p["name"]: p for p in packages}
        for pin in identity["packages"]:
            package = actual[pin["name"]]
            if package.get("version") != pin["version"]:
                raise RuntimeSetupError("Pi pack version differs: " + pin["name"])
            tarball = output / package["tarball"]
            if not tarball.is_file() or not tarball.resolve().is_relative_to(output.resolve()) or tarball.is_symlink():
                raise RuntimeSetupError("Pi pack tarball escapes output or is missing")
            observed = _package_hashes(tarball)
            evidence["observations"].append({"name": pin["name"], "tarball": package["tarball"], **observed})
            if observed["integrity"] != package.get("integrity") or observed["integrity"] != pin["integrity"]:
                raise RuntimeSetupError("Pi compressed package integrity differs: " + pin["name"])
            if observed["tar_sha256"] != pin["tar_sha256"]:
                raise RuntimeSetupError("Pi whole-tar package identity differs: " + pin["name"])
        evidence["status"] = "verified"
    except RuntimeSetupError as error:
        evidence["error"] = str(error)
        raise
    finally:
        # Preserve the upstream manifest and raw TGZs, including on failure.
        (output / "validation.json").write_text(json.dumps(evidence, indent=2) + "\n")


def _source_packages(root, lock, node, npm, env):
    identity = _package_identity(root, lock)
    cache = root / "benchmark/.cache/pi-runtime"
    saved = cache / "source-packages.json"
    if saved.exists() or saved.is_symlink():
        if saved.is_symlink() or not saved.is_file():
            raise RuntimeSetupError("cached Pi source-package manifest must be a regular file")
        try:
            manifest = _json(saved)
        except (OSError, ValueError) as error:
            raise RuntimeSetupError("cached Pi source-package manifest is unavailable or malformed") from error
        if not isinstance(manifest, dict):
            raise RuntimeSetupError("cached Pi source-package cohort differs from fixed inputs")
        if "package_identity" in manifest:
            matches = (manifest["package_identity"] == identity and
                       manifest.get("packages") == identity["packages"])
        else:
            # Original public bundles carry the upstream schema1 projection.
            # Establish current fixed identity from source/locks and actual TGZs,
            # never from absent legacy metadata or a weakened runtime donor.
            public_packages = [{key: package[key] for key in ("name", "version", "tarball", "integrity")}
                               for package in identity["packages"]]
            matches = (set(manifest) == {"schemaVersion", "source", "packages"} and
                       type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 1 and
                       manifest["packages"] == public_packages)
        if not matches:
            raise RuntimeSetupError("cached Pi source-package cohort differs from fixed inputs")
        _validate_package_outputs(cache, manifest, identity)
        # Normalize only the worker input; preserve the original cache manifest.
        return {**manifest, "packages": identity["packages"], "package_identity": identity}
    catalog = cache / "model-catalog.json"
    pin = lock["model_catalog"]
    _download(pin["url"], catalog, sha256=pin["sha256"], offline=env.get("npm_config_offline") == "true")
    source = root / "pi"
    _run([node, npm, *lock["build"]["install_args"]], source, env)
    _run([node, "packages/ai/scripts/hydrate-model-catalog.ts", catalog], source, env)
    output = cache / "build-packages"
    _run([node, *lock["build"]["pack_args"], "--out", output, "--force"], source, env)
    manifest = _json(output / "manifest.json")
    _validate_package_outputs(output, manifest, identity)
    # Only a complete dual-verified cohort may become a worker input.
    stable = cache / "packages"
    stable.mkdir(exist_ok=True)
    actual = {p["name"]: p for p in manifest["packages"]}
    for package in identity["packages"]:
        shutil.copyfile(output / actual[package["name"]]["tarball"], cache / package["tarball"])
    manifest = {**manifest, "packages": identity["packages"], "package_identity": identity}
    (cache / "source-packages.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def validate_worker_lock(root, packages):
    worker = Path(root) / "benchmark/harness/pi"
    identity = _package_identity(root)
    dependency_lock = _json(worker / "package-lock.json")
    expected = {p["name"]: p for p in identity["packages"]}
    overrides = {name: "file:../../.cache/pi-runtime/" + p["tarball"] for name, p in expected.items()}
    if _json(worker / "package.json").get("overrides") != overrides:
        raise RuntimeSetupError("worker must retain all ten fixed local Pi overrides")
    if packages.get("packages") != identity["packages"]:
        raise RuntimeSetupError("worker package cohort differs from fixed common identities")
    found = set()
    for location, package in dependency_lock["packages"].items():
        name = location.rsplit("node_modules/", 1)[-1]
        if not name.startswith("@earendil-works/"):
            continue
        if name not in WORKER_PI_PACKAGES or location != "node_modules/" + name:
            raise RuntimeSetupError("worker contains an unexpected/nested Pi package")
        pin = expected[name]
        target = "file:../../.cache/pi-runtime/" + pin["tarball"]
        if package.get("resolved") != target or package.get("integrity") != pin["integrity"] or package.get("version") != "1.2.0":
            raise RuntimeSetupError(f"{name}: worker must resolve exact coherent source tarball")
        found.add(name)
    if found != WORKER_PI_PACKAGES:
        raise RuntimeSetupError("worker lock omits a required Pi runtime source package")
    goal = dependency_lock["packages"].get("node_modules/pi-codex-goal", {})
    pin = load_lock(root)["goal"]
    if goal.get("version") != pin["version"] or goal.get("integrity") != pin["integrity"]:
        raise RuntimeSetupError("Goal dependency does not match approved npm integrity")


def _file_map(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        relative = str(path.relative_to(directory))
        if path.is_symlink():
            if not path.resolve().is_relative_to(directory.resolve()):
                raise RuntimeSetupError(f"runtime symlink escapes artifact: {relative}")
            result[relative] = {"link": os.readlink(path)}
        elif path.is_file() and relative != "manifest.json":
            result[relative] = {"sha256": _sha(path), "mode": path.stat().st_mode & 0o777}
    return result


def _smoke(node, worker):
    script = """
import assert from 'node:assert/strict';
import {createRequire,findPackageJSON} from 'node:module';
import {realpathSync,readFileSync} from 'node:fs';
const require=createRequire(import.meta.url);
const goal=new URL('./node_modules/pi-codex-goal/extensions/index.ts', import.meta.url);
for(const name of ['@earendil-works/pi-coding-agent','@earendil-works/pi-ai','@earendil-works/pi-agent-core']) {
  await import(name);
  assert.equal(realpathSync(findPackageJSON(name,goal)),realpathSync(findPackageJSON(name,import.meta.url)));
}
assert.equal(realpathSync(createRequire(goal).resolve('typebox')),realpathSync(require.resolve('typebox')));
assert.equal(JSON.parse(readFileSync('node_modules/typebox/package.json')).version,'1.3.27');
assert.equal(JSON.parse(readFileSync('node_modules/typescript/package.json')).version,'7.0.2');
assert.equal(JSON.parse(readFileSync('node_modules/pi-codex-goal/package.json')).version,'0.6.1');
console.log(JSON.stringify({sdk_import:true,goal_host_typebox:true,typescript:'7.0.2'}));
"""
    result = subprocess.check_output([str(node), "--input-type=module", "-e", script], cwd=worker, text=True)
    return json.loads(result)


def _result(root, artifact, manifest):
    return {"ready": True, "artifact_id": manifest["artifact_id"], "artifact_dir": str(artifact),
            "manifest_path": str(artifact / "manifest.json"),
            "worker_command": [manifest["toolchain"]["node_path"], str(artifact / "worker/dist/worker.js")],
            "goal_extension_path": str(artifact / "worker/node_modules/pi-codex-goal/extensions/index.ts"),
            "manifest_sha256": _sha(artifact / "manifest.json"), "platform": manifest["platform"]}


def inspect_runtime(root):
    """Read-only validation; missing/stale/tampered artifacts are never repaired."""
    root = Path(root).resolve()
    lock = load_lock(root)
    verify_sources(root)
    identity, inputs = _identity(root)
    artifact = root / "benchmark/.cache/pi-runtime/artifacts" / identity
    path = artifact / "manifest.json"
    if not path.is_file():
        return {"ready": False, "reason": "fixed Pi artifact is absent; run setup", "artifact_dir": str(artifact)}
    manifest = _json(path)
    if manifest.get("artifact_id") != identity or manifest.get("inputs") != inputs or manifest.get("platform") != _platform_key():
        raise RuntimeSetupError("runtime manifest does not match current platform/build inputs")
    package_identity = _package_identity(root, lock)
    if (manifest.get("package_identity") != package_identity or
            manifest.get("packages", {}).get("package_identity") != package_identity or
            manifest["packages"].get("packages") != package_identity["packages"]):
        raise RuntimeSetupError("runtime package identity differs from fixed common dual-hash cohort")
    validate_worker_lock(root, manifest["packages"])
    installed_lock = artifact / "worker/package-lock.json"
    if not installed_lock.is_file() or _sha(installed_lock) != package_identity["worker_lock_sha256"]:
        raise RuntimeSetupError("installed worker lock differs from fixed common bytes")
    if _file_map(artifact) != manifest["files"]:
        raise RuntimeSetupError("runtime artifact bytes/modes differ from manifest")
    toolchain = manifest["toolchain"]
    node, npm = Path(toolchain["node_path"]), Path(toolchain["npm_path"])
    if _sha(node) != toolchain["node_sha256"] or _sha(npm) != toolchain["npm_sha256"]:
        raise RuntimeSetupError("managed toolchain bytes differ from manifest")
    if hashlib.sha256(json.dumps(_file_map(npm.parents[1]), sort_keys=True).encode()).hexdigest() != toolchain["npm_tree_sha256"]:
        raise RuntimeSetupError("managed npm dependency bytes differ from manifest")
    if manifest["abi"]["libc"] != list(platform.libc_ver()):
        raise RuntimeSetupError("runtime libc ABI differs from build platform")
    _verify_toolchain(node, npm, lock)
    return _result(root, artifact, manifest)


@contextmanager
def _setup_lock(cache):
    cache.mkdir(parents=True, exist_ok=True)
    with (cache / ".setup.lock").open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def setup_runtime(root, offline=False):
    """Build source + frozen worker once; warm reuse only validates bytes."""
    root = Path(root).resolve()
    cache = root / "benchmark/.cache/pi-runtime"
    with _setup_lock(cache):
        current = inspect_runtime(root)
        if current["ready"]:
            return dict(current, reused=True)
        lock = load_lock(root)
        initial_inputs = _inputs(root)
        sources = verify_sources(root)
        node, npm, env = _toolchain(root, lock, offline)
        try:
            packages = _source_packages(root, lock, node, npm, env)
            package_identity = _package_identity(root, lock)
            validate_worker_lock(root, packages)
            worker = root / "benchmark/harness/pi"
            _run([node, npm, *lock["build"]["install_args"]], worker, env)
            _run([node, npm, "run", "build"], worker, env)
            smoke = _smoke(node, worker)
            identity, inputs = _identity(root)
            if inputs != initial_inputs:
                raise RuntimeSetupError("build inputs changed during setup; rerun after edits settle")
            final = cache / "artifacts" / identity
            final.parent.mkdir(exist_ok=True)
            stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=final.parent))
            try:
                target = stage / "worker"
                target.mkdir()
                target.chmod(0o755)  # This exact public bind root must be traversable.
                for name in ("dist", "node_modules"):
                    shutil.copytree(worker / name, target / name, symlinks=True)
                for name in ("package.json", "package-lock.json", "tsconfig.json"):
                    shutil.copy2(worker / name, target / name)
                    (target / name).chmod(0o644)
                manifest = {"schema_version": 1, "artifact_id": identity, "platform": _platform_key(),
                            "abi": {"system": platform.system(), "machine": platform.machine(),
                                    "libc": list(platform.libc_ver()),
                                    "node_modules": subprocess.check_output([str(node), "-p", "process.versions.modules"], text=True).strip()},
                            "inputs": inputs, "sources": sources, "packages": packages, "smoke": smoke,
                            "package_identity": package_identity,
                            "toolchain": {"node_path": str(node), "npm_path": str(npm),
                                          "node_sha256": _sha(node), "npm_sha256": _sha(npm),
                                          "npm_tree_sha256": hashlib.sha256(json.dumps(_file_map(npm.parents[1]), sort_keys=True).encode()).hexdigest()},
                            "files": _file_map(stage)}
                (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                if final.exists():
                    raise RuntimeSetupError("artifact appeared during build; refusing to replace")
                stage.rename(final)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
            return dict(inspect_runtime(root), reused=False)
        finally:
            verify_sources(root)


def _original_graders(root, suites, *, setup=False, offline=False, swe_donor_python=None, swe_donor_receipt=None):
    """Only the official SWE harness requires a separate scorer runtime."""
    selected=sorted(set(suites).intersection({'swe-bench-verified'}))
    if not selected:return {}
    import importlib.util
    spec=importlib.util.spec_from_file_location('agentsfs_original_graders_setup',Path(root)/'scripts/original-graders.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return {suite:(module.prepare(root,suite,offline=offline,
                                  **({'donor_python':swe_donor_python,'donor_receipt':swe_donor_receipt}
                                     if suite=='swe-bench-verified' else {}))
                   if setup else module.inspect(root,suite)) for suite in selected}


def prepare_original_graders(root, suites, offline=False, *, swe_donor_python=None, swe_donor_receipt=None):
    return _original_graders(root,suites,setup=True,offline=offline,
                             swe_donor_python=swe_donor_python,swe_donor_receipt=swe_donor_receipt)


def inspect_original_graders(root, suites):
    return _original_graders(root,suites)
