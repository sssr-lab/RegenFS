#!/usr/bin/env python3
"""Build and export a benchmark task Docker image for the QEMU runner."""

from __future__ import annotations

import argparse
import fcntl
import gzip
import hashlib
import json
import os
import re
import math
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import BinaryIO


VALID_SUITE = {"frontier-swe", "swe-marathon", "terminal-bench", "w4"}
# ghcr.io served the 1.66 GB lua-native-compiler image at 0.2-0.7 MB/s on.
PREBUILT_PULL_TIMEOUT_SEC = 4 * 3600
# A task's declared build timeout is the official runner's per-trial
# environment-start bound. Preparation builds the image once, outside every
# measurement, in a guest whose task builds share one disk and a slow path to
# some archives (the official archive is slow from the experiment host), so a build gets at
# least this long; the receipt keeps the declared bound and whether it was exceeded.
PREPARATION_BUILD_TIMEOUT_SEC = 3600
VALID_TASK = re.compile(r"^[A-Za-z0-9_.-]+$")


def hash_file(handle: BinaryIO, digest: hashlib._Hash) -> None:
    while chunk := handle.read(1024 * 1024):
        digest.update(chunk)


def context_hash(context: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(context.rglob("*"), key=lambda item: item.relative_to(context).as_posix()):
        relative = path.relative_to(context).as_posix()
        stat = path.lstat()
        digest.update(relative.encode("utf-8", errors="surrogateescape"))
        digest.update(b"\0")
        digest.update(f"{stat.st_mode:o}".encode())
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(b"link\0")
            digest.update(os.readlink(path).encode("utf-8", errors="surrogateescape"))
        elif path.is_file():
            digest.update(b"file\0")
            with path.open("rb") as handle:
                hash_file(handle, digest)
        elif path.is_dir():
            digest.update(b"dir\0")
        else:
            digest.update(b"other\0")
        digest.update(b"\0")
    return digest.hexdigest()


def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess:
    """Bound a build command and drain its owned process group on timeout."""
    timeout = kwargs.pop('timeout', None)
    if timeout is None:
        return subprocess.run(command, check=True, **kwargs)
    if kwargs.pop('capture_output', False):
        kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process = subprocess.Popen(command, start_new_session=True, **kwargs)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException:
        # A Docker build client must be stopped before a partial IID can be
        # discarded. This also handles cancellation and its local children.
        for signum, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            try:
                os.killpg(process.pid, signum)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=grace)
                # The leader may exit before a child which ignored SIGTERM.
                # Kill the owned group even after communicate has reaped it.
                if signum == signal.SIGTERM:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                break
            except subprocess.TimeoutExpired:
                if signum == signal.SIGKILL:
                    raise RuntimeError('owned build process did not drain after SIGKILL')
        raise
    result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    result.check_returncode()
    return result


def inspect_amd64_image(docker: str, image_id: str, *, timeout=None) -> dict:
    """Bind the actual image config without Docker's newer --platform flag."""
    if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
        raise ValueError("task image must use an immutable content ID")
    options = {'text': True, 'capture_output': True}
    if timeout is not None:
        options['timeout'] = timeout
    result = run([docker, "image", "inspect", "--format", "{{json .}}", image_id], **options)
    inspected = json.loads(result.stdout)
    if not isinstance(inspected, dict) or inspected.get("Id") != image_id:
        raise ValueError("inspected task image content ID differs")
    if inspected.get("Os") != "linux" or inspected.get("Architecture") != "amd64":
        raise ValueError("task image must be linux/amd64")
    return inspected


def observe_base_images(docker: str, dockerfile: Path) -> list[dict]:
    """Observe local FROM resolution without acquiring images or rewriting source.

    A local tag resolution is evidence about this preparation, not an original
    historical base pin. Dynamic references remain explicitly unresolved.
    """
    if not dockerfile.is_file():
        return [{'status': 'unknown', 'reason': 'Dockerfile unavailable for base observation'}]
    observed, stages = [], set()
    for line in dockerfile.read_text().splitlines():
        match = re.match(r'^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', line, re.I)
        if not match:
            continue
        reference, alias = match.groups()
        if reference.lower() == 'scratch' or reference.lower() in stages:
            observed.append({'reference': reference, 'status': 'scratch_or_local_stage'})
        elif '$' in reference:
            observed.append({'reference': reference, 'status': 'unresolved', 'reason': 'ARG or dynamic FROM requires original setup resolution'})
        else:
            entry = {'reference': reference, 'status': 'unresolved', 'original_historical_pin_proven': False}
            try:
                result = run([docker, 'image', 'inspect', '--format', '{{json .}}', reference], text=True, capture_output=True)
                inspected = json.loads(result.stdout)
                identity = inspected.get('Id')
                if not isinstance(identity, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', identity) is None:
                    raise ValueError('local base inspect returned no immutable image ID')
                entry.update(status='observed_local_identity', image_id=identity,
                             repo_digests=inspected.get('RepoDigests', []),
                             os=inspected.get('Os'), architecture=inspected.get('Architecture'))
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                entry['reason'] = 'local base resolution unavailable: ' + type(exc).__name__
            observed.append(entry)
        if alias:
            stages.add(alias.lower())
    return observed or [{'status': 'unknown', 'reason': 'no static FROM found; original build frontend semantics unresolved'}]


def acquire_prebuilt_image(docker: str, execution_contract: dict, *, receipt=None, offline=False) -> str:
    """Resolve the original prebuilt branch during setup, without source fallback.

    Reuse a local declared reference when observable; only an online preparation
    may acquire a missing reference. Every operation shares the original build/
    environment-start timeout and uses the fenced process runner.
    """
    phase = execution_contract['phases']['build']
    effective = phase['effective']; acquisition = effective.get('acquisition', {})
    reference = acquisition.get('declared_reference'); timeout = effective.get('timeout_sec')
    if (acquisition.get('mode') != 'prebuilt' or not isinstance(reference, str) or
            not reference or reference.startswith('-') or any(ch.isspace() for ch in reference)):
        raise ValueError('original prebuilt acquisition requires a valid declared image reference')
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('original prebuilt acquisition requires a finite positive preparation timeout')
    if any(item.get('phase') == 'build' for item in execution_contract.get('unsupported', [])):
        raise ValueError('original prebuilt acquisition has unsupported build-phase inputs')
    record = receipt if receipt is not None else {}
    record.update(schema_version=1, acquisition=dict(acquisition), status='acquiring',
        timeout_sec=timeout, commands=[], source=execution_contract.get('source'),
        runner=execution_contract.get('runner'), provenance=phase.get('provenance', {}),
        execution_contract_sha256=execution_contract.get('contract_sha256'),
        formal_qualified=False, offline=offline, local_cache_hit=False,
        scope='preparation-only original declared prebuilt reference; immutable result is used by trials')
    deadline = time.monotonic() + timeout
    def bounded(command, **options):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        record['commands'].append(command)
        return run(command, timeout=remaining, **options)
    inspect_command = [docker, 'image', 'inspect', '--format', '{{json .}}', reference]
    try:
        try:
            selected = bounded(inspect_command, text=True, capture_output=True)
            record['local_cache_hit'] = True
        except subprocess.CalledProcessError:
            record['local_reference_inspection'] = 'unavailable; not silently replaced with a source build'
            if offline:
                raise FileNotFoundError('original prebuilt image is not available to offline preparation: ' + reference) from None
            # The task's build timeout bounds its environment start. This
            # one-time setup download belongs to no trial, so a slow registry
            # gets only a stall bound; its duration is recorded.
            pull = [docker, 'pull', '--platform', 'linux/amd64', reference]
            record['commands'].append(pull)
            record['pull_timeout_sec'] = PREBUILT_PULL_TIMEOUT_SEC
            started = time.monotonic()
            run(pull, timeout=PREBUILT_PULL_TIMEOUT_SEC, stdout=sys.stderr)
            record['pull_seconds'] = round(time.monotonic() - started, 1)
            deadline = time.monotonic() + timeout
            selected = bounded(inspect_command, text=True, capture_output=True)
        selected = json.loads(selected.stdout)
        identity = selected.get('Id') if isinstance(selected, dict) else None
        if not isinstance(identity, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', identity) is None:
            raise ValueError('original prebuilt reference did not resolve to an immutable image ID')
        # Inspect the immutable result, rather than trusting a mutable tag for
        # any trial or export operation. This also validates the target platform.
        immutable_command = [docker, 'image', 'inspect', '--format', '{{json .}}', identity]
        immutable = json.loads(bounded(immutable_command, text=True, capture_output=True).stdout)
        if (not isinstance(immutable, dict) or immutable.get('Id') != identity or
                immutable.get('Os') != 'linux' or immutable.get('Architecture') != 'amd64'):
            raise ValueError('original prebuilt image identity or linux/amd64 platform differs')
        record['acquisition']['selected_image_id'] = identity
        record.update(status='acquired', image_id=identity, image_config=immutable.get('Config', {}),
            repo_digests=immutable.get('RepoDigests', []),
            original_historical_tag_pin_proven=False,
            enforcement={'timeout': True, 'process_group_fence': True, 'runtime_resources_inherited': False})
        return identity
    except BaseException as exc:
        record['status'] = 'timed_out' if isinstance(exc, subprocess.TimeoutExpired) else 'unavailable' if isinstance(exc, FileNotFoundError) else 'failed'
        raise


def build_image(docker: str, context: Path, dockerfile: Path, tag: str, iidfile: Path,
                *, execution_contract: dict | None = None, receipt: dict | None = None) -> str:
    """Consume only the build phase; runtime constraints never become build caps.

    Explicit Docker resource limits use the classic builder, whose CLI actually
    implements these flags. The pinned original runners declare no build caps.
    A legacy caller is a developer regression path with no formal qualification.
    """
    phase = (execution_contract or {}).get('phases', {}).get('build')
    if execution_contract is not None and not isinstance(phase, dict):
        raise ValueError('build phase is absent from execution contract')
    phase = phase or {'effective': {'timeout_sec': None, 'network': {'mode': 'daemon-default'}, 'resources': {}},
                      'provenance': {'basis': 'legacy developer regression; no original execution contract'}}
    if any(item.get('phase') == 'build' for item in (execution_contract or {}).get('unsupported', [])):
        raise ValueError('build execution contract contains unsupported fields')
    effective = phase['effective']
    if effective.get('acquisition', {}).get('mode') == 'prebuilt':
        raise ValueError('original prebuilt image policy cannot silently use a Dockerfile build')
    timeout = effective.get('timeout_sec')
    if timeout is not None and (type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError('build timeout must be finite and positive')
    network = effective.get('network', {}).get('mode')
    if network not in ('daemon-default', 'public', 'no-network'):
        raise ValueError('build network policy is not supported: ' + str(network))
    resources = effective.get('resources', {})
    if not isinstance(resources, dict) or set(resources) - {'cpus', 'memory_mb'}:
        raise ValueError('build resource limits are not supported: ' + str(resources))
    for key, value in resources.items():
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError('build resource must be finite and positive: ' + key)
    command = [docker, 'build', '--platform', 'linux/amd64', '--pull=false']
    if network != 'daemon-default':
        command += ['--network', 'none' if network == 'no-network' else 'default']
    if 'cpus' in resources:
        command += ['--cpu-period', '100000', '--cpu-quota', str(int(resources['cpus'] * 100000))]
    if 'memory_mb' in resources:
        command += ['--memory', str(int(resources['memory_mb'] * 1024 * 1024))]
    # Docker's predefined proxy build argument reaches the RUN steps only, never
    # the image configuration; the guest sets it to its apt cache (http only, so
    # https downloads are untouched).
    proxy = os.environ.get('AGENTSFS_BUILD_HTTP_PROXY') if network != 'no-network' else None
    if proxy:
        command += ['--build-arg', 'http_proxy=' + proxy]
    command += ['--file', str(dockerfile), '--tag', tag, '--iidfile', str(iidfile), str(context)]
    bound = max(timeout or 0, PREPARATION_BUILD_TIMEOUT_SEC)
    record = receipt if receipt is not None else {}
    record.update(schema_version=1, command=command, timeout_sec=timeout, preparation_timeout_sec=bound,
                  http_proxy=proxy, provenance=phase.get('provenance', {}),
                  source=(execution_contract or {}).get('source'), runner=(execution_contract or {}).get('runner'),
                  execution_contract_sha256=(execution_contract or {}).get('contract_sha256'),
                  acquisition=dict(effective.get('acquisition', {'mode': 'dockerfile', 'basis': 'legacy developer regression'})),
                  enforcement={'network': network, 'resources': {key: True for key in resources},
                               'runtime_resources_inherited': False, 'timeout': timeout is not None},
                  status='building', formal_qualified=False,
                  scope='image build only; actual runtime, storage quota and services remain unqualified',
                  base_image_policy='pull=false does not prevent acquisition of a missing FROM tag; no dependency hermeticity claim',
                  base_references=observe_base_images(docker, dockerfile),
                  base_image_qualification='pending original setup/base resolution; observed local IDs do not establish historical source pins')
    options = {'stdout': sys.stderr, 'timeout': bound}
    if resources:
        options['env'] = {**os.environ, 'DOCKER_BUILDKIT': '0'}
    iidfile.unlink(missing_ok=True)
    started = time.monotonic()
    try:
        try:
            run(command, **options)
        except subprocess.CalledProcessError as first:
            # A fetch a mirror cut short fails the build; Docker keeps the
            # finished layers, so a second run only redoes the failed step.
            record['retried_after'] = dict(returncode=first.returncode, seconds=round(time.monotonic() - started, 1))
            run(command, **options)
        elapsed = time.monotonic() - started
        record.update(build_seconds=round(elapsed, 1), exceeded_declared_timeout=timeout is not None and elapsed > timeout)
        build_result_id = iidfile.read_text(encoding='utf-8').strip()
        if not build_result_id:
            raise ValueError('docker build did not write an image ID')
        inspected = inspect_amd64_image(docker, build_result_id)
        record['acquisition']['selected_image_id'] = build_result_id
        record.update(status='built', image_id=build_result_id, image_config=inspected.get('Config', {}))
        return build_result_id
    except BaseException as exc:
        iidfile.unlink(missing_ok=True)
        record['status'] = 'timed_out' if isinstance(exc, subprocess.TimeoutExpired) else 'failed'
        raise


def export_image(
    docker: str,
    image_id: str,
    image_ref: str,
    suite: str,
    task_id: str,
    digest: str,
    cache_dir: Path,
    source_identity: dict | None = None,
) -> None:
    inspected = inspect_amd64_image(docker, image_id)
    cache_dir.mkdir(parents=True, exist_ok=True)
    metadata_tmp = cache_dir / "metadata.json.tmp"
    archive_tmp = cache_dir / "image.tar.gz.tmp"
    metadata = {
        "schema_version": 2,
        "suite": suite,
        "task_id": task_id,
        "context_hash": digest,
        "image_id": image_id,
        "image_ref": image_ref,
        **(source_identity or {}),
        "os": inspected["Os"],
        "architecture": inspected["Architecture"],
    }
    # The immutable config above binds the selected platform. Older Docker
    # clients can save that exact image without the newer save --platform flag.
    command = [docker, "save", image_id]
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
    )
    assert process.stdout is not None
    with process.stdout, gzip.open(archive_tmp, "wb", compresslevel=1) as output:
        while chunk := process.stdout.read(1024 * 1024):
            output.write(chunk)
    if process.wait() != 0:
        archive_tmp.unlink(missing_ok=True)
        metadata_tmp.unlink(missing_ok=True)
        raise subprocess.CalledProcessError(
            process.returncode,
            command,
        )

    checksum = hashlib.sha256()
    with archive_tmp.open('rb') as handle:
        hash_file(handle, checksum)
    metadata['archive_sha256'] = checksum.hexdigest()
    metadata_tmp.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    archive_tmp.replace(cache_dir / "image.tar.gz")
    metadata_tmp.replace(cache_dir / "metadata.json")


def point_current(task_cache: Path, cache_dir: Path) -> Path:
    current = task_cache / "current"
    temporary = task_cache / f".current-{os.getpid()}"
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
    temporary.symlink_to(cache_dir.name)
    temporary.replace(current)
    return current


def prepare(args: argparse.Namespace) -> dict:
    if args.suite not in VALID_SUITE:
        raise SystemExit(f"unsupported suite: {args.suite}")
    if not VALID_TASK.fullmatch(args.task_id):
        raise SystemExit(f"invalid task id: {args.task_id}")

    source_identity = {}
    execution_contract = None
    manifest = None
    manifest_path = getattr(args, 'materialized_task', None)
    if manifest_path:
        manifest = json.loads(Path(manifest_path).read_text())
        if manifest.get('identity') != args.suite + ':' + args.task_id:
            raise ValueError('materialized image task identity differs')
        context = Path(manifest['environment_dir']).resolve()
        if context != (Path(manifest['public_dir']) / 'environment').resolve():
            raise ValueError('image context must be the original materialized public environment')
        expected = manifest.get('definition_checksums', {}).get('environment/Dockerfile')
        if expected:
            if not (context / 'Dockerfile').is_file() or hashlib.sha256((context / 'Dockerfile').read_bytes()).hexdigest() != expected:
                raise ValueError('materialized original Dockerfile checksum differs')
        elif (context / 'Dockerfile').exists():
            raise ValueError('materialized original Dockerfile is not source-bound')
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tasks'))
        from materialize import tree_fingerprint
        if not manifest.get('environment_tree_sha256') or tree_fingerprint(context) != manifest['environment_tree_sha256']:
            raise ValueError('materialized complete original environment fingerprint differs')
        source_identity = {'identity': manifest['identity'], 'source_artifact_sha256': manifest['source_artifact_sha256']}
        if manifest.get('execution_contract') is not None:
            from materialize import execution_public_task
            from scoring_contract import parse_task_toml, load_runner_contract, resolve_execution_contract
            for relative in ('task.toml', 'instruction.md'):
                original = Path(manifest['public_dir']) / relative
                expected_definition = manifest.get('definition_checksums', {}).get(relative)
                if (not expected_definition or not original.is_file() or
                        hashlib.sha256(original.read_bytes()).hexdigest() != expected_definition):
                    raise ValueError('materialized execution definition checksum differs: ' + relative)
            document = parse_task_toml((Path(manifest['public_dir']) / 'task.toml').read_text())
            public_input = execution_public_task(manifest, document)
            runner = load_runner_contract(args.suite)
            resolution_profile = manifest['execution_contract'].get('raw', {}).get('profile')
            execution_contract = resolve_execution_contract(public_input, None, runner, profile=resolution_profile)
            if (manifest.get('public_execution_input') != public_input or
                    manifest['execution_contract'] != execution_contract):
                raise ValueError('materialized execution contract or original runner binding differs')
            if getattr(args, 'force_build', None) is not None:
                resolution_profile = {**(resolution_profile or {}), 'basis': 'explicit_original_runner_environment_override',
                                      'runner_environment': {'force_build': args.force_build}}
                execution_contract = resolve_execution_contract(public_input, None, runner, profile=resolution_profile)
            source_identity.update(definition_checksums=manifest['definition_checksums'],
                environment_tree_sha256=manifest['environment_tree_sha256'])
    else:
        context = (
        args.project_root
        / "benchmark"
        / args.suite
        / "tasks"
        / args.task_id
        / "environment"
        ).resolve()
    dockerfile = context / "Dockerfile"
    if not dockerfile.is_file() and (execution_contract is None or execution_contract['phases']['build']['effective']['acquisition']['mode'] != 'prebuilt'):
        raise SystemExit(f"task Dockerfile not found for original build selection: {dockerfile}")

    digest = context_hash(context)
    task_cache = (
        args.project_root / "benchmark" / ".cache" / "task-images" / args.suite / args.task_id
    )
    task_cache.mkdir(parents=True, exist_ok=True)
    tag_task = re.sub(r"[^a-z0-9_.-]+", "-", args.task_id.lower())
    tag = f"agentsfs-benchmark-{args.suite}:{tag_task}-{digest[:12]}"
    image_reference = tag

    with (task_cache / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with tempfile.NamedTemporaryFile(dir=task_cache, prefix="iid-", delete=False) as handle:
            iidfile = Path(handle.name)
        build_receipt = {}
        try:
            if execution_contract is None:
                image_id = build_image(args.docker_bin, context, dockerfile, tag, iidfile, receipt=build_receipt)
            elif execution_contract['phases']['build']['effective']['acquisition']['mode'] == 'prebuilt':
                image_id = acquire_prebuilt_image(args.docker_bin, execution_contract,
                    receipt=build_receipt, offline=getattr(args, 'offline', False))
                image_reference = execution_contract['phases']['build']['effective']['acquisition']['declared_reference']
                if context_hash(context) != digest:
                    raise ValueError('original source context changed during prebuilt acquisition')
            else:
                # Build from an owned private snapshot, preserving original modes,
                # symlinks and complete context bytes. Never expose a changing
                # checkout to the Docker context reader.
                with tempfile.TemporaryDirectory(prefix='source-context-', dir=task_cache) as temporary:
                    frozen = Path(temporary) / 'environment'
                    shutil.copytree(context, frozen, symlinks=True)
                    if context_hash(frozen) != digest:
                        raise ValueError('immutable build context differs before build')
                    image_id = build_image(args.docker_bin, frozen, frozen / 'Dockerfile', tag, iidfile,
                        execution_contract=execution_contract, receipt=build_receipt)
                    if context_hash(frozen) != digest or context_hash(context) != digest:
                        raise ValueError('immutable build context changed during build')
                build_receipt['immutable_context_snapshot'] = True
            if execution_contract is not None:
                inspected = {'Id': image_id, 'Config': build_receipt['image_config']}
                source_identity['execution_contract'] = resolve_execution_contract(public_input, inspected, runner, profile=resolution_profile)
                build_receipt['context_hash'] = digest
        except BaseException as exc:
            build_receipt.update(error_type=type(exc).__name__, formal_qualified=False)
            failed = task_cache / ('build-failed-' + __import__('uuid').uuid4().hex + '.json')
            failed.write_text(json.dumps(build_receipt, indent=2) + '\n')
            raise
        finally:
            try:
                iidfile.unlink()
            except FileNotFoundError:
                pass

        image_key = image_id.removeprefix("sha256:").replace(":", "-")
        # New publication namespace leaves schema1/cache receipts untouched.
        mode_key = execution_contract['phases']['build']['effective']['acquisition']['mode'] + '-' if execution_contract else ''
        cache_dir = task_cache / f"v2-{mode_key}{digest[:16]}-{image_key[:16]}"
        archive = cache_dir / "image.tar.gz"
        metadata = cache_dir / "metadata.json"
        if archive.is_file() and metadata.is_file() and not args.force:
            stored = json.loads(metadata.read_text())
            if (stored.get('schema_version') != 2 or stored.get('context_hash') != digest or
                    stored.get('image_id') != image_id or any(stored.get(k) != v for k, v in source_identity.items())):
                raise ValueError('qualified cached image metadata differs; retained')
            checksum = hashlib.sha256()
            with archive.open('rb') as handle:
                hash_file(handle, checksum)
            if stored.get('archive_sha256') != checksum.hexdigest():
                raise ValueError('cached image archive checksum differs; retained')
            status = "cached"
        else:
            if cache_dir.exists():
                # Never repair a partial publication or force-overwrite history.
                cache_dir = task_cache / (cache_dir.name + '-' + __import__('uuid').uuid4().hex)
            export_image(
                args.docker_bin,
                image_id,
                image_reference,
                args.suite,
                args.task_id,
                digest,
                cache_dir,
                {**source_identity, 'build_receipt': build_receipt, 'formal_qualified': False,
                 'execution_qualification': 'source_resolved_runtime_pending' if execution_contract else 'developer_regression_no_execution_contract'},
            )
            archive, metadata = cache_dir / 'image.tar.gz', cache_dir / 'metadata.json'
            status = "exported"
        current = point_current(task_cache, cache_dir)

    return {
        "status": status,
        "suite": args.suite,
        "task_id": args.task_id,
        "context_hash": digest,
        "image_id": image_id,
        "image_ref": image_reference,
        "cache_dir": str(cache_dir),
        "current_dir": str(current),
        "archive": str(archive),
        "metadata": str(metadata),
        "build_receipt": build_receipt,
        "formal_qualified": False,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite")
    parser.add_argument("task_id")
    parser.add_argument(
        "--project-root", type=Path, default=Path(__file__).resolve().parents[2]
    )
    parser.add_argument("--docker-bin", default="docker", help=argparse.SUPPRESS)
    parser.add_argument("--force", action="store_true")
    parser.add_argument('--force-build', action=argparse.BooleanOptionalAction, default=None, help='explicit original runner force_build override; separate from archive publication --force')
    parser.add_argument('--offline', action='store_true', help='require the original prebuilt reference already available locally')
    parser.add_argument('--materialized-task', type=Path, help='build the source-locked original public environment')
    return parser.parse_args()


def main() -> None:
    print(json.dumps(prepare(parse_args()), indent=2))


if __name__ == "__main__":
    main()
