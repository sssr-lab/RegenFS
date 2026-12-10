"""Prepare source-bound disposable rows using the existing task and Batch contracts.

Run inside the fresh base preparation guest. No task execution, model request or
scoring occurs. Archives retain exact guest paths; public host launch files are
exported from <output>/host to the explicitly selected host_capture directory.
"""
from __future__ import annotations

import argparse
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from copy import deepcopy
import errno
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import sys
import tarfile

# Direct -I entry points load only this checkout's sibling modules.
if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[2]
WORK = Path('/mnt/experiment')
CRAB_FILES = {'environment.json', 'engine-config.json', 'image-packages.txt', 'preparation-owner.json'}
CRAB_PACKAGE_RECEIPT = Path('/usr/local/lib/agentsfs-experiment/crab-package.json')
# Tasks prepared at once in the build VM. Each is independent (own directories,
# uniquely named containers, per-task image cache lock); together they share
# Docker, the disk and the network.
PREPARATION_JOBS = 4


def public_configuration(value):
    """Preparation accepts environment names; credential values stay transient."""
    from detached_jobs import assert_public, known_secrets
    from auditing.environment import EnvironmentPlan
    secrets = known_secrets(os.environ)
    assert_public(value, secrets)
    EnvironmentPlan({}, {}, {}, secrets).assert_public(value)
    def inspect(item):
        if isinstance(item, dict):
            for name, child in item.items():
                normalized = re.sub(r'[^a-z]', '', name.lower())
                if normalized in {'apikey', 'password', 'accesstoken', 'authorization', 'privateenv'}:
                    raise ValueError('inline credentials are forbidden in public preparation configuration')
                inspect(child)
        elif isinstance(item, list):
            for child in item:
                inspect(child)
    inspect(value)


def load(path):
    return json.loads(Path(path).read_text())


def save(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write('\n')


def guest_helper():
    definition = importlib.util.spec_from_file_location('batch_asset_guest_helper', ROOT/'debian13-qemu/experiment-guest-init.py')
    helper = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(helper)
    return helper


def archive_assets(path, roots, *, existing=(), pure_crab=False):
    """Validate the produced archive with the same reader used during restore."""
    roots = [Path(value) for value in roots]
    if any(not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink() for path in roots):
        raise ValueError('asset roots must be explicit existing canonical paths')
    description = dict(archive=str(path), archive_restore_roots=list(map(str, roots)),
                       existing_path_dependencies=list(map(str, existing)))
    def metadata(member):
        source = Path('/') / member.name
        nanoseconds = source.lstat().st_mtime_ns
        seconds, fraction = divmod(abs(nanoseconds), 1_000_000_000)
        member.pax_headers['mtime'] = ('-' if nanoseconds < 0 else '') + f'{seconds}.{fraction:09d}'
        if not hasattr(os, 'listxattr'):
            raise OSError(errno.ENOTSUP, 'source xattr observation unavailable', str(source))
        attributes = {name:os.getxattr(source, name, follow_symlinks=False).hex()
                      for name in os.listxattr(source, follow_symlinks=False)}
        member.pax_headers['agentsfs.xattrs'] = json.dumps(attributes, sort_keys=True)
        return member
    with tarfile.open(path, 'x', format=tarfile.PAX_FORMAT) as archive:
        for root in roots:
            name = str(root.relative_to('/'))
            archive.add(root, arcname=name, recursive=not pure_crab, filter=metadata)
            if pure_crab:
                for member in sorted(CRAB_FILES):
                    selected = root/member
                    if selected.is_symlink() or not selected.is_file():
                        raise ValueError('CRAB pure configuration requires four regular files')
                    archive.add(selected, arcname=name+'/'+member, recursive=False, filter=metadata)
    with tarfile.open(path) as archive:
        guest_helper().archive_members(archive, description)
    with Path(path).open('rb') as stream:
        description['sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
    return description


def task_link_targets(existing):
    """A task root may also hold benchmark-control projection links (benchmark_control.project):
    each declared payload path is a link into the read-only control mount, which exists only
    inside the task container. The runtime alias check still accepts only the declared links."""
    from benchmark_control import MOUNT
    return [*existing, Path(MOUNT)]


def crab_base_image(spec):
    """CRAB's standalone worker image uses the original, unaliased task base."""
    try:
        images = (spec['verifier_image'], spec['temporary_state_profile']['base_image_id'],
                  spec['task_state']['source_binding']['base_image_id'])
    except (KeyError, TypeError) as error:
        raise ValueError('CRAB requires the actual prepared original image bindings') from error
    if (any(not isinstance(image, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None
            for image in images) or len(set(images)) != 1):
        raise ValueError('CRAB prepared original image bindings differ or lack immutable IDs')
    return images[0]


def prepared_templates(cohort, task_roots, crab_roots, *, context_build):
    """Read actual preparation outputs. Paths are never rewritten or guessed."""
    templates = {}
    for row in cohort:
        identity = row.get('block_id')
        if identity not in task_roots:
            raise ValueError('cohort block lacks an actual prepared task')
        directory = Path(task_roots[identity])
        spec = load(directory/'spec.json')
        workspace = Path(spec.get('workspace', ''))
        if (spec.get('identity') != identity or not workspace.is_absolute()
                or not workspace.is_relative_to(directory) or not workspace.is_dir()):
            raise ValueError('actual prepared identity/workspace differs from its task root')
        complete = deepcopy(spec)
        complete.update(system=row['system'], arm=row['arm'])
        if row['system'] == 'contextfs':
            if context_build is None:
                raise ValueError('ContextFS requires its normal prepared build')
            complete['native_build_dir'] = context_build['build_dir']
        if row['system'] == 'crab':
            environment = load(Path(crab_roots[identity])/'environment.json')
            if (environment['directory'] != str(crab_roots[identity])
                    or environment['base_image_id'] != crab_base_image(spec)):
                raise ValueError('CRAB pure environment differs from the prepared original image')
            complete['native_environment'] = environment
        name = row['template']
        if name in templates and templates[name] != complete:
            raise ValueError('one template name selects different prepared tasks/methods')
        templates[name] = complete
    return templates


def freeze_prepared(inputs, cohorts, task_roots, crab_roots, runtime):
    """Archive the prepared tasks once, then freeze each cohort's plan and rows over them.

    cohorts maps a cohort name to (rows, protocol, templates). Each cohort gets its
    own row bindings and host launch files under cohorts/<name>; task and CRAB
    archives are shared, so one base serves every cohort it was built with.
    """
    work, output = Path(inputs['work_root']), Path(inputs['output'])
    host_capture, host_output = Path(inputs['host_capture']), Path(inputs['host_output'])
    if any(not path.is_absolute() for path in (work, output, host_capture, host_output)):
        raise ValueError('work/output/host capture/result paths must be absolute')
    if output.exists():
        raise FileExistsError('asset output exists; retain and reconcile preparation')
    public_configuration(inputs)
    output.mkdir(parents=True)
    # External symlink targets must be named, existing dependencies on the base.
    existing = [ROOT, *map(Path, inputs.get('existing_path_dependencies', []))]
    assets = output/'assets'; assets.mkdir()
    tasks = {identity: archive_assets(assets/('task-'+str(index)+'.tar'), [root], existing=task_link_targets(existing))
             for index, (identity, root) in enumerate(task_roots.items())}
    crab = {identity: archive_assets(assets/('crab-'+str(index)+'.tar'), [root], existing=existing, pure_crab=True)
            for index, (identity, root) in enumerate(crab_roots.items())}
    result = dict(cohorts={name: _freeze_cohort(inputs, name, *value, tasks, crab, runtime, existing)
                           for name, value in cohorts.items()},
                  qualification='normal preparation and frozen asset capture only; no task/model/scorer execution')
    save(output/'preparation.json', result)
    return result


def _freeze_cohort(inputs, name, cohort, protocol, templates, tasks, crab, runtime, existing):
    from batch import execution_identity
    from cli import parser
    from evaluation import materialize_plan, plan_trials
    from vm_batch import _declared_private_names
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name) is None:
        raise ValueError('cohort name must be a short plain name')
    public_configuration([cohort, protocol, templates])
    work, output = Path(inputs['work_root']), Path(inputs['output'])
    host_capture, host_output = Path(inputs['host_capture'])/name, Path(inputs['host_output'])/name
    plan_root, capture, frozen = work/'frozen'/name, work/'capture'/name, output/'cohorts'/name
    frozen.mkdir(parents=True)
    materialize_plan(cohort, templates, protocol, plan_root)
    plan = plan_root/'plan.json'
    trials = plan_trials(plan, args=parser().parse_args(['experiment', '--runtime-profile', 'linux-criu']))
    capture.mkdir(parents=True)
    captured = [dict(spec=spec, output=str(host_output/str(index)), limits=limits)
                for index, (spec, _, limits) in enumerate(trials)]
    save(capture/'captured-trials.json', captured)
    execution = execution_identity(ROOT, runtime)
    save(capture/'execution.json', execution)
    save(capture/'templates.json', templates)
    bindings = dict(root=str(ROOT), plan_path=str(plan), captured_trials_path=str(capture/'captured-trials.json'),
        frozen_assets=archive_assets(output/'assets'/('frozen-'+name+'.tar'), [plan_root, capture], existing=existing),
        task_assets={identity: tasks[identity] for identity in sorted({row['block_id'] for row in cohort})},
        crab_assets={identity: crab[identity] for identity in sorted({row['block_id'] for row in cohort
                     if row['system'] == 'crab'})},
        crab_pool_bytes=inputs.get('crab_pool_bytes'))
    save(frozen/'row-bindings.json', bindings)
    host = frozen/'host'; host.mkdir()
    save(host/'plan.json', load(plan))
    save(host/'captured-trials.json', captured)
    save(host/'execution.json', execution)
    required = ('base', 'size', 'known_commitment_bytes', 'reserve_bytes', 'margin_bytes')
    # A host's fixed work-disk slot, when the run names one.
    optional = ('work_disk_slot',)
    configs = [dict({key:inputs[key] for key in required}, **{key:inputs[key] for key in optional if inputs.get(key)},
        runs_root=str(Path(inputs['runs_root'])/name),
        run_id=inputs['run_id_prefix']+'-'+str(index),
        guest_init_command=['python3', '-I', '-B', str(ROOT/'benchmark/harness/vm_row_init.py'),
                            '--bindings', str(frozen/'row-bindings.json'), '--row', str(index)])
        for index in range(len(trials))]
    save(host/'trial-configs.json', configs)
    names = sorted(set().union(*(_declared_private_names(row['spec']) for row in captured)))
    launch = dict(plan=str(host_capture/'plan.json'), captured_trials=str(host_capture/'captured-trials.json'),
        execution=str(host_capture/'execution.json'), trial_configs=str(host_capture/'trial-configs.json'),
        batch_state=str(host_capture/'batch-state.json'), guest_run_sh=str(ROOT/'benchmark/run.sh'), env_names=names)
    public_configuration([bindings, launch, configs, captured, execution])
    save(host/'launch-inputs.json', launch)
    return dict(rows=len(trials), host_export_directory=str(host), host_capture=str(host_capture),
                launch_inputs=str(host_capture/'launch-inputs.json'), bindings=str(frozen/'row-bindings.json'))


def load_batch(name, value):
    """One batch of the build: {"catalog": a catalog file in this committed source, "entries": [entry ids]}, built into
    (rows, protocol, template, task options) by experiments.Catalog.cohort."""
    from experiments import Catalog
    if not isinstance(value, dict) or set(value) != {'catalog', 'entries'} or not isinstance(value['entries'], list):
        raise ValueError('a batch names its catalog and its entry ids')
    return Catalog(value['catalog']).cohort(name, value['entries'])


def prepare(inputs):
    from native_environment import prepare_crab_environment, inspect_crab_environment
    from runtime_setup import inspect_runtime
    from task_preparation import prepare_task, component
    from methods.contextfs import prepared_build
    sys.path.insert(0, str(ROOT/'benchmark/tasks'))
    from materialize import materialize
    public_configuration(inputs)
    work = Path(inputs['work_root'])
    if (not work.is_absolute() or work.resolve() != work or work == WORK
            or not work.is_relative_to(WORK) or work.exists() or work.is_symlink()):
        raise ValueError('prepare requires a new owned child of /mnt/experiment')
    baked = Path(inputs['output'])
    if (not baked.is_absolute() or baked.resolve() != baked or baked.is_relative_to(WORK)
            or baked.exists() or baked.is_symlink()):
        raise ValueError('baked asset output must be a new canonical path outside the work disk')
    runtime = inspect_runtime(ROOT)
    if runtime.get('ready') is not True:
        raise RuntimeError('normal fixed runtime must be ready before batch preparation')
    cohorts = {name: load_batch(name, value) for name, value in inputs['cohorts'].items()}
    if not cohorts:
        raise ValueError('preparation requires at least one cohort')
    # Tasks are prepared once for every cohort, so their preparation inputs must agree.
    template = next(iter(cohorts.values()))[2]
    task_options = {}
    for rows, _, cohort_template, options in cohorts.values():
        if cohort_template != template:
            raise ValueError('cohorts sharing a base must use the same template')
        for identity, value in options.items():
            if task_options.setdefault(identity, value) != value:
                raise ValueError('cohorts give different preparation options for ' + identity)
    cohort = [row for rows, *_ in cohorts.values() for row in rows]
    identities = {row['block_id'] for row in cohort}
    native_setup = None
    if any(row['system']=='crab' for row in cohort) and (CRAB_PACKAGE_RECEIPT.exists() or CRAB_PACKAGE_RECEIPT.is_symlink()):
        if CRAB_PACKAGE_RECEIPT.is_symlink() or not CRAB_PACKAGE_RECEIPT.is_file():
            raise ValueError('CRAB bootstrap package receipt must be a regular file')
        receipt = load(CRAB_PACKAGE_RECEIPT)
        if not isinstance(receipt, dict) or not isinstance(receipt.get('package'), dict):
            raise ValueError('CRAB bootstrap receipt requires its prepared package')
        native_setup = receipt['package']
    context = prepared_build(ROOT, ebpf=True) if any(row['system']=='contextfs' for row in cohort) else None
    work.mkdir(parents=True)
    crab_tasks = {row['block_id'] for row in cohort if row['system'] == 'crab'}
    if crab_tasks and native_setup is None:
        # Every CRAB environment shares one native setup: make it before they run at once.
        from methods.crab import setup
        native_setup = setup(ROOT, offline=inputs.get('offline', False))
    builder = component('batch_original_image_builder', ROOT/'benchmark/harness/prepare-task-image.py')

    def prepare_one(index, identity):
        suite, task = identity.split(':', 1)
        options = task_options[identity]
        allowed = {'image_artifact', 'source_cache', 'swe_scorer_python', 'crab', 'template', 'execution_profile'}
        if set(options)-allowed:
            raise ValueError('unknown task preparation option')
        image = options.get('image_artifact')
        if image is None and suite != 'swe-bench-verified':
            materialized = materialize(identity, work/'image-sources'/str(index),
                offline=inputs.get('offline', False), **({'cache':Path(options['source_cache'])} if options.get('source_cache') else {}))
            built = builder.prepare(argparse.Namespace(suite=suite, task_id=task, project_root=ROOT, docker_bin='docker',
                force=False, force_build=None, offline=inputs.get('offline', False), materialized_task=Path(materialized['task_manifest_path'])))
            image = built['cache_dir']
        directory = work/'tasks'/str(index)
        task_template = options.get('template') or template
        if 'execution_profile' in options:
            task_template = dict(task_template, execution_profile=options['execution_profile'])
        spec = prepare_task(ROOT, suite=suite, task=task, template=task_template, output=directory,
            image_artifact=image, offline=inputs.get('offline', False), source_cache=options.get('source_cache'),
            setup=True, swe_scorer_python=options.get('swe_scorer_python'))
        if identity not in crab_tasks:
            return directory, None
        config = deepcopy(options['crab'])
        config.update(directory=str(work/'crab-env'/str(index)), base_image=crab_base_image(spec), offline=inputs.get('offline',False),
                      control_python=spec.get('control_python') is not None)
        config.pop('execution_dependencies', None)
        if spec.get('execution_dependencies') is not None:
            config['execution_dependencies'] = spec['execution_dependencies']
        environment = prepare_crab_environment(ROOT, runtime, config, native_setup=native_setup)
        inspect_crab_environment(ROOT, runtime, environment)
        return directory, Path(environment['directory'])

    with ThreadPoolExecutor(PREPARATION_JOBS) as pool:
        futures = {identity: pool.submit(prepare_one, index, identity) for index, identity in enumerate(sorted(identities))}
        done, _ = wait(futures.values(), return_when=FIRST_EXCEPTION)
        if any(future.exception() for future in done):
            pool.shutdown(cancel_futures=True)  # queued tasks never start; running ones finish
    failed = [(identity, future.exception()) for identity, future in futures.items()
              if not future.cancelled() and future.exception()]
    for identity, error in failed:
        print('task preparation failed: ' + identity + ': ' + repr(error), file=sys.stderr)
    if failed:
        raise failed[0][1]
    task_roots, crab_roots = {}, {}
    for identity, future in futures.items():
        task_roots[identity], crab = future.result()
        if crab is not None:
            crab_roots[identity] = crab
    frozen = {name: (rows, protocol, prepared_templates(rows, task_roots, crab_roots, context_build=context))
              for name, (rows, protocol, _, _) in cohorts.items()}
    result = freeze_prepared(inputs, frozen, task_roots, crab_roots, runtime)
    # Only the newly created, successfully archived work tree is removed. Any
    # error before publication leaves evidence and prevents base sealing.
    shutil.rmtree(work)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    args = parser.parse_args(argv)
    print(json.dumps(prepare(load(args.inputs)), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
