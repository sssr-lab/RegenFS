#!/usr/bin/env python3
"""Export a frozen local Git history as offline, three-call version steps.

Example:
  python3 scripts/make-commit-replay.py --repo /prepared/fmt.git \
    --manifest benchmark/w4/tasks/w4a-fmt/w4.json --project w4a-fmt \
    --output /new/export

  python3 scripts/make-commit-replay.py --repo /prepared/poco.git \
    --start START --commit C1 --commit C2 --step-commands commands.json \
    --strict-first-parent --output /new/export

Stage export contents read-only at --payload-root (default /opt/commit-replay).
Prepare --source-root (default /app) at the exact start source version, retaining
its already prepared dependencies and build outputs. No runtime setup is done.
Any project is exported from explicit --start/--commit (or a {start, steps}
--manifest); --project only supplies the fixed commands of a W4a project.
--step-commands gives each version step its own build and test command: a JSON
list with one {"build": ..., "test": ...} per --commit, in replay order.
"""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'benchmark/w4/lib/apply_commit.py'
_spec = importlib.util.spec_from_file_location('commit_replay_apply', HELPER)
apply = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(apply)


def git(repo, *arguments, input=None):
    environment = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    environment.update(GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null')
    result = subprocess.run(['git', '-C', str(repo), *arguments], capture_output=True, env=environment, input=input)
    if result.returncode:
        raise ValueError('local repository/object error (git %s): %s' %
                         (arguments[0], result.stderr.decode(errors='replace').strip()))
    return result.stdout


def resolve_commit(repo, commit):
    if not isinstance(commit, str) or not re.fullmatch(r'[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', commit):
        raise ValueError(f'expected a full frozen commit SHA: {commit!r}')
    return git(repo, 'rev-parse', '--verify', commit + '^{commit}').decode().strip()


def read_blobs(repo, objects):
    objects = list(dict.fromkeys(objects))
    if not objects:
        return
    output = git(repo, 'cat-file', '--batch', input=('\n'.join(objects) + '\n').encode())
    stream = io.BytesIO(output)
    for expected in objects:
        header = stream.readline().decode().strip().split()
        if len(header) != 3 or header[:2] != [expected, 'blob']:
            raise ValueError(f'local repository missing source blob: {expected}')
        size = int(header[2])
        content = stream.read(size)
        if len(content) != size or stream.read(1) != b'\n':
            raise ValueError(f'incomplete source blob: {expected}')
        yield expected, content


def checked_omissions(repo, versions, paths):
    omitted = {}
    for name in paths:
        apply.safe_path(name)
        for commit in versions:
            raw = git(repo, '--literal-pathspecs', 'ls-tree', '-z', commit, '--', name)
            records = [r for r in raw.split(b'\0') if r]
            if len(records) != 1:
                raise ValueError(f'gitlink omission requires path at every endpoint: {name!r} at {commit}')
            meta, raw_name = records[0].split(b'\t', 1)
            mode, kind, oid = meta.decode().split()
            if raw_name.decode('utf-8') != name or mode != '160000' or kind != 'commit':
                raise ValueError(f'gitlink omission requires mode 160000 at every endpoint: {name!r} at {commit}')
            if name in omitted and omitted[name] != oid:
                raise ValueError(f'gitlink omission pin changed: {name!r} at {commit}')
            omitted[name] = oid
    return omitted


def source_tree(repo, commit, digest_cache, omitted):
    entries, objects, modes = {}, {}, {}
    for record in git(repo, 'ls-tree', '-rz', '--full-tree', commit).split(b'\0'):
        if not record:
            continue
        meta, raw_name = record.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        name = raw_name.decode('utf-8')
        apply.safe_path(name)
        if name in omitted and mode == '160000' and oid == omitted[name]:
            continue
        if mode not in apply.MODES or kind != 'blob':
            raise ValueError(f'unsupported source entry {name!r}: mode {mode}, kind {kind}')
        objects[name], modes[name] = oid, mode
    for oid, content in read_blobs(repo, [oid for oid in objects.values() if oid not in digest_cache]):
        digest_cache[oid] = apply.digest(content)
    for name, oid in objects.items():
        entries[name] = dict(mode=modes[name], sha256=digest_cache[oid])
    apply.validate_manifest(entries)
    return entries, objects


def lineage(repo, previous, commit):
    if previous == commit:
        return 'same-commit'
    first_parent = git(repo, 'rev-list', '--first-parent', commit).decode().splitlines()[1:]
    if previous in first_parent:
        return 'forward-first-parent'
    parents = git(repo, 'rev-list', commit).decode().splitlines()[1:]
    if previous in parents:
        return 'forward-other-parent'
    if commit in git(repo, 'rev-list', previous).decode().splitlines()[1:]:
        return 'reverse-ancestor'
    return 'divergent'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def load_step_commands(path, count):
    """One fixed {build, test} pair per version step, in replay order."""
    raw = Path(path).read_bytes()
    value = json.loads(raw)
    if not isinstance(value, list) or len(value) != count:
        raise ValueError(f'--step-commands must list exactly one {{build, test}} per version step ({count})')
    for number, entry in enumerate(value, 1):
        if not isinstance(entry, dict) or set(entry) != {'build', 'test'} or \
                not all(isinstance(entry[key], str) and entry[key].strip() for key in ('build', 'test')):
            raise ValueError(f'step command {number} must be {{"build": ..., "test": ...}} with nonempty commands')
    return value, apply.digest(raw)


def materialize(repo, objects, entries, root):
    contents = dict(read_blobs(repo, objects.values()))
    for name, entry in entries.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        content = contents[objects[name]]
        if entry['mode'] == '120000':
            os.symlink(os.fsdecode(content), path)
        else:
            path.write_bytes(content)
            path.chmod(0o755 if entry['mode'] == '100755' else 0o644)


def source_diff(repo, before, after):
    return git(repo, '-c', 'core.quotePath=true', 'diff', '--binary', '--full-index',
               '--no-ext-diff', '--no-textconv', '--no-renames', '--no-color', '--no-relative',
               '--src-prefix=a/', '--dst-prefix=b/', before, after, '--')


def selected_indices(count, limit):
    """Sample halfway through the remaining commits, then the final state."""
    stages = min(count, limit)
    selected = []
    position = 0
    for remaining_stages in range(stages, 1, -1):
        remaining = count - position
        # Reserve at least one original commit for every later stage.
        advance = min(max(1, remaining // 2), remaining - remaining_stages + 1)
        position += advance
        selected.append(position)
    return [*selected, count]


def explicit_pr_series(args, manifest, endpoints):
    series = manifest.get('pr_series', {})
    if not isinstance(series, dict):
        raise ValueError('pr_series must map outer endpoints to {commits: [...]}')
    if series and not args.expand_pr:
        raise ValueError('pr_series requires --expand-pr')
    resolved = {}
    for endpoint, value in series.items():
        endpoint = resolve_commit(args.repo, endpoint)
        if endpoint not in endpoints:
            raise ValueError('pr_series key must be a selected outer endpoint')
        if not isinstance(value, dict) or not isinstance(value.get('commits'), list) or not value['commits']:
            raise ValueError('pr_series requires a nonempty commits list')
        resolved[endpoint] = [resolve_commit(args.repo, c) for c in value['commits']]
    return resolved


def pr_stages(args, previous, target, before, after, omitted, digest_cache, explicit):
    """Qualify a PR on its mainline parent before publishing any sampled step.

    Only an isolated temporary repository receives an index or new Git objects.
    The supplied repository is read-only; runtime consumes ordinary sealed diffs.
    """
    record = dict(outer_commit=target, origin='manifest' if explicit is not None else 'merge',
                  status='whole-commit')
    parents = git(args.repo, 'show', '-s', '--format=%P', target).decode().split()
    if explicit is None and len(parents) != 2:
        record['reason_code'] = 'not-two-parent-merge'
        return None, record

    def fallback(code, detail=None):
        record.update(status='fallback', reason_code=code)
        if detail:
            record['detail'] = detail
        return None, record

    if not parents or lineage(args.repo, previous, target) != 'forward-first-parent':
        return fallback('not-forward-first-parent')
    parent = parents[0]
    record['mainline_parent'] = parent
    chain = explicit if explicit is not None else git(
        args.repo, 'rev-list', '--reverse', '--topo-order', parent + '..' + parents[1]).decode().split()
    record['commits'] = chain
    if not chain:
        return fallback('empty-series')
    original_parents = []
    for index, sha in enumerate(chain):
        ps = git(args.repo, 'show', '-s', '--format=%P', sha).decode().split()
        if len(ps) != 1 or (index and ps[0] != chain[index - 1]):
            return fallback('nonlinear-series')
        original_parents.append(ps[0])
    record['original_base'] = original_parents[0]
    # Omissions must stay constant even at unsampled original states.
    if checked_omissions(args.repo, [parent, *chain, *original_parents], list(omitted)) != omitted:
        raise ValueError('omitted gitlink changed inside PR')
    for version in dict.fromkeys([parent, *original_parents, *chain]):
        source_tree(args.repo, version, digest_cache, omitted)
    sample_count = args.pr_samples if args.pr_samples is not None else 2
    selected = selected_indices(len(chain), sample_count + 1)
    record['selected_indices'] = selected
    record['sampled_indices'] = selected[:-1]
    record['prefix_from'] = previous
    stages = []
    with tempfile.TemporaryDirectory(prefix='pr-replay-') as temporary:
        repo = Path(temporary) / 'objects.git'
        repo.mkdir()
        object_format = git(args.repo, 'rev-parse', '--show-object-format').decode().strip()
        git(repo, 'init', '-q', '--bare', '--object-format=' + object_format)
        objects = git(args.repo, 'rev-parse', '--path-format=absolute', '--git-path', 'objects').decode().strip()
        if '\n' in objects or '\r' in objects:
            raise ValueError('repository object path cannot contain line breaks')
        (repo / 'objects/info/alternates').write_text(objects + '\n')

        def load_index(commit):
            git(repo, 'read-tree', commit)
            if omitted:
                zero_oid = b'0' * (64 if object_format == 'sha256' else 40)
                records = b''.join(b'0 ' + zero_oid + b'\t' + name.encode() + b'\0' for name in omitted)
                git(repo, 'update-index', '-z', '--index-info', input=records)
            return git(repo, 'write-tree').decode().strip()

        # Only the owned index changes; blobs retain their bytes and modes.
        # The first sampled delta includes intervening mainline changes.
        previous_tree = load_index(previous)
        load_index(parent)
        current_before = before
        current_tree = previous_tree
        current_commit = previous
        grouped = []
        local_cache = {}
        for index, (sha, original_parent) in enumerate(zip(chain, original_parents), 1):
            patch_file = Path(temporary) / 'original.patch'
            patch_file.write_bytes(source_diff(args.repo, original_parent, sha))
            try:
                git(repo, 'apply', '--cached', '--binary', '--allow-empty', str(patch_file))
            except ValueError as error:
                return fallback('patch-conflict', str(error))
            grouped.append(sha)
            # Validate every intermediate tree, including unsampled ones.
            tree = git(repo, 'write-tree').decode().strip()
            entries, _ = source_tree(repo, tree, local_cache, {})
            if index in selected:
                stages.append(dict(before=current_before, after=entries,
                    patch=source_diff(repo, current_tree, tree),
                    before_commit=current_commit, after_commit=None,
                    before_tree=current_tree, after_tree=tree,
                    kind='pr-stage', source_commit=sha, source_commits=grouped))
                current_before, current_tree, current_commit = entries, tree, None
                grouped = []
        if entries != after:
            return fallback('endpoint-mismatch')
    stages[-1]['after_commit'] = target
    record['status'] = 'expanded'
    return stages, record


def export(args):
    if args.pr_samples is not None and (not args.expand_pr or args.pr_samples < 0):
        raise ValueError('--pr-samples must be nonnegative and requires --expand-pr')
    if args.output.exists() or args.output.is_symlink():
        raise ValueError(f'output already exists: {args.output}')
    if args.apply_user is not None and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', args.apply_user):
        raise ValueError('--apply-user requires a plain account name')
    for path in (args.source_root, args.payload_root):
        if not path.is_absolute() or '..' in path.parts or path == Path('/'):
            raise ValueError(f'runtime paths must be absolute, non-root paths: {path}')
    if args.payload_root.is_relative_to(args.source_root) or args.source_root.is_relative_to(args.payload_root):
        raise ValueError('runtime payload and source roots must be disjoint')
    if args.manifest:
        if args.start or args.commit:
            raise ValueError('choose --manifest or explicit --start/--commit inputs')
        manifest = json.loads(args.manifest.read_text())
        provenance = manifest.get('provenance', manifest)
        start, commits = provenance['start'], provenance['steps']
    else:
        manifest = {}
        start, commits = args.start, args.commit
    if not isinstance(commits, list) or not commits:
        raise ValueError('at least one ordered commit is required')
    start = resolve_commit(args.repo, start)
    commits = [resolve_commit(args.repo, c) for c in commits]
    explicit = explicit_pr_series(args, manifest, commits)
    commands = manifest.get('commands', {})
    step_commands = None
    if args.step_commands:
        # Each entry belongs to one version step; internal PR stages would make that ambiguous.
        if args.expand_pr:
            raise ValueError('--step-commands gives one build/test per version step and cannot be combined with --expand-pr')
        if args.build_command or args.test_command or args.project or commands:
            raise ValueError('--step-commands replaces --build-command/--test-command, --project and manifest commands')
        step_commands, step_commands_sha256 = load_step_commands(args.step_commands, len(commits))
        build = test = None
    else:
        build = args.build_command or commands.get('build')
        test = args.test_command or commands.get('test')
        if args.project:
            spec = importlib.util.spec_from_file_location('w4a_projects', ROOT / 'benchmark/w4/w4a.py')
            w4a = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(w4a)
            project = w4a.PROJECTS[args.project]
            build = build or project['build']
            test = test or project['test']
        if not all(isinstance(c, str) and c.strip() for c in (build, test)):
            raise ValueError('fixed --build-command and --test-command, --project, or --step-commands are required')
    steps, relations, affected_counts = [], [], []
    source_steps, expansions, tools_after_step = [], [], []
    omitted = checked_omissions(args.repo, [start, *commits], args.omit_unchanged_gitlink)
    digest_cache = {}
    before, before_objects = source_tree(args.repo, start, digest_cache, omitted)
    # Every artifact is constructed and source-qualified in an owned temporary
    # directory before the NEW destination is created. Failures never publish it.
    with tempfile.TemporaryDirectory(prefix='commit-replay-') as temporary:
        stage = Path(temporary) / 'export'
        stage.mkdir()
        (stage / 'steps').mkdir()
        shutil.copyfile(HELPER, stage / 'apply_commit.py')
        workspace = Path(temporary) / 'source'
        workspace.mkdir()
        materialize(args.repo, before_objects, before, workspace)
        previous = start
        for version, commit in enumerate(commits):
            if step_commands is not None:
                build, test = step_commands[version]['build'], step_commands[version]['test']
            relationship = lineage(args.repo, previous, commit)
            if args.strict_first_parent and relationship != 'forward-first-parent':
                raise ValueError(f'outer step is not forward first-parent: {previous} -> {commit} ({relationship})')
            relations.append(dict(before=previous, after=commit, relationship=relationship))
            after, after_objects = source_tree(args.repo, commit, digest_cache, omitted)
            stages = None
            if args.expand_pr:
                stages, decision = pr_stages(args, previous, commit, before, after, omitted, digest_cache, explicit.get(commit))
                expansions.append(decision)
            if stages is None:
                stages = [dict(before=before, after=after,
                    patch=source_diff(args.repo, previous, commit),
                    before_commit=previous, after_commit=commit,
                    kind='whole-commit', source_commit=commit, source_commits=[commit])]
            for state in stages:
                number = len(source_steps) + 1
                step_file = stage / f'steps/{number:03d}.json'
                patch = state.pop('patch')
                affected_counts.append(sum(state['before'].get(n) != state['after'].get(n)
                    for n in state['before'].keys() | state['after'].keys()))
                write_json(step_file, dict(schema=apply.SCHEMA, outer_commit=commit, **state,
                                          patch_sha256=apply.digest(patch)))
                step_file.with_suffix('.patch').write_bytes(patch)
                apply.verify_entries(workspace, state['before'])
                apply.apply_step(workspace, step_file)
                apply.verify_entries(workspace, state['after'])
                apply.verify_absences(workspace, state['after'], state['before'].keys() - state['after'].keys())
                apply_arguments = ['python3', str(args.payload_root / 'apply_commit.py'), 'apply',
                                   '--root', str(args.source_root), '--step',
                                   str(args.payload_root / f'steps/{number:03d}.json')]
                if args.apply_user is not None:
                    apply_arguments = ['runuser', '-u', args.apply_user, '--', *apply_arguments]
                command = shlex.join(apply_arguments)
                for operation in [command, 'cd %s && %s' % (shlex.quote(str(args.source_root)), build),
                                  'cd %s && %s' % (shlex.quote(str(args.source_root)), test)]:
                    steps.append(dict(tool='bash', arguments=dict(command=operation)))
                source_steps.append(dict(outer_commit=commit, step_file=f'steps/{number:03d}.json',
                    tools_after=len(steps), **{k: v for k, v in state.items() if k not in ('before', 'after')}))
                if step_commands is not None:
                    source_steps[-1]['commands'] = dict(build=build, test=test)
            tools_after_step.append(len(steps))
            previous, before, before_objects = commit, after, after_objects
        steps.append(dict(text='The scripted commit replay is complete.'))
        write_json(stage / 'script.json', dict(schema='agentsfs-w4-script-v1', delay_seconds=1.97, steps=steps))
        write_json(stage / 'replay.json', dict(
            schema='agentsfs-commit-replay-v1', start=start, commits=commits, omitted_gitlinks=omitted,
            source_root=str(args.source_root), payload_root=str(args.payload_root), apply_user=args.apply_user,
            commands=dict(build=build, test=test) if step_commands is None else
                dict(per_step=step_commands, step_commands_sha256=step_commands_sha256),
            tools_after_step=tools_after_step,
            source_steps=source_steps, pr_expansion=expansions,
            pr_sample_limit=(args.pr_samples if args.pr_samples is not None else 2) if args.expand_pr else None,
            lineage=dict(all_forward_first_parent=all(r['relationship'] == 'forward-first-parent' for r in relations),
                         strict_first_parent=args.strict_first_parent, steps=relations),
            validation=dict(staging='complete materialized tracked source before and after every patch; declared constant gitlinks excluded',
                            runtime='affected paths before and after; safe ancestors; add collisions; git apply --check',
                            qualification='apply_commit.py verify --root SOURCE --step STEP --state before|after',
                            untouched_drift='not detected by runtime apply; full qualification required',
                            measurement='all apply checks and patch work are task operations, never native save/restore costs',
                            concurrency='exclusive quiescent workspace and immutable external payload required'),
            bounds=dict(version_steps=len(commits), source_steps=len(source_steps), tool_calls=3 * len(source_steps),
                        affected_paths_by_step=affected_counts,
                        manifest_bytes=sum(p.stat().st_size for p in (stage / 'steps').glob('*.json')),
                        patch_bytes=sum(p.stat().st_size for p in (stage / 'steps').glob('*.patch')))))
        # mkdir is the final existence guard (including a concurrent creator).
        args.output.mkdir()
        for item in stage.iterdir():
            if item.is_dir():
                shutil.copytree(item, args.output / item.name)
            else:
                shutil.copyfile(item, args.output / item.name)
    return len(source_steps)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--start', help='full frozen start commit SHA')
    parser.add_argument('--commit', action='append', help='full endpoint SHA, in replay order; repeat')
    parser.add_argument('--manifest', type=Path, help='W4a w4.json provenance, or any {start, steps} selection')
    parser.add_argument('--project', choices=('w4a-git', 'w4a-ripgrep', 'w4a-fmt', 'w4a-zstd'),
                        help='fixed build/test commands of a W4a project (any project exports with explicit commands)')
    parser.add_argument('--build-command')
    parser.add_argument('--test-command')
    parser.add_argument('--step-commands', type=Path, metavar='FILE',
                        help='JSON list of one {"build": ..., "test": ...} per version step, in replay order')
    parser.add_argument('--output', type=Path, required=True, help='NEW export directory')
    parser.add_argument('--source-root', type=Path, default=Path('/app'))
    parser.add_argument('--payload-root', type=Path, default=Path('/opt/commit-replay'))
    parser.add_argument('--apply-user', metavar='USER',
                        help='run only exported apply calls as this plain account name via runuser')
    parser.add_argument('--strict-first-parent', action='store_true')
    parser.add_argument('--expand-pr', action='store_true',
                        help='sample internal PR states of merges or manifest pr_series; qualify exact outer endpoint')
    parser.add_argument('--pr-samples', type=int,
                        help='maximum INTERNAL samples per PR (default 2); final endpoint always runs once; 0 keeps final only')
    parser.add_argument('--omit-unchanged-gitlink', action='append', default=[], metavar='PATH',
                        help='explicitly omit this gitlink only if its pin is identical at ALL endpoints; repeat')
    args = parser.parse_args(argv)
    try:
        count = export(args)
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f'commit replay export: {error}', file=sys.stderr)
        return 2
    print(f'exported {count} source steps ({3 * count} tool calls) to {args.output}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
