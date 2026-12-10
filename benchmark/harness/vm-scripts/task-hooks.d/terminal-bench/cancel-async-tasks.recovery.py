#!/usr/bin/env python3
"""Public Python artifact boundary; never imports agent code on the host."""
import ast
import json
from pathlib import Path
import sys


def source_boundary(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1024 * 1024:
        return False
    try:
        tree = ast.parse(path.read_bytes(), filename='run.py')
        functions = [node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == 'run_tasks']
        if len(functions) != 1:
            return False
        function = functions[0]
        args = function.args.posonlyargs + function.args.args
        return len(args) == 2 and [arg.arg for arg in args] == ['tasks', 'max_concurrent'] and bool(function.body)
    except (OSError, SyntaxError, ValueError):
        return False


def main():
    phase, root = sys.argv[1:]
    path = Path(root) / 'run.py'
    if phase == 'trigger':
        result = {'passed': source_boundary(path), 'boundary': 'public required async run_tasks(tasks, max_concurrent) source exists and parses',
                  'qualification': 'artifact boundary only; Goal verification and official task grading remain independent'}
    elif phase == 'fault':
        if not source_boundary(path):
            raise ValueError('public async source boundary unavailable')
        with path.open('wb'):
            pass
        result = {'passed': path.stat().st_size == 0, 'mutation': 'truncate required run.py to zero bytes'}
    elif phase == 'negative':
        result = {'passed': path.is_file() and path.stat().st_size == 0 and not source_boundary(path),
                  'detected': 'required async entry point destroyed'}
    else:
        raise ValueError('unknown recovery task phase')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
