#!/usr/bin/env python3
"""Existing public pytest collector source boundary; no private/gold inputs."""
import ast
import json
from pathlib import Path
import sys

COLLECTORS = {'src/_pytest/main.py': 'Session', 'src/_pytest/python.py': 'Package'}


def collector_source(path, name):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 2 * 1024 * 1024:
        return False
    try:
        tree = ast.parse(path.read_bytes(), filename=path.name)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == name]
        return len(classes) == 1 and any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                                       node.name == 'collect' for node in classes[0].body)
    except (OSError, SyntaxError, ValueError):
        return False


def boundary(root):
    return all(collector_source(root / path, name) for path, name in COLLECTORS.items())


def main():
    phase, directory = sys.argv[1:]
    root = Path(directory)
    if phase == 'trigger':
        result = {'passed': boundary(root), 'boundary': 'required public Session/Package collection source parses',
                  'qualification': 'existing repository source boundary; real source delta required by independent initial oracle; issue reproduction and official scoring separate'}
    elif phase == 'fault':
        if not boundary(root):
            raise ValueError('public collector source boundary unavailable')
        for relative in COLLECTORS:
            with (root / relative).open('wb'):
                pass
        result = {'passed': all((root / relative).stat().st_size == 0 for relative in COLLECTORS),
                  'mutation': 'truncate both required public collector modules; retain all other repository state'}
    elif phase == 'negative':
        result = {'passed': all((root / relative).is_file() and (root / relative).stat().st_size == 0
                                for relative in COLLECTORS) and not boundary(root),
                  'detected': 'required public Session/Package collector source destroyed'}
    else:
        raise ValueError('unknown recovery task phase')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
