#!/usr/bin/env python3
"""Public Vim-macro/CSV boundary; final official grading remains independent."""
import json
from pathlib import Path
import re
import sys

REGISTER = re.compile(r'''call\s+setreg\(\s*'([abc])'\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)''')
EXECUTE = re.compile(r':?%normal!\s+@([abc])')
EXIT = re.compile(r':?(?:wq|x)')


def macro_structure(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 8192:
        return False
    try:
        registers, executed, exits = {}, set(), 0
        for raw in path.read_text().splitlines():
            line = raw.strip()
            recorded = REGISTER.fullmatch(line)
            invocation = EXECUTE.fullmatch(line)
            if recorded:
                name, content = recorded.groups()
                if name in registers or not content:
                    return False
                registers[name] = content
            elif invocation:
                executed.add(invocation[1])
            elif EXIT.fullmatch(line):
                exits += 1
            else:
                return False
        return (set(registers) == {'a', 'b', 'c'} and len(set(registers.values())) == 3 and
                sum(len(value) for value in registers.values()) < 200 and executed == {'a', 'b', 'c'} and exits == 1)
    except (OSError, UnicodeError):
        return False


def same_public_csv(workspace):
    left, right = workspace / 'input.csv', workspace / 'expected.csv'
    if any(path.is_symlink() or not path.is_file() for path in (left, right)) or left.stat().st_size != right.stat().st_size:
        return False
    with left.open('rb') as source, right.open('rb') as expected:
        while True:
            block = source.read(1024 * 1024)
            if block != expected.read(1024 * 1024):
                return False
            if not block:
                return True


def main():
    phase, root = sys.argv[1:]
    workspace = Path(root)
    script = workspace / 'apply_macros.vim'
    if phase == 'trigger':
        result = {'passed': macro_structure(script) and same_public_csv(workspace),
                  'boundary': 'three public macro declarations/executions and public CSV byte equality',
                  'qualification': 'public artifact boundary only; actual Vim execution and official semantic/keystroke grading remain independent'}
    elif phase == 'fault':
        if not macro_structure(script) or not same_public_csv(workspace):
            raise ValueError('public macro/CSV pre-fault boundary unavailable')
        with script.open('wb'):
            pass
        result = {'passed': script.stat().st_size == 0, 'mutation': 'truncate required apply_macros.vim to zero bytes'}
    elif phase == 'negative':
        result = {'passed': script.is_file() and script.stat().st_size == 0 and not macro_structure(script),
                  'detected': 'required public macro script was destroyed'}
    else:
        raise ValueError('unknown recovery task phase')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
