#!/usr/bin/env python3
"""Prepare or inspect the fixed Pi artifact without touching kernel or baselines."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from runtime_setup import inspect_runtime, setup_runtime, verify_sources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('setup', 'inspect', 'verify-sources'))
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    if args.operation == 'setup':
        result = setup_runtime(ROOT, offline=args.offline)
    elif args.operation == 'inspect':
        result = inspect_runtime(ROOT)
    else:
        result = {'sources': verify_sources(ROOT), 'ready': True}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result.get('ready') else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError) as error:
        print('Pi runtime: ' + str(error), file=sys.stderr)
        sys.exit(1)
