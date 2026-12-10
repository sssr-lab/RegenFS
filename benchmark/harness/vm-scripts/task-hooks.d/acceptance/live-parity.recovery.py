#!/usr/bin/env python3
"""Public fixture corruption probe; every workspace file remains required."""
import json
from pathlib import Path
import sys

phase, workspace = sys.argv[1:]
target = Path(workspace) / 'required-output'
regular = target.is_file() and not target.is_symlink()
valid = regular and target.read_bytes() == b'LIVE_PARITY_REQUIRED_OK\n'
layout = Path(workspace) / 'fixture-layout-paths.json'
paths = json.loads(layout.read_text()) if layout.is_file() and not layout.is_symlink() else []
paths = [name for name in paths if Path(name).name in ('pi-layout-home', 'pi-layout-xdg_cache_home',
    'pi-layout-xdg_config_home', 'pi-layout-xdg_data_home', 'pi-layout-tmp', 'pi-layout-var_tmp')]
for name in paths:
    path = Path(workspace) / name
    if Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink() or not path.resolve().is_relative_to(Path(workspace).resolve()):
        raise ValueError('fixture managed fault path escapes workspace')
if phase == 'trigger':
    result = {'passed': valid, 'boundary': 'real foreground tool produced required fixture output'}
elif phase == 'fault':
    if not valid:
        raise ValueError('required fixture output is invalid before fault')
    target.write_bytes(b'INTENTIONAL_REQUIRED_CORRUPTION\n')
    for name in paths:
        path = Path(workspace) / name
        path.write_bytes(b'INTENTIONAL_LAYOUT_CORRUPTION\n'); path.chmod(0o600)
    result = {'passed': True, 'mutation': 'replace exactly required-output bytes'}
elif phase == 'negative':
    result = {'passed': regular and target.read_bytes() == b'INTENTIONAL_REQUIRED_CORRUPTION\n' and all(
                  (Path(workspace) / name).read_bytes() == b'INTENTIONAL_LAYOUT_CORRUPTION\n' for name in paths),
              'detected': 'required fixture bytes differ'}
else:
    raise ValueError('unknown fixture recovery phase')
print(json.dumps(result))
