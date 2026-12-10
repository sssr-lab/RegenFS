"""Narrow staged public-Pi registration guard; independent of legacy runtime."""
import ast
import configparser
import json
import subprocess
from pathlib import Path

APPROVED_PI_COMMIT = "06a466935536f8c9bcacb2d5efc0fc021be1bdff"
APPROVED_PI_TREE = "e8872645392bc4d214e3153104864e4b69d99ed0"
RETIRED_OPENCLAW_PIN = "59cb44796b0f1f0daa0e37af8b1495abb45d9bc1"


def validate_retired_openclaw(snapshot, links, old_links):
    """Allow only the approved public gitlink's one-way clean retirement."""
    if 'openclaw' in links or old_links.get('openclaw') != RETIRED_OPENCLAW_PIN:
        raise ValueError('OpenClaw retirement requires removal of only the known old public pin')
    modules = configparser.ConfigParser()
    modules.read(Path(snapshot) / '.gitmodules')
    for section in modules.sections():
        if (section.lower() == 'submodule "openclaw"' or
                modules[section].get('path', '').strip('./') == 'openclaw' or
                'openclaw/openclaw' in modules[section].get('url', '').lower()):
            raise ValueError('OpenClaw retirement must remove its source registration')
    source = Path(snapshot) / 'scripts/pi-runtime-bundle.py'
    assignments = [node.value.value if isinstance(node.value, ast.Constant) and type(node.value.value) is int else None
                   for node in ast.walk(ast.parse(source.read_text())) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'SOURCE_BUNDLE_POLICY'
                           for target in node.targets)]
    if assignments != [2]:
        raise ValueError('OpenClaw retirement requires staged clean source bundle policy2')


def validate_staged_pi(snapshot, links, old_links):
    snapshot = Path(snapshot)
    if links.get("pi") != APPROVED_PI_COMMIT or old_links.get("pi") not in (None, APPROVED_PI_COMMIT):
        raise ValueError("Pi gitlink must be the approved public unmodified v1.2.0 source")
    lock = json.loads((snapshot / "configs/pi/runtime.lock.json").read_text())
    pin = lock.get("pi", {})
    if (lock.get("schema_version") != 1 or pin.get("path") != "pi"
            or pin.get("commit") != APPROVED_PI_COMMIT or pin.get("tree") != APPROVED_PI_TREE
            or pin.get("version") != "1.2.0" or pin.get("patches") != []
            or pin.get("repository") != "https://github.com/earendil-works/pi.git"):
        raise ValueError("staged Pi runtime lock must match the approved public release")
    modules = configparser.ConfigParser()
    modules.read(snapshot / ".gitmodules")
    section = 'submodule "pi"'
    if (not modules.has_section(section) or modules[section].get("path") != "pi"
            or modules[section].get("url") != "https://github.com/earendil-works/pi.git"):
        raise ValueError("staged Pi registration must use the official source URL/path")


BASELINE_REPOSITORIES = {
    "baseline/branchfs": "https://github.com/multikernel/branchfs.git",
    "baseline/contextfs": "https://github.com/thustorage/ContextFS.git",
    "baseline/crab": "https://github.com/open-agent-infra/crab.git",
    "baseline/deltabox": "https://github.com/dongyunpeng-sjtu/deltabox.git",
}


def validate_registrations(snapshot, links):
    """Pinned external source registrations cannot redirect a fresh clone."""
    modules = configparser.ConfigParser()
    modules.read(Path(snapshot) / '.gitmodules')
    for path, repository in BASELINE_REPOSITORIES.items():
        if path not in links:
            continue
        section = 'submodule "' + path + '"'
        if (not modules.has_section(section) or modules[section].get('path') != path or
                modules[section].get('url') != repository):
            raise ValueError('baseline registration differs from fixed unmodified source: ' + path)


def gitlinks(root):
    rows = subprocess.check_output(['git', '-C', str(root), 'ls-files', '--stage', '-z'], text=True).split('\0')
    return {row.split('\t', 1)[1]: row.split()[1] for row in rows if row.startswith('160000 ')}


def validate_staged_gitlinks(root, snapshot):
    """Permit public Pi and the one-way known-public OpenClaw retirement.

    All other gitlinks stay protected; no private implementation HEAD passes.
    """
    def git(*arguments):
        return subprocess.check_output(['git', '-C', str(root), *arguments], text=True)
    links = gitlinks(root)
    rows = git('ls-tree', '-r', '-z', 'HEAD').split('\0')
    old_links = {row.split('\t', 1)[1]: row.split()[2] for row in rows if row.startswith('160000 ')}
    changed = set(git('diff', '--cached', '--name-only', '-z').split('\0'))
    affected = changed & (set(links) | set(old_links))
    if 'openclaw' in affected:
        validate_retired_openclaw(snapshot, links, old_links)
    prohibited = affected - {'pi', 'openclaw'}
    if prohibited:
        raise ValueError('Do not commit implementation gitlinks; export patches: ' + ', '.join(sorted(prohibited)))
    if 'pi' in links or 'pi' in old_links:
        validate_staged_pi(snapshot, links, old_links)
    validate_registrations(snapshot, links)
    previous = configparser.ConfigParser()
    previous.read_string(git('show', 'HEAD:.gitmodules'))
    current = configparser.ConfigParser()
    current.read(Path(snapshot) / '.gitmodules')
    for path in set(old_links) & set(links) - {'pi'}:
        section = 'submodule "' + path + '"'
        if previous.has_section(section) and (not current.has_section(section) or
                dict(previous[section]) != dict(current[section])):
            raise ValueError('Do not redirect existing submodule registration: ' + path)
