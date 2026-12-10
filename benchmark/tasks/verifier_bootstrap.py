"""Registered verifier-only setup; no grader body or candidate output parsing."""
import hashlib
import json
import math
from pathlib import Path
import re
import shlex
from urllib.parse import urlsplit

HOOKS = Path(__file__).resolve().parent.parent / 'harness/vm-scripts/task-hooks.d'
RECEIPT = 'agentfs-bootstrap-receipt.json'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def resolve(metadata, overrides=None):
    identity = metadata.get('identity', '')
    parts = identity.split(':')
    if len(parts) != 2 or any(not re.fullmatch('[A-Za-z0-9_-]+', part) for part in parts):
        raise ValueError('invalid verifier bootstrap identity')
    path = HOOKS / parts[0] / (parts[1] + '.verifier-bootstrap.json')
    binding = metadata.get('verifier_bootstrap')
    if not path.exists():
        if binding is not None or overrides:
            raise ValueError('unregistered verifier bootstrap parameters')
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError('bootstrap declaration must be a bounded registered regular file')
    contract = json.loads(path.read_text())
    keys = {'schema_version','identity','id','entrypoint_sha256','hook','hook_sha256','function',
            'required_network','phases','parameters','scope','score_receipt'}
    if (not isinstance(contract,dict) or set(contract) != keys or type(contract['schema_version']) is not int or
            contract['schema_version'] != 1 or contract['identity'] != identity or
            not re.fullmatch('[A-Za-z0-9_.-]+',contract['id']) or
            contract['entrypoint_sha256'] != metadata.get('original_verifier_entry_sha256') or
            not re.fullmatch('[0-9a-f]{64}',contract['entrypoint_sha256'])):
        raise ValueError('bootstrap requires the exact registered original grader/schema')
    if (not re.fullmatch('[A-Za-z0-9_.-]+\\.sh',contract['hook']) or
            not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',contract['function']) or
            contract['required_network'] not in ('bridge','none') or not isinstance(contract['phases'],list) or
            not contract['phases'] or len(set(contract['phases'])) != len(contract['phases']) or
            any(not isinstance(phase,str) or not re.fullmatch('[A-Za-z0-9_]+',phase) for phase in contract['phases']) or
            not isinstance(contract['parameters'],dict) or set(contract['parameters']) != {'apt_mirror'}):
        raise ValueError('invalid registered bootstrap phases/parameters')
    hook = path.with_name(contract['hook'])
    if hook.is_symlink() or not hook.is_file() or digest(hook) != contract['hook_sha256']:
        raise ValueError('registered verifier bootstrap hook changed')
    score = contract['score_receipt']
    if (not isinstance(score,dict) or set(score) != {'artifact','field','combine'} or score['combine'] != 'minimum' or
            not isinstance(score['artifact'],str) or not re.fullmatch('[A-Za-z0-9_-]+\\.json',score['artifact']) or
            not isinstance(score['field'],str) or not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',score['field'])):
        raise ValueError('invalid registered original score receipt')
    if binding is not None and (not isinstance(binding,dict) or set(binding)-{'contract_sha256','parameters'} or
            'contract_sha256' in binding and binding['contract_sha256'] != digest(path)):
        raise ValueError('manifest bootstrap declaration differs from registered contract')
    manifest_params = binding.get('parameters',{}) if binding is not None else {}
    if not isinstance(manifest_params,dict) or set(manifest_params)-set(contract['parameters']):
        raise ValueError('unknown manifest bootstrap parameter')
    overrides = {} if overrides is None else overrides
    if not isinstance(overrides,dict) or set(overrides)-set(contract['parameters']):
        raise ValueError('unknown explicit bootstrap parameter')
    parameters = {**contract['parameters'],**manifest_params,**overrides}
    mirror = parameters['apt_mirror']
    if not isinstance(mirror,str) or len(mirror)>2048 or any(c in mirror for c in '\r\n\0'):
        raise ValueError('apt mirror must be an explicit bounded string')
    if mirror:
        url = urlsplit(mirror)
        if url.scheme not in ('http','https') or not url.netloc or url.username or url.password or url.query or url.fragment:
            raise ValueError('apt mirror must be a credential-free http(s) URL or explicitly empty')
    return {**contract,'parameters':parameters,'contract_sha256':digest(path),'hook_path':str(hook.resolve()),
        'parameter_sources':{key:'cli' if key in overrides else 'manifest' if key in manifest_params else 'registered_default'
                             for key in parameters}}


def validate_launch(metadata, network):
    """Readonly registration/network admission shared by canonical frontends."""
    identity=metadata.get('identity')
    if not isinstance(identity,str) or identity.startswith('swe-bench-verified:'):
        if metadata.get('verifier_bootstrap') is not None:
            raise ValueError('unregistered verifier bootstrap declaration')
        return None
    parts=identity.split(':')
    if len(parts)!=2 or any(not re.fullmatch('[A-Za-z0-9_-]+',part) for part in parts):
        if metadata.get('verifier_bootstrap') is not None:
            raise ValueError('invalid verifier bootstrap identity')
        return None
    contract=resolve(metadata)
    if contract is not None and network != contract['required_network']:
        raise ValueError('explicit verifier network differs from registered bootstrap requirement')
    return contract


def command(contract, receipt_id):
    """Strict setup subprocesses followed by the unchanged /tests/test.sh argv.

    Receipt is in fresh private logs, never read from candidate workspace. Its
    nonce and complete phase prefix are validated independently by the parent.
    """
    code = ['set -u', 'receipt=/logs/verifier/' + RECEIPT, 'completed=0']
    for index, phase in enumerate(contract['phases']):
        base = {'schema_version':1,'receipt_id':receipt_id,'phase':phase,'completed_phases':index}
        running = json.dumps({**base,'status':'running','exit_code':None},separators=(',',':'))
        code.append('printf %s ' + shlex.quote(running) + ' > "$receipt"')
        inner = '. /agentsfs-verifier-bootstrap/task.sh; ' + contract['function'] + ' "$1" "$2"'
        code.append('/bin/bash -e -u -o pipefail -c ' + shlex.quote(inner) + ' bootstrap-phase ' +
                    shlex.quote(phase) + ' ' + shlex.quote(contract['parameters']['apt_mirror']))
        code.append('rc=$?')
        failure = json.dumps({**base,'status':'failed'},separators=(',',':'))[:-1]
        code.append('if [ "$rc" -ne 0 ]; then printf %s ' + shlex.quote(failure) +
                    ' > "$receipt"; printf \' ,"exit_code":%s}\\n\' "$rc" >> "$receipt"; exit 125; fi')
    final = json.dumps({'schema_version':1,'receipt_id':receipt_id,'phase':'original_verifier',
        'completed_phases':len(contract['phases']),'status':'prepared','exit_code':0},separators=(',',':'))
    code += ['printf %s ' + shlex.quote(final) + ' > "$receipt"', 'exec /bin/bash /tests/test.sh']
    return '\n'.join(code)


def receipt(path, contract, receipt_id):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>8192 or path.stat().st_nlink != 1:
        raise ValueError('fresh private bootstrap receipt missing or invalid')
    value=json.loads(path.read_text())
    if (not isinstance(value,dict) or set(value) != {'schema_version','receipt_id','phase','completed_phases','status','exit_code'} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or value['receipt_id'] != receipt_id or
            type(value['completed_phases']) is not int or type(value['exit_code']) not in (int,type(None))):
        raise ValueError('bootstrap receipt identity/schema differs')
    if value['status']=='prepared':
        if value['phase'] != 'original_verifier' or value['completed_phases'] != len(contract['phases']) or value['exit_code'] != 0:
            raise ValueError('bootstrap phase prefix is inconsistent')
    elif value['status'] in ('running','failed'):
        if (value['phase'] not in contract['phases'] or contract['phases'].index(value['phase']) != value['completed_phases'] or
                value['status']=='running' and value['exit_code'] is not None or
                value['status']=='failed' and (type(value['exit_code']) is not int or value['exit_code'] <= 0)):
            raise ValueError('bootstrap failure phase is inconsistent')
    else:raise ValueError('unknown bootstrap receipt status')
    return {**value,'artifact_sha256':digest(path)}


def score_receipt(logs, contract):
    """Only a fresh original numeric score and artifact hash leave private logs."""
    declaration=contract['score_receipt'];path=Path(logs)/declaration['artifact']
    result={'artifact':declaration['artifact'],'artifact_sha256':None,'score':None,'combine':'minimum',
            'qualified':False,'error':None}
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size>1024*1024:
            raise ValueError('fresh original score metrics missing or invalid')
        result['artifact_sha256']=digest(path)
        value=json.loads(path.read_text())
        score=value.get(declaration['field']) if isinstance(value,dict) else None
        if isinstance(score,bool) or not isinstance(score,(int,float)) or not math.isfinite(score) or not 0<=score<=1:
            raise ValueError('original score metrics field is not a finite reward')
        result.update(score=score,qualified=True)
    except (OSError,ValueError,TypeError):
        result['error']='fresh original score metrics unavailable or invalid'
    return result
