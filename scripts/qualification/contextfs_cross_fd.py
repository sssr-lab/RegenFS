#!/usr/bin/env python3
"""Finite original-image cross-FD/pack checks against one repaired ContextFS.

Root executes only on an idle Linux target. No builds, network, model or scorer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

IMAGE = 'sha256:b2a41c10dde020d36fbea4643794d8791118afb77db125e61837f21a02c1a3af'
PACK_BYTES = 5885
PACK_SHA256 = '24c4b4804df8959f562733e8be9c859267028a941712269e1091d5d18e6abfe4'
GATES = ('ready', 'checkpoint-ready', 'rollback-ready', 'verified')
PROGRAM = r'''
import errno,hashlib,json,mmap,os,pathlib,subprocess,sys
work=pathlib.Path('/work'); cases=[]; fds=set()
def emit(gate,**fields): print(json.dumps(dict(gate=gate,**fields)),flush=True)
def release(word):
    if sys.stdin.readline()!=word+'\n': raise RuntimeError('missing owner phase '+word)
def opened(path,flags,mode=0o644):
    fd=os.open(path,flags,mode);fds.add(fd);return fd
def closed(fd):
    fds.remove(fd);os.close(fd)
def observed(data): return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
def same(actual,wanted,label):
    if actual!=wanted: raise AssertionError(label)
def read(fd): return os.pread(fd,131072,0)
def visible(path,data,*readers):
    for fd in readers:
        same(read(fd),data,'existing FD content');same(os.fstat(fd).st_size,len(data),'existing FD size')
    with open(path,'rb',buffering=0) as fresh: same(fresh.read(),data,'fresh FD content')
    same(os.stat(path).st_size,len(data),'path size')
def seed(path,data):
    with open(path,'wb',buffering=0) as stream: same(stream.write(data),len(data),'seed write')
def live_readers():
    path=work/'readers.bin';data=bytes(range(256))*257+b'finite-public-tail'
    writer=opened(path,os.O_RDWR|os.O_CREAT|os.O_EXCL);before=opened(path,os.O_RDONLY)
    offset=0
    while offset<len(data):
        count=os.pwrite(writer,data[offset:],offset)
        if count<=0: raise RuntimeError('live writer made no progress')
        offset+=count
    after=opened(path,os.O_RDONLY);visible(path,data,writer,before,after)
    closed(writer);visible(path,data,before,after);closed(before);closed(after)
    cases.append(dict(case='old-new-readers-before-and-after-writer-close',expected=observed(data)))
def writers():
    for order in ((0,1),(1,0)):
        path=work/('writers-'+str(order[0])+'.bin');expected=bytearray(b'0123456789abcdef');seed(path,expected)
        pair=[opened(path,os.O_RDWR),opened(path,os.O_RDWR)];reader=opened(path,os.O_RDONLY)
        for index,offset,data in ((0,0,b'AAAA'),(1,8,b'BBBB'),(0,2,b'CC'),(1,10,b'DD')):
            same(os.pwrite(pair[index],data,offset),len(data),'two-writer write')
            expected[offset:offset+len(data)]=data;visible(path,bytes(expected),*pair,reader)
        for index in order:
            closed(pair[index]);visible(path,bytes(expected),reader)
        closed(reader);cases.append(dict(case='two-writers-close-order',order=order,expected=observed(expected)))
def truncation():
    path=work/'truncate.bin';seed(path,b'abcdefghijklmnop')
    writer=opened(path,os.O_RDWR);reader=opened(path,os.O_RDONLY)
    os.ftruncate(writer,4);visible(path,b'abcd',writer,reader)
    os.ftruncate(writer,12);visible(path,b'abcd'+b'\0'*8,writer,reader)
    os.truncate(path,2);os.truncate(path,10);visible(path,b'ab'+b'\0'*8,writer,reader)
    trunc=opened(path,os.O_WRONLY|os.O_TRUNC);visible(path,b'',writer,reader)
    same(os.pwrite(trunc,b'Z',4),1,'post-truncate sparse write')
    visible(path,b'\0'*4+b'Z',writer,reader)
    for fd in (trunc,writer,reader): closed(fd)
    cases.append(dict(case='fd-path-open-truncate-zero-fill',passed=True))
def namespace():
    source=work/'rename-source';target=work/'rename-target'
    seed(source,b'SOURCE');seed(target,b'TARGET')
    old_source=opened(source,os.O_RDWR);old_target=opened(target,os.O_RDWR)
    os.rename(source,target);same(os.pwrite(old_source,b'X',1),1,'renamed writer')
    detached=b'DETACHED-OLD-TARGET-LONG'
    same(os.pwrite(old_target,detached,0),len(detached),'detached overwritten writer')
    same(read(old_target),detached,'overwritten target FD remains distinct')
    same(os.fstat(old_target).st_size,len(detached),'overwritten target FD size remains distinct')
    visible(target,b'SXURCE',old_source)
    os.fsync(old_target)
    same(read(old_target),detached,'detached FD after fsync')
    same(os.fstat(old_target).st_size,len(detached),'detached FD size after fsync')
    closed(old_target);visible(target,b'SXURCE',old_source)
    closed(old_source);visible(target,b'SXURCE');same(source.exists(),False,'rename source resurrected')
    path=work/'unlink-recreate';seed(path,b'OLD');old=opened(path,os.O_RDWR)
    os.unlink(path);same(os.pwrite(old,b'OLD-DIRTY',0),9,'unlinked writer')
    seed(path,b'NEW');same(read(old),b'OLD-DIRTY','unlinked FD content')
    os.fsync(old);closed(old);visible(path,b'NEW')
    directory=work/'old-directory';directory.mkdir();seed(directory/'child',b'CHILD')
    child=opened(directory/'child',os.O_RDWR);moved=work/'new-directory'
    os.rename(directory,moved);same(os.pwrite(child,b'X',2),1,'renamed descendant writer')
    closed(child);visible(moved/'child',b'CHXLD');same(directory.exists(),False,'old directory resurrected')
    cases.append(dict(case='rename-overwrite-unlink-recreate-directory-descendant',passed=True))
def shared_mapping():
    path=work/'shared-mmap.bin';data=b'M'*16384;seed(path,b'A'*len(data))
    writer=opened(path,os.O_RDWR)
    with mmap.mmap(writer,len(data),flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mapped:
        mapped[:]=data;mapped.flush();os.fsync(writer)
    closed(writer);visible(path,data)
    reader=opened(path,os.O_RDONLY)
    with mmap.mmap(reader,0,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ) as mapped:
        same(mapped[:],data,'fresh shared mapping after completed writer')
    closed(reader);cases.append(dict(case='shared-mmap-flush-unmap-close-fresh-read',all_mappings_closed=True,expected=observed(data)))
def index_pack():
    env=dict(os.environ,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
    def git(*args,stdin=None):
        done=subprocess.run(['git',*map(str,args)],env=env,stdin=stdin,capture_output=True,timeout=30)
        if done.returncode: raise RuntimeError('offline Git failed: '+done.stderr[-2048:].decode(errors='replace'))
        return done.stdout.decode(errors='replace').strip()
    version=git('--version');repo=work/'index-repo';git('init','--bare','--quiet',repo)
    pack=pathlib.Path('/control/input.pack');raw=pack.read_bytes()
    same(len(raw),5885,'retained pack length')
    same(hashlib.sha256(raw).hexdigest(),'24c4b4804df8959f562733e8be9c859267028a941712269e1091d5d18e6abfe4','retained pack hash')
    with pack.open('rb',buffering=0) as stream: output=git('-C',repo,'index-pack', '--threads=2', '--stdin',stdin=stream)
    packs=list((repo/'objects/pack').glob('*.pack'));same(len(packs),1,'one indexed pack')
    same(packs[0].read_bytes(),raw,'indexed pack bytes');same(packs[0].with_suffix('.idx').is_file(),True,'index exists')
    cases.append(dict(case='retained-offline-index-pack-two-threads',returncode=0,git_version=version,output=output,input=observed(raw)))
emit('ready',uid=os.getuid(),gid=os.getgid())
try:
    release('run');live_readers();writers();truncation();namespace();shared_mapping();index_pack()
    path=work/'rollback.bin';base=b'C'*4096;seed(path,base)
    writer=opened(path,os.O_RDWR);reader=opened(path,os.O_RDONLY)
    emit('checkpoint-ready',cases=cases,all_mappings_closed=True,expected=observed(base))
    release('mutate');same(os.pwrite(writer,b'DIRTY',0),5,'post-CP old writer')
    visible(path,b'DIRTY'+base[5:],writer,reader);emit('rollback-ready',old_fds_held=True)
    release('verify');stale=[]
    for name,action in [('read-writer',lambda:os.pread(writer,1,0)),('read-reader',lambda:os.pread(reader,1,0)),
                        ('write',lambda:os.pwrite(writer,b'X',0)),('fsync',lambda:os.fsync(writer))]:
        try: action()
        except OSError as error:
            same(error.errno,errno.ESTALE,'old FD '+name+' errno');stale.append(dict(operation=name,errno=error.errno))
        else: raise AssertionError('old FD '+name+' unexpectedly succeeded after rollback')
    releases=[]
    for fd in (writer,reader):
        try: closed(fd);releases.append(dict(errno=None))
        except OSError as error:
            same(error.errno,errno.ESTALE,'old release errno');releases.append(dict(errno=error.errno))
    visible(path,base)
    emit('verified',old_fd_operations=stale,old_release=releases,fresh_after_old_release=observed(path.read_bytes()),cases=cases)
finally:
    for fd in list(fds):
        try: os.close(fd)
        except OSError: pass
'''


def process_identity(pid):
    proc = Path('/proc') / str(pid)
    return dict(pid=pid, starttime_ticks=int((proc / 'stat').read_text().rpartition(')')[2].split()[19]),
                cgroup=(proc / 'cgroup').read_text().splitlines())


def docker_argv(name, control, mount):
    return ['docker', 'create', '--pull=never', '--rm', '-i', '--name', name,
            '--label', 'agentsfs.contextfs.cross-fd=' + name, '--network', 'none', '--read-only',
            '--cpus', '1', '--memory', '2g', '--pids-limit', '64',
            '--mount', f'type=bind,src={control},dst=/control,readonly',
            '--mount', f'type=bind,src={mount},dst=/work', '--workdir', '/work',
            '--entrypoint', '/usr/local/bin/python3', IMAGE, '-B', '-u', '-c', PROGRAM]


def record_client_reap(container, client, *, timeout=5):
    """Retain bounded post-ready failures without replacing prior evidence."""
    def bounded(value):
        return (value.decode(errors='replace') if isinstance(value, bytes) else value or '')[-2048:]
    try:
        stdout, stderr = client.communicate(timeout=timeout)
        partial = False
    except subprocess.TimeoutExpired as error:
        stdout, stderr, partial = error.stdout, error.stderr, True
    row = dict(exit_code=client.poll(), stdout=bounded(stdout), stderr=bounded(stderr), partial=partial)
    container.setdefault('client_reap', row)
    for name, value in (('exit_code', row['exit_code']), ('stderr', row['stderr']), ('trailing_stdout', row['stdout'])):
        container.setdefault(name, value)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('daemon', 'control', 'input-pack', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('existing exclusive Linux root owner required')
    daemon, control = args.daemon.resolve(strict=True), args.control.resolve(strict=True)
    if any(not path.is_file() or not os.access(path, os.X_OK) for path in (daemon, control)):
        raise ValueError('explicit existing native executables required; no build fallback')
    pack = args.input_pack.resolve(strict=True)
    if args.input_pack.is_symlink() or not stat.S_ISREG(pack.stat().st_mode) or pack.stat().st_size != PACK_BYTES:
        raise ValueError('retained regular 5885-byte input.pack required')
    pack_bytes = pack.read_bytes()
    if hashlib.sha256(pack_bytes).hexdigest() != PACK_SHA256:
        raise ValueError('retained pack differs; never generate a replacement')
    output = args.output.absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent:
        raise FileExistsError('canonical fresh output required')
    output.mkdir(mode=0o700)
    source = output / 'source'; source.mkdir(); source.chmod(0o755)
    mount = output / 'mount'; mount.mkdir()
    store = output / 'store'; store.mkdir()
    public = output / 'control'; public.mkdir(); public.chmod(0o755)
    (public / 'input.pack').write_bytes(pack_bytes); (public / 'input.pack').chmod(0o444)
    socket_directory = Path(tempfile.mkdtemp(prefix='ctx-cross-', dir='/tmp'))
    sock = socket_directory / 'control.sock'
    name = 'ctx-cross-' + uuid.uuid4().hex[:16]
    result = dict(status='started', image=IMAGE, input_pack=dict(path=str(pack), bytes=PACK_BYTES, sha256=PACK_SHA256),
        helper=process_identity(os.getpid()), no_network=True, no_models=True, no_original_grader=True,
        qualification='finite FUSE cross-FD/pack and drained mmap/control acceptance; not task/branch/restart qualification',
        native=dict(daemon=str(daemon), control=str(control), source=str(source), mount=str(mount),
                    store=str(store), socket=str(sock), socket_directory=str(socket_directory)),
        container=dict(name=name, id=None), phases=[], native_controls=[], cleanup_errors=[],
        outer_post_exit_cleanup_qualified=None)
    native = client = None
    def save():
        temporary = output / 'result.tmp'
        temporary.write_text(json.dumps(result, indent=2) + '\n'); temporary.replace(output / 'result.json')
    def run(argv, timeout=30):
        done = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=timeout)
        if done.returncode:
            raise RuntimeError('finite command failed: ' + done.stderr[-2048:])
        return done
    def ctl(*words):
        before = time.monotonic_ns()
        done = subprocess.run([str(control), '--sock', str(sock), '--json', *words], capture_output=True, text=True, timeout=30)
        row = dict(arguments=list(words), returncode=done.returncode,
                   reply=json.loads(done.stdout) if done.stdout else None, elapsed_ns=time.monotonic_ns() - before)
        result['native_controls'].append(row); save()
        if done.returncode or not row['reply'] or row['reply'].get('ok') is not True:
            raise RuntimeError('original native control refused')
        return row['reply']
    def gate(expected, timeout=40):
        if not select.select([client.stdout], [], [], timeout)[0]:
            raise TimeoutError('original-image phase gate timed out: ' + expected)
        line = client.stdout.readline(65537)
        if not line or len(line) > 65536:
            raise RuntimeError('original image exited or exceeded bounded gate: ' + expected)
        row = json.loads(line); result['phases'].append(row); save()
        if row.get('gate') != expected:
            raise RuntimeError('original-image phase differs: ' + expected)
        return row
    def send(word):
        client.stdin.write(word + '\n'); client.stdin.flush()
    def interrupted(*_):
        raise TimeoutError('finite ContextFS cross-FD fixture interrupted/deadline')
    signal.signal(signal.SIGALRM, interrupted); signal.signal(signal.SIGTERM, interrupted)
    signal.alarm(240); save()
    try:
        image = json.loads(run(['docker', 'image', 'inspect', IMAGE]).stdout)[0]
        if image['Id'] != IMAGE or image.get('Config', {}).get('User', '') not in ('', '0', '0:0'):
            raise RuntimeError('original local image/USER differs; no prepared image fallback')
        with (output / 'daemon.log').open('wb') as log:
            native = subprocess.Popen([str(daemon), '--source', str(source), '--mountpoint', str(mount),
                '--store', str(store), '--control-sock', str(sock), '-f', '-o', 'allow_other,default_permissions'],
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        result['native']['process'] = process_identity(native.pid); save()
        deadline = time.monotonic() + 30
        while not (sock.is_socket() and os.path.ismount(mount)):
            if native.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('native mount not ready; inspect preserved daemon.log')
            time.sleep(.05)
        ctl('status')
        cid = run(docker_argv(name, public, mount)).stdout.strip()
        result['container']['id'] = cid; save()
        client = subprocess.Popen(['docker', 'start', '-i', '-a', cid], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        result['container']['client'] = process_identity(client.pid); save()
        ready = gate('ready', timeout=15)
        inspected = json.loads(run(['docker', 'inspect', cid]).stdout)[0]
        if (ready != dict(gate='ready', uid=0, gid=0) or inspected['Id'] != cid or inspected['Image'] != IMAGE or
                inspected['Name'] != '/' + name or inspected['Config']['Labels'].get('agentsfs.contextfs.cross-fd') != name or
                inspected['HostConfig']['NetworkMode'] != 'none' or inspected['HostConfig']['ReadonlyRootfs'] is not True):
            raise RuntimeError('owned original-image ready identity/policy differs')
        result['container']['init'] = process_identity(inspected['State']['Pid']); save()
        send('run'); gate('checkpoint-ready')
        point = ctl('checkpoint', 'cross-fd-completed')['commit']
        send('mutate'); gate('rollback-ready')
        ctl('rollback', point)
        send('verify'); verified = gate('verified')
        stdout, stderr = client.communicate(timeout=10)
        result['container'].update(exit_code=client.returncode, stderr=stderr[-2048:], trailing_stdout=stdout[-2048:]); save()
        if client.returncode or stdout.strip():
            raise RuntimeError('original image did not exit cleanly after verified gate')
        ctl('checkpoint', 'after-old-release')
        if (mount / 'rollback.bin').read_bytes() != b'C' * 4096:
            raise AssertionError('old release or subsequent checkpoint rewrote restored bytes')
        result.update(status='passed', completed_cases=verified['cases'], old_fd_operations=verified['old_fd_operations'])
    except BaseException as error:
        result.update(status='failed', error=dict(type=type(error).__name__, message=str(error)[-2048:]))
        if client is not None and 'init' not in result['container']:
            try:
                stdout, stderr = client.communicate(timeout=3)
                result['startup_failure'] = dict(exit_code=client.returncode, stdout=stdout[-2048:], stderr=stderr[-2048:])
            except subprocess.TimeoutExpired as partial:
                def text(value): return (value.decode(errors='replace') if isinstance(value, bytes) else value or '')[-2048:]
                result['startup_failure'] = dict(exit_code=client.poll(), partial=True,
                    stdout=text(partial.stdout), stderr=text(partial.stderr))
    finally:
        signal.alarm(55)
        try:
            inspected = subprocess.run(['docker', 'inspect', name], capture_output=True, text=True, timeout=10)
            if inspected.returncode == 0:
                row = json.loads(inspected.stdout)[0]
                if (row['Name'] != '/' + name or row['Image'] != IMAGE or
                        row['Config']['Labels'].get('agentsfs.contextfs.cross-fd') != name or
                        (result['container']['id'] is not None and row['Id'] != result['container']['id'])):
                    raise RuntimeError('unrelated container cleanup refused')
                run(['docker', 'rm', '-f', row['Id']])
            elif 'No such object' not in inspected.stderr and 'No such container' not in inspected.stderr:
                raise RuntimeError('container absence not proven')
            absent = subprocess.run(['docker', 'inspect', name], capture_output=True, text=True, timeout=10)
            result['container']['removed'] = absent.returncode != 0 and any(
                word in absent.stderr for word in ('No such object', 'No such container'))
            if not result['container']['removed']: raise RuntimeError('owned container remains')
        except BaseException as error: result['cleanup_errors'].append(dict(stage='container', error=str(error)[-1024:]))
        try:
            if client is not None:
                if client.poll() is None: client.kill()
                diagnostic = record_client_reap(result['container'], client)
                if diagnostic['partial']: raise RuntimeError('client reap capture timed out; partial diagnostics retained')
            result['container']['client_reaped'] = client is None or client.poll() is not None
        except BaseException as error: result['cleanup_errors'].append(dict(stage='client', error=str(error)[-1024:]))
        try:
            if os.path.ismount(mount): run([shutil.which('fusermount3') or 'fusermount', '-u', mount])
        except BaseException as error: result['cleanup_errors'].append(dict(stage='unmount', error=str(error)[-1024:]))
        try:
            if native is not None:
                if native.poll() is None:
                    os.killpg(native.pid, signal.SIGTERM)
                    try: native.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(native.pid, signal.SIGKILL); native.wait(timeout=5)
                else: native.wait(timeout=1)
            result['native']['exit_code'] = native.returncode if native is not None else None
        except BaseException as error: result['cleanup_errors'].append(dict(stage='native-reap', error=str(error)[-1024:]))
        try:
            if native is not None and native.poll() is None: raise RuntimeError('live owner socket preserved')
            sock.unlink(missing_ok=True); socket_directory.rmdir()
            result['native']['socket_removed'] = True
            result['native']['mount_remaining'] = os.path.ismount(mount)
            if result['native']['mount_remaining']: raise RuntimeError('native mount remains')
        except BaseException as error: result['cleanup_errors'].append(dict(stage='socket/mount', error=str(error)[-1024:]))
        if result['cleanup_errors']: result['status'] = 'failed'
        signal.alarm(0); save()
    print(json.dumps(dict(status=result['status'], result=str(output / 'result.json'), cleanup_errors=len(result['cleanup_errors']))))
    return 0 if result['status'] == 'passed' and not result['cleanup_errors'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
