#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct evidence ABI test client; never falls back to retired watch ioctls."""
import ctypes as C
import json
import os
import sys

U32, U64 = C.c_uint32, C.c_uint64

class Header(C.Structure):
    _fields_ = [('version', U32), ('size', U32), ('session_id', U64),
                ('observation_epoch', U64)]

class Writer(C.Structure):
    _fields_ = [('dev_major', U32), ('dev_minor', U32), ('inode', U64)]

class Caps(C.Structure):
    _fields_ = [('hdr', Header), ('capabilities', U64)] + [(n, U32) for n in
        ('path_max', 'protected_max', 'optional_max', 'writers_max', 'page_max',
         'routes_max', 'record_size', 'status')] + [(n, U64) for n in
        ('optional_budget', 'protected_budget', 'optional_allocated',
         'protected_allocated', 'mutation_seq', 'health_seq')] + [(n, U32) for n in
        ('nr_optional', 'nr_protected', 'enabled', 'reserved')]

class Config(C.Structure):
    _fields_ = [('hdr', Header), ('flags', U32), ('reserved', U32)]

class RecoveryDescriptor(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('generation', 'data_ptr', 'data_size', 'mutation_seq', 'health_seq')] + [
        ('flags', U32), ('status', U32)]

class WriterManifest(C.Structure):
    _fields_ = [('hdr', Header), ('writer_policy_version', U64),
                ('nr_writers', U32), ('flags', U32), ('writers', Writer * 32)]

class RegisteredManifest(C.Structure):
    _fields_ = [('hdr', Header), ('manifest_id', U64), ('manifest_version', U64),
                ('nr_writers', U32), ('flags', U32), ('writers', Writer * 32)]

class WriterScope(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('scope_id', 'cgroup_id', 'writer_policy_version', 'baseline',
         'mutation_seq', 'health_seq')] + [('flags', U32), ('status', U32)]

class ManifestScope(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('scope_id', 'cgroup_id', 'manifest_id', 'manifest_version', 'baseline',
         'mutation_seq', 'health_seq')] + [('flags', U32), ('status', U32)]

class PolicyEntry(C.Structure):
    _fields_ = [(name, U32) for name in ('op', 'scope', 'path_len', 'flags')] + [
        (name, U64) for name in ('expected_summary_seq', 'expected_root_id',
                                 'request_id')] + [('path', C.c_char * 256)]

class PolicyPrepare(C.Structure):
    _fields_ = [('flags', U32), ('nr_entries', U32), ('transaction_id', U64),
                ('expected_session_id', U64), ('expected_policy_epoch', U64),
                ('entries', PolicyEntry * 16)]

class PolicyAbort(C.Structure):
    _fields_ = [('transaction_id', U64)]

class Record(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('root_id', 'incarnation', 'birth_scope', 'writer_policy_version',
         'last_mutation_seq', 'last_producer_seq', 'last_producer_scope',
         'health_seq', 'first_foreign_seq')] + [('first_foreign_writer', Writer)] + [
        (n, U32) for n in ('type', 'flags', 'presence', 'routing_state',
                           'physical_owner', 'first_foreign_reason', 'path_len',
                           'reserved')] + [('path', C.c_char * 256)]

class Evidence(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('cursor', 'next_cursor', 'mutation_seq', 'health_seq')] + [(n, U32) for n in
        ('max_entries', 'returned', 'flags', 'status')] + [('entries', Record * 16)]

class ExceptionRecord(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('exception_id', 'aggregate_root_id', 'mutation_seq',
         'writer_policy_version', 'health_seq')] + [('foreign_writer', Writer)] + [
        (n, U32) for n in ('scope', 'flags', 'reason', 'path_len')] + [
        ('path', C.c_char * 256)]

class Exceptions(C.Structure):
    _fields_ = [('hdr', Header)] + [(n, U64) for n in
        ('cursor', 'next_cursor', 'mutation_seq', 'health_seq')] + [(n, U32) for n in
        ('max_entries', 'returned', 'status', 'reserved')] + [
        ('entries', ExceptionRecord * 16)]

class Counts(C.Structure):
    _fields_ = [(n, U64) for n in ('total', 'producer', 'foreign', 'unresolved')]

class Bucket(C.Structure):
    _fields_ = [('name', C.c_char * 256), ('counts', Counts)]

class Telemetry(C.Structure):
    _fields_ = [('hdr', Header), ('scope_id', U64)] + [(n, Counts) for n in
        ('totals', 'root_files', 'unrepresented', 'unresolved_paths')] + [(n, U32) for n in
        ('cursor', 'next_cursor', 'returned', 'nr_buckets', 'flags', 'reserved')] + [
        ('buckets', Bucket * 16)]

FOREIGN, TAINTED, UNKNOWN, UNSUPPORTED, AMBIGUOUS, GAP, BORN, COMPLETE, PROTECTED, PRESERVE_RANGE = [1 << n for n in range(10)]
libc = C.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [C.c_int, C.c_ulong, C.c_void_p]
libc.ioctl.restype = C.c_int

def as_dict(value):
    if isinstance(value, C.Structure):
        return {n: as_dict(getattr(value, n)) for n, _ in value._fields_}
    if isinstance(value, C.Array):
        return [as_dict(v) for v in value]
    if isinstance(value, bytes):
        return value.decode()
    return value

class API:
    def __init__(self, mount):
        self.mount = mount
        self.identity = (0, 0)
        caps = self.caps()
        self.identity = (caps.hdr.session_id, caps.hdr.observation_epoch)

    def call(self, nr, request, direction=3):
        request.hdr = Header(2, C.sizeof(request), *self.identity)
        fd = os.open(self.mount, os.O_RDONLY | os.O_DIRECTORY)
        try:
            op = (direction << 30) | (C.sizeof(request) << 16) | (0xf5 << 8) | nr
            if libc.ioctl(fd, op, C.byref(request)) < 0:
                code = C.get_errno()
                raise OSError(code, os.strerror(code))
        finally:
            os.close(fd)
        return request

    def caps(self):
        return self.call(15, Caps())

    def enable(self):
        return self.call(16, Config(flags=1))

    def writer_manifest(self, version, paths):
        request = WriterManifest(writer_policy_version=version, nr_writers=len(paths))
        for i, path in enumerate(paths[:32]):
            st = os.stat(path)
            request.writers[i] = Writer(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
        return self.call(17, request)

    def register_manifest(self, version, paths):
        request = RegisteredManifest(manifest_version=version, nr_writers=len(paths))
        for i, path in enumerate(paths[:32]):
            st = os.stat(path)
            request.writers[i] = Writer(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
        return self.call(27, request)

    def manifest_scope(self, op, number, manifest_id, manifest_version, cgroup=0):
        return self.call({'begin': 28, 'end': 29, 'ack': 30}[op],
                         ManifestScope(scope_id=number, manifest_id=manifest_id,
                                  manifest_version=manifest_version,
                                  cgroup_id=cgroup))

    def policy_prepare(self, path):
        encoded = os.fsencode(path)
        request = PolicyPrepare(nr_entries=1)
        request.entries[0] = PolicyEntry(op=3, scope=1,
                                         path_len=len(encoded) + 1,
                                         request_id=1, path=encoded)
        return self.call(4, request)

    def policy_abort(self, transaction_id):
        return self.call(6, PolicyAbort(transaction_id=transaction_id), direction=1)

    def writer_scope(self, op, number, version=1, cgroup=0):
        return self.call({'begin': 18, 'end': 19, 'ack': 21}[op],
                         WriterScope(scope_id=number, writer_policy_version=version,
                               cgroup_id=cgroup))

    def boundary_ack(self, generation):
        return self.call(25, RecoveryDescriptor(generation=generation))

    def evidence(self, cursor=0, maximum=16, flags=0):
        return self.call(20, Evidence(cursor=cursor, max_entries=maximum, flags=flags))

    def exceptions(self, cursor=0, maximum=16):
        return self.call(26, Exceptions(cursor=cursor, max_entries=maximum))

    def exception_records(self):
        records, cursor = {}, 0
        while True:
            page = self.exceptions(cursor)
            for exception in page.entries[:page.returned]:
                records[exception.exception_id] = as_dict(exception)
            if page.returned == 0:
                break
            assert page.next_cursor > cursor, 'exception pagination stalled'
            cursor = page.next_cursor
        return records

    def records(self, flags=0):
        records, cursor = {}, 0
        while True:
            page = self.evidence(cursor, flags=flags)
            for r in page.entries[:page.returned]:
                records[r.path.decode()] = as_dict(r)
            if page.returned == 0:
                break
            assert page.next_cursor > cursor, 'evidence pagination stalled'
            cursor = page.next_cursor
        return records

if __name__ == '__main__':
    op, mount, *args = sys.argv[1:]
    api = API(mount)
    if op == 'caps':
        result = api.caps()
    elif op == 'enable':
        result = api.enable()
    elif op == 'manifest':
        result = api.writer_manifest(int(args[0]), args[1:])
    elif op in ('begin', 'end', 'ack'):
        result = api.writer_scope(
            op, int(args[0]), int(args[1]) if len(args) > 1 else 1,
            int(args[2]) if len(args) > 2 else 0)
    elif op == 'boundary-ack':
        result = api.boundary_ack(int(args[0]))
    elif op == 'evidence':
        result = {'entries': list(api.records().values())}
    elif op == 'exceptions':
        result = {'entries': list(api.exception_records().values())}
    else:
        raise SystemExit('unknown operation: ' + op)
    print(json.dumps(as_dict(result)))
