#!/bin/sh
# Invoked through the selected Docker engine's existing sudo transport, never
# from Android. Arguments contain lease-owned volume paths and transaction IDs,
# not tokens, file contents or guest-supplied commands.
exec python3 -I - "$@" <<'PY'
import ctypes
import fcntl
import json
import os
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager

DATA = 'xenoid-data.img'
COPY = 'copy.img'
PART = 'copy.part'
RECEIPT = 'transaction.json'
MANIFEST = '.sha256'
DATA_BYTES = 128_000_000_000
UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
OP = r'[0-9a-f]{32}'
NAME = r'[a-z0-9][a-z0-9._-]{0,62}'
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
os.umask(0o077)
os.environ['LC_ALL'] = 'C'


class Unsafe(Exception):
    pass


def expect(condition):
    if not condition:
        raise Unsafe()


def token(value, pattern):
    expect(isinstance(value, str) and re.fullmatch(pattern, value))
    return value


def volume_path(value, name):
    expect(isinstance(value, str) and 0 < len(value) <= 1024)
    parts = value.split('/')
    expect(parts[0] == '' and parts[-2:] == [name, '_data'])
    expect(all(p not in ('', '.', '..') and p.isprintable() for p in parts[1:]))
    return parts[1:]


@contextmanager
def directory(parent, name, *, create=False, private=False):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
    fd = os.open(name, DIR, dir_fd=parent)
    try:
        info = os.fstat(fd)
        expect(info.st_uid == 0 and info.st_mode & 0o022 == 0)
        expect(not private or stat.S_IMODE(info.st_mode) == 0o700)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def volume(value, name, *, lock=True):
    with ExitStack() as stack:
        fd = stack.enter_context(directory(None, '/'))
        for component in volume_path(value, name):
            fd = stack.enter_context(directory(fd, component))
        if lock:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd


def exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def verify_file(info, private):
    expect(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1)
    expect(info.st_mode & 0o022 == 0 and (not private or stat.S_IMODE(info.st_mode) == 0o600))


@contextmanager
def file(dir_fd, name, *, private=True, write=False):
    fd = os.open(name, FILE | (os.O_RDWR if write else os.O_RDONLY), dir_fd=dir_fd)
    try:
        verify_file(os.fstat(fd), private)
        yield fd
    finally:
        os.close(fd)


def unlink(dir_fd, name, *, private=True):
    if exists(dir_fd, name):
        with file(dir_fd, name, private=private):
            os.unlink(name, dir_fd=dir_fd)


def read_record(fd, name):
    with file(fd, name) as record:
        expect(0 < os.fstat(record).st_size <= 1024)
        with os.fdopen(record, 'rb', closefd=False) as stream:
            raw = stream.read(1025)
    expect(len(raw) <= 1024)
    return json.loads(raw)


def write_record(fd, name, value):
    if exists(fd, name):
        with file(fd, name):
            pass
    tmp = '.meta-' + secrets.token_hex(16)
    record = os.open(tmp, FILE | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        with os.fdopen(record, 'wb') as stream:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii'))
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        unlink(fd, tmp)


def ident(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def stable(fd):
    s = os.fstat(fd)
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def proc_fd(fd):
    return '/proc/self/fd/' + str(fd)


def command(argv, fd, *, limit=0, stderr=False, allowed=(0,), inherited=()):
    target = subprocess.STDOUT if stderr else subprocess.DEVNULL
    if not limit:
        result = subprocess.run(argv, pass_fds=(fd, *inherited), stdout=subprocess.DEVNULL, stderr=target)
        expect(result.returncode in allowed)
        return b''
    with subprocess.Popen(argv, pass_fds=(fd, *inherited), stdout=subprocess.PIPE, stderr=target) as child:
        out = child.stdout.read(limit + 1)
        if len(out) > limit:
            child.kill()
            raise Unsafe()
        expect(child.wait() in allowed)
    return out


def ext4(fd, expected, size=DATA_BYTES):
    expect(type(size) is int and 0 < size <= DATA_BYTES and os.fstat(fd).st_size == size)
    found = command(['blkid', '-p', '-o', 'export', '--', proc_fd(fd)], fd, limit=512).splitlines()
    expect(b'TYPE=ext4' in found and ('UUID=' + expected).encode() in found)
    sb = os.pread(fd, 0x154, 1024)
    expect(len(sb) == 0x154 and sb[0x38:0x3a] == b'\x53\xef')
    blocks = struct.unpack_from('<I', sb, 4)[0]
    log_block = struct.unpack_from('<I', sb, 0x18)[0]
    expect(log_block <= 6)
    if struct.unpack_from('<I', sb, 0x60)[0] & 0x80:
        blocks |= struct.unpack_from('<I', sb, 0x150)[0] << 32
    expect(blocks * (1024 << log_block) == size)


def offline(fd, path, name=DATA):
    # Device association is independent of container mount namespaces. A
    # stopped container alone is not proof of an autoclear loop being gone.
    mapping = command(['losetup', '--list', '--noheadings', '--output', 'NAME',
                       '--associated', path + '/' + name], fd, limit=4096)
    expect(not mapping.strip())


def repair_copy(fd):
    command(['e2fsck', '-pf', proc_fd(fd)], fd, allowed=(0, 1))


def digest(fd):
    out = command(['sha256sum', '--', proc_fd(fd)], fd, limit=128)
    return token(out.split(b' ', 1)[0].decode('ascii'), r'[0-9a-f]{64}')


def copy(source, target):
    if exists(target, COPY):
        with file(target, COPY):
            pass
        return
    unlink(target, PART)
    before = stable(source)
    staged = os.open(PART, FILE | os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, dir_fd=target)
    try:
        # Keep both endpoints pinned under validated private directories. cp
        # dereferences only the two invocation-owned /proc/self/fd entries.
        result = subprocess.run(
            ['cp', '--sparse=always', '--reflink=auto', '--', proc_fd(source), proc_fd(staged)],
            pass_fds=(source, staged), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        expect(result.returncode == 0 and before == stable(source))
        expect(os.fstat(staged).st_size == before[2])
        os.fsync(staged)
        os.rename(PART, COPY, src_dir_fd=target, dst_dir_fd=target)
        os.fsync(target)
    finally:
        os.close(staged)
        unlink(target, PART)


def scrub_copy(fd, rotate, *, clone=True):
    # Fixed image-relative paths; never mount guest data on the engine or
    # follow names found in guest-controlled file contents.
    paths = ['/local/tmp/runtime-state/storage-sentinel.v1']
    if clone:
        paths += [
            '/data/dev.xenoid.daemon/files/daemon.token',
            '/user/0/dev.xenoid.daemon/files/daemon.token',
            '/local/tmp/.xenoid-rootd.token',
        ]
    if rotate:
        paths += [
            '/system/users/0/settings_ssaid.xml',
            '/system/users/0/settings_ssaid.xml.bak',
            '/system/users/0/settings_ssaid.xml.fallback',
            '/local/tmp/xenoid-profile/gsf_android_id',
            '/local/tmp/xenoid-profile/google_identity_mode',
        ]
        # Also remove the copied check-in credential and cloud registrations;
        # do not clear the whole GmsCore package or Android account store.
        for parent in ('/data/com.google.android.gms', '/user/0/com.google.android.gms'):
            for entry in ('shared_prefs/checkin.xml', 'shared_prefs/checkin.xml.bak',
                          'databases/gservices.db', 'databases/gcmstatus'):
                paths.append(parent + '/' + entry)
                if entry.startswith('databases/'):
                    paths.extend(parent + '/' + entry + suffix for suffix in ('-journal', '-wal', '-shm'))

    def present(path):
        out = command(['debugfs', '-R', 'stat ' + path, proc_fd(fd)], fd, limit=65536, stderr=True)
        if b'File not found by ext2_lookup' in out and b'Inode:' not in out:
            return False
        expect(re.search(rb'^Inode: [0-9]+\s+Type: regular\b', out, re.M))
        expect(re.search(rb'\bLinks: 1\b', out))
        return True

    for path in paths:
        if present(path):
            command(['debugfs', '-w', '-R', 'rm ' + path, proc_fd(fd)], fd)
            expect(not present(path))

def inode_stat(fd, path):
    out = command(['debugfs', '-R', 'stat ' + path, proc_fd(fd)], fd, limit=8192, stderr=True)
    if b'File not found by ext2_lookup' in out and b'Inode:' not in out:
        return None
    expect(b'Inode:' in out)
    return out



def clone_marker(fd, adoption):
    path = '/local/tmp/xenoid-profile/clone-adoption-v1.json'
    for component in ('/local', '/local/tmp', '/local/tmp/xenoid-profile'):
        info = inode_stat(fd, component)
        expect(info is not None and re.search(rb'^Inode: [0-9]+\s+Type: directory\b', info, re.M))
        if component.endswith('xenoid-profile'):
            expect(re.search(rb'\bMode:\s+0?700\b', info) and re.search(rb'\bUser:\s+0\s+Group:\s+0\b', info))
    payload = json.dumps(adoption, sort_keys=True, separators=(',', ':')).encode('ascii')
    info = inode_stat(fd, path)
    current = b''
    if info is not None:
        expect(re.search(rb'^Inode: [0-9]+\s+Type: regular\b', info, re.M) and re.search(rb'\bLinks: 1\b', info))
        current = command(['debugfs', '-R', 'cat ' + path, proc_fd(fd)], fd, limit=1024)
        expect(current == payload)
    if not current:
        with tempfile.TemporaryFile() as staging:
            staging.write(payload)
            staging.flush()
            command(['debugfs', '-w', '-R', 'write ' + proc_fd(staging.fileno()) + ' ' + path, proc_fd(fd)],
                    fd, inherited=(staging.fileno(),))
    for field, value in (('uid', '0'), ('gid', '0'), ('mode', '0100600')):
        command(['debugfs', '-w', '-R', 'set_inode_field ' + path + ' ' + field + ' ' + value, proc_fd(fd)], fd)
    verified = command(['debugfs', '-R', 'stat ' + path, proc_fd(fd)], fd, limit=8192, stderr=True)
    expect(re.search(rb'^Inode: [0-9]+\s+Type: regular\s+Mode:\s+0?600\b', verified, re.M))
    expect(re.search(rb'\bUser:\s+0\s+Group:\s+0\b', verified) and re.search(rb'\bLinks: 1\b', verified))
    expect(command(['debugfs', '-R', 'cat ' + path, proc_fd(fd)], fd, limit=1024) == payload)


def prepare_copy(stage, from_uuid, to_uuid, sha='', rotate=None, adoption=None):
    with file(stage, COPY, write=True) as fd:
        identity = ident(fd)
        if exists(stage, RECEIPT):
            receipt = read_record(stage, RECEIPT)
            if receipt == {'prepared': identity}:
                ext4(fd, to_uuid)
                return
            expect(receipt == {'validated': identity})
        else:
            ext4(fd, from_uuid)
            if sha:
                expect(digest(fd) == sha)
            # Pin validation before any operation that changes the checksum.
            write_record(stage, RECEIPT, {'validated': identity})
        repair_copy(fd)
        if rotate is not None:
            scrub_copy(fd, rotate)
            clone_marker(fd, adoption)
        if to_uuid != from_uuid:
            if rotate is None:
                scrub_copy(fd, False, clone=False)
            found = command(['blkid', '-p', '-s', 'UUID', '-o', 'value', '--', proc_fd(fd)], fd, limit=64)
            current = found.strip().decode('ascii')
            expect(current in (from_uuid, to_uuid))
            if current != to_uuid:
                command(['tune2fs', '-U', to_uuid, proc_fd(fd)], fd)
        os.fsync(fd)
        ext4(fd, to_uuid)
        write_record(stage, RECEIPT, {'prepared': ident(fd)})


def delete_stage(parent, name, files):
    if exists(parent, name):
        with directory(parent, name, private=True) as stage:
            entries = set()
            with os.scandir(stage) as rows:
                for row in rows:
                    expect(len(entries) < len(files) + 8)
                    expect(row.name in files or re.fullmatch(r'\.meta-[0-9a-f]{32}', row.name))
                    entries.add(row.name)
            for filename in entries:
                unlink(stage, filename, private=filename != COPY)
            os.fsync(stage)
        os.rmdir(name, dir_fd=parent)
        os.fsync(parent)


def exchange(stage, volume_fd):
    # Linux RENAME_EXCHANGE keeps an active path and a rollback path at every
    # crash boundary, without hard-linking either backing image.
    method = ctypes.CDLL(None, use_errno=True).renameat2
    method.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    method.restype = ctypes.c_int
    expect(method(stage, COPY.encode(), volume_fd, DATA.encode(), 2) == 0)
    os.fsync(stage)
    os.fsync(volume_fd)


def snapshot_manifest(bucket, name, owner, capture_id, source_uuid, expected_sha=''):
    with directory(bucket, name, private=True) as entry, file(entry, DATA) as fd:
        value = read_record(entry, MANIFEST)
        expect(set(value) == {'instanceId', 'operationId', 'filesystemUuid', 'sha256',
                              'logicalSizeBytes', 'allocatedBytes'})
        expect(value['instanceId'] == owner and value['operationId'] == capture_id and
               value['filesystemUuid'] == source_uuid and value['logicalSizeBytes'] == DATA_BYTES)
        token(value['sha256'], r'[0-9a-f]{64}')
        expect(not expected_sha or value['sha256'] == expected_sha)
        ext4(fd, source_uuid)
        return value


def main():
    expect(os.geteuid() == 0 and len(sys.argv) == 3 and len(sys.argv[2]) <= 4096)
    action, raw = sys.argv[1:]
    opts = json.loads(raw)
    owner = token(opts['owner'], UUID)
    op = token(opts['op'], OP)
    name = token(opts.get('name', 'none'), NAME)
    source_uuid = token(opts['sourceUuid'], UUID) if 'sourceUuid' in opts else ''
    target_uuid = token(opts['targetUuid'], UUID) if 'targetUuid' in opts else ''
    capture_id = token(opts['captureId'], OP) if 'captureId' in opts else op
    sha = token(opts['sha256'], r'[0-9a-f]{64}') if 'sha256' in opts else ''
    capture = '.capture-' + op
    importing = '.import-' + op
    deleting = '.delete-' + op
    with ExitStack() as stack:
        # Order the independently owned catalogue bucket, source, destination.
        if 'snapshots' in opts:
            snapshots = stack.enter_context(volume(opts['snapshots'], 'xenoid-snapshots', lock=False))
            bucket = stack.enter_context(directory(snapshots, owner, create=action == 'capture', private=True))
            fcntl.flock(bucket, fcntl.LOCK_EX)
        if 'source' in opts:
            source_name = token(opts['sourceVolume'], r'xenoid-data-[0-9a-f]{12}')
            source = stack.enter_context(volume(opts['source'], source_name))
        if 'target' in opts:
            target_name = token(opts['targetVolume'], r'xenoid-data-[0-9a-f]{12}')
            expect(opts['target'] != opts.get('source'))
            target = stack.enter_context(volume(opts['target'], target_name))

        if action == 'barrier':
            return {}
        if action == 'capture':
            if exists(bucket, name):
                return snapshot_manifest(bucket, name, owner, op, source_uuid)
            with directory(bucket, capture, create=True, private=True) as stage:
                with file(source, DATA, private=False) as fd:
                    offline(fd, opts['source'])
                    ext4(fd, source_uuid)
                    copy(fd, stage)
                    offline(fd, opts['source'])
            return {}
        if action == 'publish':
            if exists(bucket, name):
                return snapshot_manifest(bucket, name, owner, op, source_uuid)
            with directory(bucket, capture, private=True) as stage:
                if not exists(stage, MANIFEST):
                    with file(stage, COPY, write=True) as fd:
                        repair_copy(fd)
                        ext4(fd, source_uuid)
                        os.fsync(fd)
                        manifest = {'instanceId': owner, 'operationId': op, 'filesystemUuid': source_uuid,
                                    'sha256': digest(fd), 'logicalSizeBytes': DATA_BYTES,
                                    'allocatedBytes': os.fstat(fd).st_blocks * 512}
                    write_record(stage, MANIFEST, manifest)
                if exists(stage, COPY):
                    expect(not exists(stage, DATA))
                    os.rename(COPY, DATA, src_dir_fd=stage, dst_dir_fd=stage)
                    os.fsync(stage)
                with file(stage, DATA) as fd:
                    ext4(fd, source_uuid)
            os.rename(capture, name, src_dir_fd=bucket, dst_dir_fd=bucket)
            os.fsync(bucket)
            return snapshot_manifest(bucket, name, owner, op, source_uuid)
        if action == 'delete':
            if exists(bucket, name):
                expect(not exists(bucket, deleting))
                snapshot_manifest(bucket, name, owner, capture_id, source_uuid, sha)
                os.rename(name, deleting, src_dir_fd=bucket, dst_dir_fd=bucket)
                os.fsync(bucket)
            delete_stage(bucket, deleting, {DATA, MANIFEST})
            return {}
        if action in ('stage-restore', 'copy-clone'):
            with directory(target, importing, create=True, private=True) as stage:
                if 'snapshots' in opts:
                    snapshot_manifest(bucket, name, owner, capture_id, source_uuid, sha)
                    entry = stack.enter_context(directory(bucket, name, private=True))
                    original = stack.enter_context(file(entry, DATA))
                else:
                    original = stack.enter_context(file(source, DATA, private=False))
                    offline(original, opts['source'])
                ext4(original, source_uuid)
                copy(original, stage)
                if 'source' in opts:
                    offline(original, opts['source'])
                if action == 'stage-restore':
                    prepare_copy(stage, source_uuid, target_uuid, sha)
            return {}
        if action == 'install-clone':
            rotate = opts['rotate']
            expect(type(rotate) is bool)
            adoption = {'schema': 'dev.xenoid.clone-adoption/v1', 'sourceInstanceId': owner,
                        'destinationInstanceId': token(opts['destinationId'], UUID), 'operationId': op}
            with directory(target, importing, private=True) as stage:
                if not exists(target, DATA):
                    prepare_copy(stage, source_uuid, target_uuid, sha, rotate=rotate, adoption=adoption)
                    os.rename(COPY, DATA, src_dir_fd=stage, dst_dir_fd=target)
                    os.fsync(stage)
                    os.fsync(target)
                with file(target, DATA) as fd:
                    expect(read_record(stage, RECEIPT) == {'prepared': ident(fd)})
                    ext4(fd, target_uuid)
            return {}
        if action in ('activate-restore', 'rollback-restore'):
            if action == 'rollback-restore' and not exists(target, importing):
                return {}
            with directory(target, importing, private=True) as stage:
                has_receipt = exists(stage, RECEIPT)
                if action == 'rollback-restore' and not has_receipt:
                    return {}
                receipt = read_record(stage, RECEIPT)
                with file(target, DATA, private=False) as active, file(stage, COPY, private=False) as other:
                    offline(active, opts['target'])
                    ext4(active, target_uuid)
                    ext4(other, target_uuid)
                    now, staged = ident(active), ident(other)
                    if 'original' not in receipt:
                        expect(receipt == {'prepared': staged})
                        if action == 'rollback-restore':
                            return {}
                        receipt['original'] = now
                        write_record(stage, RECEIPT, receipt)
                    expect({tuple(now), tuple(staged)} == {tuple(receipt['prepared']), tuple(receipt['original'])})
                    desired = receipt['original' if action == 'rollback-restore' else 'prepared']
                    if now != desired:
                        os.fsync(active)
                        exchange(stage, target)
                    with file(target, DATA, private=False) as result:
                        expect(ident(result) == desired)
            return {}
        if action == 'verify-restore':
            with directory(target, importing, private=True) as stage, file(target, DATA, private=False) as fd:
                receipt = read_record(stage, RECEIPT)
                expect('original' in receipt and ident(fd) == receipt['prepared'])
                ext4(fd, target_uuid)
            return {}
        if action == 'discard-import':
            delete_stage(target, importing, {COPY, PART, RECEIPT})
            return {}
        if action == 'prune-backup':
            backup = token(opts['backup'], r'xenoid-data\.img\.pre-legacy-[0-9a-f]{32}')
            with file(source, DATA, private=False) as fd:
                ext4(fd, source_uuid)
            allocated = 0
            if exists(source, backup):
                with file(source, backup, private=False) as fd:
                    offline(fd, opts['source'], backup)
                    ext4(fd, target_uuid, opts['backupSize'])
                    allocated = os.fstat(fd).st_blocks * 512
                    os.unlink(backup, dir_fd=source)
                os.fsync(source)
            return {'allocatedBytes': allocated}
        raise Unsafe()


try:
    result = main()
except (Unsafe, OSError, ValueError, KeyError, TypeError, AttributeError):
    sys.exit(1)
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
PY
