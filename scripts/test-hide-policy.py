#!/usr/bin/env python3
"""Exercise the native policy parser and property/line consumers with private fixtures."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def test_directory_callback(compiler: str, work: Path) -> None:
    source = work / "directory.c"
    source.write_text(r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#define KERNEL_VERSION(a,b,c) (((a)<<16)|((b)<<8)|(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(TEST_KERNEL,1,0)
typedef int64_t loff_t;
typedef uint64_t u64;
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
struct dir_context;
#if TEST_KERNEL >= 6
typedef bool (*filldir_t)(struct dir_context *, const char *, int, loff_t, u64, unsigned);
#else
typedef int (*filldir_t)(struct dir_context *, const char *, int, loff_t, u64, unsigned);
#endif
struct dir_context { filldir_t actor; loff_t pos; };
#include "xenoid_dirent.h"
struct output { struct dir_context ctx; unsigned calls, used, limit; char bytes[128]; };
static XENOID_DIRENT_RESULT emit(struct dir_context *ctx, const char *name, int length,
        loff_t offset, u64 inode, unsigned type) {
    struct output *out = container_of(ctx, struct output, ctx);
    (void)offset; (void)inode; (void)type;
    out->calls++;
    if (out->used + length + 1 > out->limit) {
#if TEST_KERNEL >= 6
        return false;
#else
        return -22;
#endif
    }
    memcpy(out->bytes + out->used, name, length);
    out->bytes[out->used + length] = 0;
    out->used += length + 1;
    return XENOID_DIRENT_CONTINUE;
}
static void run_case(void) {
    struct output out = { .ctx = { .actor = emit, .pos = 0 }, .limit = 128 };
    struct xenoid_dir_context wrapper;
    const char *names[] = {"frida-server", "xenoid-helper", "normal", "su", "surface", "persist_staging"};
    memset(out.bytes, 0xa5, sizeof(out.bytes));
    xenoid_dir_context_init(&wrapper, &out.ctx);
    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        assert(wrapper.filtered.actor(&wrapper.filtered, names[i], strlen(names[i]), i, 1, 0)
               == XENOID_DIRENT_CONTINUE);
        wrapper.filtered.pos++;
    }
    xenoid_dir_context_finish(&wrapper);
    assert(out.ctx.actor == emit && out.ctx.pos == 6 && out.calls == 2 && out.used == 15);
    assert(!strcmp(out.bytes, "normal") && !strcmp(out.bytes + 7, "surface"));
    for (unsigned i = out.used; i < sizeof(out.bytes); i++) assert((unsigned char)out.bytes[i] == 0xa5);
    out.calls = out.used = 0;
    out.limit = 0;
    xenoid_dir_context_init(&wrapper, &out.ctx);
    assert(wrapper.filtered.actor(&wrapper.filtered, "frida", 5, 6, 1, 0) == XENOID_DIRENT_CONTINUE);
    assert(out.calls == 0 && out.used == 0);
    XENOID_DIRENT_RESULT result = wrapper.filtered.actor(&wrapper.filtered, "normal", 6, 7, 1, 0);
#if TEST_KERNEL >= 6
    assert(!result);
#else
    assert(result == -22);
#endif
    xenoid_dir_context_finish(&wrapper);
    assert(out.ctx.actor == emit && out.calls == 1 && out.used == 0);
}
static void *worker(void *arg) {
    (void)arg;
    for (unsigned i = 0; i < 100; i++) run_case();
    return NULL;
}
int main(void) {
    char unterminated[] = {'s', 'u'};
    assert(xenoid_dirent_hidden(unterminated, sizeof(unterminated)));
    assert(!xenoid_dirent_hidden("surface", 7));
    assert(!xenoid_dirent_hidden("normal", 0));
    pthread_t threads[8];
    for (unsigned i = 0; i < 8; i++) assert(!pthread_create(&threads[i], NULL, worker, NULL));
    for (unsigned i = 0; i < 8; i++) assert(!pthread_join(threads[i], NULL));
    return 0;
}
''', encoding="ascii")
    for version in (5, 6):
        binary = work / f"directory-{version}"
        subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                        f"-DTEST_KERNEL={version}", "-I", str(ROOT / "native/xenoid-kmod"),
                        str(source), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=5)


def main() -> int:
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")
    with tempfile.TemporaryDirectory(prefix="xenoid-policy-contract-") as directory:
        work = Path(directory)
        test_directory_callback(compiler, work)
        source = work / "probe.c"
        source.write_text(r'''
#define main prop_area_main
#include "xenoid_prop_area.c"
#undef main
int parse(const char *text, size_t length) {
    return xenoid_policy_parse(text, length, &g_policy);
}
int load(const char *path) { return xenoid_policy_load(path, &g_policy); }
const char *value(const char *name) { return desired_value(name); }
int hidden(const char *line) { return xenoid_policy_line_hidden(&g_policy, line); }
''', encoding="ascii")
        library = work / "probe.so"
        subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-DXENOID_HOST_TEST",
                        "-I", str(ROOT / "native/xenoid-hide"), str(source),
                        str(ROOT / "native/xenoid-hide/xenoid_policy.c"), "-o", str(library)], check=True)
        native = ctypes.CDLL(str(library))
        native.parse.argtypes = (ctypes.c_char_p, ctypes.c_size_t)
        native.load.argtypes = (ctypes.c_char_p,)
        native.value.argtypes = (ctypes.c_char_p,)
        native.value.restype = ctypes.c_char_p
        native.hidden.argtypes = (ctypes.c_char_p,)
        policy = json.loads((ROOT / "examples/hide/default-policy.json").read_text())

        def encoded(value: dict) -> bytes:
            return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()

        def parse(value: dict) -> None:
            data = encoded(value)
            assert native.parse(data, len(data)) == 0

        parse(policy)
        assert native.hidden(b"00000000:15B3 00000000:0000") == 1
        assert native.hidden(b"00000000:15B30 00000000:0000") == 0
        assert native.hidden(b"frida-server") == 1
        assert native.value(b"ro.debuggable") == b"0"
        assert native.value(b"service.adb.tcp.port") is None, "policy changed the host-owned ADB port"
        disabled = {**policy, "hideRoot": False, "hideFrida": False, "hideHookFrameworks": False,
                    "hideAdb": False, "processNameDenylist": [], "tcpPortDenylist": [],
                    "propertyOverrides": {}, "packageDenylist": []}
        parse(disabled)
        for line in (b"frida-server", b"magiskd", b"zygisk", b"adbd", b"00000000:15B3"):
            assert native.hidden(line) == 0
        custom = {**disabled, "processNameDenylist": ["example-worker"], "tcpPortDenylist": [12345, "65535", 1],
                  "propertyOverrides": {"persist.example.value": 'quoted" backslash\\ newline\n\u4e2d\u6587\U0001d11e'}}
        parse(custom)
        assert native.hidden(b"example-worker") == 1
        assert native.hidden(b"00000000:3039 00000000:0000") == 1
        assert native.hidden(b"00000000:ffff\t00000000:0000") == 1
        assert native.value(b"persist.example.value") == custom["propertyOverrides"]["persist.example.value"].encode()
        escaped = json.dumps(custom, ensure_ascii=True).encode()
        assert native.parse(escaped, len(escaped)) == 0
        assert native.value(b"persist.example.value") == custom["propertyOverrides"]["persist.example.value"].encode()

        invalid = [b"{}", encoded(custom) + b"{}", encoded(custom)[:-1] + b',"hideAdb":false}',
                   encoded(custom).replace(b'"hideRoot":false', b'"hideRoot":"false"'),
                   encoded(custom).replace(b'12345,"65535",1', b'12345,"12345"'),
                   encoded(custom).replace(b'12345,"65535",1', b'0'),
                   encoded(custom).replace(b'12345,"65535",1', b'65536'),
                   encoded(custom).replace(b'12345,"65535",1', b'1.0'),
                   encoded(custom).replace(b'12345,"65535",1', b'true'),
                   encoded({**custom, "propertyOverrides": {"x": "a" * 92}}),
                   encoded({**custom, "propertyOverrides": {"ctl.restart": "zygote"}}),
                   encoded({**custom, "processNameDenylist": ["x"] * 65}),
                   encoded({**custom, "packageDenylist": ["app; reboot"]}),
                   encoded({**custom, "propertyOverrides": {"x": "\0"}}),
                   encoded({**custom, "propertyOverrides": {"x": "value"}}).replace(b'"value"', b'"\\ud800"'),
                   encoded({**custom, "propertyOverrides": {"x": "value"}}).replace(b'"value"', b'"\xc0\x80"')]
        for data in invalid:
            assert native.parse(data, len(data)) != 0, "invalid native policy accepted"
        path = work / "policy.json"
        path.write_bytes(encoded(custom))
        path.chmod(0o644)
        assert native.load(os.fsencode(path)) == 0
        link = work / "symlink.json"
        link.symlink_to(path)
        assert native.load(os.fsencode(link)) != 0
        path.chmod(0o666)
        assert native.load(os.fsencode(path)) != 0
        path.chmod(0o644)
        os.link(path, work / "hardlink.json")
        assert native.load(os.fsencode(path)) != 0
    print(json.dumps({"ok": True, "invalidCases": len(invalid), "propertyOverrides": True,
                      "linePolicy": True, "unsafeFilesRejected": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
