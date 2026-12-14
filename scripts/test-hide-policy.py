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
    const char *names[] = {"frida-server", "xenoid-helper", "normal", "su", "surface", "persist_staging",
                           "vda", "vda1", "vdb1", "vdc", "loop0", "virtio_blk", "xen_blkfront"};
    memset(out.bytes, 0xa5, sizeof(out.bytes));
    xenoid_dir_context_init(&wrapper, &out.ctx);
    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        assert(wrapper.filtered.actor(&wrapper.filtered, names[i], strlen(names[i]), i, 1, 0)
               == XENOID_DIRENT_CONTINUE);
        wrapper.filtered.pos++;
    }
    xenoid_dir_context_finish(&wrapper);
    assert(out.ctx.actor == emit && out.ctx.pos == 13 && out.calls == 3 && out.used == 21);
    assert(!strcmp(out.bytes, "normal") && !strcmp(out.bytes + 7, "surface") &&
           !strcmp(out.bytes + 15, "loop0"));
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


def test_ebpf_path_classification(compiler: str, work: Path) -> None:
    inc = work / "ebpf-inc"
    bpf_inc = inc / "bpf"
    bpf_inc.mkdir(parents=True, exist_ok=True)

    (inc / "vmlinux.h").write_text(r'''
#ifndef TEST_VMLINUX_H
#define TEST_VMLINUX_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef uint16_t umode_t;

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_CGROUP_ARRAY 8
#define BPF_ANY 0

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };

struct qstr {
    struct { __u32 hash; __u32 len; };
    const unsigned char *name;
};

struct file_system_type { const char *name; };
struct dentry;
struct super_block {
    struct file_system_type *s_type;
    unsigned long s_flags;
    unsigned long s_magic;
    struct dentry *s_root;
};
struct kernfs_node {
    struct kernfs_node *parent;
    const char *name;
};
struct inode {
    umode_t i_mode;
    struct super_block *i_sb;
    struct hlist_head i_dentry;
    void *i_private;
};
struct dentry {
    unsigned int d_flags;
    struct dentry *d_parent;
    struct qstr d_name;
    struct inode *d_inode;
    struct super_block *d_sb;
    union { struct hlist_node d_alias; } d_u;
};
struct vfsmount {
    struct dentry *mnt_root;
    struct super_block *mnt_sb;
    int mnt_flags;
};
struct mnt_namespace { int dummy; };
struct mount {
    struct mount *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct vfsmount mnt;
    struct mnt_namespace *mnt_ns;
};
struct path {
    struct vfsmount *mnt;
    struct dentry *dentry;
};
struct file {
    struct path f_path;
    struct inode *f_inode;
};
struct proc_dir_entry {
    struct proc_dir_entry *parent;
    char *name;
    umode_t mode;
    __u8 namelen;
};
struct proc_inode {
    void *pid;
    struct proc_dir_entry *pde;
    const void *ns_ops;
    struct inode vfs_inode;
};
struct kuid_t { __u32 val; };
struct cred { struct kuid_t euid; };
struct net { __u64 net_cookie; };
struct nsproxy { struct net *net_ns; };
struct fs_struct { struct path root; };
struct task_struct {
    const struct cred *cred;
    struct nsproxy *nsproxy;
    struct fs_struct *fs;
};
#endif
''', encoding="ascii")

    (bpf_inc / "bpf_helpers.h").write_text(r'''
#ifndef TEST_BPF_HELPERS_H
#define TEST_BPF_HELPERS_H
#include <stddef.h>
#include <stdint.h>

#define SEC(name)
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
#define __uint(name, val) int name
#define __type(name, val) val *name

typedef long (*test_loop_cb_t)(__u32, void *);

static void *bpf_map_lookup_elem(void *map, const void *key);
static int bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags);
static int bpf_map_delete_elem(void *map, const void *key);
static void *bpf_get_current_task_btf(void);
static long bpf_current_task_under_cgroup(void *map, __u32 idx);
static long bpf_loop(__u32 nr_loops, void *cb, void *ctx, __u64 flags);
static long bpf_probe_read_kernel(void *dst, __u32 size, const void *src);
static long bpf_probe_read_kernel_str(void *dst, __u32 size, const void *src);
static long bpf_d_path(struct path *path, char *buf, __u32 sz);
static __u64 bpf_get_current_pid_tgid(void);
static long bpf_probe_write_user(void *dst, const void *src, __u32 len);
#endif
''', encoding="ascii")

    (bpf_inc / "bpf_tracing.h").write_text(r'''
#ifndef TEST_BPF_TRACING_H
#define TEST_BPF_TRACING_H
#define BPF_PROG(name, ...) name(__VA_ARGS__)
#define BPF_KPROBE(name, ...) name(__VA_ARGS__)
#define BPF_KRETPROBE(name, ...) name(__VA_ARGS__)
#endif
''', encoding="ascii")

    (bpf_inc / "bpf_core_read.h").write_text(r'''
#ifndef TEST_BPF_CORE_READ_H
#define TEST_BPF_CORE_READ_H
#include <stddef.h>
#define bpf_core_field_offset(type, field) offsetof(type, field)
#define _BCR_1(src, a) ((src)->a)
#define _BCR_2(src, a, b) ((src)->a ? (src)->a->b : 0)
#define _BCR_PICK(_1, _2, NAME, ...) NAME
#define BPF_CORE_READ(src, ...) _BCR_PICK(__VA_ARGS__, _BCR_2, _BCR_1)(src, __VA_ARGS__)
#endif
''', encoding="ascii")

    source = work / "ebpf_path_test.c"
    source.write_text(r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include "xenoid_pathhide.bpf.c"

static struct task_struct g_task;
static struct cred g_cred;
static struct nsproxy g_nsproxy;
static struct net g_net;
static struct fs_struct g_fs;
static __u64 g_deny_count;
static struct xenoid_runtime_scope g_scope;
static bool g_scope_present = true;
static long g_under_cgroup = 1;
static struct path_scratch_buf g_scratch;
static bool g_scratch_available = true;
static long g_force_loop_err = 0;
static long g_d_path_ret = -36; /* -ENAMETOOLONG by default unless configured */
static const char *g_d_path_str = NULL;

static void *bpf_map_lookup_elem(void *map, const void *key)
{
    if (map == &deny_count)
        return &g_deny_count;
    if (map == &runtime_scopes) {
        const __u64 *k = key;
        if (g_scope_present && *k == g_net.net_cookie)
            return &g_scope;
        return NULL;
    }
    if (map == &path_scratch)
        return g_scratch_available ? &g_scratch : NULL;
    return NULL;
}
static int bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags)
{
    (void)map; (void)key; (void)value; (void)flags;
    return 0;
}
static int bpf_map_delete_elem(void *map, const void *key)
{
    (void)map; (void)key;
    return 0;
}
static void *bpf_get_current_task_btf(void) { return &g_task; }
static long bpf_current_task_under_cgroup(void *map, __u32 idx)
{
    (void)map; (void)idx;
    return g_under_cgroup;
}
static long bpf_loop(__u32 nr_loops, void *cb, void *ctx, __u64 flags)
{
    test_loop_cb_t fn = (test_loop_cb_t)cb;
    __u32 i;
    (void)flags;
    if (g_force_loop_err < 0)
        return g_force_loop_err;
    for (i = 0; i < nr_loops; i++) {
        if (fn(i, ctx) != 0)
            return (long)(i + 1);
    }
    return (long)nr_loops;
}
static long bpf_probe_read_kernel(void *dst, __u32 size, const void *src)
{
    if (!src) return -14;
    memcpy(dst, src, size);
    return 0;
}
static long bpf_probe_read_kernel_str(void *dst, __u32 size, const void *src)
{
    size_t len;
    if (!src || size == 0) return -14;
    len = strnlen((const char *)src, size - 1);
    memcpy(dst, src, len);
    ((char *)dst)[len] = '\0';
    return (long)(len + 1);
}
static long bpf_d_path(struct path *path, char *buf, __u32 sz)
{
    size_t len;
    (void)path;
    if (!g_d_path_str)
        return g_d_path_ret;
    len = strlen(g_d_path_str);
    if (len + 1 > sz)
        return -36;
    memcpy(buf, g_d_path_str, len + 1);
    return (long)(len + 1);
}
static __u64 bpf_get_current_pid_tgid(void) { return 1234; }
static long bpf_probe_write_user(void *dst, const void *src, __u32 len)
{
    (void)dst; (void)src; (void)len;
    return 0;
}

static struct mnt_namespace g_mnt_ns = { .dummy = 1 };
static struct file_system_type g_ext4_type = { .name = "ext4" };
static struct file_system_type g_tmpfs_type = { .name = "tmpfs" };
static struct file_system_type g_proc_type = { .name = "proc" };
static struct file_system_type g_sysfs_type = { .name = "sysfs" };
static struct file_system_type g_selinux_type = { .name = "selinuxfs" };
static struct file_system_type g_pipe_type = { .name = "pipefs" };
static struct file_system_type g_shmem_type = { .name = "tmpfs" };

static void populate_sb_magic(struct super_block *sb)
{
    const char *n;
    if (!sb || sb->s_magic || !sb->s_type || !sb->s_type->name)
        return;
    n = sb->s_type->name;
    if (!strcmp(n, "proc")) sb->s_magic = 0x9fa0UL;
    else if (!strcmp(n, "sysfs")) sb->s_magic = 0x62656572UL;
    else if (!strcmp(n, "selinuxfs")) sb->s_magic = 0xf97cff8cUL;
    else if (!strcmp(n, "cgroup")) sb->s_magic = 0x27e0ebUL;
    else if (!strcmp(n, "cgroup2")) sb->s_magic = 0x63677270UL;
    else if (!strcmp(n, "bpf")) sb->s_magic = 0xcafe4a11UL;
    else if (!strcmp(n, "tmpfs")) sb->s_magic = 0x01021994UL;
    else if (!strcmp(n, "ext4")) sb->s_magic = 0xef53UL;
}

static void init_dentry(struct dentry *d, struct dentry *parent, struct super_block *sb,
                        const char *name, struct inode *ino)
{
    populate_sb_magic(sb);
    memset(d, 0, sizeof(*d));
    d->d_parent = parent ? parent : d;
    d->d_sb = sb;
    d->d_inode = ino;
    d->d_name.name = (const unsigned char *)name;
    d->d_name.len = name ? (__u32)strlen(name) : 0;
    if (ino) {
        ino->i_sb = sb;
        ino->i_dentry.first = &d->d_u.d_alias;
    }
}

static void init_mount(struct mount *m, struct mount *parent, struct dentry *mp,
                       struct dentry *root, struct super_block *sb)
{
    populate_sb_magic(sb);
    memset(m, 0, sizeof(*m));
    m->mnt_parent = parent ? parent : m;
    m->mnt_mountpoint = mp ? mp : root;
    m->mnt.mnt_root = root;
    m->mnt.mnt_sb = sb;
    m->mnt_ns = &g_mnt_ns;
}

static void reset_app_context(void)
{
    g_cred.euid.val = 10000;
    g_net.net_cookie = 42;
    g_nsproxy.net_ns = &g_net;
    g_task.cred = &g_cred;
    g_task.nsproxy = &g_nsproxy;
    g_task.fs = &g_fs;
    g_scope.flags = XENOID_SCOPE_REQUIRED;
    g_scope.cgroup_slot = 0;
    g_scope_present = true;
    g_under_cgroup = 1;
    g_scratch_available = true;
    g_force_loop_err = 0;
    g_d_path_str = NULL;
    g_d_path_ret = -36;
}

int main(void)
{
    struct super_block root_sb = { .s_type = &g_ext4_type };
    struct dentry root_d;
    struct inode root_i = {};
    struct mount root_m;

    init_dentry(&root_d, NULL, &root_sb, "/", &root_i);
    root_sb.s_root = &root_d;
    init_mount(&root_m, NULL, &root_d, &root_d, &root_sb);
    g_fs.root.mnt = &root_m.mnt;
    g_fs.root.dentry = &root_d;
    reset_app_context();

    /* 1. Earlier nonzero LSM ret is ALWAYS preserved across hooks. */
    {
        struct file f = { .f_path = { &root_m.mnt, &root_d }, .f_inode = &root_i };
        struct path p = { &root_m.mnt, &root_d };
        __u64 before = g_deny_count;
        assert(xenoid_lsm_file_open(&f, -1) == -1);
        assert(xenoid_lsm_inode_getattr(&p, -13) == -13);
        assert(xenoid_lsm_inode_permission(&root_i, MAY_READ, -2) == -2);
        assert(xenoid_lsm_inode_readlink(&root_d, -22) == -22);
        assert(xenoid_lsm_path_unlink(&p, &root_d, -1) == -1);
        assert(xenoid_lsm_path_rmdir(&p, &root_d, -1) == -1);
        assert(xenoid_lsm_path_rename(&p, &root_d, &p, &root_d, 0, -1) == -1);
        assert(xenoid_lsm_socket_create(2, 1, 0, 0, -13) == -13);
        assert(xenoid_lsm_ptrace_access_check(&g_task, 0, -1) == -1);
        assert(g_deny_count == before);
    }

    /* 2. bpf_d_path fast path: normal summary/shim allowed; hidden & deleted denied; selinux EACCES/0. */
    {
        struct dentry benign_d;
        struct inode benign_i = {};
        init_dentry(&benign_d, &root_d, &root_sb, "my_shim_summary.txt", &benign_i);
        struct file f = { .f_path = { &root_m.mnt, &benign_d }, .f_inode = &benign_i };
        struct path p = { &root_m.mnt, &benign_d };

        g_d_path_str = "/data/user/0/org.example.app/my_shim_summary.txt";
        assert(xenoid_lsm_file_open(&f, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&p, 0) == 0);

        g_d_path_str = "/vendor/lib64/libpiex_shim.so";
        assert(xenoid_lsm_file_open(&f, 0) == 0);

        g_d_path_str = "/system/xbin/su (deleted)";
        assert(xenoid_lsm_file_open(&f, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&p, 0) == -ENOENT);

        g_d_path_str = "/dev/socket/adbd (deleted)";
        assert(xenoid_lsm_file_open(&f, 0) == -ENOENT);

        g_d_path_str = "/sys/fs/selinux/enforce";
        assert(xenoid_lsm_file_open(&f, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&p, 0) == 0);

        /* Non-root /data/app/sys/fs/selinux is NOT SELinux control. */
        g_d_path_str = "/data/app/sys/fs/selinux/notes";
        assert(xenoid_lsm_file_open(&f, 0) == 0);
        g_d_path_str = NULL;
    }

    /* 3. bpf_d_path returns -ENAMETOOLONG on valid over-PATH_MAX chain (24 dirs) -> ALLOW,
     *    hidden leaf -> ENOENT, hidden ancestor -> ENOENT, hidden mountpoint -> ENOENT. */
    {
        static struct dentry chain[28];
        static struct inode inos[28];
        char seg[184];
        memset(seg, 'd', 183); seg[183] = '\0';
        init_dentry(&chain[0], &root_d, &root_sb, seg, &inos[0]);
        for (int i = 1; i < 24; i++)
            init_dentry(&chain[i], &chain[i - 1], &root_sb, seg, &inos[i]);
        struct dentry ok_leaf, bad_leaf;
        struct inode ok_i = {}, bad_i = {};
        init_dentry(&ok_leaf, &chain[23], &root_sb, "over-max-summary_shim", &ok_i);
        init_dentry(&bad_leaf, &chain[23], &root_sb, "frida-over-max", &bad_i);

        struct file fok = { .f_path = { &root_m.mnt, &ok_leaf }, .f_inode = &ok_i };
        struct file fbad = { .f_path = { &root_m.mnt, &bad_leaf }, .f_inode = &bad_i };
        struct path dirp = { &root_m.mnt, &chain[23] };
        g_d_path_str = NULL;
        g_d_path_ret = -36;
        assert(xenoid_lsm_file_open(&fok, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&fok.f_path, 0) == 0);
        assert(xenoid_lsm_path_unlink(&dirp, &ok_leaf, 0) == 0);
        assert(xenoid_lsm_file_open(&fbad, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&fbad.f_path, 0) == -ENOENT);
        assert(xenoid_lsm_path_unlink(&dirp, &bad_leaf, 0) == -ENOENT);

        /* Hidden mountpoint ancestor with completely benign child mount tree. */
        struct super_block sub_sb = { .s_type = &g_tmpfs_type };
        struct dentry hdir, hmp, sub_root, sub_leaf;
        struct inode hdir_i = {}, hmp_i = {}, sub_root_i = {}, sub_leaf_i = {};
        struct mount sub_m;
        init_dentry(&hdir, &root_d, &root_sb, "frida-mnt", &hdir_i);
        init_dentry(&hmp, &hdir, &root_sb, "mp", &hmp_i);
        init_dentry(&sub_root, NULL, &sub_sb, "/", &sub_root_i);
        sub_sb.s_root = &sub_root;
        init_mount(&sub_m, &root_m, &hmp, &sub_root, &sub_sb);
        init_dentry(&sub_leaf, &sub_root, &sub_sb, "benign-leaf", &sub_leaf_i);
        struct file fsub = { .f_path = { &sub_m.mnt, &sub_leaf }, .f_inode = &sub_leaf_i };
        assert(xenoid_lsm_file_open(&fsub, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&fsub.f_path, 0) == -ENOENT);
        assert(xenoid_lsm_path_unlink(&(struct path){ &sub_m.mnt, &sub_root }, &sub_leaf, 0) == -ENOENT);
    }

    /* 4. Bind-mounted overlay.d payload vs direct persist_staging & /xenoid/overlay.d. */
    {
        struct super_block stg_sb = { .s_type = &g_tmpfs_type };
        struct dentry mnt_d, vendor_d, ps_d, stg_root, ov_d, payload_d;
        struct dentry proc_d, ver_d;
        struct inode dummy_i = {};
        struct mount ps_m, bind_m;
        init_dentry(&mnt_d, &root_d, &root_sb, "mnt", &dummy_i);
        init_dentry(&vendor_d, &mnt_d, &root_sb, "vendor", &dummy_i);
        init_dentry(&ps_d, &vendor_d, &root_sb, "persist_staging", &dummy_i);
        init_dentry(&stg_root, NULL, &stg_sb, "/", &dummy_i);
        stg_sb.s_root = &stg_root;
        init_mount(&ps_m, &root_m, &ps_d, &stg_root, &stg_sb);
        init_dentry(&ov_d, &stg_root, &stg_sb, "overlay.d", &dummy_i);
        struct inode payload_i = {};
        init_dentry(&payload_d, &ov_d, &stg_sb, "cpuinfo", &payload_i);

        init_dentry(&proc_d, &root_d, &root_sb, "proc", &dummy_i);
        init_dentry(&ver_d, &proc_d, &root_sb, "cpuinfo", &dummy_i);
        /* Bind mount: mnt_root == payload_d, mountpoint == /proc/cpuinfo */
        init_mount(&bind_m, &root_m, &ver_d, &payload_d, &stg_sb);
        struct file via_bind = { .f_path = { &bind_m.mnt, &payload_d }, .f_inode = &payload_i };
        struct file direct = { .f_path = { &ps_m.mnt, &payload_d }, .f_inode = &payload_i };
        assert(xenoid_lsm_file_open(&via_bind, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&via_bind.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&payload_i, MAY_READ, 0) == 0);
        assert(xenoid_lsm_file_open(&direct, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&direct.f_path, 0) == -ENOENT);

        /* /xenoid/overlay.d/secret MUST NOT short-circuit allow at overlay.d. */
        struct dentry x_d, x_ov_d, x_sec_d;
        struct inode x_sec_i = {};
        init_dentry(&x_d, &root_d, &root_sb, "xenoid", &dummy_i);
        init_dentry(&x_ov_d, &x_d, &root_sb, "overlay.d", &dummy_i);
        init_dentry(&x_sec_d, &x_ov_d, &root_sb, "secret", &x_sec_i);
        struct file fx = { .f_path = { &root_m.mnt, &x_sec_d }, .f_inode = &x_sec_i };
        assert(xenoid_lsm_file_open(&fx, 0) == -ENOENT);
        assert(xenoid_lsm_inode_permission(&x_sec_i, MAY_READ, 0) == -ENOENT);
    }

    /* 4b. Android /mnt tmpfs layout: s_root/vendor/persist_staging/overlay.d/payload */
    {
        struct super_block mnt_sb = { .s_type = &g_tmpfs_type };
        struct dentry mnt_mp, mnt_root, vendor_d, ps_d, ov_d, payload_d;
        struct dentry proc_d, cpuinfo_d;
        struct inode dummy_i = {}, ov_i = {}, payload_i = {};
        struct mount mnt_m, bind_m;
        init_dentry(&mnt_mp, &root_d, &root_sb, "mnt", &dummy_i);
        init_dentry(&mnt_root, NULL, &mnt_sb, "/", &dummy_i);
        mnt_sb.s_root = &mnt_root;
        init_mount(&mnt_m, &root_m, &mnt_mp, &mnt_root, &mnt_sb);
        init_dentry(&vendor_d, &mnt_root, &mnt_sb, "vendor", &dummy_i);
        init_dentry(&ps_d, &vendor_d, &mnt_sb, "persist_staging", &dummy_i);
        init_dentry(&ov_d, &ps_d, &mnt_sb, "overlay.d", &ov_i);
        init_dentry(&payload_d, &ov_d, &mnt_sb, "cpuinfo", &payload_i);
        init_dentry(&proc_d, &root_d, &root_sb, "proc", &dummy_i);
        init_dentry(&cpuinfo_d, &proc_d, &root_sb, "cpuinfo", &dummy_i);
        init_mount(&bind_m, &root_m, &cpuinfo_d, &payload_d, &mnt_sb);
        struct file via_bind = { .f_path = { &bind_m.mnt, &payload_d }, .f_inode = &payload_i };
        struct file direct = { .f_path = { &mnt_m.mnt, &payload_d }, .f_inode = &payload_i };
        assert(xenoid_lsm_file_open(&via_bind, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&via_bind.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&payload_i, MAY_READ, 0) == 0);
        assert(xenoid_lsm_inode_permission(&ov_i, MAY_EXEC, 0) == -ENOENT);
        assert(xenoid_lsm_file_open(&direct, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&direct.f_path, 0) == -ENOENT);
    }

    /* 5. Multi-component rules when bpf_d_path fails: /data/system/.core, /sys/fs/selinux, /dev/socket/.inputd* */
    {
        struct super_block data_sb = { .s_type = &g_ext4_type };
        struct dentry data_mp, data_root, sys_d, core_d, svc_d;
        struct inode dummy_i = {}, svc_i = {};
        struct mount data_m;
        init_dentry(&data_mp, &root_d, &root_sb, "data", &dummy_i);
        init_dentry(&data_root, NULL, &data_sb, "/", &dummy_i);
        data_sb.s_root = &data_root;
        init_mount(&data_m, &root_m, &data_mp, &data_root, &data_sb);
        init_dentry(&sys_d, &data_root, &data_sb, "system", &dummy_i);
        init_dentry(&core_d, &sys_d, &data_sb, ".core", &dummy_i);
        init_dentry(&svc_d, &core_d, &data_sb, "svc.bin", &svc_i);
        struct file fcore = { .f_path = { &data_m.mnt, &svc_d }, .f_inode = &svc_i };
        assert(xenoid_lsm_file_open(&fcore, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&fcore.f_path, 0) == -ENOENT);
        assert(xenoid_lsm_inode_permission(&svc_i, MAY_READ, 0) == -ENOENT);

        struct dentry s_sys, s_fs, s_sel, s_enf;
        struct inode s_enf_i = {};
        init_dentry(&s_sys, &root_d, &root_sb, "sys", &dummy_i);
        init_dentry(&s_fs, &s_sys, &root_sb, "fs", &dummy_i);
        init_dentry(&s_sel, &s_fs, &root_sb, "selinux", &dummy_i);
        init_dentry(&s_enf, &s_sel, &root_sb, "enforce", &s_enf_i);
        struct file fsel = { .f_path = { &root_m.mnt, &s_enf }, .f_inode = &s_enf_i };
        assert(xenoid_lsm_file_open(&fsel, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fsel.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&s_enf_i, MAY_READ, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&s_enf_i, 0, 0) == 0);
    }

    /* 6. Real kernel memfd & pipefs allowed; fake regular file "memfd:frida" denied. */
    {
        struct super_block shm_sb = { .s_type = &g_shmem_type, .s_flags = SB_KERNMOUNT };
        struct dentry shm_root, mfd_d;
        struct inode shm_i = {}, mfd_i = {};
        struct mount shm_m;
        init_dentry(&shm_root, NULL, &shm_sb, "/", &shm_i);
        init_dentry(&mfd_d, NULL, &shm_sb, "memfd:frida-jit", &mfd_i);
        init_mount(&shm_m, NULL, &shm_root, &shm_root, &shm_sb);
        shm_m.mnt.mnt_flags = MNT_INTERNAL;
        struct file fmfd = { .f_path = { &shm_m.mnt, &mfd_d }, .f_inode = &mfd_i };
        assert(xenoid_lsm_file_open(&fmfd, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&fmfd.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&mfd_i, MAY_READ, 0) == 0);

        struct super_block pipe_sb = { .s_type = &g_pipe_type, .s_flags = SB_KERNMOUNT };
        struct dentry pipe_root, pipe_d;
        struct inode pipe_i = {};
        struct mount pipe_m;
        init_dentry(&pipe_root, NULL, &pipe_sb, "/", &pipe_i);
        init_dentry(&pipe_d, NULL, &pipe_sb, "", &pipe_i);
        init_mount(&pipe_m, NULL, &pipe_root, &pipe_root, &pipe_sb);
        pipe_m.mnt.mnt_flags = MNT_INTERNAL;
        struct file fpipe = { .f_path = { &pipe_m.mnt, &pipe_d }, .f_inode = &pipe_i };
        assert(xenoid_lsm_file_open(&fpipe, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&fpipe.f_path, 0) == 0);

        struct dentry fake_mfd;
        struct inode fake_mfd_i = {};
        init_dentry(&fake_mfd, &root_d, &root_sb, "memfd:frida", &fake_mfd_i);
        struct file ffake = { .f_path = { &root_m.mnt, &fake_mfd }, .f_inode = &fake_mfd_i };
        assert(xenoid_lsm_file_open(&ffake, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&ffake.f_path, 0) == -ENOENT);
        assert(xenoid_lsm_inode_permission(&fake_mfd_i, MAY_READ, 0) == -ENOENT);
    }

    /* 7. Explicit UNRESOLVED -> -EACCES (and -ECHILD on inode_permission MAY_NOT_BLOCK):
     *    (a) single-fs depth > 128, (b) cross-mount depth > 128, (c) mount hops > 32,
     *    (d) DCACHE_DISCONNECTED, (e) escaped root, (f) detached mount,
     *    (g) corrupt d_name, (h) NULL scratch / bpf_loop error. */
    {
        /* (a) 135 nested benign dirs */
        static struct dentry deep[140];
        static struct inode deep_i[140];
        init_dentry(&deep[0], &root_d, &root_sb, "dir_seg", &deep_i[0]);
        for (int i = 1; i < 136; i++)
            init_dentry(&deep[i], &deep[i - 1], &root_sb, "dir_seg", &deep_i[i]);
        struct file fdeep = { .f_path = { &root_m.mnt, &deep[135] }, .f_inode = &deep_i[135] };
        struct path pdir = { &root_m.mnt, &deep[134] };
        assert(xenoid_lsm_file_open(&fdeep, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fdeep.f_path, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&deep_i[135], MAY_READ, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&deep_i[135], MAY_EXEC | MAY_NOT_BLOCK, 0) == -ECHILD);
        assert(xenoid_lsm_inode_readlink(&deep[135], 0) == -EACCES);
        assert(xenoid_lsm_path_unlink(&pdir, &deep[135], 0) == -EACCES);
        assert(xenoid_lsm_path_rmdir(&pdir, &deep[135], 0) == -EACCES);
        assert(xenoid_lsm_path_rename(&pdir, &deep[135], &pdir, &deep[135], 0, 0) == -EACCES);

        /* (b) Cross-mount 70 + 70: inode_permission allows (70 < 128), file_open/getattr -> EACCES. */
        static struct dentry sub70[72];
        static struct inode sub70_i[72];
        struct super_block cm_sb = { .s_type = &g_tmpfs_type };
        struct dentry cm_root;
        struct inode cm_root_i = {};
        struct mount cm_m;
        init_dentry(&cm_root, NULL, &cm_sb, "/", &cm_root_i);
        cm_sb.s_root = &cm_root;
        init_mount(&cm_m, &root_m, &deep[69], &cm_root, &cm_sb);
        init_dentry(&sub70[0], &cm_root, &cm_sb, "sub_seg", &sub70_i[0]);
        for (int i = 1; i < 70; i++)
            init_dentry(&sub70[i], &sub70[i - 1], &cm_sb, "sub_seg", &sub70_i[i]);
        struct file fcm = { .f_path = { &cm_m.mnt, &sub70[69] }, .f_inode = &sub70_i[69] };
        assert(xenoid_lsm_inode_permission(&sub70_i[69], MAY_READ, 0) == 0);
        assert(xenoid_lsm_file_open(&fcm, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fcm.f_path, 0) == -EACCES);

        /* (c) 34 stacked mounts (> MAX_MOUNT_HOPS=32) with < 128 total steps -> EACCES. */
        static struct super_block msb[36];
        static struct dentry mroot[36], mmp[36];
        static struct inode mino[36];
        static struct mount mm[36];
        struct mount *pm = &root_m;
        struct dentry *pd = &root_d;
        struct super_block *psb = &root_sb;
        for (int i = 0; i < 34; i++) {
            msb[i].s_type = &g_tmpfs_type;
            init_dentry(&mmp[i], pd, psb, "m", &mino[i]);
            init_dentry(&mroot[i], NULL, &msb[i], "/", &mino[i]);
            msb[i].s_root = &mroot[i];
            init_mount(&mm[i], pm, &mmp[i], &mroot[i], &msb[i]);
            pm = &mm[i];
            pd = &mroot[i];
            psb = &msb[i];
        }
        struct dentry mleaf;
        struct inode mleaf_i = {};
        init_dentry(&mleaf, pd, psb, "ok", &mleaf_i);
        struct file fm = { .f_path = { &pm->mnt, &mleaf }, .f_inode = &mleaf_i };
        assert(xenoid_lsm_file_open(&fm, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fm.f_path, 0) == -EACCES);

        /* (d) DCACHE_DISCONNECTED fails closed even if bpf_d_path returns a short string. */
        struct dentry disc_d;
        struct inode disc_i = {};
        init_dentry(&disc_d, &root_d, &root_sb, "benign", &disc_i);
        disc_d.d_flags = DCACHE_DISCONNECTED;
        struct file fdisc = { .f_path = { &root_m.mnt, &disc_d }, .f_inode = &disc_i };
        g_d_path_str = "/benign";
        assert(xenoid_lsm_file_open(&fdisc, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fdisc.f_path, 0) == -EACCES);
        assert(xenoid_lsm_inode_readlink(&disc_d, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&disc_i, MAY_READ, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&disc_i, MAY_EXEC | MAY_NOT_BLOCK, 0) == -ECHILD);
        g_d_path_str = NULL;

        /* (e) Escaped root (IS_ROOT(cur) && cur != mnt_root on non-internal fs). */
        struct dentry esc_d;
        struct inode esc_i = {};
        init_dentry(&esc_d, NULL, &root_sb, "escaped", &esc_i);
        struct file fesc = { .f_path = { &root_m.mnt, &esc_d }, .f_inode = &esc_i };
        assert(xenoid_lsm_file_open(&fesc, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fesc.f_path, 0) == -EACCES);

        /* (f) Lazily detached mount (mnt_parent == mnt, mnt_ns == NULL, non-internal). */
        struct mount det_m;
        struct dentry det_root, det_leaf;
        struct inode det_i = {};
        struct super_block det_sb = { .s_type = &g_tmpfs_type };
        init_dentry(&det_root, NULL, &det_sb, "/", &det_i);
        det_sb.s_root = &det_root;
        init_mount(&det_m, NULL, &det_root, &det_root, &det_sb);
        det_m.mnt_ns = NULL;
        init_dentry(&det_leaf, &det_root, &det_sb, "ok", &det_i);
        struct file fdet = { .f_path = { &det_m.mnt, &det_leaf }, .f_inode = &det_i };
        assert(xenoid_lsm_file_open(&fdet, 0) == -EACCES);

        /* (g) Corrupt d_name (len=0, len>=256, len mismatch, NULL name). */
        struct dentry bad_name_d;
        struct inode bad_name_i = {};
        init_dentry(&bad_name_d, &root_d, &root_sb, "normal", &bad_name_i);
        struct file fbn = { .f_path = { &root_m.mnt, &bad_name_d }, .f_inode = &bad_name_i };
        bad_name_d.d_name.len = 0;
        assert(xenoid_lsm_file_open(&fbn, 0) == -EACCES);
        bad_name_d.d_name.len = 256;
        assert(xenoid_lsm_file_open(&fbn, 0) == -EACCES);
        bad_name_d.d_name.len = 99;
        assert(xenoid_lsm_file_open(&fbn, 0) == -EACCES);
        bad_name_d.d_name.len = 6;
        bad_name_d.d_name.name = NULL;
        assert(xenoid_lsm_file_open(&fbn, 0) == -EACCES);

        /* (h) Missing scratch map entry or bpf_loop error fails closed. */
        struct dentry ok_d;
        struct inode ok_i = {};
        init_dentry(&ok_d, &root_d, &root_sb, "ok", &ok_i);
        struct file fok = { .f_path = { &root_m.mnt, &ok_d }, .f_inode = &ok_i };
        g_scratch_available = false;
        assert(xenoid_lsm_file_open(&fok, 0) == -EACCES);
        assert(xenoid_lsm_inode_getattr(&fok.f_path, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&ok_i, MAY_READ, 0) == -EACCES);
        assert(xenoid_lsm_inode_readlink(&ok_d, 0) == -EACCES);
        g_scratch_available = true;
        g_force_loop_err = -22;
        assert(xenoid_lsm_file_open(&fok, 0) == -EACCES);
        g_force_loop_err = 0;
    }

    /* 8. /proc/net subtree EACCES on open/read, allow stat/F_OK, allow /proc/self/ns/net. */
    {
        struct super_block proc_sb = { .s_type = &g_proc_type };
        struct dentry proc_root, proc_mp, route_d, pid_d, pid_net_d;
        struct proc_dir_entry pde_root = { .name = "/proc", .namelen = 5, .mode = S_IFDIR };
        pde_root.parent = &pde_root;
        struct proc_dir_entry pde_net = { .parent = &pde_root, .name = "net", .namelen = 3, .mode = 0 };
        struct proc_dir_entry pde_route = { .parent = &pde_net, .name = "route", .namelen = 5, .mode = 0100444 };
        struct proc_inode pi_route = { .pde = &pde_route };
        struct proc_inode pi_pid_net = { .pid = (void *)1, .pde = NULL, .ns_ops = NULL };
        pi_pid_net.vfs_inode.i_mode = S_IFDIR | 0555;
        struct proc_inode pi_ns_net = { .pid = (void *)1, .pde = NULL, .ns_ops = (const void *)1 };
        pi_ns_net.vfs_inode.i_mode = S_IFDIR | 0555;
        struct mount proc_m;
        struct inode pr_i = {}, proc_mp_i = {}, pid_i = {};
        init_dentry(&proc_root, NULL, &proc_sb, "/", &pr_i);
        proc_sb.s_root = &proc_root;
        init_dentry(&proc_mp, &root_d, &root_sb, "proc", &proc_mp_i);
        init_mount(&proc_m, &root_m, &proc_mp, &proc_root, &proc_sb);
        init_dentry(&route_d, &proc_root, &proc_sb, "route", &pi_route.vfs_inode);
        init_dentry(&pid_d, &proc_root, &proc_sb, "1234", &pid_i);
        init_dentry(&pid_net_d, &pid_d, &proc_sb, "net", &pi_pid_net.vfs_inode);

        struct file froute = { .f_path = { &proc_m.mnt, &route_d }, .f_inode = &pi_route.vfs_inode };
        assert(xenoid_lsm_file_open(&froute, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&pi_route.vfs_inode, MAY_READ, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&pi_route.vfs_inode, 0, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&froute.f_path, 0) == 0);

        struct file fpidnet = { .f_path = { &proc_m.mnt, &pid_net_d }, .f_inode = &pi_pid_net.vfs_inode };
        assert(xenoid_lsm_file_open(&fpidnet, 0) == -EACCES);
        assert(xenoid_lsm_inode_permission(&pi_pid_net.vfs_inode, MAY_READ, 0) == -EACCES);

        struct dentry ns_net_d;
        init_dentry(&ns_net_d, &pid_d, &proc_sb, "net", &pi_ns_net.vfs_inode);
        struct file fns = { .f_path = { &proc_m.mnt, &ns_net_d }, .f_inode = &pi_ns_net.vfs_inode };
        assert(xenoid_lsm_file_open(&fns, 0) == 0);
    }

    /* 8b. AOSP 13 proc_version denial for ordinary & isolated apps (raw procfs
     *     and bind-mounted overlay), while preserving /proc/, /proc/meminfo,
     *     nested proc entries, regular "version" files, earlier ret, and privileged UIDs. */
    {
        struct super_block proc_sb = { .s_type = &g_proc_type };
        struct super_block stg_sb = { .s_type = &g_tmpfs_type };
        struct dentry proc_root, proc_mp, ver_d, meminfo_d, asound_d, asound_ver_d, reg_ver_d;
        struct dentry stg_root, ov_d, ov_ver_d, ov_custom_d;
        struct inode proc_mp_i = {}, reg_ver_i = {}, stg_i = {}, ov_i = {};
        struct inode ov_ver_i = {}, ov_custom_i = {};
        struct proc_dir_entry pde_root = { .name = "/proc", .namelen = 5, .mode = S_IFDIR };
        pde_root.parent = &pde_root;
        struct proc_dir_entry pde_ver = { .parent = &pde_root, .name = "version", .namelen = 7, .mode = 0100444 };
        struct proc_dir_entry pde_meminfo = { .parent = &pde_root, .name = "meminfo", .namelen = 7, .mode = 0100444 };
        struct proc_dir_entry pde_asound = { .parent = &pde_root, .name = "asound", .namelen = 6, .mode = S_IFDIR | 0555 };
        struct proc_dir_entry pde_asound_ver = { .parent = &pde_asound, .name = "version", .namelen = 7, .mode = 0100444 };
        struct proc_inode pi_root = { .pde = &pde_root };
        struct proc_inode pi_ver = { .pde = &pde_ver };
        struct proc_inode pi_meminfo = { .pde = &pde_meminfo };
        struct proc_inode pi_asound = { .pde = &pde_asound };
        struct proc_inode pi_asound_ver = { .pde = &pde_asound_ver };
        struct mount proc_m, bind_ver_m, bind_custom_m;

        init_dentry(&proc_root, NULL, &proc_sb, "/", &pi_root.vfs_inode);
        proc_sb.s_root = &proc_root;
        init_dentry(&proc_mp, &root_d, &root_sb, "proc", &proc_mp_i);
        init_mount(&proc_m, &root_m, &proc_mp, &proc_root, &proc_sb);
        init_dentry(&ver_d, &proc_root, &proc_sb, "version", &pi_ver.vfs_inode);
        init_dentry(&meminfo_d, &proc_root, &proc_sb, "meminfo", &pi_meminfo.vfs_inode);
        init_dentry(&asound_d, &proc_root, &proc_sb, "asound", &pi_asound.vfs_inode);
        init_dentry(&asound_ver_d, &asound_d, &proc_sb, "version", &pi_asound_ver.vfs_inode);
        init_dentry(&reg_ver_d, &root_d, &root_sb, "version", &reg_ver_i);

        init_dentry(&stg_root, NULL, &stg_sb, "/", &stg_i);
        stg_sb.s_root = &stg_root;
        init_dentry(&ov_d, &stg_root, &stg_sb, "overlay.d", &ov_i);
        init_dentry(&ov_ver_d, &ov_d, &stg_sb, "version", &ov_ver_i);
        init_dentry(&ov_custom_d, &ov_d, &stg_sb, "custom_payload", &ov_custom_i);
        init_mount(&bind_ver_m, &proc_m, &ver_d, &ov_ver_d, &stg_sb);
        init_mount(&bind_custom_m, &proc_m, &ver_d, &ov_custom_d, &stg_sb);

        struct file f_raw_ver = { .f_path = { &proc_m.mnt, &ver_d }, .f_inode = &pi_ver.vfs_inode };
        struct file f_bind_ver = { .f_path = { &bind_ver_m.mnt, &ov_ver_d }, .f_inode = &ov_ver_i };
        struct file f_bind_custom = { .f_path = { &bind_custom_m.mnt, &ov_custom_d }, .f_inode = &ov_custom_i };
        struct file f_meminfo = { .f_path = { &proc_m.mnt, &meminfo_d }, .f_inode = &pi_meminfo.vfs_inode };
        struct file f_proc_root = { .f_path = { &proc_m.mnt, &proc_root }, .f_inode = &pi_root.vfs_inode };
        struct file f_asound_ver = { .f_path = { &proc_m.mnt, &asound_ver_d }, .f_inode = &pi_asound_ver.vfs_inode };
        struct file f_reg_ver = { .f_path = { &root_m.mnt, &reg_ver_d }, .f_inode = &reg_ver_i };

        __u32 test_uids[3] = { 10000, 99000, 110000 };
        for (int u = 0; u < 3; u++) {
            g_cred.euid.val = test_uids[u];
            /* Earlier nonzero ret preserved */
            assert(xenoid_lsm_file_open(&f_raw_ver, -1) == -1);
            assert(xenoid_lsm_inode_getattr(&f_raw_ver.f_path, -2) == -2);
            /* Raw procfs /proc/version denied on open, getattr, and read/write permission */
            assert(xenoid_lsm_file_open(&f_raw_ver, 0) == -EACCES);
            assert(xenoid_lsm_inode_getattr(&f_raw_ver.f_path, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&pi_ver.vfs_inode, MAY_READ, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&pi_ver.vfs_inode, MAY_WRITE, 0) == -EACCES);
            /* Bind-mounted overlay over /proc/version denied via resolved mountpoint inode */
            assert(xenoid_lsm_file_open(&f_bind_ver, 0) == -EACCES);
            assert(xenoid_lsm_inode_getattr(&f_bind_ver.f_path, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&ov_ver_i, MAY_READ, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_bind_custom, 0) == -EACCES);
            assert(xenoid_lsm_inode_getattr(&f_bind_custom.f_path, 0) == -EACCES);
            /* /proc/, /proc/meminfo, nested /proc/asound/version, and regular version file allowed */
            assert(xenoid_lsm_file_open(&f_proc_root, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_proc_root.f_path, 0) == 0);
            assert(xenoid_lsm_file_open(&f_meminfo, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_meminfo.f_path, 0) == 0);
            assert(xenoid_lsm_inode_permission(&pi_meminfo.vfs_inode, MAY_READ, 0) == 0);
            assert(xenoid_lsm_file_open(&f_asound_ver, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_asound_ver.f_path, 0) == 0);
            assert(xenoid_lsm_file_open(&f_reg_ver, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_reg_ver.f_path, 0) == 0);
        }
        /* Real Android /mnt tmpfs layout: s_root/vendor/persist_staging/overlay.d/version */
        {
            struct super_block mnt_sb = { .s_type = &g_tmpfs_type };
            struct dentry mnt_root, v_d, ps_d, ov2_d, ov2_ver_d;
            struct inode dummy2_i = {}, ov2_ver_i = {};
            init_dentry(&mnt_root, NULL, &mnt_sb, "/", &dummy2_i);
            mnt_sb.s_root = &mnt_root;
            init_dentry(&v_d, &mnt_root, &mnt_sb, "vendor", &dummy2_i);
            init_dentry(&ps_d, &v_d, &mnt_sb, "persist_staging", &dummy2_i);
            init_dentry(&ov2_d, &ps_d, &mnt_sb, "overlay.d", &dummy2_i);
            init_dentry(&ov2_ver_d, &ov2_d, &mnt_sb, "version", &ov2_ver_i);
            for (int u = 0; u < 3; u++) {
                g_cred.euid.val = test_uids[u];
                assert(xenoid_lsm_inode_permission(&ov2_ver_i, MAY_READ, 0) == -EACCES);
            }
            g_cred.euid.val = 10000;
        }
        /* Privileged UIDs (root 0, system 1000, shell 2000) remain permitted on /proc/version */
        __u32 priv_uids[3] = { 0, 1000, 2000 };
        for (int u = 0; u < 3; u++) {
            g_cred.euid.val = priv_uids[u];
            assert(xenoid_lsm_file_open(&f_raw_ver, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_raw_ver.f_path, 0) == 0);
            assert(xenoid_lsm_file_open(&f_bind_ver, 0) == 0);
            assert(xenoid_lsm_inode_getattr(&f_bind_ver.f_path, 0) == 0);
        }
        g_cred.euid.val = 10000;
    }

    /* 9b. AOSP 13 cgroup_v2, fs_bpf, proc/fs, sysfs/fs, and netlink boundary:
     *     ordinary and isolated apps get EACCES; root/system keep full access. */
    {
        static struct file_system_type g_cgroup2_type = { .name = "cgroup2" };
        static struct file_system_type g_bpf_type = { .name = "bpf" };
        struct super_block cg_sb = { .s_type = &g_cgroup2_type };
        struct super_block bpf_sb = { .s_type = &g_bpf_type };
        struct super_block pfs_sb = { .s_type = &g_proc_type };
        struct super_block sfs_sb = { .s_type = &g_sysfs_type };
        struct dentry cg_root, cg_mp, uid_d, bpf_root, bpf_mp;
        struct dentry pfs_root, pfs_mp, fs_d, jbd2_d, loop_d, stat_d, meminfo_d2;
        struct dentry sfs_root, sfs_mp, fs_dir_d, ext4_d, loop2_d, stat2_d, selinux_d, enforce_d;
        struct inode cg_i = {}, uid_i = {}, bpf_i = {}, cg_mp_i = {}, bpf_mp_i = {};
        struct inode pfs_root_i = {}, pfs_fs_i = {};
        struct inode pfs_loop_i = {}, pfs_stat_i = {}, meminfo_i2 = {};
        struct inode sfs_root_i = {}, sfs_fs_i = {}, ext4_i = {}, loop2_i = {}, stat2_i = {}, selinux_i = {}, enforce_i = {};
        struct proc_dir_entry pde_root2 = { .name = "/proc", .namelen = 5, .mode = S_IFDIR };
        struct proc_dir_entry pde_fs = { .parent = &pde_root2, .name = "fs", .namelen = 2, .mode = S_IFDIR };
        struct proc_dir_entry pde_jbd2 = { .parent = &pde_fs, .name = "jbd2", .namelen = 4, .mode = S_IFDIR };
        struct proc_dir_entry pde_loop = { .parent = &pde_jbd2, .name = "loop0-8", .namelen = 7, .mode = S_IFDIR };
        struct proc_dir_entry pde_stat = { .parent = &pde_loop, .name = "info", .namelen = 4, .mode = 0100444 };
        struct proc_dir_entry pde_meminfo2 = { .parent = &pde_root2, .name = "meminfo", .namelen = 7, .mode = 0100444 };
        struct proc_inode pi_fs = { .pde = &pde_fs };
        struct proc_inode pi_loop = { .pde = &pde_loop };
        struct proc_inode pi_stat = { .pde = &pde_stat };
        struct proc_inode pi_meminfo2 = { .pde = &pde_meminfo2 };
        struct kernfs_node kn_root = { .parent = NULL, .name = "/" };
        struct kernfs_node kn_fs = { .parent = &kn_root, .name = "fs" };
        struct kernfs_node kn_ext4 = { .parent = &kn_fs, .name = "ext4" };
        struct kernfs_node kn_loop2 = { .parent = &kn_ext4, .name = "loop0" };
        struct kernfs_node kn_stat2 = { .parent = &kn_loop2, .name = "stat" };
        struct kernfs_node kn_selinux = { .parent = &kn_fs, .name = "selinux" };
        struct kernfs_node kn_enforce = { .parent = &kn_selinux, .name = "enforce" };
        struct mount cg_m, bpf_m, pfs_m, sfs_m;
        __u32 app_uids[3] = { 10000, 99000, 110000 };
        __u32 priv_uids2[3] = { 0, 1000, 2000 };

        pde_root2.parent = &pde_root2;
        init_dentry(&cg_root, NULL, &cg_sb, "/", &cg_i);
        cg_sb.s_root = &cg_root;
        init_dentry(&cg_mp, &root_d, &root_sb, "cgroup", &cg_mp_i);
        init_mount(&cg_m, &root_m, &cg_mp, &cg_root, &cg_sb);
        init_dentry(&uid_d, &cg_root, &cg_sb, "uid_10023", &uid_i);
        init_dentry(&bpf_root, NULL, &bpf_sb, "/", &bpf_i);
        bpf_sb.s_root = &bpf_root;
        init_dentry(&bpf_mp, &root_d, &root_sb, "bpf", &bpf_mp_i);
        init_mount(&bpf_m, &root_m, &bpf_mp, &bpf_root, &bpf_sb);

        init_dentry(&pfs_root, NULL, &pfs_sb, "/", &pfs_root_i);
        pfs_sb.s_root = &pfs_root;
        init_dentry(&pfs_mp, &root_d, &root_sb, "proc", &pfs_root_i);
        init_mount(&pfs_m, &root_m, &pfs_mp, &pfs_root, &pfs_sb);
        init_dentry(&fs_d, &pfs_root, &pfs_sb, "fs", &pi_fs.vfs_inode);
        init_dentry(&jbd2_d, &fs_d, &pfs_sb, "jbd2", &pfs_fs_i);
        init_dentry(&loop_d, &jbd2_d, &pfs_sb, "loop0-8", &pi_loop.vfs_inode);
        init_dentry(&stat_d, &loop_d, &pfs_sb, "info", &pi_stat.vfs_inode);
        init_dentry(&meminfo_d2, &pfs_root, &pfs_sb, "meminfo", &pi_meminfo2.vfs_inode);

        init_dentry(&sfs_root, NULL, &sfs_sb, "/", &sfs_root_i);
        sfs_sb.s_root = &sfs_root;
        init_dentry(&sfs_mp, &root_d, &root_sb, "sys", &sfs_root_i);
        init_mount(&sfs_m, &root_m, &sfs_mp, &sfs_root, &sfs_sb);
        sfs_fs_i.i_private = &kn_fs;
        ext4_i.i_private = &kn_ext4;
        loop2_i.i_private = &kn_loop2;
        stat2_i.i_private = &kn_stat2;
        selinux_i.i_private = &kn_selinux;
        enforce_i.i_private = &kn_enforce;
        init_dentry(&fs_dir_d, &sfs_root, &sfs_sb, "fs", &sfs_fs_i);
        init_dentry(&ext4_d, &fs_dir_d, &sfs_sb, "ext4", &ext4_i);
        init_dentry(&loop2_d, &ext4_d, &sfs_sb, "loop0", &loop2_i);
        init_dentry(&stat2_d, &loop2_d, &sfs_sb, "stat", &stat2_i);
        init_dentry(&selinux_d, &fs_dir_d, &sfs_sb, "selinux", &selinux_i);
        init_dentry(&enforce_d, &selinux_d, &sfs_sb, "enforce", &enforce_i);

        struct file f_cg = { .f_path = { &cg_m.mnt, &uid_d }, .f_inode = &uid_i };
        struct file f_bpf = { .f_path = { &bpf_m.mnt, &bpf_root }, .f_inode = &bpf_i };
        struct file f_fs = { .f_path = { &pfs_m.mnt, &fs_d }, .f_inode = &pi_fs.vfs_inode };
        struct file f_loop = { .f_path = { &pfs_m.mnt, &loop_d }, .f_inode = &pi_loop.vfs_inode };
        struct file f_stat = { .f_path = { &pfs_m.mnt, &stat_d }, .f_inode = &pi_stat.vfs_inode };
        struct file f_meminfo2 = { .f_path = { &pfs_m.mnt, &meminfo_d2 }, .f_inode = &pi_meminfo2.vfs_inode };
        struct file f_sfs = { .f_path = { &sfs_m.mnt, &fs_dir_d }, .f_inode = &sfs_fs_i };
        struct file f_ext4 = { .f_path = { &sfs_m.mnt, &ext4_d }, .f_inode = &ext4_i };
        struct file f_loop2 = { .f_path = { &sfs_m.mnt, &loop2_d }, .f_inode = &loop2_i };
        struct file f_stat2 = { .f_path = { &sfs_m.mnt, &stat2_d }, .f_inode = &stat2_i };
        struct file f_enforce = { .f_path = { &sfs_m.mnt, &enforce_d }, .f_inode = &enforce_i };

        for (int u = 0; u < 3; u++) {
            g_cred.euid.val = app_uids[u];
            assert(xenoid_lsm_file_open(&f_cg, 0) == -EACCES);
            assert(xenoid_lsm_inode_getattr(&f_cg.f_path, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&uid_i, MAY_READ, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_bpf, 0) == -EACCES);
            assert(xenoid_lsm_inode_getattr(&f_bpf.f_path, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_fs, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_loop, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_stat, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&pi_loop.vfs_inode, MAY_READ, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_sfs, 0) == 0);
            assert(xenoid_lsm_inode_permission(&sfs_fs_i, MAY_EXEC, 0) == 0);
            assert(xenoid_lsm_file_open(&f_ext4, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_loop2, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_stat2, 0) == -EACCES);
            assert(xenoid_lsm_inode_permission(&stat2_i, MAY_READ, 0) == -EACCES);
            /* The SELinux compatibility subtree retains metadata/search while
             * read and open remain denied for app UIDs. */
            assert(xenoid_lsm_inode_getattr(&f_enforce.f_path, 0) == 0);
            assert(xenoid_lsm_inode_permission(&enforce_i, MAY_EXEC, 0) == 0);
            assert(xenoid_lsm_inode_permission(&enforce_i, MAY_READ, 0) == -EACCES);
            assert(xenoid_lsm_file_open(&f_enforce, 0) == -EACCES);
            /* /proc/meminfo stays allowed (AOSP appdomain proc_meminfo allow). */
            assert(xenoid_lsm_file_open(&f_meminfo2, 0) == 0);
            /* netlink_socket protocol boundary. */
            assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 4, 0, 0) == -EACCES);
            assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 1, 0, 0) == -EACCES);
            if (app_uids[u] == 10000)
                assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 0, 0, 0) == 0);
            /* AF_INET ordinary allowed, isolated denied. */
            if (app_uids[u] == 10000)
                assert(xenoid_lsm_socket_create(AF_INET, SOCK_DGRAM, 0, 0, 0) == 0);
            else if (app_uids[u] == 99000)
                assert(xenoid_lsm_socket_create(AF_INET, SOCK_DGRAM, 0, 0, 0) == -EACCES);
            /* AF_UNIX always allowed. */
            assert(xenoid_lsm_socket_create(AF_UNIX, SOCK_STREAM, 0, 0, 0) == 0);
            /* kern returns unchanged. */
            assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 4, 1, 0) == 0);
            /* earlier ret preserved. */
            assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 4, 0, -1) == -1);
        }
        for (int u = 0; u < 3; u++) {
            g_cred.euid.val = priv_uids2[u];
            assert(xenoid_lsm_file_open(&f_cg, 0) == 0);
            assert(xenoid_lsm_file_open(&f_bpf, 0) == 0);
            assert(xenoid_lsm_file_open(&f_loop, 0) == 0);
            assert(xenoid_lsm_file_open(&f_loop2, 0) == 0);
            assert(xenoid_lsm_socket_create(AF_NETLINK, SOCK_DGRAM, 4, 0, 0) == 0);
        }
        g_cred.euid.val = 10000;
        /* virtio block component in resolved /dev/block paths hidden. */
        {
            struct dentry blk_d, vda_d;
            struct inode blk_i = {}, vda_i = {};
            init_dentry(&blk_d, &root_d, &root_sb, "block", &blk_i);
            init_dentry(&vda_d, &blk_d, &root_sb, "vda1", &vda_i);
            struct file f_vda = { .f_path = { &root_m.mnt, &vda_d }, .f_inode = &vda_i };
            struct path_scratch_buf fast = {};
            snprintf(fast.path, sizeof(fast.path), "/dev/block/vda1");
            assert(scan_path_scratch(&fast) && fast.hidden);
            snprintf(fast.path, sizeof(fast.path), "/dev/block/vdb1");
            assert(scan_path_scratch(&fast) && fast.hidden);
            snprintf(fast.path, sizeof(fast.path), "/dev/block/vdc");
            assert(scan_path_scratch(&fast) && fast.hidden);
            snprintf(fast.path, sizeof(fast.path), "/dev/block/sda");
            assert(scan_path_scratch(&fast) && !fast.hidden);
            snprintf(fast.path, sizeof(fast.path), "/dev/block/vda1x");
            assert(scan_path_scratch(&fast) && !fast.hidden);
            assert(xenoid_lsm_file_open(&f_vda, 0) == -ENOENT);
        }
    }

    /* 9c. Qualcomm SoC scope (XENOID_SCOPE_QCOM_SM) hides gs101-* charger nodes across
     *     open, getattr, permission, and readlink while keeping battery and google_gs intact. */
    {
        struct super_block sfs_qcom_sb = { .s_type = &g_sysfs_type };
        struct dentry sfs_q_root, sfs_q_mp, cls_d, psy_d, gs_usb_d, bat_d;
        struct inode q_root_i = {}, q_mp_i = {}, cls_i = {}, psy_i = {}, gs_usb_i = {}, bat_i = {};
        struct kernfs_node kn_q_root = { .parent = NULL, .name = "/" };
        struct kernfs_node kn_cls = { .parent = &kn_q_root, .name = "class" };
        struct kernfs_node kn_psy = { .parent = &kn_cls, .name = "power_supply" };
        struct kernfs_node kn_gs_usb = { .parent = &kn_psy, .name = "gs101-usb" };
        struct kernfs_node kn_bat = { .parent = &kn_psy, .name = "battery" };
        struct mount sfs_q_m;

        gs_usb_i.i_private = &kn_gs_usb;
        bat_i.i_private = &kn_bat;
        init_dentry(&sfs_q_root, NULL, &sfs_qcom_sb, "/", &q_root_i);
        sfs_qcom_sb.s_root = &sfs_q_root;
        init_dentry(&sfs_q_mp, &root_d, &root_sb, "sys", &q_mp_i);
        init_mount(&sfs_q_m, &root_m, &sfs_q_mp, &sfs_q_root, &sfs_qcom_sb);
        init_dentry(&cls_d, &sfs_q_root, &sfs_qcom_sb, "class", &cls_i);
        init_dentry(&psy_d, &cls_d, &sfs_qcom_sb, "power_supply", &psy_i);
        init_dentry(&gs_usb_d, &psy_d, &sfs_qcom_sb, "gs101-usb", &gs_usb_i);
        init_dentry(&bat_d, &psy_d, &sfs_qcom_sb, "battery", &bat_i);
        struct file f_gs_usb = { .f_path = { &sfs_q_m.mnt, &gs_usb_d }, .f_inode = &gs_usb_i };
        struct file f_bat = { .f_path = { &sfs_q_m.mnt, &bat_d }, .f_inode = &bat_i };

        /* Default google_gs scope: gs101-usb is visible to apps. */
        g_cred.euid.val = 10000;
        g_scope.flags = XENOID_SCOPE_REQUIRED;
        g_d_path_str = "/sys/class/power_supply/gs101-usb";
        g_d_path_ret = (long)strlen(g_d_path_str) + 1;
        assert(xenoid_lsm_file_open(&f_gs_usb, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&f_gs_usb.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&gs_usb_i, MAY_READ, 0) == 0);
        assert(xenoid_lsm_inode_readlink(&gs_usb_d, 0) == 0);

        /* Qualcomm qcom_sm scope: gs101-usb returns -ENOENT on both bpf_d_path and VFS walk. */
        g_scope.flags = XENOID_SCOPE_REQUIRED | XENOID_SCOPE_QCOM_SM;
        assert(xenoid_lsm_file_open(&f_gs_usb, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&f_gs_usb.f_path, 0) == -ENOENT);
        assert(xenoid_lsm_inode_permission(&gs_usb_i, MAY_READ, 0) == -ENOENT);
        assert(xenoid_lsm_inode_readlink(&gs_usb_d, 0) == -ENOENT);

        g_d_path_str = NULL;
        g_d_path_ret = -36;
        assert(xenoid_lsm_file_open(&f_gs_usb, 0) == -ENOENT);
        assert(xenoid_lsm_inode_getattr(&f_gs_usb.f_path, 0) == -ENOENT);

        /* battery remains allowed for qcom_sm apps; privileged UIDs still see gs101-usb. */
        assert(xenoid_lsm_file_open(&f_bat, 0) == 0);
        assert(xenoid_lsm_inode_getattr(&f_bat.f_path, 0) == 0);
        assert(xenoid_lsm_inode_permission(&bat_i, MAY_READ, 0) == 0);
        g_cred.euid.val = 1000;
        assert(xenoid_lsm_file_open(&f_gs_usb, 0) == 0);
        g_cred.euid.val = 10000;
        g_scope.flags = XENOID_SCOPE_REQUIRED;
    }

    /* 9. Privileged UID / unregistered scope always allowed even on unresolved/hidden paths. */
    {
        struct dentry bad_d;
        struct inode bad_i = {};
        init_dentry(&bad_d, &root_d, &root_sb, "frida", &bad_i);
        bad_d.d_flags = DCACHE_DISCONNECTED;
        struct file fbad = { .f_path = { &root_m.mnt, &bad_d }, .f_inode = &bad_i };
        g_cred.euid.val = 0;
        assert(xenoid_lsm_file_open(&fbad, 0) == 0);
        g_cred.euid.val = 1000;
        assert(xenoid_lsm_file_open(&fbad, 0) == 0);
        g_cred.euid.val = 10000;
        g_scope_present = false;
        assert(xenoid_lsm_file_open(&fbad, 0) == 0);
        g_scope_present = true;
        g_under_cgroup = 0;
        assert(xenoid_lsm_file_open(&fbad, 0) == 0);
    }

    return 0;
}
''', encoding="ascii")
    binary = work / "ebpf-path-test"
    subprocess.run(
        [
            compiler,
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-function",
            "-Wno-unused-variable",
            "-I",
            str(inc),
            "-I",
            str(ROOT / "native/xenoid-ebpf"),
            str(source),
            "-o",
            str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary)], check=True, timeout=5)

def main() -> int:
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")
    with tempfile.TemporaryDirectory(prefix="xenoid-policy-contract-") as directory:
        work = Path(directory)
        test_directory_callback(compiler, work)
        test_ebpf_path_classification(compiler, work)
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
        # Verify xenoid_zygote.c hides cross-SoC vendor.<plat>-{sysfs,props} properties from app UIDs only
        zygote_src = (ROOT / "native/xenoid-zygote/xenoid_zygote.c").read_text(encoding="utf-8")
        start_idx = zygote_src.index("static int xenoid_property_hidden_uid(")
        end_idx = zygote_src.index("static int xenoid_property_hidden(", start_idx)
        zyg_probe = work / "zyg_prop_probe.c"
        zyg_probe.write_text(
            "#include <stddef.h>\n#include <string.h>\n"
            + zygote_src[start_idx:end_idx]
            + "\nint probe_hidden(const char *name, int is_app) { return xenoid_property_hidden_uid(name, is_app); }\n",
            encoding="utf-8",
        )
        zyg_so = work / "zyg_prop_probe.so"
        subprocess.run([compiler, "-shared", "-fPIC", "-O2", str(zyg_probe), "-o", str(zyg_so)], check=True)
        zyg = ctypes.CDLL(str(zyg_so))
        zyg.probe_hidden.argtypes = (ctypes.c_char_p, ctypes.c_int)
        for hidden_prop in (
            b"init.svc.vendor.gs101-sysfs",
            b"init.svc.vendor.lahaina-sysfs",
            b"init.svc.vendor.parrot-props",
            b"init.svc_debug_pid.vendor.zuma-sysfs",
            b"init.svc_debug_pid.vendor.zumapro-props",
            b"ro.boottime.vendor.gs101-sysfs",
            b"ro.boottime.vendor.lahaina-props",
            b"ro.boottime.vendor.xenoid-sysfs",
        ):
            assert zyg.probe_hidden(hidden_prop, 1) == 1, f"expected hidden for app: {hidden_prop!r}"
            assert zyg.probe_hidden(hidden_prop, 0) == 0, f"expected visible for root/system: {hidden_prop!r}"
        for visible_prop in (
            b"init.svc.vendor.audio-hal",
            b"ro.boottime.vendor.audio-hal",
            b"ro.product.model",
        ):
            assert zyg.probe_hidden(visible_prop, 1) == 0, f"unexpectedly hid legitimate prop: {visible_prop!r}"
        os.link(path, work / "hardlink.json")
        assert native.load(os.fsencode(path)) != 0
    print(json.dumps({"ok": True, "invalidCases": len(invalid), "propertyOverrides": True,
                      "linePolicy": True, "unsafeFilesRejected": True,
                      "ebpfPathClassification": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
