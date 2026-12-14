// SPDX-License-Identifier: GPL-2.0-only
// xenoid_pathhide.bpf.c — BPF LSM access boundary + scoped uname virtualization.
// Enforces path hiding, SELinux control EACCES, /proc/net socket-table EACCES,
// AOSP 13 proc_version EACCES, and isolated_app boundaries ONLY for registered
// Xenoid Android netns scopes (unprivileged app IDs 10000..99999).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define ENOENT 2
#define ECHILD 10
#define EACCES 13
#define DCACHE_DISCONNECTED (1U << 5)
#define SB_KERNMOUNT (1UL << 22)
#define MNT_INTERNAL 0x4000
#ifndef AF_UNIX
#define AF_UNIX 1
#endif
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
/* AOSP 13 netdomain permits NETLINK_ROUTE for unprivileged apps (nlmsg_read).
 * Other netlink protocols (NETLINK_SOCK_DIAG, NETLINK_NETFILTER,
 * NETLINK_KOBJECT_UEVENT, etc.) are neverallowed for untrusted_app_all. */
#ifndef NETLINK_ROUTE
#define NETLINK_ROUTE 0
#endif
#ifndef S_IFMT
#define S_IFMT 0170000
#endif
#ifndef S_IFDIR
#define S_IFDIR 0040000
#endif

/* Canonical Linux VFS superblock magic values used for single-read dispatch. */
#define XENOID_PROC_SUPER_MAGIC    0x9fa0UL
#define XENOID_SYSFS_MAGIC         0x62656572UL
#define XENOID_SELINUX_MAGIC       0xf97cff8cUL
#define XENOID_CGROUP_SUPER_MAGIC  0x27e0ebUL
#define XENOID_CGROUP2_SUPER_MAGIC 0x63677270UL
#define XENOID_BPF_FS_MAGIC        0xcafe4a11UL
#define XENOID_TMPFS_MAGIC         0x01021994UL

#define SYSFS_CLASS_ALLOW      0
#define SYSFS_CLASS_SELINUX    1
#define SYSFS_CLASS_FS_SUBTREE 2

#define PATH_BUF_MAX 4096
#define PATH_BUF_PAD 32
#define COMP_BUF_MAX 256
#define COMP_BUF_PAD 32
#define APP_UID_MIN 10000
#define APP_UID_MAX 100000
#define ISOLATED_UID_MIN 90000

#define MAY_EXEC 1
#define MAY_WRITE 2
#define MAY_READ 4
#define MAY_ACCESS 16
#define MAY_NOT_BLOCK 0x80

#define MAX_VFS_PATH_STEPS 128
#define MAX_DENTRY_WALK_STEPS 128
#define MAX_MOUNT_HOPS 32

enum xenoid_path_class {
	PATH_CLASS_ALLOW = 0,
	PATH_CLASS_DENY_HIDDEN = 1,
	PATH_CLASS_DENY_SELINUX = 2,
	PATH_CLASS_UNRESOLVED = 3,
};
#define ROLE_PRIVILEGED 0
#define ROLE_ORDINARY_APP 1
#define ROLE_ISOLATED_APP 2

#define XENOID_PROG_COUNT 11
#define XENOID_CGROUP_SLOTS 512
#define XENOID_CGROUP_PATH_MAX 256
#define XENOID_SCOPE_COOKIE_MATCH 1ULL
#define XENOID_SCOPE_CGROUP_MATCH 2ULL
#define XENOID_SCOPE_QCOM_SM      4ULL
#define XENOID_SCOPE_REQUIRED (XENOID_SCOPE_COOKIE_MATCH | XENOID_SCOPE_CGROUP_MATCH)

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} deny_count SEC(".maps");

struct xenoid_policy_identity {
	__u8 input_digest[32];
	__u8 artifact_digest[32];
	__u32 program_ids[XENOID_PROG_COUNT];
	__u8 program_tags[XENOID_PROG_COUNT][8];
	__u32 attach_mode;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xenoid_policy_identity);
} policy_identity SEC(".maps");

struct xenoid_runtime_scope {
	__u64 flags;
	__u64 registered_ns;
	__u8 container_id[64];
	__u32 cgroup_slot;
	__u32 reserved;
	char cgroup_path[XENOID_CGROUP_PATH_MAX];
	char uname_release[65];
	char uname_version[65];
	__u8 uname_pad[6];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct xenoid_runtime_scope);
} runtime_scopes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__uint(max_entries, XENOID_CGROUP_SLOTS);
	__type(key, __u32);
	__type(value, __u32);
} runtime_cgroups SEC(".maps");

struct path_scratch_buf {
	char path[PATH_BUF_MAX + PATH_BUF_PAD];
	bool hidden;
	bool selinux;
	bool prev_slash;
	char comp[COMP_BUF_MAX + COMP_BUF_PAD];
	__u32 comp_len;
	bool comp_hidden;
	bool qcom_sm;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_scratch_buf);
} path_scratch SEC(".maps");

static __always_inline void bump_deny(void)
{
	__u32 key = 0;
	__u64 *v = bpf_map_lookup_elem(&deny_count, &key);

	if (v)
		__sync_fetch_and_add(v, 1);
}

static __noinline int current_app_role(void)
{
	struct task_struct *task;
	const struct cred *cred;
	struct net *net;
	__u32 uid, appid;
	__u64 net_cookie;
	struct xenoid_runtime_scope *scope;
	__u32 slot;

	task = (struct task_struct *)bpf_get_current_task_btf();
	if (!task)
		return ROLE_PRIVILEGED;
	cred = BPF_CORE_READ(task, cred);
	if (!cred)
		return ROLE_PRIVILEGED;
	uid = BPF_CORE_READ(cred, euid.val);
	appid = uid % APP_UID_MAX;
	if (appid < APP_UID_MIN)
		return ROLE_PRIVILEGED;

	net = BPF_CORE_READ(task, nsproxy, net_ns);
	if (!net)
		return ROLE_PRIVILEGED;
	net_cookie = BPF_CORE_READ(net, net_cookie);
	if (net_cookie <= 1)
		return ROLE_PRIVILEGED;

	scope = bpf_map_lookup_elem(&runtime_scopes, &net_cookie);
	if (!scope)
		return ROLE_PRIVILEGED;
	if ((scope->flags & XENOID_SCOPE_REQUIRED) != XENOID_SCOPE_REQUIRED)
		return ROLE_PRIVILEGED;
	slot = scope->cgroup_slot;
	if (slot >= XENOID_CGROUP_SLOTS)
		return ROLE_PRIVILEGED;
	if (bpf_current_task_under_cgroup(&runtime_cgroups, slot) != 1)
		return ROLE_PRIVILEGED;

	{
		__u32 skey = 0;
		struct path_scratch_buf *s = bpf_map_lookup_elem(&path_scratch, &skey);
		if (s)
			s->qcom_sm = (scope->flags & XENOID_SCOPE_QCOM_SM) != 0;
	}

	return appid >= ISOLATED_UID_MIN ? ROLE_ISOLATED_APP : ROLE_ORDINARY_APP;
}

static __always_inline bool has_prefix(const char *p, const char *lit, int len)
{
	return __builtin_memcmp(p, lit, len) == 0;
}

static __always_inline bool str_eq_len(const char *s, const char *lit, int len)
{
	return __builtin_memcmp(s, lit, len) == 0 && s[len] == 0;
}

static __always_inline bool is_comp_end(const char *tail)
{
	char c = tail[0];

	if (c == 0 || c == '/')
		return true;
	return c == ' ' && has_prefix(tail, " (deleted)", 10) && tail[10] == 0;
}

static __always_inline bool is_virtio_block_dev_comp(const char *comp);

struct scratch_loop_ctx {
	struct path_scratch_buf *scratch;
};

static long path_scan_cb(__u32 idx, void *data)
{
	struct scratch_loop_ctx *wrap = data;
	struct path_scratch_buf *ctx = wrap->scratch;
	const char *p;
	char c;
	__u64 off;
	bool at_comp;

	if (!ctx || idx >= PATH_BUF_MAX)
		return 1;
	off = idx;
	asm volatile("" : "+r"(off));
	off &= (PATH_BUF_MAX - 1);
	c = ctx->path[off];
	if (c == 0)
		return 1;
	at_comp = ctx->prev_slash;
	ctx->prev_slash = (c == '/');
	p = ctx->path + off;
	switch (c) {
	case '/':
		if (off == 0 &&
		    (has_prefix(p, "/sys/fs/selinux/", 16) ||
		     (has_prefix(p, "/sys/fs/selinux", 15) &&
		      is_comp_end(p + 15)))) {
			ctx->selinux = true;
			return 1;
		}
		if ((has_prefix(p, "/xenoid", 7) && is_comp_end(p + 7)) ||
		    has_prefix(p, "/dev/socket/.inputd", 19) ||
		    has_prefix(p, "/dev/socket/.xenoid_audio_tap", 29) ||
		    /* Dropped in the kmod->eBPF migration; /proc/fs/jbd2 enumerates
		     * the host VM loop/vd* journal devices for any app UID. */
		    (has_prefix(p, "/proc/fs/jbd2", 13) && is_comp_end(p + 13)) ||
		    has_prefix(p, "/data/system/.core/", 19) ||
		    (has_prefix(p, "/data/system/.core", 18) &&
		     is_comp_end(p + 18))) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case '.':
		if (has_prefix(p, ".fs64", 5) ||
		    has_prefix(p, ".netd-helper", 12)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'a':
		if ((at_comp && has_prefix(p, "adbd", 4) && is_comp_end(p + 4)) ||
		    has_prefix(p, "adbd_config_prop", 16) ||
		    has_prefix(p, "anbox", 5)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'e':
		if (has_prefix(p, "edxposed", 8)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'f':
		if (has_prefix(p, "frida", 5)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'g':
		if (has_prefix(p, "gum-js-loop", 11) ||
		    has_prefix(p, "gum_js_loop", 11) ||
		    (ctx->qcom_sm && has_prefix(p, "gs101-", 6))) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'l':
		if (has_prefix(p, "libxenoid", 9) ||
		    has_prefix(p, "lsposed", 7) ||
		    has_prefix(p, "lxcfs", 5)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'm':
		if (has_prefix(p, "magisk", 6)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'p':
		if (has_prefix(p, "persist_staging", 15)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'r':
		if (has_prefix(p, "redroid", 7) ||
		    has_prefix(p, "re.frida", 8) ||
		    has_prefix(p, "riru", 4)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 's':
		if ((at_comp && p[1] == 'u' && is_comp_end(p + 2)) ||
		    has_prefix(p, "socket/adbd", 11) ||
		    has_prefix(p, "su.bin", 6) ||
		    has_prefix(p, "superuser", 9)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'S':
		if (has_prefix(p, "Superuser", 9)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 't':
		if (has_prefix(p, "tricky_store", 12) ||
		    has_prefix(p, "trickystore", 11)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'v':
		if (at_comp && is_virtio_block_dev_comp(p)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'w':
		if (has_prefix(p, "waydroid", 8)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'x':
		if (has_prefix(p, "xenoid-", 7) ||
		    has_prefix(p, "xposed", 6)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	case 'z':
		if (has_prefix(p, "zygisk", 6) ||
		    has_prefix(p, "zygoteisk", 9)) {
			ctx->hidden = true;
			return 1;
		}
		break;
	default:
		break;
	}
	return 0;
}

/* Host virtio block devices are exposed under /dev/block as vda, vda1, ... vdzN. */
static __always_inline bool is_virtio_block_dev_comp(const char *comp)
{
	int i;

	if (!comp || comp[0] != 'v' || comp[1] != 'd')
		return false;
	if (comp[2] < 'a' || comp[2] > 'z')
		return false;
	for (i = 3; i < 16; i++) {
		if (is_comp_end(comp + i))
			return true;
		if (comp[i] < '0' || comp[i] > '9')
			return false;
	}
	return is_comp_end(comp + 16);
}

static __always_inline bool scan_path_scratch(struct path_scratch_buf *ctx)
{
	struct scratch_loop_ctx wrap = { .scratch = ctx };

	ctx->path[PATH_BUF_MAX - 1] = 0;
	ctx->hidden = false;
	ctx->selinux = false;
	ctx->prev_slash = true;
	return bpf_loop(PATH_BUF_MAX, path_scan_cb, &wrap, 0) >= 0;
}

static long comp_scan_cb(__u32 idx, void *data)
{
	struct scratch_loop_ctx *wrap = data;
	struct path_scratch_buf *ctx = wrap->scratch;
	const char *p;
	char c;
	__u64 off;

	if (!ctx || idx >= COMP_BUF_MAX)
		return 1;
	off = idx;
	asm volatile("" : "+r"(off));
	off &= (COMP_BUF_MAX - 1);
	c = ctx->comp[off];
	if (c == 0)
		return 1;
	p = ctx->comp + off;
	switch (c) {
	case '.':
		if (has_prefix(p, ".fs64", 5) || has_prefix(p, ".netd-helper", 12)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'a':
		if (has_prefix(p, "adbd_config_prop", 16) || has_prefix(p, "anbox", 5)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'e':
		if (has_prefix(p, "edxposed", 8)) { ctx->comp_hidden = true; return 1; }
		break;
	case 'f':
		if (has_prefix(p, "frida", 5)) { ctx->comp_hidden = true; return 1; }
		break;
	case 'g':
		if (has_prefix(p, "gum-js-loop", 11) || has_prefix(p, "gum_js_loop", 11) ||
		    (ctx->qcom_sm && has_prefix(p, "gs101-", 6))) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'l':
		if (has_prefix(p, "libxenoid", 9) || has_prefix(p, "lsposed", 7) ||
		    has_prefix(p, "lxcfs", 5)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'm':
		if (has_prefix(p, "magisk", 6)) { ctx->comp_hidden = true; return 1; }
		break;
	case 'p':
		if (has_prefix(p, "persist_staging", 15)) { ctx->comp_hidden = true; return 1; }
		break;
	case 'r':
		if (has_prefix(p, "redroid", 7) || has_prefix(p, "re.frida", 8) ||
		    has_prefix(p, "riru", 4)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 's':
		if (has_prefix(p, "su.bin", 6) || has_prefix(p, "superuser", 9)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'S':
		if (has_prefix(p, "Superuser", 9)) { ctx->comp_hidden = true; return 1; }
		break;
	case 't':
		if (has_prefix(p, "tricky_store", 12) || has_prefix(p, "trickystore", 11)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'w':
		if (has_prefix(p, "waydroid", 8)) { ctx->comp_hidden = true; return 1; }
		break;
	case 'x':
		if (has_prefix(p, "xenoid-", 7) || has_prefix(p, "xposed", 6)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	case 'z':
		if (has_prefix(p, "zygisk", 6) || has_prefix(p, "zygoteisk", 9)) {
			ctx->comp_hidden = true;
			return 1;
		}
		break;
	default:
		break;
	}
	return 0;
}
static __always_inline bool dentry_is_kernel_memfd(struct dentry *dentry,
						   struct vfsmount *vfsmnt)
{
	struct dentry *parent;
	struct super_block *sb;
	unsigned long s_flags;
	int mnt_flags;
	const unsigned char *name_ptr;
	char prefix[8] = {};

	if (!dentry)
		return false;
	parent = BPF_CORE_READ(dentry, d_parent);
	if (parent != dentry)
		return false;
	sb = BPF_CORE_READ(dentry, d_sb);
	s_flags = sb ? BPF_CORE_READ(sb, s_flags) : 0;
	mnt_flags = vfsmnt ? BPF_CORE_READ(vfsmnt, mnt_flags) : 0;
	if (!((s_flags & SB_KERNMOUNT) || (mnt_flags & MNT_INTERNAL)))
		return false;
	name_ptr = BPF_CORE_READ(dentry, d_name.name);
	if (!name_ptr)
		return false;
	if (bpf_probe_read_kernel_str(prefix, sizeof(prefix), name_ptr) <= 0)
		return false;
	return has_prefix(prefix, "memfd:", 6);
}

static __always_inline bool read_dentry_component(struct dentry *cur,
						  struct path_scratch_buf *scratch)
{
	__u32 dlen = BPF_CORE_READ(cur, d_name.len);
	const unsigned char *name_ptr = BPF_CORE_READ(cur, d_name.name);
	long rlen;

	if (!name_ptr || dlen == 0 || dlen >= COMP_BUF_MAX)
		return false;
	rlen = bpf_probe_read_kernel_str(scratch->comp, COMP_BUF_MAX, name_ptr);
	if (rlen <= 1 || (__u32)(rlen - 1) != dlen)
		return false;
	scratch->comp[COMP_BUF_MAX - 1] = 0;
	scratch->comp_len = dlen;
	return true;
}

static __always_inline int classify_component(struct path_scratch_buf *scratch)
{
	struct scratch_loop_ctx wrap = { .scratch = scratch };
	__u32 dlen = scratch->comp_len;
	__u32 scan_iters;
	long loops;

	if (dlen == 2 && scratch->comp[0] == 's' && scratch->comp[1] == 'u')
		return PATH_CLASS_DENY_HIDDEN;
	if (dlen >= 3 && scratch->comp[0] == 'v' && scratch->comp[1] == 'd' &&
	    is_virtio_block_dev_comp(scratch->comp))
		return PATH_CLASS_DENY_HIDDEN;
	/* Shortest substring in comp_scan_cb is "riru" (4 bytes). */
	if (dlen < 4)
		return PATH_CLASS_ALLOW;
	if ((dlen == 4 && has_prefix(scratch->comp, "adbd", 4)) ||
	    (dlen == 6 && has_prefix(scratch->comp, "xenoid", 6)) ||
	    (dlen == 7 && has_prefix(scratch->comp, ".inputd", 7)) ||
	    (dlen == 17 && has_prefix(scratch->comp, ".xenoid_audio_tap", 17)))
		return PATH_CLASS_DENY_HIDDEN;
	scratch->comp_hidden = false;
	scan_iters = dlen - 3;
	if (scan_iters > COMP_BUF_MAX)
		scan_iters = COMP_BUF_MAX;
	loops = bpf_loop(scan_iters, comp_scan_cb, &wrap, 0);
	if (loops < 0)
		return PATH_CLASS_UNRESOLVED;
	return scratch->comp_hidden ? PATH_CLASS_DENY_HIDDEN : PATH_CLASS_ALLOW;
}

__noinline __u32 xenoid_classify_path_step(__u32 state);
__noinline __u32 xenoid_classify_path_step(__u32 state)
{
	__u32 key = 0;
	struct path_scratch_buf *scratch = bpf_map_lookup_elem(&path_scratch, &key);
	__u8 sock_child = (__u8)((state >> 16) & 0xff);
	__u8 core_state = (__u8)((state >> 8) & 0xff);
	__u8 selinux_state = (__u8)(state & 0xff);
	int comp_cls;

	if (!scratch)
		return ((__u32)PATH_CLASS_UNRESOLVED << 24);
	comp_cls = classify_component(scratch);
	if (comp_cls != PATH_CLASS_ALLOW)
		return ((__u32)(__u8)comp_cls << 24);

	if (sock_child && str_eq_len(scratch->comp, "socket", 6))
		return ((__u32)PATH_CLASS_DENY_HIDDEN << 24);
	sock_child = (has_prefix(scratch->comp, ".inputd", 7) ||
		      has_prefix(scratch->comp, ".xenoid_audio_tap", 17) ||
		      has_prefix(scratch->comp, "adbd", 4)) ? 1 : 0;

	if (core_state == 2 && str_eq_len(scratch->comp, "data", 4))
		return ((__u32)PATH_CLASS_DENY_HIDDEN << 24);
	else if (core_state == 1 && str_eq_len(scratch->comp, "system", 6))
		core_state = 2;
	else if (str_eq_len(scratch->comp, ".core", 5))
		core_state = 1;
	else
		core_state = 0;

	if (selinux_state == 2 && str_eq_len(scratch->comp, "sys", 3))
		selinux_state = 3;
	else if (selinux_state == 1 && str_eq_len(scratch->comp, "fs", 2))
		selinux_state = 2;
	else if (str_eq_len(scratch->comp, "selinux", 7))
		selinux_state = 1;
	else
		selinux_state = 0;

	return ((__u32)PATH_CLASS_ALLOW << 24) |
	       ((__u32)sock_child << 16) |
	       ((__u32)core_state << 8) |
	       (__u32)selinux_state;
}

static __always_inline struct mount *vfsmount_to_mount(struct vfsmount *vfsmnt)
{
	unsigned long mnt_off;

	if (!vfsmnt)
		return NULL;
	mnt_off = bpf_core_field_offset(struct mount, mnt);
	return (struct mount *)((char *)vfsmnt - mnt_off);
}

struct vfs_walk_ctx {
	struct mount *mnt;
	struct dentry *cur;
	struct mount *root_mnt;
	struct dentry *root_dentry;
	struct path_scratch_buf *scratch;
	__u32 mount_hops;
	__u8 selinux_state;
	__u8 core_state;
	__u8 sock_child;
	__u8 result;
	bool completed;
};

static long vfs_path_walk_cb(__u32 step, void *data)
{
	struct vfs_walk_ctx *w = data;
	struct mount *mnt = w->mnt;
	struct dentry *cur = w->cur;
	struct dentry *mnt_root;
	struct dentry *parent;
	struct mount *parent_mnt;
	unsigned int d_flags;
	__u32 step_out;
	__u8 step_cls;

	(void)step;
	if (!mnt || !cur || !w->scratch) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}

	if (cur == w->root_dentry && mnt == w->root_mnt) {
		if (w->selinux_state == 3) {
			w->result = PATH_CLASS_DENY_SELINUX;
			return 1;
		}
		w->completed = true;
		w->result = PATH_CLASS_ALLOW;
		return 1;
	}

	mnt_root = BPF_CORE_READ(mnt, mnt.mnt_root);
	if (!mnt_root) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}

	/* Mirror fs/d_path.c prepend_path(): crossing a mount root hops to the
	 * parent mount's mountpoint instead of walking into the backing tree. */
	if (cur == mnt_root) {
		parent_mnt = BPF_CORE_READ(mnt, mnt_parent);
		if (!parent_mnt) {
			w->result = PATH_CLASS_UNRESOLVED;
			return 1;
		}
		if (parent_mnt == mnt) {
			int mnt_flags = BPF_CORE_READ(mnt, mnt.mnt_flags);
			struct mnt_namespace *mnt_ns = BPF_CORE_READ(mnt, mnt_ns);

			if (!mnt_ns && !(mnt_flags & MNT_INTERNAL)) {
				w->result = PATH_CLASS_UNRESOLVED;
				return 1;
			}
			if (w->selinux_state == 3) {
				w->result = PATH_CLASS_DENY_SELINUX;
				return 1;
			}
			w->completed = true;
			w->result = PATH_CLASS_ALLOW;
			return 1;
		}
		if (w->mount_hops >= MAX_MOUNT_HOPS) {
			w->result = PATH_CLASS_UNRESOLVED;
			return 1;
		}
		w->mount_hops++;
		cur = BPF_CORE_READ(mnt, mnt_mountpoint);
		if (!cur) {
			w->result = PATH_CLASS_UNRESOLVED;
			return 1;
		}
		w->mnt = parent_mnt;
		w->cur = cur;
		return 0;
	}

	d_flags = BPF_CORE_READ(cur, d_flags);
	parent = BPF_CORE_READ(cur, d_parent);
	if (!parent) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}
	if (parent == cur) {
		/* IS_ROOT(cur) with cur != mnt_root: only valid for kernel-internal
		 * detached pseudo-filesystems (pipefs, sockfs, anon_inodefs, nsfs,
		 * shm_mnt/memfd, dmabuf). Disconnected or escaped real dentries
		 * cannot be resolved to root and fail closed. */
		int mnt_flags = BPF_CORE_READ(mnt, mnt.mnt_flags);
		struct super_block *sb = BPF_CORE_READ(cur, d_sb);
		unsigned long s_flags = sb ? BPF_CORE_READ(sb, s_flags) : 0;
		parent_mnt = BPF_CORE_READ(mnt, mnt_parent);

		if (parent_mnt == mnt &&
		    ((mnt_flags & MNT_INTERNAL) || (s_flags & SB_KERNMOUNT))) {
			w->completed = true;
			w->result = PATH_CLASS_ALLOW;
			return 1;
		}
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}
	if (d_flags & DCACHE_DISCONNECTED) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}

	if (!read_dentry_component(cur, w->scratch)) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}
	step_out = xenoid_classify_path_step(((__u32)w->sock_child << 16) |
					     ((__u32)w->core_state << 8) |
					     (__u32)w->selinux_state);
	step_cls = (__u8)(step_out >> 24);
	if (step_cls != PATH_CLASS_ALLOW) {
		w->result = step_cls;
		return 1;
	}
	w->sock_child = (__u8)((step_out >> 16) & 0xff);
	w->core_state = (__u8)((step_out >> 8) & 0xff);
	w->selinux_state = (__u8)(step_out & 0xff);
	w->cur = parent;
	return 0;
}

static __noinline int classify_vfs_path(struct vfsmount *vfsmnt,
					struct dentry *dentry)
{
	__u32 key = 0;
	struct path_scratch_buf *scratch;
	struct task_struct *task;
	struct fs_struct *fs;
	struct vfsmount *root_vfsmnt;
	struct dentry *root_dentry;
	struct mount *mnt;
	struct mount *root_mnt;
	struct vfs_walk_ctx w;
	long loops;

	if (!vfsmnt || !dentry)
		return PATH_CLASS_UNRESOLVED;
	if (dentry_is_kernel_memfd(dentry, vfsmnt))
		return PATH_CLASS_ALLOW;
	scratch = bpf_map_lookup_elem(&path_scratch, &key);
	if (!scratch)
		return PATH_CLASS_UNRESOLVED;

	mnt = vfsmount_to_mount(vfsmnt);
	task = (struct task_struct *)bpf_get_current_task_btf();
	fs = task ? BPF_CORE_READ(task, fs) : NULL;
	root_vfsmnt = fs ? BPF_CORE_READ(fs, root.mnt) : NULL;
	root_dentry = fs ? BPF_CORE_READ(fs, root.dentry) : NULL;
	root_mnt = vfsmount_to_mount(root_vfsmnt);
	if (!mnt || !root_mnt || !root_dentry)
		return PATH_CLASS_UNRESOLVED;

	w.mnt = mnt;
	w.cur = dentry;
	w.root_mnt = root_mnt;
	w.root_dentry = root_dentry;
	w.scratch = scratch;
	w.mount_hops = 0;
	w.selinux_state = 0;
	w.core_state = 0;
	w.sock_child = 0;
	w.result = PATH_CLASS_ALLOW;
	w.completed = false;

	loops = bpf_loop(MAX_VFS_PATH_STEPS, vfs_path_walk_cb, &w, 0);
	if (loops < 0)
		return PATH_CLASS_UNRESOLVED;
	if (w.result != PATH_CLASS_ALLOW)
		return w.result;
	if (!w.completed)
		return PATH_CLASS_UNRESOLVED;
	return PATH_CLASS_ALLOW;
}

static __always_inline bool name_is(const char *address, const char *expected,
				    int length)
{
	char name[20] = {};

	if (!address || length <= 0 || length >= (int)sizeof(name))
		return false;
	if (bpf_probe_read_kernel_str(name, sizeof(name), address) < 0)
		return false;
	return str_eq_len(name, expected, length);
}

/* True for real Android tmpfs staging dir (s_root/vendor/persist_staging/overlay.d)
 * or dedicated tmpfs staging dir (s_root/overlay.d). Rejects /xenoid/overlay.d etc.
 * Caller verifies superblock is TMPFS_MAGIC before calling. */
static __always_inline bool dentry_is_overlay_staging_dir_tmpfs(struct dentry *d)
{
	struct super_block *sb;
	struct dentry *s_root;
	struct dentry *p1;
	struct dentry *p2;
	struct dentry *p3;
	const unsigned char *name_ptr;

	if (!d)
		return false;
	if (BPF_CORE_READ(d, d_name.len) != 9)
		return false;
	name_ptr = BPF_CORE_READ(d, d_name.name);
	if (!name_is((const char *)name_ptr, "overlay.d", 9))
		return false;
	sb = BPF_CORE_READ(d, d_sb);
	s_root = sb ? BPF_CORE_READ(sb, s_root) : NULL;
	if (!s_root)
		return false;
	p1 = BPF_CORE_READ(d, d_parent);
	if (!p1 || p1 == d)
		return false;
	if (p1 == s_root)
		return true;
	p2 = BPF_CORE_READ(p1, d_parent);
	if (!p2 || p2 == p1)
		return false;
	p3 = BPF_CORE_READ(p2, d_parent);
	if (!p3 || p3 == p2 || p3 != s_root)
		return false;
	return name_is((const char *)BPF_CORE_READ(p1, d_name.name), "persist_staging", 15) &&
	       name_is((const char *)BPF_CORE_READ(p2, d_name.name), "vendor", 6);
}

struct dentry_walk_ctx {
	struct dentry *cur;
	struct path_scratch_buf *scratch;
	__u8 selinux_state;
	__u8 core_state;
	__u8 sock_child;
	__u8 result;
	bool is_tmpfs;
	bool completed;
};

static long dentry_walk_cb(__u32 depth, void *data)
{
	struct dentry_walk_ctx *w = data;
	struct dentry *cur = w->cur;
	struct dentry *parent;
	unsigned int d_flags;
	__u32 step_out;
	__u8 step_cls;

	if (!cur || !w->scratch) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}

	d_flags = BPF_CORE_READ(cur, d_flags);
	parent = BPF_CORE_READ(cur, d_parent);
	if (!parent) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}
	if (parent == cur) {
		struct super_block *sb = BPF_CORE_READ(cur, d_sb);
		unsigned long s_flags = sb ? BPF_CORE_READ(sb, s_flags) : 0;
		struct dentry *s_root = sb ? BPF_CORE_READ(sb, s_root) : NULL;

		if (s_flags & SB_KERNMOUNT) {
			w->completed = true;
			w->result = PATH_CLASS_ALLOW;
			return 1;
		}
		if ((d_flags & DCACHE_DISCONNECTED) || (s_root && cur != s_root)) {
			w->result = PATH_CLASS_UNRESOLVED;
			return 1;
		}
		if (w->core_state == 2) {
			/* /system/.core at the root of the /data filesystem. */
			w->result = PATH_CLASS_DENY_HIDDEN;
			return 1;
		}
		if (w->selinux_state == 3) {
			w->result = PATH_CLASS_DENY_SELINUX;
			return 1;
		}
		w->completed = true;
		w->result = PATH_CLASS_ALLOW;
		return 1;
	}
	if (d_flags & DCACHE_DISCONNECTED) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}

	if (!read_dentry_component(cur, w->scratch)) {
		w->result = PATH_CLASS_UNRESOLVED;
		return 1;
	}
	if (w->is_tmpfs && dentry_is_overlay_staging_dir_tmpfs(cur)) {
		if (depth == 0) {
			w->result = PATH_CLASS_DENY_HIDDEN;
			return 1;
		}
		/* Descendant of staging overlay.d in inode_permission/inode_readlink
		 * (no vfsmount): direct traversal is blocked by 0700 DAC + depth==0
		 * denial on persist_staging/overlay.d + mount-aware file_open/getattr,
		 * so descendants are only reachable through public bind mounts. */
		w->completed = true;
		w->result = PATH_CLASS_ALLOW;
		return 1;
	}
	step_out = xenoid_classify_path_step(((__u32)w->sock_child << 16) |
					     ((__u32)w->core_state << 8) |
					     (__u32)w->selinux_state);
	step_cls = (__u8)(step_out >> 24);
	if (step_cls != PATH_CLASS_ALLOW) {
		w->result = step_cls;
		return 1;
	}
	w->sock_child = (__u8)((step_out >> 16) & 0xff);
	w->core_state = (__u8)((step_out >> 8) & 0xff);
	w->selinux_state = (__u8)(step_out & 0xff);
	w->cur = parent;
	return 0;
}

static __noinline int classify_dentry_chain(struct dentry *dentry)
{
	__u32 key = 0;
	struct path_scratch_buf *scratch;
	struct dentry_walk_ctx w;
	long loops;

	if (!dentry)
		return PATH_CLASS_UNRESOLVED;
	if (dentry_is_kernel_memfd(dentry, NULL))
		return PATH_CLASS_ALLOW;
	scratch = bpf_map_lookup_elem(&path_scratch, &key);
	if (!scratch)
		return PATH_CLASS_UNRESOLVED;

	{
		struct super_block *sb = BPF_CORE_READ(dentry, d_sb);
		w.is_tmpfs = sb && BPF_CORE_READ(sb, s_magic) == XENOID_TMPFS_MAGIC;
	}
	w.cur = dentry;
	w.scratch = scratch;
	w.selinux_state = 0;
	w.core_state = 0;
	w.sock_child = 0;
	w.result = PATH_CLASS_ALLOW;
	w.completed = false;

	loops = bpf_loop(MAX_DENTRY_WALK_STEPS, dentry_walk_cb, &w, 0);
	if (loops < 0)
		return PATH_CLASS_UNRESOLVED;
	if (w.result != PATH_CLASS_ALLOW)
		return w.result;
	if (!w.completed)
		return PATH_CLASS_UNRESOLVED;
	return PATH_CLASS_ALLOW;
}
static __always_inline unsigned long inode_sb_magic(struct inode *inode)
{
	struct super_block *sb;

	if (!inode)
		return 0;
	sb = BPF_CORE_READ(inode, i_sb);
	return sb ? BPF_CORE_READ(sb, s_magic) : 0;
}

static __always_inline bool magic_is_restricted_kernel_fs(unsigned long magic)
{
	return magic == XENOID_CGROUP2_SUPER_MAGIC ||
	       magic == XENOID_CGROUP_SUPER_MAGIC ||
	       magic == XENOID_BPF_FS_MAGIC;
}

/* Single kernfs walk for sysfs inodes: classifies SELinux control subtree
 * (depth < 8) with precedence over /sys/fs descendants so getattr/permission
 * retain metadata visibility on /sys/fs/selinux while denying /sys/fs/ext4 etc. */
static __noinline int classify_sysfs_inode(struct inode *inode)
{
	struct kernfs_node *node;
	struct kernfs_node *parent;
	struct kernfs_node *grandparent;
	const char *name;
	int i;

	if (!inode)
		return SYSFS_CLASS_ALLOW;
	node = BPF_CORE_READ(inode, i_private);
#pragma unroll
	for (i = 0; i < 12; i++) {
		if (!node)
			return SYSFS_CLASS_ALLOW;
		name = BPF_CORE_READ(node, name);
		if (i < 8 && name_is(name, "selinux", 7))
			return SYSFS_CLASS_SELINUX;
		parent = BPF_CORE_READ(node, parent);
		if (!parent || parent == node)
			return SYSFS_CLASS_ALLOW;
		grandparent = BPF_CORE_READ(parent, parent);
		if (!grandparent) {
			/* Keep exact /sys/fs root traversable (i == 0); deny
			 * all non-selinux descendants of /sys/fs. */
			if (i == 0)
				return SYSFS_CLASS_ALLOW;
			return name_is(name, "fs", 2) ? SYSFS_CLASS_FS_SUBTREE
						      : SYSFS_CLASS_ALLOW;
		}
		node = parent;
	}
	return SYSFS_CLASS_ALLOW;
}

static __always_inline struct dentry *inode_first_dentry(struct inode *inode)
{
	struct hlist_node *first;
	unsigned long alias_off;

	if (!inode)
		return NULL;
	first = BPF_CORE_READ(inode, i_dentry.first);
	if (!first)
		return NULL;
	alias_off = bpf_core_field_offset(struct dentry, d_u.d_alias);
	return (struct dentry *)((char *)first - alias_off);
}

/* Match resolved procfs /proc/version (direct proc_dir_entry child of
 * proc_root named "version"), checking s_magic == PROC_SUPER_MAGIC directly. */
static __always_inline bool proc_pde_is_version(struct proc_dir_entry *pde)
{
	struct proc_dir_entry *parent;
	struct proc_dir_entry *grandparent;
	const char *name;

	if (!pde || BPF_CORE_READ(pde, namelen) != 7)
		return false;
	name = BPF_CORE_READ(pde, name);
	if (!name_is(name, "version", 7))
		return false;
	parent = BPF_CORE_READ(pde, parent);
	if (!parent || parent == pde)
		return false;
	grandparent = BPF_CORE_READ(parent, parent);
	return grandparent == parent;
}

static __always_inline bool inode_is_proc_version_fast(struct inode *inode)
{
	struct proc_inode *pi;
	struct proc_dir_entry *pde;
	unsigned long vfs_off;

	if (inode_sb_magic(inode) != XENOID_PROC_SUPER_MAGIC)
		return false;
	vfs_off = bpf_core_field_offset(struct proc_inode, vfs_inode);
	pi = (struct proc_inode *)((char *)inode - vfs_off);
	pde = BPF_CORE_READ(pi, pde);
	return proc_pde_is_version(pde);
}

/* Single procfs classifier for inodes already known to have PROC_SUPER_MAGIC.
 * check_net: include /proc/net & /proc/<pid>/net (true for open & rw-perm).
 * check_version: include /proc/version (true for open, getattr, rw-perm). */
static __noinline bool classify_proc_inode_denied(struct inode *inode,
						  struct dentry *dentry,
						  bool check_net,
						  bool check_version)
{
	struct proc_inode *pi;
	struct proc_dir_entry *pde;
	struct proc_dir_entry *cur;
	struct proc_dir_entry *parent;
	struct proc_dir_entry *grandparent;
	const char *name;
	__u8 namelen;
	__u16 mode;
	unsigned long vfs_off;
	int i;

	if (!inode)
		return false;
	vfs_off = bpf_core_field_offset(struct proc_inode, vfs_inode);
	pi = (struct proc_inode *)((char *)inode - vfs_off);
	pde = BPF_CORE_READ(pi, pde);
	if (pde) {
		if (check_version && proc_pde_is_version(pde))
			return true;
		/* Walk leaf -> proc_root once: direct child "fs" (any depth >= 0)
		 * or ancestor (depth >= 1) "net" with mode S_IFMT==0 (net->proc_net). */
		cur = pde;
#pragma unroll
		for (i = 0; i < 13; i++) {
			if (!cur)
				return false;
			parent = BPF_CORE_READ(cur, parent);
			if (!parent || parent == cur)
				return false;
			grandparent = BPF_CORE_READ(parent, parent);
			if (grandparent == parent) {
				namelen = BPF_CORE_READ(cur, namelen);
				name = BPF_CORE_READ(cur, name);
				if (i < 12 && namelen == 2 && name_is(name, "fs", 2))
					return true;
				if (check_net && i > 0 && namelen == 3) {
					mode = BPF_CORE_READ(cur, mode);
					if ((mode & S_IFMT) == 0 && name_is(name, "net", 3))
						return true;
				}
				return false;
			}
			cur = parent;
		}
		return false;
	}

	if (!check_net)
		return false;
	/* /proc/<pid>/net or /proc/<pid>/task/<tid>/net directory itself. */
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFDIR)
		return false;
	if (!BPF_CORE_READ(pi, pid) || BPF_CORE_READ(pi, ns_ops))
		return false;
	if (!dentry)
		dentry = inode_first_dentry(inode);
	if (!dentry)
		return false;
	{
		const unsigned char *dname_ptr = BPF_CORE_READ(dentry, d_name.name);
		struct dentry *parent_d = BPF_CORE_READ(dentry, d_parent);
		const unsigned char *pname_ptr = parent_d ? BPF_CORE_READ(parent_d, d_name.name) : NULL;
		char dname[8] = {};
		char pchar = 0;

		if (!dname_ptr || !pname_ptr)
			return false;
		if (bpf_probe_read_kernel_str(dname, sizeof(dname), dname_ptr) <= 0)
			return false;
		if (!str_eq_len(dname, "net", 3))
			return false;
		if (bpf_probe_read_kernel(&pchar, sizeof(pchar), pname_ptr) < 0)
			return false;
		return pchar >= '0' && pchar <= '9';
	}
}

/* Match bind-mounted /proc/version (e.g. tmpfs overlay.d/version mounted over
 * procfs /proc/version). Fast-exits in 2 loads when dentry != mnt_root. */
static __noinline bool path_mount_is_proc_version(struct vfsmount *vfsmnt,
						  struct dentry *dentry)
{
	struct mount *mnt;
	int i;

	if (!vfsmnt || !dentry)
		return false;
	mnt = vfsmount_to_mount(vfsmnt);
#pragma unroll
	for (i = 0; i < 4; i++) {
		struct dentry *mnt_root;
		struct dentry *mp;
		struct mount *parent_mnt;
		struct inode *mp_inode;

		if (!mnt)
			return false;
		mnt_root = BPF_CORE_READ(mnt, mnt.mnt_root);
		if (!mnt_root || dentry != mnt_root)
			return false;
		parent_mnt = BPF_CORE_READ(mnt, mnt_parent);
		if (!parent_mnt || parent_mnt == mnt)
			return false;
		mp = BPF_CORE_READ(mnt, mnt_mountpoint);
		if (!mp)
			return false;
		mp_inode = BPF_CORE_READ(mp, d_inode);
		if (inode_is_proc_version_fast(mp_inode))
			return true;
		dentry = mp;
		mnt = parent_mnt;
	}
	return false;
}

/* Fallback for inode_permission (which has no vfsmount) when /proc/version is
 * served via the staging tmpfs bind mount (overlay.d/version). Caller verified
 * TMPFS_MAGIC. */
static __always_inline bool dentry_is_overlay_proc_version_tmpfs(struct dentry *dentry)
{
	struct dentry *parent;
	const unsigned char *name_ptr;

	if (!dentry || BPF_CORE_READ(dentry, d_name.len) != 7)
		return false;
	parent = BPF_CORE_READ(dentry, d_parent);
	if (!parent || parent == dentry)
		return false;
	if (!dentry_is_overlay_staging_dir_tmpfs(parent))
		return false;
	name_ptr = BPF_CORE_READ(dentry, d_name.name);
	return name_is((const char *)name_ptr, "version", 7);
}

SEC("lsm/file_open")
int BPF_PROG(xenoid_lsm_file_open, struct file *file, int ret)
{
	int role;
	struct dentry *dentry;
	struct vfsmount *vfsmnt;
	struct inode *inode;
	struct path_scratch_buf *scratch;
	unsigned long magic;
	__u32 key = 0;
	unsigned int d_flags;
	long n;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!file) {
		bump_deny();
		return -EACCES;
	}

	dentry = BPF_CORE_READ(file, f_path.dentry);
	vfsmnt = BPF_CORE_READ(file, f_path.mnt);
	if (!dentry || !vfsmnt) {
		bump_deny();
		return -EACCES;
	}
	if (dentry_is_kernel_memfd(dentry, vfsmnt))
		return 0;

	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		inode = BPF_CORE_READ(dentry, d_inode);
	magic = inode_sb_magic(inode);
	if (magic == XENOID_SELINUX_MAGIC || magic_is_restricted_kernel_fs(magic)) {
		bump_deny();
		return -EACCES;
	}
	if (magic == XENOID_SYSFS_MAGIC) {
		if (classify_sysfs_inode(inode) != SYSFS_CLASS_ALLOW) {
			bump_deny();
			return -EACCES;
		}
	} else if (magic == XENOID_PROC_SUPER_MAGIC) {
		if (classify_proc_inode_denied(inode, dentry, true, true)) {
			bump_deny();
			return -EACCES;
		}
	} else if (dentry == BPF_CORE_READ(vfsmnt, mnt_root) &&
		   path_mount_is_proc_version(vfsmnt, dentry)) {
		bump_deny();
		return -EACCES;
	}

	scratch = bpf_map_lookup_elem(&path_scratch, &key);
	if (!scratch) {
		bump_deny();
		return -EACCES;
	}

	d_flags = BPF_CORE_READ(dentry, d_flags);
	if (!(d_flags & DCACHE_DISCONNECTED)) {
		n = bpf_d_path(&file->f_path, scratch->path, PATH_BUF_MAX);
		if (n > 0 && n <= PATH_BUF_MAX) {
			if (!scan_path_scratch(scratch)) {
				bump_deny();
				return -EACCES;
			}
			if (scratch->selinux) {
				bump_deny();
				return -EACCES;
			}
			if (scratch->hidden) {
				bump_deny();
				return -ENOENT;
			}
			return 0;
		}
	}

	cls = classify_vfs_path(vfsmnt, dentry);
	if (cls == PATH_CLASS_ALLOW)
		return 0;
	bump_deny();
	if (cls == PATH_CLASS_DENY_HIDDEN)
		return -ENOENT;
	return -EACCES;
}

SEC("lsm/inode_getattr")
int BPF_PROG(xenoid_lsm_inode_getattr, const struct path *path, int ret)
{
	int role;
	struct dentry *dentry;
	struct vfsmount *vfsmnt;
	struct inode *inode;
	struct path_scratch_buf *scratch;
	unsigned long magic;
	__u32 key = 0;
	unsigned int d_flags;
	long n;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!path) {
		bump_deny();
		return -EACCES;
	}

	dentry = BPF_CORE_READ(path, dentry);
	vfsmnt = BPF_CORE_READ(path, mnt);
	if (!dentry || !vfsmnt) {
		bump_deny();
		return -EACCES;
	}
	if (dentry_is_kernel_memfd(dentry, vfsmnt))
		return 0;

	inode = BPF_CORE_READ(dentry, d_inode);
	magic = inode_sb_magic(inode);
	if (magic == XENOID_SELINUX_MAGIC)
		return 0;
	if (magic_is_restricted_kernel_fs(magic)) {
		bump_deny();
		return -EACCES;
	}
	if (magic == XENOID_SYSFS_MAGIC) {
		int sc = classify_sysfs_inode(inode);

		if (sc == SYSFS_CLASS_SELINUX)
			return 0;
		if (sc == SYSFS_CLASS_FS_SUBTREE) {
			bump_deny();
			return -EACCES;
		}
	} else if (magic == XENOID_PROC_SUPER_MAGIC) {
		if (classify_proc_inode_denied(inode, dentry, false, true)) {
			bump_deny();
			return -EACCES;
		}
	} else if (dentry == BPF_CORE_READ(vfsmnt, mnt_root) &&
		   path_mount_is_proc_version(vfsmnt, dentry)) {
		bump_deny();
		return -EACCES;
	}

	scratch = bpf_map_lookup_elem(&path_scratch, &key);
	if (!scratch) {
		bump_deny();
		return -EACCES;
	}

	d_flags = BPF_CORE_READ(dentry, d_flags);
	if (!(d_flags & DCACHE_DISCONNECTED)) {
		n = bpf_d_path((struct path *)path, scratch->path, PATH_BUF_MAX);
		if (n > 0 && n <= PATH_BUF_MAX) {
			if (!scan_path_scratch(scratch)) {
				bump_deny();
				return -EACCES;
			}
			if (scratch->selinux)
				return 0;
			if (scratch->hidden) {
				bump_deny();
				return -ENOENT;
			}
			return 0;
		}
	}

	cls = classify_vfs_path(vfsmnt, dentry);
	if (cls == PATH_CLASS_ALLOW || cls == PATH_CLASS_DENY_SELINUX)
		return 0;
	bump_deny();
	if (cls == PATH_CLASS_DENY_HIDDEN)
		return -ENOENT;
	return -EACCES;
}

SEC("lsm/inode_permission")
int BPF_PROG(xenoid_lsm_inode_permission, struct inode *inode, int mask, int ret)
{
	int role;
	struct dentry *dentry;
	unsigned long magic;
	bool rw;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!inode) {
		if (mask & MAY_NOT_BLOCK)
			return -ECHILD;
		bump_deny();
		return -EACCES;
	}

	magic = inode_sb_magic(inode);
	rw = (mask & (MAY_READ | MAY_WRITE)) != 0;
	if (magic == XENOID_SELINUX_MAGIC) {
		if (rw) {
			bump_deny();
			return -EACCES;
		}
		return 0;
	}
	if (magic_is_restricted_kernel_fs(magic)) {
		bump_deny();
		return -EACCES;
	}
	if (magic == XENOID_SYSFS_MAGIC) {
		int sc = classify_sysfs_inode(inode);

		if (sc == SYSFS_CLASS_SELINUX) {
			if (rw) {
				bump_deny();
				return -EACCES;
			}
			return 0;
		}
		if (sc == SYSFS_CLASS_FS_SUBTREE) {
			bump_deny();
			return -EACCES;
		}
	}

	dentry = inode_first_dentry(inode);
	if (!dentry) {
		struct super_block *sb = BPF_CORE_READ(inode, i_sb);
		unsigned long s_flags = sb ? BPF_CORE_READ(sb, s_flags) : 0;

		if (s_flags & SB_KERNMOUNT)
			return 0;
		if (mask & MAY_NOT_BLOCK)
			return -ECHILD;
		bump_deny();
		return -EACCES;
	}
	if (dentry_is_kernel_memfd(dentry, NULL))
		return 0;
	if (magic == XENOID_PROC_SUPER_MAGIC) {
		if (classify_proc_inode_denied(inode, dentry, rw, rw)) {
			bump_deny();
			return -EACCES;
		}
	} else if (rw && magic == XENOID_TMPFS_MAGIC &&
		   dentry_is_overlay_proc_version_tmpfs(dentry)) {
		bump_deny();
		return -EACCES;
	}

	cls = classify_dentry_chain(dentry);
	if (cls == PATH_CLASS_ALLOW)
		return 0;
	if (cls == PATH_CLASS_DENY_HIDDEN) {
		bump_deny();
		return -ENOENT;
	}
	if (cls == PATH_CLASS_DENY_SELINUX) {
		if (rw) {
			bump_deny();
			return -EACCES;
		}
		return 0;
	}
	if (mask & MAY_NOT_BLOCK)
		return -ECHILD;
	bump_deny();
	return -EACCES;
}

SEC("lsm/inode_readlink")
int BPF_PROG(xenoid_lsm_inode_readlink, struct dentry *dentry, int ret)
{
	int role;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!dentry) {
		bump_deny();
		return -EACCES;
	}
	cls = classify_dentry_chain(dentry);
	if (cls == PATH_CLASS_ALLOW || cls == PATH_CLASS_DENY_SELINUX)
		return 0;
	bump_deny();
	if (cls == PATH_CLASS_DENY_HIDDEN)
		return -ENOENT;
	return -EACCES;
}

/* AOSP 13 app_neverallows.te: only NETLINK_ROUTE (netlink_route_socket) is
 * available to unprivileged apps (netdomain). NETLINK_SOCK_DIAG in particular
 * is neverallowed for untrusted_app_all because it enumerates the UID owning
 * every socket, including the hidden daemon UID. */
SEC("lsm/socket_create")
int BPF_PROG(xenoid_lsm_socket_create, int family, int type, int protocol,
	     int kern, int ret)
{
	int role;

	(void)type;
	if (ret != 0)
		return ret;
	if (kern || family == AF_UNIX)
		return 0;
	role = current_app_role();
	if (role == ROLE_ISOLATED_APP) {
		bump_deny();
		return -EACCES;
	}
	if (role == ROLE_ORDINARY_APP && family == AF_NETLINK &&
	    protocol != NETLINK_ROUTE) {
		bump_deny();
		return -EACCES;
	}
	return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(xenoid_lsm_ptrace_access_check, struct task_struct *child,
	     unsigned int mode, int ret)
{
	(void)child;
	(void)mode;
	if (ret != 0)
		return ret;
	if (current_app_role() != ROLE_ISOLATED_APP)
		return 0;
	bump_deny();
	return -EPERM;
}

SEC("lsm/path_unlink")
int BPF_PROG(xenoid_lsm_path_unlink, const struct path *dir,
	     struct dentry *dentry, int ret)
{
	int role;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!dir || !dentry) {
		bump_deny();
		return -EACCES;
	}
	cls = classify_vfs_path(BPF_CORE_READ(dir, mnt), dentry);
	if (cls == PATH_CLASS_ALLOW)
		return 0;
	bump_deny();
	if (cls == PATH_CLASS_DENY_HIDDEN)
		return -ENOENT;
	return -EACCES;
}

SEC("lsm/path_rmdir")
int BPF_PROG(xenoid_lsm_path_rmdir, const struct path *dir,
	     struct dentry *dentry, int ret)
{
	int role;
	int cls;

	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!dir || !dentry) {
		bump_deny();
		return -EACCES;
	}
	cls = classify_vfs_path(BPF_CORE_READ(dir, mnt), dentry);
	if (cls == PATH_CLASS_ALLOW)
		return 0;
	bump_deny();
	if (cls == PATH_CLASS_DENY_HIDDEN)
		return -ENOENT;
	return -EACCES;
}

SEC("lsm/path_rename")
int BPF_PROG(xenoid_lsm_path_rename, const struct path *old_dir,
	     struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry, unsigned int flags, int ret)
{
	int role;
	int cls;

	(void)flags;
	if (ret != 0)
		return ret;
	role = current_app_role();
	if (role == ROLE_PRIVILEGED)
		return 0;
	if (!old_dir || !old_dentry || !new_dir || !new_dentry) {
		bump_deny();
		return -EACCES;
	}
	cls = classify_vfs_path(BPF_CORE_READ(old_dir, mnt), old_dentry);
	if (cls != PATH_CLASS_ALLOW) {
		bump_deny();
		return cls == PATH_CLASS_DENY_HIDDEN ? -ENOENT : -EACCES;
	}
	cls = classify_vfs_path(BPF_CORE_READ(new_dir, mnt), new_dentry);
	if (cls != PATH_CLASS_ALLOW) {
		bump_deny();
		return cls == PATH_CLASS_DENY_HIDDEN ? -ENOENT : -EACCES;
	}
	return 0;
}
/* Rewrite application-visible uname fields within registered Xenoid scopes. */
struct new_utsname_spoof {
	char sysname[65];
	char nodename[65];
	char release[65];
	char version[65];
	char machine[65];
	char domainname[65];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} uname_buf SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct new_utsname_spoof);
} uname_scratch SEC(".maps");

SEC("kprobe/__arm64_sys_newuname")
int BPF_KPROBE(xenoid_k_newuname, void *pregs)
{
	int role = current_app_role();
	__u32 pid;
	__u64 b;

	if (role == ROLE_PRIVILEGED)
		return 0;
	pid = bpf_get_current_pid_tgid();
	if (bpf_probe_read_kernel(&b, sizeof(b), pregs) < 0)
		return 0;
	bpf_map_update_elem(&uname_buf, &pid, &b, BPF_ANY);
	return 0;
}

SEC("kretprobe/__arm64_sys_newuname")
int BPF_KRETPROBE(xenoid_kret_newuname, long ret)
{
	static const char k_sysname[65] = "Linux";
	static const char k_nodename[65] = "localhost";
	static const char k_release[65] = "5.10.107-android13-4-00001-g6f2c7c7f0f0e-ab9012097";
	static const char k_version[65] = "#1 SMP PREEMPT Wed Oct 5 04:00:00 UTC 2022";
	static const char k_machine[65] = "aarch64";
	__u32 pid = bpf_get_current_pid_tgid();
	__u32 zero = 0;
	__u64 *bp;
	__u64 address;
	struct new_utsname_spoof *u;
	struct task_struct *task;

	bp = bpf_map_lookup_elem(&uname_buf, &pid);
	if (!bp)
		return 0;
	address = *bp;
	bpf_map_delete_elem(&uname_buf, &pid);
	if (ret < 0)
		return 0;
	u = bpf_map_lookup_elem(&uname_scratch, &zero);
	if (!u)
		return 0;
	__builtin_memset(u, 0, sizeof(*u));
	__builtin_memcpy(u->sysname, k_sysname, sizeof(u->sysname));
	__builtin_memcpy(u->nodename, k_nodename, sizeof(u->nodename));
	__builtin_memcpy(u->release, k_release, sizeof(u->release));
	__builtin_memcpy(u->version, k_version, sizeof(u->version));
	__builtin_memcpy(u->machine, k_machine, sizeof(u->machine));
	task = (struct task_struct *)bpf_get_current_task_btf();
	if (task) {
		struct net *net = BPF_CORE_READ(task, nsproxy, net_ns);
		if (net) {
			__u64 net_cookie = BPF_CORE_READ(net, net_cookie);
			struct xenoid_runtime_scope *scope =
				bpf_map_lookup_elem(&runtime_scopes, &net_cookie);
			if (scope) {
				if (scope->uname_release[0] != 0)
					__builtin_memcpy(u->release, scope->uname_release,
							 sizeof(u->release));
				if (scope->uname_version[0] != 0)
					__builtin_memcpy(u->version, scope->uname_version,
							 sizeof(u->version));
			}
		}
	}
	bpf_probe_write_user((void *)address, u, sizeof(*u));
	return 0;
}
