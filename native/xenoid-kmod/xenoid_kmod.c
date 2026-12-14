// SPDX-License-Identifier: GPL-2.0-only
// xenoid_kmod.c — Xenoid kernel module: bottom-layer environment virtualization.
//
// Scope:
//  - iterate_dir: filter hidden directory entries before filldir actor runs
//  - procfs producers: app mount and mapping views; runtime telemetry
//  - sysinfo / statfs: kernel-buffer shaping
//  - netlink, binder, SELinux compatibility surfaces and power supply
//  - CPU accounting, process status, and scheduler affinity remain native
//
//  - File/inode/path open/getattr/permission/readlink/unlink/rename access enforcement
//    lives exclusively in BPF LSM (native/xenoid-ebpf).
// Everything is kprobe/kretprobe based: no syscall table patching or ABI hacks.
#include <linux/module.h>
#include <linux/version.h>
#include <linux/spinlock.h>

/* Several post handlers read hook/dispatcher arguments positionally from
 * pt_regs (for example vfs_getxattr/security_inode_getsecurity gained the
 * mnt_userns/mnt_idmap first parameter in 5.12). The register ordering this
 * module assumes holds from 5.12 onward; refuse to build against an older
 * kernel rather than silently misreading arguments. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
#error "xenoid_kmod requires Linux >= 5.12 (argument register layout assumption)"
#endif
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/syscalls.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/dcache.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cpumask.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/statfs.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/jiffies.h>
#include <linux/timekeeping.h>
#include <linux/time_namespace.h>
#include <linux/vmstat.h>
#include <linux/utsname.h>
#include <linux/mm.h>
#include <linux/un.h>
#include <uapi/linux/magic.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/netlink.h>
#include <linux/nsproxy.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/sock.h>
#include <linux/sysinfo.h>
#include <uapi/linux/android/binder.h>
#include "xenoid_telemetry.h"
#include "xenoid_dirent.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("xenoid");
MODULE_DESCRIPTION("xenoid bottom-layer environment virtualization");
MODULE_VERSION("0.1.0");


static uid_t current_android_appid(void)
{
    return from_kuid_munged(current_user_ns(), current_euid()) % 100000;
}

static bool current_is_isolated_android_app(void)
{
    uid_t appid = current_android_appid();
    return appid >= 90000 && appid < 100000;
}

static bool current_is_android_app(void)
{
    uid_t appid = current_android_appid();
    return appid >= 10000 && appid < 100000;
}

#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010
#endif

#define XENOID_DATA_BLOCK_SIZE 4096ULL
#define XENOID_DATA_BLOCKS 31250000ULL
#define XENOID_DATA_NAME_MAX 255ULL
#define XENOID_DATA_STATFS_FLAGS 0x426ULL

struct xenoid_statfs_net {
	u64 fsid __aligned(8);
	bool scope_registered;
	u8 soc_family;
	u32 data_dev_major;
	u32 data_dev_minor;
	spinlock_t telemetry_lock;
	u64 total_bytes;
	u64 swap_bytes;
	u32 boot_seed;
	char data_mount_source[XENOID_DATA_MOUNT_SOURCE_MAX];
	struct xenoid_memory_history memory;
	struct xenoid_battery_sample battery;
};

static unsigned int xenoid_statfs_net_id;
static bool xenoid_statfs_pernet_registered;

/* Scope every Android compatibility hook to an explicitly registered Xenoid
 * runtime network namespace. Host init_net, unregistered namespaces that happen
 * to own rmnet_data0, and unrelated containers are never matched. */
static bool net_is_xenoid_android_runtime(struct net *net)
{
    if (!net || net == &init_net || !READ_ONCE(xenoid_statfs_pernet_registered))
        return false;
    {
        struct xenoid_statfs_net *xnet = net_generic(net, xenoid_statfs_net_id);
        return xnet && READ_ONCE(xnet->scope_registered);
    }
}

static bool current_net_is_xenoid_android_runtime(void)
{
    if (!current->nsproxy)
        return false;
    return net_is_xenoid_android_runtime(current->nsproxy->net_ns);
}

static bool current_is_xenoid_android_app(void)
{
    return current_is_android_app() &&
           current_net_is_xenoid_android_runtime();
}

static int __net_init xenoid_statfs_net_init(struct net *net)
{
	struct xenoid_statfs_net *xnet = net_generic(net, xenoid_statfs_net_id);

	WRITE_ONCE(xnet->fsid, 0);
	WRITE_ONCE(xnet->scope_registered, false);
	WRITE_ONCE(xnet->soc_family, XENOID_SOC_GOOGLE_GS);
	WRITE_ONCE(xnet->data_dev_major, 0);
	WRITE_ONCE(xnet->data_dev_minor, 0);
	spin_lock_init(&xnet->telemetry_lock);
	xnet->total_bytes = XENOID_MEMORY_TOTAL_BYTES;
	xnet->boot_seed = xenoid_boot_seed(XENOID_DEFAULT_BOOT_ID);
	memset(xnet->data_mount_source, 0, sizeof(xnet->data_mount_source));
	xnet->battery = (struct xenoid_battery_sample) {
		.level = 83, .voltage_mv = 4180, .temperature_deci_c = 310,
		.status = 3, .health = 2, .present = 1,
		.charge_full_design_uah = 5003000, .charge_full_uah = 5003000,
		.charge_counter_uah = 4152490, .current_ua = -420000,
	};
	return 0;
}

static void __net_exit xenoid_statfs_net_exit(struct net *net)
{
	(void)net;
	/*
	 * Per-net generic storage is freed with its namespace and a fresh
	 * namespace always starts zeroed through ->init, so neither namespace
	 * churn nor a module reload can resurrect a stale FSID.
	 */
}

static struct pernet_operations xenoid_statfs_net_ops = {
	.init = xenoid_statfs_net_init,
	.exit = xenoid_statfs_net_exit,
	.id = &xenoid_statfs_net_id,
	.size = sizeof(struct xenoid_statfs_net),
};

static struct xenoid_statfs_net *xenoid_statfs_net_state(void)
{
	if (!READ_ONCE(xenoid_statfs_pernet_registered) || !current->nsproxy)
		return NULL;
	return net_generic(current->nsproxy->net_ns, xenoid_statfs_net_id);
}

/* One atomic profile commit keeps total RAM and the boot-dependent counters
 * coherent across the runtime's mount namespaces. State dies with its netns. */
static int telemetry_profile_set(const char *value, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	unsigned long long total, swap;
	unsigned int seed;
	unsigned long flags;
	char extra;

	(void)kp;
	if (!current_net_is_xenoid_android_runtime())
		return -EPERM;
	xnet = xenoid_statfs_net_state();
	if (!xnet)
		return -ENODEV;
	if (sscanf(value, "%u %llu %llu %c", &seed, &total, &swap, &extra) != 3 ||
	    !xenoid_memory_profile_valid(total, swap))
		return -EINVAL;
	spin_lock_irqsave(&xnet->telemetry_lock, flags);
	WRITE_ONCE(xnet->boot_seed, seed);
	xnet->total_bytes = total;
	xnet->swap_bytes = swap;
	spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
	return 0;
}

static const struct kernel_param_ops telemetry_profile_ops = {
	.set = telemetry_profile_set,
};
module_param_cb(telemetry_profile, &telemetry_profile_ops, NULL, 0200);

/* Raw and libc sysinfo both reach this kernel producer. Proc readers use the
 * same snapshot and rules, without reading staged files or user memory from a
 * probe. NR_ANON_MAPPED is an exported lock-free host VM counter. */
static void xenoid_sample_memory_state(struct xenoid_memory_sample *sample)
{
	struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
	unsigned long flags;
	u64 tick;

	spin_lock_irqsave(&xnet->telemetry_lock, flags);
	tick = get_jiffies_64() / (HZ / 4);
	if (!xnet->memory.sample.total_pages || xnet->memory.tick != tick ||
	    xnet->memory.sample.total_pages != xnet->total_bytes / XENOID_MEMORY_PAGE_BYTES ||
	    xnet->memory.sample.swap_bytes != xnet->swap_bytes) {
		u64 anon = (u64)global_node_page_state(NR_ANON_MAPPED) << PAGE_SHIFT;

		xenoid_update_memory_sample(&xnet->memory, tick,
			anon / XENOID_MEMORY_PAGE_BYTES,
			xnet->total_bytes / XENOID_MEMORY_PAGE_BYTES, xnet->swap_bytes);
	}
	*sample = xnet->memory.sample;
	spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
}

struct sysinfo_ctx {
	struct sysinfo *info;
};

static int sysinfo_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct sysinfo_ctx *ctx = (void *)ri->data;

	if (!current_net_is_xenoid_android_runtime())
		return 1;
	ctx->info = (struct sysinfo *)regs->regs[0];
	return 0;
}

static int sysinfo_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct sysinfo_ctx *ctx = (void *)ri->data;
	struct sysinfo *info = ctx->info;
	struct xenoid_memory_sample sample;

	xenoid_sample_memory_state(&sample);
	info->totalram = sample.total_pages * XENOID_MEMORY_PAGE_BYTES;
	info->freeram = sample.free_pages * XENOID_MEMORY_PAGE_BYTES;
	info->sharedram = sample.total_pages / 48 * XENOID_MEMORY_PAGE_BYTES;
	info->bufferram = sample.total_pages / 96 * XENOID_MEMORY_PAGE_BYTES;
	info->totalswap = sample.swap_bytes;
	info->freeswap = sample.swap_bytes;
	info->totalhigh = 0;
	info->freehigh = 0;
	info->procs = sample.procs;
	info->mem_unit = 1;
	return 0;
}

#define SYSINFO_PROBE(symbol) { \
	.handler = sysinfo_post, .entry_handler = sysinfo_pre, \
	.data_size = sizeof(struct sysinfo_ctx), .kp = { .symbol_name = symbol }, \
	.maxactive = 256, \
}
static struct kretprobe sysinfo_kprobes[] = {
	SYSINFO_PROBE("do_sysinfo"),
	SYSINFO_PROBE("do_sysinfo.isra.0"),
	SYSINFO_PROBE("do_sysinfo.constprop.0"),
};
#undef SYSINFO_PROBE

static int statfs_fsid_set(const char *value, const struct kernel_param *kp)
{
	unsigned long long parsed;
	struct xenoid_statfs_net *xnet;
	unsigned int i;

	(void)kp;
	if (!value || strlen(value) != 16)
		return -EINVAL;
	for (i = 0; i < 16; i++)
		if (hex_to_bin(value[i]) < 0)
			return -EINVAL;
	if (kstrtoull(value, 16, &parsed) || !parsed)
		return -EINVAL;
	if (!current_net_is_xenoid_android_runtime())
		return -EPERM;
	xnet = xenoid_statfs_net_state();
	if (!xnet)
		return -ENODEV;
	WRITE_ONCE(xnet->fsid, (u64)parsed);
	return 0;
}

static int statfs_fsid_reset_set(const char *value,
				 const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	bool reset;

	(void)kp;
	if (!value || kstrtobool(value, &reset) || !reset)
		return -EINVAL;
	if (!current_net_is_xenoid_android_runtime())
		return -EPERM;
	xnet = xenoid_statfs_net_state();
	if (!xnet)
		return -ENODEV;
	WRITE_ONCE(xnet->fsid, 0);
	return 0;
}

static int statfs_fsid_get(char *buffer, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	u64 fsid = 0;

	(void)kp;
	xnet = xenoid_statfs_net_state();
	if (xnet)
		fsid = READ_ONCE(xnet->fsid);
	return scnprintf(buffer, PAGE_SIZE, "%08x%08x",
			 (unsigned int)(fsid >> 32), (unsigned int)fsid);
}

static const struct kernel_param_ops statfs_fsid_ops = {
	.set = statfs_fsid_set,
	.get = statfs_fsid_get,
};
module_param_cb(statfs_fsid, &statfs_fsid_ops, NULL, 0600);
MODULE_PARM_DESC(statfs_fsid,
		 "Per-network-namespace /data statfs f_fsid (Xenoid runtime namespaces only)");

static const struct kernel_param_ops statfs_fsid_reset_ops = {
	.set = statfs_fsid_reset_set,
};
module_param_cb(statfs_fsid_reset, &statfs_fsid_reset_ops, NULL, 0200);
MODULE_PARM_DESC(statfs_fsid_reset,
		 "Clear /data statfs f_fsid in the caller's Xenoid network namespace");


static int runtime_scope_set(const char *value, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	const char *p;
	char first[16];
	size_t tok_len;
	bool enabled;
	bool has_soc = false;
	bool has_mount = false;
	u8 soc_family = XENOID_SOC_GOOGLE_GS;
	char mount_source[XENOID_DATA_MOUNT_SOURCE_MAX];
	unsigned long flags;

	(void)kp;
	if (!value)
		return -EINVAL;
	if (!current->nsproxy || !current->nsproxy->net_ns ||
	    current->nsproxy->net_ns == &init_net)
		return -EPERM;

	p = value;
	while (*p == ' ' || *p == '\t')
		p++;
	tok_len = 0;
	while (p[tok_len] && p[tok_len] != ' ' && p[tok_len] != '\t' &&
	       p[tok_len] != '\n' && p[tok_len] != '\r')
		tok_len++;
	if (!tok_len || tok_len >= sizeof(first))
		return -EINVAL;
	memcpy(first, p, tok_len);
	first[tok_len] = '\0';
	if (kstrtobool(first, &enabled))
		return -EINVAL;
	p += tok_len;

	memset(mount_source, 0, sizeof(mount_source));
	while (*p) {
		const char *tok;

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '\n' || *p == '\r') {
			while (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t')
				p++;
			if (*p)
				return -EINVAL;
			break;
		}
		if (!*p)
			break;
		tok = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
			p++;
		tok_len = (size_t)(p - tok);

		if (tok_len > 11 && !memcmp(tok, "soc_family=", 11)) {
			const char *val = tok + 11;
			size_t val_len = tok_len - 11;

			if (val_len == 9 && !memcmp(val, "google_gs", 9)) {
				soc_family = XENOID_SOC_GOOGLE_GS;
			} else if (val_len == 7 && !memcmp(val, "qcom_sm", 7)) {
				soc_family = XENOID_SOC_QCOM_SM;
			} else {
				return -EINVAL;
			}
			has_soc = true;
		} else if (tok_len > 18 && !memcmp(tok, "data_mount_source=", 18)) {
			const char *val = tok + 18;
			size_t val_len = tok_len - 18;

			if (!xenoid_data_mount_source_valid(val, val_len))
				return -EINVAL;
			memcpy(mount_source, val, val_len);
			mount_source[val_len] = '\0';
			has_mount = true;
		} else {
			return -EINVAL;
		}
	}

	if (!enabled && (has_soc || has_mount))
		return -EINVAL;

	xnet = xenoid_statfs_net_state();
	if (!xnet)
		return -ENODEV;

	spin_lock_irqsave(&xnet->telemetry_lock, flags);
	if (!enabled) {
		WRITE_ONCE(xnet->scope_registered, false);
		WRITE_ONCE(xnet->soc_family, XENOID_SOC_GOOGLE_GS);
		xnet->data_mount_source[0] = '\0';
	} else {
		if (has_soc)
			WRITE_ONCE(xnet->soc_family, soc_family);
		if (has_mount)
			memcpy(xnet->data_mount_source, mount_source,
			       sizeof(xnet->data_mount_source));
		WRITE_ONCE(xnet->scope_registered, true);
	}
	spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
	return 0;
}

static int runtime_scope_get(char *buffer, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	bool enabled = false;

	(void)kp;
	if (current->nsproxy && current->nsproxy->net_ns &&
	    current->nsproxy->net_ns != &init_net) {
		xnet = xenoid_statfs_net_state();
		if (xnet)
			enabled = READ_ONCE(xnet->scope_registered);
	}
	return scnprintf(buffer, PAGE_SIZE, "%u", enabled ? 1U : 0U);
}

static const struct kernel_param_ops runtime_scope_ops = {
	.set = runtime_scope_set,
	.get = runtime_scope_get,
};
module_param_cb(runtime_scope, &runtime_scope_ops, NULL, 0600);
MODULE_PARM_DESC(runtime_scope,
		 "Register/inspect Xenoid Android runtime scope for caller's non-host netns");

static int data_block_dev_set(const char *value, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	unsigned int maj, min;
	char extra;

	(void)kp;
	if (!current_net_is_xenoid_android_runtime())
		return -EPERM;
	xnet = xenoid_statfs_net_state();
	if (!xnet || !READ_ONCE(xnet->scope_registered))
		return -ENODEV;
	if (!value || sscanf(value, "%u:%u %c", &maj, &min, &extra) != 2 || !maj)
		return -EINVAL;
	WRITE_ONCE(xnet->data_dev_major, maj);
	WRITE_ONCE(xnet->data_dev_minor, min);
	return 0;
}

static int data_block_dev_get(char *buffer, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	u32 maj = 0, min = 0;

	(void)kp;
	xnet = xenoid_statfs_net_state();
	if (xnet) {
		maj = READ_ONCE(xnet->data_dev_major);
		min = READ_ONCE(xnet->data_dev_minor);
	}
	return scnprintf(buffer, PAGE_SIZE, "%u:%u", maj, min);
}

static const struct kernel_param_ops data_block_dev_ops = {
	.set = data_block_dev_set,
	.get = data_block_dev_get,
};
module_param_cb(data_block_dev, &data_block_dev_ops, NULL, 0600);
MODULE_PARM_DESC(data_block_dev,
		 "Per-network-namespace /data backing block device major:minor");
static void unregister_statfs_pernet(void)
{
	if (!xenoid_statfs_pernet_registered)
		return;
	/*
	 * The module parameter core holds kernel_param_lock() around ->set and
	 * ->get, so taking it here guarantees no contextual callback is inside
	 * net_generic() while the per-net storage ids are released. Probes are
	 * already synchronized down by the caller before this runs.
	 */
	kernel_param_lock(THIS_MODULE);
	WRITE_ONCE(xenoid_statfs_pernet_registered, false);
	kernel_param_unlock(THIS_MODULE);
	unregister_pernet_subsys(&xenoid_statfs_net_ops);
}

struct statfs_ctx {
	struct kstatfs *buf;
	bool shape;
};

static bool dentry_is_android_data(const struct dentry *dentry)
{
	const struct super_block *sb = dentry ? dentry->d_sb : NULL;
	struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();

	if (!sb || READ_ONCE(sb->s_magic) != EXT4_SUPER_MAGIC || !xnet)
		return false;
	return sb->s_dev != 0 &&
	       sb->s_dev == MKDEV(READ_ONCE(xnet->data_dev_major),
				  READ_ONCE(xnet->data_dev_minor));
}

/*
 * The live Raven data image is 31,250,000 blocks, so its divisor fits in u32.
 * Keep a bounded fallback for larger backing filesystems by reducing both
 * ratio terms before using the kernel's overflow-safe u64*u32 helper.
 */
static u64 scale_data_statfs_value(u64 value, u64 total)
{
	while (total > U32_MAX) {
		value >>= 1;
		total >>= 1;
	}
	if (!total)
		return 0;
	return mul_u64_u32_div(value, (u32)XENOID_DATA_BLOCKS, (u32)total);
}

static void shape_data_statfs(struct kstatfs *buf)
{
	u64 real_blocks = READ_ONCE(buf->f_blocks);
	u64 real_bfree;
	u64 real_bavail;
	u64 real_files;
	u64 real_ffree;

	if (!real_blocks)
		return;
	real_bfree = READ_ONCE(buf->f_bfree);
	real_bavail = READ_ONCE(buf->f_bavail);
	real_files = READ_ONCE(buf->f_files);
	real_ffree = READ_ONCE(buf->f_ffree);

	WRITE_ONCE(buf->f_type, F2FS_SUPER_MAGIC);
	WRITE_ONCE(buf->f_bsize, XENOID_DATA_BLOCK_SIZE);
	WRITE_ONCE(buf->f_blocks, XENOID_DATA_BLOCKS);
	WRITE_ONCE(buf->f_bfree,
		   scale_data_statfs_value(real_bfree, real_blocks));
	WRITE_ONCE(buf->f_bavail,
		   scale_data_statfs_value(real_bavail, real_blocks));
	WRITE_ONCE(buf->f_files,
		   scale_data_statfs_value(real_files, real_blocks));
	WRITE_ONCE(buf->f_ffree,
		   scale_data_statfs_value(real_ffree, real_blocks));
	WRITE_ONCE(buf->f_namelen, XENOID_DATA_NAME_MAX);
	WRITE_ONCE(buf->f_flags, XENOID_DATA_STATFS_FLAGS);
	{
		struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
		u64 fsid = xnet ? READ_ONCE(xnet->fsid) : 0;
		u32 val0 = (u32)(fsid >> 32);
		u32 val1 = (u32)fsid;

		if (val0 || val1) {
			WRITE_ONCE(buf->f_fsid.val[0], val0);
			WRITE_ONCE(buf->f_fsid.val[1], val1);
		}
	}
}

static bool statfs_cloned_abi;
static bool statfs_dentry_wrapper;
static bool statfs_needs_clone_success;

#define XENOID_STATFS_WRAP_SLOTS 128

struct statfs_wrap_slot {
	struct task_struct *task;
	struct kstatfs *buf;
	bool in_use;
	bool shaped;
};

struct statfs_wrap_ctx {
	struct kstatfs *buf;
	int slot;
};

static DEFINE_SPINLOCK(statfs_wrap_lock);
static struct statfs_wrap_slot statfs_wrap_slots[XENOID_STATFS_WRAP_SLOTS];

static int statfs_wrap_alloc(struct task_struct *task, struct kstatfs *buf)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&statfs_wrap_lock, flags);
	for (i = 0; i < XENOID_STATFS_WRAP_SLOTS; i++) {
		if (!statfs_wrap_slots[i].in_use) {
			statfs_wrap_slots[i].in_use = true;
			statfs_wrap_slots[i].shaped = false;
			statfs_wrap_slots[i].task = task;
			statfs_wrap_slots[i].buf = buf;
			spin_unlock_irqrestore(&statfs_wrap_lock, flags);
			return i;
		}
	}
	spin_unlock_irqrestore(&statfs_wrap_lock, flags);
	return -1;
}

static void statfs_wrap_mark_shaped(struct task_struct *task, struct kstatfs *buf)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&statfs_wrap_lock, flags);
	for (i = 0; i < XENOID_STATFS_WRAP_SLOTS; i++) {
		if (statfs_wrap_slots[i].in_use &&
		    statfs_wrap_slots[i].task == task &&
		    statfs_wrap_slots[i].buf == buf) {
			statfs_wrap_slots[i].shaped = true;
			break;
		}
	}
	spin_unlock_irqrestore(&statfs_wrap_lock, flags);
}

static bool statfs_wrap_release(int slot)
{
	unsigned long flags;
	bool shaped = false;

	if (slot < 0 || slot >= XENOID_STATFS_WRAP_SLOTS)
		return false;
	spin_lock_irqsave(&statfs_wrap_lock, flags);
	shaped = statfs_wrap_slots[slot].shaped;
	statfs_wrap_slots[slot].in_use = false;
	statfs_wrap_slots[slot].shaped = false;
	statfs_wrap_slots[slot].task = NULL;
	statfs_wrap_slots[slot].buf = NULL;
	spin_unlock_irqrestore(&statfs_wrap_lock, flags);
	return shaped;
}

static int statfs_wrap_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct statfs_wrap_ctx *ctx = (void *)ri->data;
	struct kstatfs *buf = (struct kstatfs *)regs->regs[1];
	int slot;

	if (!current_is_xenoid_android_app() || !buf)
		return 1;
	slot = statfs_wrap_alloc(current, buf);
	if (slot < 0)
		return 1;
	ctx->buf = buf;
	ctx->slot = slot;
	return 0;
}

static int statfs_wrap_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct statfs_wrap_ctx *ctx = (void *)ri->data;
	bool shaped = statfs_wrap_release(ctx->slot);

	if (shaped && ctx->buf && (long)regs_return_value(regs) == 0)
		WRITE_ONCE(ctx->buf->f_flags, XENOID_DATA_STATFS_FLAGS);
	return 0;
}

static struct kretprobe user_statfs_kp = {
	.handler = statfs_wrap_post,
	.entry_handler = statfs_wrap_pre,
	.data_size = sizeof(struct statfs_wrap_ctx),
	.kp = { .symbol_name = "user_statfs" },
	.maxactive = 256,
};

static struct kretprobe fd_statfs_kp = {
	.handler = statfs_wrap_post,
	.entry_handler = statfs_wrap_pre,
	.data_size = sizeof(struct statfs_wrap_ctx),
	.kp = { .symbol_name = "fd_statfs" },
	.maxactive = 256,
};

static int statfs_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct statfs_ctx *ctx = (void *)ri->data;
	const struct dentry *dentry;
	struct kstatfs *buf;

	if (!current_is_xenoid_android_app())
		return 1;
	buf = (struct kstatfs *)regs->regs[1];
	if (!buf)
		return 1;
	if (statfs_dentry_wrapper) {
		dentry = (const struct dentry *)regs->regs[0];
	} else if (statfs_cloned_abi) {
		const struct vfsmount *mnt = (const struct vfsmount *)regs->regs[0];
		dentry = mnt ? mnt->mnt_root : NULL;
	} else {
		const struct path *path = (const struct path *)regs->regs[0];
		dentry = path ? path->dentry : NULL;
	}
	if (!dentry_is_android_data(dentry))
		return 1;
	ctx->buf = buf;
	ctx->shape = true;
	return 0;
}

static int statfs_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct statfs_ctx *ctx = (void *)ri->data;

	if (!ctx->shape || !ctx->buf ||
	    (statfs_needs_clone_success && (long)regs_return_value(regs) != 0))
		return 0;
	shape_data_statfs(ctx->buf);
	if (statfs_dentry_wrapper)
		statfs_wrap_mark_shaped(current, ctx->buf);
	return 0;
}

static char statfs_symbol[128] = "vfs_statfs";
module_param_string(statfs_symbol, statfs_symbol, sizeof(statfs_symbol), 0444);
MODULE_PARM_DESC(statfs_symbol, "Resolved vfs_statfs implementation symbol");

static char statfs_abi[32];
module_param_string(statfs_abi, statfs_abi, sizeof(statfs_abi), 0444);
MODULE_PARM_DESC(statfs_abi, "Verified vfs_statfs argument and return layout (BTF or header-verified canonical)");

static char active_probes[256] = "security_netlink_send binder_transaction vfs_statfs iterate_dir meminfo_proc_show show_interrupts int_seq_next show_softirqs diskstats_show";
module_param_string(active_probes, active_probes, sizeof(active_probes), 0444);
MODULE_PARM_DESC(active_probes, "Actual attached kretprobe inventory");

static char deployment_digest[65];
module_param_string(deployment_digest, deployment_digest,
		    sizeof(deployment_digest), 0444);
MODULE_PARM_DESC(deployment_digest,
		 "Digest binding this loaded module to the shared protection record");

static char artifact_digest[65];
module_param_string(artifact_digest, artifact_digest,
		    sizeof(artifact_digest), 0444);
MODULE_PARM_DESC(artifact_digest,
		 "SHA-256 of the immutable module artifact loaded by the manager");


static bool lowercase_sha256_valid(const char *value)
{
	unsigned int i;

	if (strlen(value) != 64)
		return false;
	for (i = 0; i < 64; i++)
		if (!((value[i] >= '0' && value[i] <= '9') ||
		      (value[i] >= 'a' && value[i] <= 'f')))
			return false;
	return true;
}

static bool deployment_digest_valid(void)
{
	return lowercase_sha256_valid(deployment_digest) &&
	       lowercase_sha256_valid(artifact_digest);
}

static struct kretprobe statfs_kp = {
	.handler = statfs_post,
	.entry_handler = statfs_pre,
	.data_size = sizeof(struct statfs_ctx),
	.kp = { .symbol_name = statfs_symbol },
	.maxactive = 256,
};

static bool dentry_name_matches(const struct dentry *dentry, const char *name);

struct xenoid_soc_dir_context {
    struct xenoid_dir_context base;
    bool hide_gs101_power_supply;
};

static bool xenoid_is_gs101_charger(const char *name, int length)
{
    return (length == 8 && !memcmp(name, "gs101-ac", 8)) ||
           (length == 9 && !memcmp(name, "gs101-usb", 9)) ||
           (length == 14 && !memcmp(name, "gs101-wireless", 14));
}

static XENOID_DIRENT_RESULT xenoid_soc_filtered_actor(struct dir_context *context,
        const char *name, int length, loff_t offset, u64 inode, unsigned int type)
{
    struct xenoid_dir_context *base =
        container_of(context, struct xenoid_dir_context, filtered);
    struct xenoid_soc_dir_context *wrapper =
        container_of(base, struct xenoid_soc_dir_context, base);
    struct dir_context *original = base->original;
    filldir_t actor = original->actor;
    XENOID_DIRENT_RESULT result;

    if (xenoid_dirent_hidden(name, length))
        return XENOID_DIRENT_CONTINUE;
    if (wrapper->hide_gs101_power_supply &&
        xenoid_is_gs101_charger(name, length))
        return XENOID_DIRENT_CONTINUE;
    *original = *context;
    original->actor = actor;
    result = actor(original, name, length, offset, inode, type);
    *context = *original;
    context->actor = xenoid_soc_filtered_actor;
    return result;
}

/* Wrap directory production, never the filled user buffer. The callback is
 * synchronous within iterate_dir; kretprobe storage remains owned until post.
 * Root/system and unrelated Linux namespaces retain the native directory view.
 */
static int directory_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct xenoid_soc_dir_context *wrapper = (void *)ri->data;
    struct file *file = (struct file *)regs->regs[0];
    struct dir_context *original = (struct dir_context *)regs->regs[1];
    struct xenoid_statfs_net *xnet;

    if (!current_is_android_app() || !current_net_is_xenoid_android_runtime() || !original)
        return 1;
    xnet = xenoid_statfs_net_state();
    wrapper->hide_gs101_power_supply =
        xnet &&
        READ_ONCE(xnet->soc_family) == XENOID_SOC_QCOM_SM &&
        file && file->f_path.dentry &&
        dentry_name_matches(file->f_path.dentry, "power_supply");
    xenoid_dir_context_init(&wrapper->base, original);
    if (wrapper->hide_gs101_power_supply)
        wrapper->base.filtered.actor = xenoid_soc_filtered_actor;
    regs->regs[1] = (unsigned long)&wrapper->base.filtered;
    return 0;
}

static int directory_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct xenoid_soc_dir_context *wrapper = (void *)ri->data;

    xenoid_dir_context_finish(&wrapper->base);
    return 0;
}

static struct kretprobe directory_kp = {
    .handler = directory_post,
    .entry_handler = directory_pre,
    .data_size = sizeof(struct xenoid_soc_dir_context),
    .kp = { .symbol_name = "iterate_dir" },
    .maxactive = 512,
};

/* Normalize generated executable mapping labels in procfs before userspace
 * consumers copy the records. */
struct maps_seq_ctx {
    struct seq_file *seq;
    size_t count;
};

/* seq_file owns the buffer and its lock. Replace the producer record before
 * seq_read_iter copies it, including when the caller opened the file via SVC. */
static int telemetry_seq_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct maps_seq_ctx *ctx = (void *)ri->data;
	struct seq_file *seq = (struct seq_file *)regs->regs[0];

	if (!current_net_is_xenoid_android_runtime() || !seq)
		return 1;
	ctx->seq = seq;
	ctx->count = seq->count;
	return 0;
}

static void emit_meminfo_field(void *context, const char *name,
			       unsigned long long kib)
{
	seq_printf(context, "%-16s%10llu kB\n", name, kib);
}

static int meminfo_seq_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct maps_seq_ctx *ctx = (void *)ri->data;
	struct xenoid_memory_sample sample;

	ctx->seq->count = ctx->count;
	xenoid_sample_memory_state(&sample);
	xenoid_emit_meminfo(&sample, emit_meminfo_field, ctx->seq);
	return 0;
}

static void emit_irq_table(struct seq_file *seq, const struct xenoid_irq_row *rows,
			   size_t count, bool soft)
{
	struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
	u64 ms = div_u64(timens_add_boottime_ns(ktime_get_boottime_ns()), NSEC_PER_MSEC);
	u32 seed = READ_ONCE(xnet->boot_seed);
	unsigned int cpu;
	size_t i;

	seq_puts(seq, soft ? "                    " : "           ");
	for (cpu = 0; cpu < XENOID_RAVEN_CPUS; cpu++)
		seq_printf(seq, "CPU%-8u", cpu);
	seq_putc(seq, '\n');
	for (i = 0; i < count; i++) {
		seq_printf(seq, "%*s:", soft ? 12 : 4, rows[i].label);
		for (cpu = 0; cpu < XENOID_RAVEN_CPUS; cpu++)
			seq_printf(seq, " %10llu", xenoid_irq_count(&rows[i], seed, cpu, ms));
		if (rows[i].description)
			seq_printf(seq, "  %s", rows[i].description);
		seq_putc(seq, '\n');
	}
}

static int interrupts_seq_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct maps_seq_ctx *ctx = (void *)ri->data;

	ctx->seq->count = ctx->count;
	if (!ctx->seq->index) {
		struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();

		if (xnet && READ_ONCE(xnet->soc_family) == XENOID_SOC_QCOM_SM)
			emit_irq_table(ctx->seq, xenoid_qcom_sm_irqs,
				       ARRAY_SIZE(xenoid_qcom_sm_irqs), false);
		else
			emit_irq_table(ctx->seq, xenoid_gs101_irqs,
				       ARRAY_SIZE(xenoid_gs101_irqs), false);
	}
	return 0;
}

struct irq_iter_ctx {
	loff_t *pos;
};

static int interrupts_next_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct irq_iter_ctx *ctx = (void *)ri->data;

	if (!current_net_is_xenoid_android_runtime())
		return 1;
	ctx->pos = (loff_t *)regs->regs[2];
	return 0;
}

static int interrupts_next_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct irq_iter_ctx *ctx = (void *)ri->data;

	/* The synthesized table is one record. Returning EOF alone would allow
	 * the next read to start from index 1 and enumerate every real IRQ. */
	*ctx->pos = S64_MAX;
	regs_set_return_value(regs, 0);
	return 0;
}

static int softirqs_seq_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct maps_seq_ctx *ctx = (void *)ri->data;

	ctx->seq->count = ctx->count;
	emit_irq_table(ctx->seq, xenoid_gs101_softirqs, ARRAY_SIZE(xenoid_gs101_softirqs), true);
	return 0;
}

#define TELEMETRY_SEQ_PROBE(name, symbol, post) \
static struct kretprobe name = { \
	.handler = post, .entry_handler = telemetry_seq_pre, \
	.data_size = sizeof(struct maps_seq_ctx), .kp = { .symbol_name = symbol }, \
	.maxactive = 256, \
}
TELEMETRY_SEQ_PROBE(meminfo_seq_kp, "meminfo_proc_show", meminfo_seq_post);
TELEMETRY_SEQ_PROBE(interrupts_seq_kp, "show_interrupts", interrupts_seq_post);
TELEMETRY_SEQ_PROBE(softirqs_seq_kp, "show_softirqs", softirqs_seq_post);
#undef TELEMETRY_SEQ_PROBE

static struct kretprobe interrupts_next_kp = {
	.handler = interrupts_next_post,
	.entry_handler = interrupts_next_pre,
	.data_size = sizeof(struct irq_iter_ctx),
	.kp = { .symbol_name = "int_seq_next" },
	.maxactive = 256,
};

static bool bounded_has(const char *buf, size_t len, const char *needle)
{
    size_t needle_len;
    size_t i;

    if (!buf || !needle) return false;
    needle_len = strlen(needle);
    if (!needle_len || len < needle_len) return false;
    for (i = 0; i + needle_len <= len; i++)
        if (!memcmp(buf + i, needle, needle_len))
            return true;
    return false;
}
static char *bounded_find(char *buf, size_t len, const char *needle)
{
    size_t needle_len;
    size_t i;

    if (!buf || !needle) return NULL;
    needle_len = strlen(needle);
    if (!needle_len || len < needle_len) return NULL;
    for (i = 0; i + needle_len <= len; i++)
        if (!memcmp(buf + i, needle, needle_len))
            return buf + i;
    return NULL;
}

/* ART materializes part of the boot image through sealed memfds on hosts
 * without ashmem. Expose those mappings under their logical Android system
 * artifact paths rather than leaking the backing implementation. */
static size_t normalize_art_boot_memfd(char *record, size_t len)
{
    static const char prefix[] = "/memfd:/system/framework/arm64/boot-";
    static const char deleted_suffix[] = " (deleted)";
    char *path;
    char *deleted;
    size_t offset;

    path = bounded_find(record, len, prefix);
    if (!path ||
        (!bounded_has(path, len - (size_t)(path - record), ".oat (deleted)") &&
         !bounded_has(path, len - (size_t)(path - record), ".vdex (deleted)") &&
         !bounded_has(path, len - (size_t)(path - record), ".art (deleted)")))
        return len;

    offset = (size_t)(path - record);
    memmove(path, path + 7, len - offset - 7);
    len -= 7;
    deleted = bounded_find(record + offset, len - offset, deleted_suffix);
    if (!deleted)
        return len;
    offset = (size_t)(deleted - record);
    memmove(deleted, deleted + sizeof(deleted_suffix) - 1,
            len - offset - (sizeof(deleted_suffix) - 1));
    return len - (sizeof(deleted_suffix) - 1);
}


static int maps_seq_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq = (struct seq_file *)regs->regs[0];

    if (!current_is_xenoid_android_app() || !seq)
        return 1;
    ctx->seq = seq;
    ctx->count = seq->count;
    return 0;
}

static int maps_seq_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq = ctx->seq;
    char *record;
    size_t record_len;

    if (!seq || !seq->buf || seq->count <= ctx->count)
        return 0;
    record = seq->buf + ctx->count;
    record_len = seq->count - ctx->count;
    if (bounded_has(record, record_len, "[anon:swiftshader_jit]")) {
        seq->count = ctx->count;
        return 0;
    }
    record_len = normalize_art_boot_memfd(record, record_len);
    seq->count = ctx->count + record_len;
    return 0;
}

static struct kretprobe maps_seq_kp = {
    .handler = maps_seq_post,
    .entry_handler = maps_seq_pre,
    .data_size = sizeof(struct maps_seq_ctx),
    .kp = { .symbol_name = "show_map" },
    .maxactive = 256,
};

static struct kretprobe smaps_seq_kp = {
    .handler = maps_seq_post,
    .entry_handler = maps_seq_pre,
    .data_size = sizeof(struct maps_seq_ctx),
    .kp = { .symbol_name = "show_smap" },
    .maxactive = 256,
};
/* Protection files are mounted from a daemon-owned private staging tree.
 * Keep those implementation mounts out of application procfs views while
 * preserving the underlying Android partition mounts. The staged Raven
 * profile validates mountSource/filesystem against these canonical values;
 * show handlers cannot sleep to read the staged files, so use that same fixed
 * contract here and retain the live mount's IDs and device number. */
#define XENOID_DATA_MOUNT_SOURCE \
    "/dev/block/platform/14700000.ufs/by-name/userdata"
#define XENOID_DATA_MOUNT_OPTIONS \
    "rw,seclabel,nosuid,nodev,noatime"
#define XENOID_DATA_F2FS_OPTIONS \
    "discard,inlinecrypt,atgc,checkpoint_merge,reserve_root=32768," \
    "resgid=1065,fsync_mode=nobarrier"
#define XENOID_DATA_SUPER_OPTIONS \
    "rw," XENOID_DATA_F2FS_OPTIONS

static void xenoid_get_data_mount_source(char out[XENOID_DATA_MOUNT_SOURCE_MAX])
{
    struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
    unsigned long flags;

    if (xnet) {
        spin_lock_irqsave(&xnet->telemetry_lock, flags);
        if (xnet->data_mount_source[0]) {
            memcpy(out, xnet->data_mount_source, XENOID_DATA_MOUNT_SOURCE_MAX);
            out[XENOID_DATA_MOUNT_SOURCE_MAX - 1] = '\0';
            spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
            return;
        }
        spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
    }
    memcpy(out, XENOID_DATA_MOUNT_SOURCE, sizeof(XENOID_DATA_MOUNT_SOURCE));
}

struct mount_seq_ctx {
    struct seq_file *seq;
    size_t count;
    bool is_data;
    bool hide_overlay;
};

static bool mnt_root_is_internal_overlay(struct vfsmount *mnt)
{
    struct dentry *cur;
    struct super_block *sb;
    int depth;

    if (!mnt || !mnt->mnt_root)
        return false;
    cur = mnt->mnt_root;
    sb = cur->d_sb;
    /* Internal staging binds of loop0/loop1 stat/inflight over the projected
     * /sys/devices/virtual/block/sda entries must not appear as loop devices
     * in application-visible mountinfo/mounts/mountstats. */
    if (sb && sb->s_type && !strcmp(sb->s_type->name, "sysfs")) {
        struct dentry *parent;

        if (!strcmp(cur->d_name.name, "stat") ||
            !strcmp(cur->d_name.name, "inflight")) {
            parent = cur->d_parent;
            if (parent && !strncmp(parent->d_name.name, "loop", 4))
                return true;
        }
    }
    for (depth = 0; depth < 8 && cur; depth++) {
        if (dentry_name_matches(cur, "overlay.d") ||
            dentry_name_matches(cur, "persist_staging") ||
            dentry_name_matches(cur, "xenoid") ||
            dentry_name_matches(cur, ".core"))
            return true;
        if (cur == cur->d_parent || cur == cur->d_sb->s_root)
            break;
        cur = cur->d_parent;
    }
    return false;
}

static int mount_seq_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mount_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq = (struct seq_file *)regs->regs[0];
    struct vfsmount *mnt = (struct vfsmount *)regs->regs[1];

    /* Like statfs, maintenance sees the real ext4 backing filesystem. */
    if (!current_is_xenoid_android_app() || !seq)
        return 1;
    ctx->seq = seq;
    ctx->count = seq->count;
    ctx->hide_overlay = mnt_root_is_internal_overlay(mnt);
    ctx->is_data = !ctx->hide_overlay && mnt && dentry_is_android_data(mnt->mnt_root);
    return 0;
}

static bool mount_seq_record(struct mount_seq_ctx *ctx, struct pt_regs *regs,
                             struct seq_file **seq_out, char **record_out,
                             size_t *record_len_out)
{
    struct seq_file *seq = ctx->seq;
    char *record;
    size_t record_len;

    /* Keep SEQ_SKIP, errors and seq_file's buffer-growth retry intact. */
    if ((int)regs_return_value(regs) != 0 || !seq->buf ||
        seq_has_overflowed(seq) || seq->count <= ctx->count)
        return false;
    record = seq->buf + ctx->count;
    record_len = seq->count - ctx->count;
    if (ctx->hide_overlay ||
        bounded_has(record, record_len, " /overlay.d/") ||
        bounded_has(record, record_len, " /mnt/vendor/persist_staging") ||
        bounded_has(record, record_len, " /xenoid") ||
        bounded_has(record, record_len, " /data/system/.core/")) {
        seq->count = ctx->count;
        return false;
    }
    *seq_out = seq;
    *record_out = record;
    *record_len_out = record_len;
    return true;
}

static bool parse_mount_uint(const char **cursor, const char *end, u32 *value)
{
    const char *p = *cursor;
    u32 parsed = 0;

    if (p >= end || *p < '0' || *p > '9')
        return false;
    do {
        u32 digit = (u32)(*p - '0');

        if (parsed > (U32_MAX - digit) / 10U)
            return false;
        parsed = parsed * 10U + digit;
        p++;
    } while (p < end && *p >= '0' && *p <= '9');
    *cursor = p;
    *value = parsed;
    return true;
}

static bool parse_mountinfo_identity(const char *record, size_t record_len,
                                     u32 *mount_id, u32 *parent_id,
                                     u32 *dev_major, u32 *dev_minor)
{
    const char *cursor = record;
    const char *end = record + record_len;

    if (!parse_mount_uint(&cursor, end, mount_id) ||
        cursor >= end || *cursor++ != ' ' ||
        !parse_mount_uint(&cursor, end, parent_id) ||
        cursor >= end || *cursor++ != ' ' ||
        !parse_mount_uint(&cursor, end, dev_major) ||
        cursor >= end || *cursor++ != ':' ||
        !parse_mount_uint(&cursor, end, dev_minor) ||
        cursor >= end || *cursor != ' ')
        return false;
    return true;
}

static bool vfsmnt_record_is_data(const char *record, size_t record_len)
{
    const char *space = memchr(record, ' ', record_len);
    size_t remaining;

    if (!space)
        return false;
    space++;
    remaining = record_len - (size_t)(space - record);
    return remaining >= 6 && !memcmp(space, "/data ", 6);
}

static int mountinfo_seq_post(struct kretprobe_instance *ri,
                              struct pt_regs *regs)
{
    struct mount_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq;
    char *record;
    size_t record_len;
    u32 mount_id;
    u32 parent_id;
    u32 dev_major;
    u32 dev_minor;
    char mount_source[XENOID_DATA_MOUNT_SOURCE_MAX];

    if (!mount_seq_record(ctx, regs, &seq, &record, &record_len))
        return 0;
    if (!ctx->is_data || !bounded_has(record, record_len, " / /data ") ||
        !parse_mountinfo_identity(record, record_len, &mount_id, &parent_id,
                                  &dev_major, &dev_minor))
        return 0;
    xenoid_get_data_mount_source(mount_source);
    seq->count = ctx->count;
    seq_printf(seq,
        "%u %u %u:%u / /data " XENOID_DATA_MOUNT_OPTIONS
        " - f2fs %s "
        XENOID_DATA_SUPER_OPTIONS "\n",
        mount_id, parent_id, dev_major, dev_minor, mount_source);
    return 0;
}

static int mounts_seq_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mount_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq;
    char *record;
    size_t record_len;
    char mount_source[XENOID_DATA_MOUNT_SOURCE_MAX];

    if (!mount_seq_record(ctx, regs, &seq, &record, &record_len) ||
        !ctx->is_data || !vfsmnt_record_is_data(record, record_len))
        return 0;
    xenoid_get_data_mount_source(mount_source);
    seq->count = ctx->count;
    seq_printf(seq, "%s /data f2fs "
               XENOID_DATA_MOUNT_OPTIONS ","
               XENOID_DATA_F2FS_OPTIONS " 0 0\n",
               mount_source);
    return 0;
}

static int mountstats_seq_post(struct kretprobe_instance *ri,
                               struct pt_regs *regs)
{
    struct mount_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq;
    char *record;
    size_t record_len;
    char mount_source[XENOID_DATA_MOUNT_SOURCE_MAX];

    if (!mount_seq_record(ctx, regs, &seq, &record, &record_len) ||
        !ctx->is_data || !bounded_has(record, record_len, " mounted on /data "))
        return 0;
    xenoid_get_data_mount_source(mount_source);
    seq->count = ctx->count;
    seq_printf(seq, "device %s"
               " mounted on /data with fstype f2fs\n",
               mount_source);
    return 0;
}

static struct kretprobe mountinfo_seq_kp = {
    .handler = mountinfo_seq_post,
    .entry_handler = mount_seq_pre,
    .data_size = sizeof(struct mount_seq_ctx),
    .kp = { .symbol_name = "show_mountinfo" },
    .maxactive = 256,
};

static struct kretprobe mounts_seq_kp = {
    .handler = mounts_seq_post,
    .entry_handler = mount_seq_pre,
    .data_size = sizeof(struct mount_seq_ctx),
    .kp = { .symbol_name = "show_vfsmnt" },
    .maxactive = 256,
};

static struct kretprobe mountstats_seq_kp = {
    .handler = mountstats_seq_post,
    .entry_handler = mount_seq_pre,
    .data_size = sizeof(struct mount_seq_ctx),
    .kp = { .symbol_name = "show_vfsstat" },
    .maxactive = 256,
};

/* Live /proc/diskstats scoping: expose only this runtime's backing /data block
 * device as "sda" with real kernel I/O counters, hiding host/sibling disks. */
static int diskstats_seq_post(struct kretprobe_instance *ri,
                              struct pt_regs *regs)
{
    struct maps_seq_ctx *ctx = (void *)ri->data;
    struct seq_file *seq = ctx->seq;
    struct xenoid_statfs_net *xnet;
    char *record, *end, *p, *name_start, *name_end;
    u32 want_maj, want_min, rec_maj, rec_min;
    size_t old_len, tail;

    (void)regs;
    if (!seq || !seq->buf || seq->count <= ctx->count)
        return 0;
    xnet = xenoid_statfs_net_state();
    if (!xnet)
        return 0;
    want_maj = READ_ONCE(xnet->data_dev_major);
    want_min = READ_ONCE(xnet->data_dev_minor);
    if (!want_maj)
        return 0;

    record = seq->buf + ctx->count;
    end = seq->buf + seq->count;
    p = record;
    while (p < end && *p == ' ')
        p++;
    if (!parse_mount_uint((const char **)&p, end, &rec_maj))
        goto drop;
    while (p < end && *p == ' ')
        p++;
    if (!parse_mount_uint((const char **)&p, end, &rec_min))
        goto drop;
    if (rec_maj != want_maj || rec_min != want_min)
        goto drop;
    while (p < end && *p == ' ')
        p++;
    name_start = p;
    while (p < end && *p != ' ' && *p != '\n')
        p++;
    name_end = p;
    old_len = (size_t)(name_end - name_start);
    if (old_len == 0)
        return 0;
    if (old_len >= 3) {
        tail = (size_t)(end - name_end);
        memcpy(name_start, "sda", 3);
        if (old_len > 3) {
            memmove(name_start + 3, name_end, tail);
            seq->count -= (old_len - 3);
        }
    }
    return 0;
drop:
    seq->count = ctx->count;
    return 0;
}

static struct kretprobe diskstats_seq_kp = {
    .handler = diskstats_seq_post,
    .entry_handler = telemetry_seq_pre,
    .data_size = sizeof(struct maps_seq_ctx),
    .kp = { .symbol_name = "diskstats_show" },
    .maxactive = 256,
};




/* Synthesize Android SELinux context surfaces when the host security module is
 * inactive. Handlers operate only on kernel buffers. */
#include <linux/cred.h>
#include <linux/uidgid.h>

static bool inode_name_matches(struct inode *inode, const char *value, bool suffix)
{
	struct dentry *d;
	size_t value_len;
	bool matches = false;

	if (!inode || !value || !spin_trylock(&inode->i_lock))
		return false;
	value_len = strlen(value);
	hlist_for_each_entry(d, &inode->i_dentry, d_u.d_alias) {
		const char *name;
		size_t name_len;

		if (!spin_trylock(&d->d_lock))
			continue;
		name = d->d_name.name;
		name_len = d->d_name.len;
		if (name && ((!suffix && name_len == value_len &&
			      !memcmp(name, value, value_len)) ||
			     (suffix && name_len >= value_len &&
			      !memcmp(name + name_len - value_len, value, value_len))))
			matches = true;
		spin_unlock(&d->d_lock);
		if (matches)
			break;
	}
	spin_unlock(&inode->i_lock);
	return matches;
}
static bool dentry_name_is_decimal(const struct dentry *d)
{
	size_t i;

	if (!d->d_name.len)
		return false;
	for (i = 0; i < d->d_name.len; i++) {
		if (d->d_name.name[i] < '0' || d->d_name.name[i] > '9')
			return false;
	}
	return true;
}

static bool dentry_name_matches(const struct dentry *dentry, const char *name)
{
	size_t length;

	if (!dentry || !dentry->d_name.name || !name)
		return false;
	length = strlen(name);
	return dentry->d_name.len == length &&
	       !memcmp(dentry->d_name.name, name, length);
}


static bool inode_has_decimal_name(struct inode *inode)
{
	struct dentry *d;
	bool matches = false;

	if (!inode || !spin_trylock(&inode->i_lock))
		return false;
	hlist_for_each_entry(d, &inode->i_dentry, d_u.d_alias) {
		bool decimal;

		if (!spin_trylock(&d->d_lock))
			continue;
		decimal = dentry_name_is_decimal(d);
		spin_unlock(&d->d_lock);
		if (decimal) {
			matches = true;
			break;
		}
	}
	spin_unlock(&inode->i_lock);
	return matches;
}

static const char *domain_for_uid(uid_t uid, char *buf, size_t buflen);


static const char *proc_label_for_inode(struct inode *inode,
					char *buf, size_t buflen)
{
	uid_t uid;

	if (inode_name_matches(inode, "attr", false) ||
	    inode_name_matches(inode, "current", false) ||
	    inode_name_matches(inode, "exec", false) ||
	    inode_name_matches(inode, "prev", false))
		return "u:object_r:proc_security:s0";
	if (inode_has_decimal_name(inode)) {
		uid = i_uid_read(inode);
		return domain_for_uid(uid, buf, buflen);
	}
	return "u:object_r:proc:s0";
}

static const char *proc_label_for_dentry(struct dentry *dentry,
					 char *buf, size_t buflen)
{
	struct inode *inode;
	uid_t uid;

	if (dentry_name_matches(dentry, "attr") ||
	    dentry_name_matches(dentry, "current") ||
	    dentry_name_matches(dentry, "exec") ||
	    dentry_name_matches(dentry, "prev"))
		return "u:object_r:proc_security:s0";
	if (dentry_name_is_decimal(dentry)) {
		inode = d_inode(dentry);
		if (!inode)
			return NULL;
		uid = i_uid_read(inode);
		return domain_for_uid(uid, buf, buflen);
	}
	return "u:object_r:proc:s0";
}

static bool inode_name_has_suffix(struct inode *inode, const char *suffix)
{
	return inode_name_matches(inode, suffix, true);
}

static bool is_android_data_apk(struct inode *inode)
{
	uid_t uid;

	if (!inode || !S_ISREG(inode->i_mode) || !inode_name_has_suffix(inode, ".apk"))
		return false;
	uid = i_uid_read(inode);
	return uid == 1000;
}

/* security_inode_getsecurity(idmap, inode, name, &buffer, alloc) */
struct igs_ctx {
	struct inode *inode;
	const char *name;
	void **buffer;
	bool alloc;
	bool android_runtime;
};
static int igs_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct igs_ctx *c = (void *)ri->data;
	const char *name = (const char *)regs->regs[2];
	void **buffer = (void **)regs->regs[3];

	if (!current_net_is_xenoid_android_runtime() || !name || !buffer ||
	    strcmp(name, "selinux") != 0)
		return 1;
	c->inode = (struct inode *)regs->regs[1];
	c->name = name;
	c->buffer = buffer;
	c->alloc = regs->regs[4] != 0;
	c->android_runtime = true;
	return 0;
}
static int igs_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct igs_ctx *c = (void *)ri->data;
	long ret = (long)(int)regs_return_value(regs);
	const char *fsname, *label = NULL;
	char tmp[64];
	size_t len;

	if (!c->android_runtime || ret >= 0 || !c->name || !c->buffer)
		return 0;
	if (strcmp(c->name, "selinux") != 0)
		return 0;
	if (!c->inode || !c->inode->i_sb || !c->inode->i_sb->s_type)
		return 0;
	fsname = c->inode->i_sb->s_type->name;
	if (!fsname)
		return 0;
	if (!strcmp(fsname, "proc"))
		label = proc_label_for_inode(c->inode, tmp, sizeof(tmp));
	else if (!strcmp(fsname, "sysfs"))
		label = "u:object_r:sysfs:s0";
	else if (is_android_data_apk(c->inode))
		label = "u:object_r:apk_data_file:s0";
	else
		return 0;
	len = strlen(label) + 1;
	if (c->alloc) {
		void *replacement = kstrdup(label, GFP_ATOMIC);
		if (!replacement)
			return 0;
		*c->buffer = replacement;
	}
	regs_set_return_value(regs, len);
	return 0;
}
static struct kretprobe igs_kp = {
	.handler = igs_post,
	.entry_handler = igs_pre,
	.data_size = sizeof(struct igs_ctx),
	.kp = { .symbol_name = "security_inode_getsecurity" },
	.maxactive = 256,
};

/* inner LSM getprocattr hook: <lsm>_getprocattr(task, name, &value) */
struct gpa_ctx {
	struct task_struct *task;
	const char *name;
	char **value;
	bool android_runtime;
};
static int gpa_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct gpa_ctx *c = (void *)ri->data;
	struct task_struct *task = (struct task_struct *)regs->regs[0];
	const char *name = (const char *)regs->regs[1];
	char **value = (char **)regs->regs[2];

	if (!current_net_is_xenoid_android_runtime() || !task || !name || !value)
		return 1;
	if (strcmp(name, "current") != 0 && strcmp(name, "prev") != 0 &&
	    strcmp(name, "exec") != 0)
		return 1;
	c->task = task;
	c->name = name;
	c->value = value;
	c->android_runtime = true;
	return 0;
}

static const char *domain_for_uid(uid_t uid, char *buf, size_t buflen)
{
	unsigned int appid;
	unsigned int userid = uid / 100000;
	unsigned int category;
	switch (uid) {
	case 0: return "u:r:init:s0";
	case 1000: return "u:r:system_server:s0";
	case 1001: return "u:r:radio:s0";
	case 1002: return "u:r:bluetooth:s0";
	case 1010: return "u:r:wifi:s0";
	case 1013: return "u:r:media:s0";
	case 1017: return "u:r:keystore:s0";
	case 1018: return "u:r:usb:s0";
	case 1019: return "u:r:drm:s0";
	case 1021: return "u:r:gps:s0";
	case 1032: return "u:r:logd:s0";
	case 1053: return "u:r:webview_zygote:s0";
	case 1068: return "u:r:statsd:s0";
	case 2000: return "u:r:shell:s0";
	case 9999: return "u:r:nobody:s0";
	default: break;
	}
	appid = uid % 100000;
	if (appid >= 90000 && appid < 100000) {
		category = appid - 90000;
		snprintf(buf, buflen, "u:r:isolated_app:s0:c%u,c%u,c%u,c%u",
			 category & 0xff, 256 + ((category >> 8) & 0xff),
			 512 + (userid & 0xff), 768 + ((userid >> 8) & 0xff));
		return buf;
	}
	if (appid >= 10000 && appid < 90000) {
		category = appid - 10000;
		snprintf(buf, buflen, "u:r:untrusted_app:s0:c%u,c%u,c%u,c%u",
			 category & 0xff, 256 + ((category >> 8) & 0xff),
			 512 + (userid & 0xff), 768 + ((userid >> 8) & 0xff));
		return buf;
	}
	return "u:r:unconfined:s0";
}

/* Normalize base-image labels before xattr values are copied to userspace.
 * Executable labels follow the caller's process domain. */
struct vfs_xattr_ctx {
	struct dentry *dentry;
	const char *name;
	void *value;
	size_t size;
	bool android_runtime;
};

static int vfs_xattr_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct vfs_xattr_ctx *c = (void *)ri->data;
	struct dentry *dentry = (struct dentry *)regs->regs[1];
	const char *name = (const char *)regs->regs[2];

	if (!current_net_is_xenoid_android_runtime() || !dentry || !name ||
	    strcmp(name, "security.selinux") != 0)
		return 1;
	c->dentry = dentry;
	c->name = name;
	c->value = (void *)regs->regs[3];
	c->size = (size_t)regs->regs[4];
	c->android_runtime = true;
	return 0;
}

static const char *data_label_for_dentry(struct dentry *dentry,
					 char *buf, size_t buflen);
static int vfs_xattr_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct vfs_xattr_ctx *c = (void *)ri->data;
	long ret = (long)(int)regs_return_value(regs);
	const char *label = NULL;
	char tmp[64];
	size_t len;

	if (!c->android_runtime || !c->dentry || !c->name ||
	    strcmp(c->name, "security.selinux") != 0)
		return 0;
	if (c->dentry->d_name.name &&
	    !strcmp(c->dentry->d_name.name, "exe")) {
		uid_t uid = from_kuid_munged(current_user_ns(), current_euid());

		label = domain_for_uid(uid, tmp, sizeof(tmp));
	} else if (ret == -ENODATA || ret == -EOPNOTSUPP) {
		char pathbuf[256];

		label = data_label_for_dentry(c->dentry, pathbuf, sizeof(pathbuf));
		if (!label)
			return 0;
	} else if (ret < 0) {
		return 0;
	} else if (c->dentry->d_sb && c->dentry->d_sb->s_type &&
		   !strcmp(c->dentry->d_sb->s_type->name, "proc")) {
		label = proc_label_for_dentry(c->dentry, tmp, sizeof(tmp));
	} else if (c->dentry->d_sb && c->dentry->d_sb->s_type &&
		   !strcmp(c->dentry->d_sb->s_type->name, "sysfs") &&
		   dentry_name_matches(c->dentry, "selinux")) {
		label = "u:object_r:selinuxfs:s0";
	}
	if (!label)
		return 0;
	/* SELinux xattrs include the trailing NUL in their byte count. Keep the
	 * size probe and an exact-sized read consistent. */
	len = strlen(label) + 1;
	if (c->value && c->size) {
		if (c->size < len) {
			regs_set_return_value(regs, -ERANGE);
			return 0;
		}
		memset(c->value, 0, c->size);
		memcpy(c->value, label, len);
	}
	regs_set_return_value(regs, len);
	return 0;
}

/* The /data volume f2fs carries no SELinux xattrs, so getxattr on an app
 * private file returns -ENODATA. Stock labels every file; detection code
 * reads the label of its own data files through /proc/self/fd/<n> and expects
 * app_data_file for private data (apk_data_file for installed APKs under
 * /data/app). Synthesize the label for the app-data shapes stock assigns it
 * to: /data/{data,user/<n>,user_de/<n>}/<pkg>[/...] and /data/app/... */
static bool path_has_component_then_boundary(const char *p)
{
	size_t n = 0;

	while (p[n] && p[n] != '/')
		n++;
	if (!n)
		return false;
	return p[n] == '\0' || p[n] == '/';
}

static const char *data_label_for_dentry(struct dentry *dentry,
					 char *buf, size_t buflen)
{
	char *path;
	const char *p;
	const char *fstype;

	if (!dentry->d_sb || !dentry->d_sb->s_type)
		return NULL;
	fstype = dentry->d_sb->s_type->name;
	if (!strcmp(fstype, "devpts"))
		return "u:object_r:pts_device:s0";
	path = dentry_path_raw(dentry, buf, buflen);
	if (IS_ERR(path))
		return NULL;
	if (!strcmp(fstype, "tmpfs")) {
		/* /dev is the only tmpfs carrying these stock device labels. */
		static const struct {
			const char *name;
			const char *label;
		} devs[] = {
			{ "/ptmx", "u:object_r:ptmx_device:s0" },
			{ "/null", "u:object_r:null_device:s0" },
			{ "/zero", "u:object_r:zero_device:s0" },
			{ "/full", "u:object_r:full_device:s0" },
			{ "/random", "u:object_r:random_device:s0" },
			{ "/urandom", "u:object_r:urandom_device:s0" },
			{ "/tty", "u:object_r:tty_device:s0" },
			{ "/console", "u:object_r:console_device:s0" },
			{ "/binder", "u:object_r:binder_device:s0" },
			{ "/hwbinder", "u:object_r:hwbinder_device:s0" },
			{ "/vndbinder", "u:object_r:vndbinder_device:s0" },
		};
		size_t i;

		for (i = 0; i < ARRAY_SIZE(devs); i++)
			if (!strcmp(path, devs[i].name))
				return devs[i].label;
		return NULL;
	}
	if (strcmp(fstype, "f2fs") && strcmp(fstype, "ext4"))
		return NULL;
	if (!strncmp(path, "/user/", 6) || !strncmp(path, "/user_de/", 9)) {
		p = strchr(path + 1, '/') + 1;
		if (*p >= '0' && *p <= '9') {
			while (*p >= '0' && *p <= '9')
				p++;
			if (*p == '/' && path_has_component_then_boundary(p + 1))
				return "u:object_r:app_data_file:s0";
		}
		return "u:object_r:system_data_file:s0";
	}
	if (!strncmp(path, "/data/", 6) &&
	    path_has_component_then_boundary(path + 6))
		return "u:object_r:app_data_file:s0";
	if (!strncmp(path, "/app/", 5)) {
		p = strchr(path + 5, '/');
		if (p && path_has_component_then_boundary(p + 1))
			return "u:object_r:apk_data_file:s0";
		return "u:object_r:apk_data_file:s0";
	}
	if (!strcmp(path, "/app"))
		return "u:object_r:apk_data_file:s0";
	/* Stock AOSP file_contexts defaults /data(/.*)? to system_data_file.
	 * Android 15/16 Zygote IsolateAppData calls getfilecon() on /data/user,
	 * /data/user_de, /data/data, and /data/misc/profiles and aborts on ENODATA. */
	return "u:object_r:system_data_file:s0";
}

static struct kretprobe vfs_xattr_kp = {
	.handler = vfs_xattr_post,
	.entry_handler = vfs_xattr_pre,
	.data_size = sizeof(struct vfs_xattr_ctx),
	.kp = { .symbol_name = "vfs_getxattr" },
	.maxactive = 256,
};

static int gpa_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct gpa_ctx *c = (void *)ri->data;
	long ret = (long)(int)regs_return_value(regs);
	char tmp[64], probe[32];
	const char *label;
	uid_t uid;
	int len;
	char *old, *newv;

	if (!c->android_runtime || !c->value || !c->task || !c->name)
		return 0;
	old = *c->value;
	if (!strcmp(c->name, "exec")) {
		if (ret > 0 && old)
			kfree(old);
		*c->value = NULL;
		regs_set_return_value(regs, 0);
		return 0;
	}
	if (strcmp(c->name, "current") && strcmp(c->name, "prev"))
		return 0;
	if (ret > 0) {
		/* an LSM answered: only override the "unconfined" fallback label */
		if (!old)
			return 0;
		memset(probe, 0, sizeof(probe));
		if (copy_from_kernel_nofault(probe, old, sizeof(probe) - 1))
			return 0;
		if (strncmp(probe, "unconfined", 10) != 0)
			return 0;
	} else if (ret == 0)
		return 0;
	/* ret < 0 (proc falls back to "unconfined") or unconfined label: synthesize */
	uid = from_kuid_munged(current_user_ns(), task_uid(c->task));
	label = domain_for_uid(uid, tmp, sizeof(tmp));
	/* attr/prev is the pre-transition domain: an app forked from a zygote
	 * keeps the zygote's domain there, not its own. Synthesize the fork
	 * parent's domain for app processes so current and prev agree with the
	 * stock transition record. */
	if (!strcmp(c->name, "prev") && uid >= 10000) {
		uid_t parent_uid;
		rcu_read_lock();
		parent_uid = c->task->real_parent ?
			from_kuid_munged(current_user_ns(),
					 task_uid(c->task->real_parent)) : (uid_t)-1;
		rcu_read_unlock();
		if (parent_uid == 0)
			label = "u:r:zygote:s0";
		else if (parent_uid == 1053)
			label = "u:r:webview_zygote:s0";
		else if (parent_uid != (uid_t)-1 && parent_uid % 100000 >= 10000)
			label = "u:r:app_zygote:s0";
	}
	len = strlen(label);
	newv = kstrdup(label, GFP_ATOMIC);
	if (!newv)
		return 0;
	if (ret > 0 && old)
		kfree(old);
	*c->value = newv;
	regs_set_return_value(regs, len);
	return 0;
}
/* Hook the inner LSM getprocattr implementation directly, never the
 * security_getprocattr dispatcher. The dispatcher signature is
 * (task, lsm|lsmid, name, value) since 5.11 and its second argument became an
 * int lsmid in 6.8, so a probe assuming (task, name, value) would read the
 * per-LSM id (for example 104 for AppArmor on /proc/<pid>/attr/apparmor/*) as
 * a char* and dereference it, panicking the engine host from any container
 * process. gpa_pre/gpa_post match the stable 3-argument inner hook
 * (task, name, value); apparmor_getprocattr is the active getprocattr hook on
 * the supported hosts, and SELinux/Smack inner hooks share the same shape if
 * ever needed. */
static struct kretprobe aa_gpa_kp = {
	.handler = gpa_post,
	.entry_handler = gpa_pre,
	.data_size = sizeof(struct gpa_ctx),
	.kp = { .symbol_name = "apparmor_getprocattr" },
	.maxactive = 256,
};

/* A real Android SELinux policy denies TIOCSTI with EACCES. Ubuntu's
 * legacy-TIOCSTI gate returns EPERM first; normalize only Xenoid Android app
 * calls so the observable ioctl result matches an enforcing Android device. */
struct tiocsti_ctx { unsigned int command; bool android_app; };
static int tiocsti_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tiocsti_ctx *c = (void *)ri->data;
	unsigned int command = (unsigned int)regs->regs[1];

	if (command != 0x5412 || !current_is_xenoid_android_app())
		return 1;
	c->command = command;
	c->android_app = true;
	return 0;
}
static int tiocsti_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tiocsti_ctx *c = (void *)ri->data;
	long ret = (long)regs_return_value(regs);

	if (c->android_app && c->command == 0x5412 &&
	    (ret == -EPERM || ret == -EIO))
		regs_set_return_value(regs, -EACCES);
	return 0;
}
static struct kretprobe tiocsti_kp = {
	.handler = tiocsti_post,
	.entry_handler = tiocsti_pre,
	.data_size = sizeof(struct tiocsti_ctx),
	.kp = { .symbol_name = "tty_ioctl" },
	.maxactive = 256,
};

/* Android 16 libcutils may issue ASHMEM_GET_SIZE (0x7704) on memfd-backed
 * shared buffers when probing ashmem compatibility. Linux memfd inodes live on
 * tmpfs (TMPFS_MAGIC) and return -ENOTTY for ashmem ioctls; return the inode's
 * byte size for Xenoid Android runtime namespaces only, keeping all other
 * ioctls on a single register-compare fast path. */
#define XENOID_ASHMEM_GET_SIZE 0x7704U
struct ashmem_ioctl_ctx { long size; };
static int ashmem_ioctl_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ashmem_ioctl_ctx *ctx;
	struct file *filp;
	struct inode *inode;
	loff_t sz;

	if ((u32)regs->regs[2] != XENOID_ASHMEM_GET_SIZE)
		return 1;
	if (!current_net_is_xenoid_android_runtime())
		return 1;
	filp = (struct file *)regs->regs[0];
	if (!filp)
		return 1;
	inode = filp->f_inode;
	if (!inode || !inode->i_sb ||
	    READ_ONCE(inode->i_sb->s_magic) != TMPFS_MAGIC)
		return 1;
	/* Restrict strictly to kernel memfd_create anonymous buffers on the
	 * internal shm_mnt (SB_KERNMOUNT), never regular files on /dev or /mnt
	 * tmpfs mounts. On Linux 6.x memfd dentries are children of shm_mnt's
	 * root dentry (so d_parent == s_root, not dentry itself). */
	if (!filp->f_path.dentry ||
	    !(READ_ONCE(inode->i_sb->s_flags) & SB_KERNMOUNT) ||
	    strncmp(filp->f_path.dentry->d_name.name, "memfd:", 6) != 0)
		return 1;
	sz = i_size_read(inode);
	if (sz < 0 || sz > INT_MAX)
		return 1;
	ctx = (struct ashmem_ioctl_ctx *)ri->data;
	ctx->size = (long)sz;
	return 0;
}
static int ashmem_ioctl_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ashmem_ioctl_ctx *ctx = (struct ashmem_ioctl_ctx *)ri->data;
	/* do_vfs_ioctl returns 32-bit int (w0 on arm64, zero-extended into x0),
	 * so sign-extend via (int) before comparing against -ENOIOCTLCMD. */
	int ret = (int)regs_return_value(regs);

	if (ret == -ENOIOCTLCMD || ret == -ENOTTY)
		regs_set_return_value(regs, ctx->size);
	return 0;
}
static struct kretprobe ashmem_ioctl_kp = {
	.handler = ashmem_ioctl_post,
	.entry_handler = ashmem_ioctl_pre,
	.data_size = sizeof(struct ashmem_ioctl_ctx),
	.kp = { .symbol_name = "do_vfs_ioctl" },
	.maxactive = 256,
};

/* Ordinary apps may create route-netlink sockets, but privileged RTM_GETLINK
 * requires the Android nlmsg_readpriv permission. Deny only that message at
 * security_netlink_send(); permitted GETADDR/GETROUTE requests and privileged
 * control paths continue to the real rtnetlink producer. */
struct netlink_send_ctx { bool deny; };
static bool skb_requests_rtm_getlink(struct sk_buff *skb)
{
	unsigned int data_len;
	unsigned char *data;

	if (!skb)
		return false;
	data_len = skb->len;
	data = skb->data;
	while (data_len >= nlmsg_total_size(0)) {
		struct nlmsghdr *nlh = (struct nlmsghdr *)data;
		unsigned int msg_len;

		if (nlh->nlmsg_len < NLMSG_HDRLEN || nlh->nlmsg_len > data_len)
			return false;
		if (nlh->nlmsg_type == RTM_GETLINK)
			return true;
		msg_len = NLMSG_ALIGN(nlh->nlmsg_len);
		if (msg_len >= data_len)
			return false;
		data_len -= msg_len;
		data += msg_len;
	}
	return false;
}
static int netlink_send_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct netlink_send_ctx *c = (void *)ri->data;
	struct sock *sk = (struct sock *)regs->regs[0];
	struct sk_buff *skb = (struct sk_buff *)regs->regs[1];

	if (!sk || sk->sk_family != AF_NETLINK ||
	    sk->sk_protocol != NETLINK_ROUTE || !current_is_android_app() ||
	    !net_is_xenoid_android_runtime(sock_net(sk)) ||
	    !skb_requests_rtm_getlink(skb))
		return 1;
	c->deny = true;
	return 0;
}
static int netlink_send_post(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct netlink_send_ctx *c = (void *)ri->data;

	if (c->deny && (long)regs_return_value(regs) == 0)
		regs_set_return_value(regs, -EACCES);
	return 0;
}
static struct kretprobe netlink_send_kp = {
	.handler = netlink_send_post,
	.entry_handler = netlink_send_pre,
	.data_size = sizeof(struct netlink_send_ctx),
	.kp = { .symbol_name = "security_netlink_send" },
	.maxactive = 256,
};

/* Binder's default onShellCommand permits only root/shell. redroid's host
 * policy does not preserve that Android boundary reliably, allowing app UIDs
 * to issue SHELL_COMMAND_TRANSACTION directly to services such as "package".
 * Change only that framework-reserved transaction code before dispatch; the
 * target then returns UNKNOWN_TRANSACTION and performs no shell command. */
#define XENOID_SHELL_COMMAND_TRANSACTION 0x5f434d44U
static int binder_transaction_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct binder_transaction_data *transaction =
		(struct binder_transaction_data *)regs->regs[2];

	if (!current_is_xenoid_android_app() || !transaction)
		return 0;
	if (READ_ONCE(transaction->code) != XENOID_SHELL_COMMAND_TRANSACTION)
		return 0;
	WRITE_ONCE(transaction->code, 0);
	return 0;
}
static struct kprobe binder_transaction_kp = {
	.pre_handler = binder_transaction_pre,
	.symbol_name = "binder_transaction",
};

/* Provide the SELinux status nodes expected by the Android framework. The
 * context node retains bounded validation for trusted diagnostics; Android
 * application opens are denied by the production eBPF policy. */
#include <linux/kobject.h>
#include <linux/kernfs.h>
static struct kobject *xenoid_selinux_kobj;
static struct kobject *xenoid_selinux_class_kobj;
static struct kobj_attribute context_attr;
static ssize_t enforce_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	return sprintf(buf, "1\n");
}
static ssize_t policyvers_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	return sprintf(buf, "33\n");
}
static ssize_t mls_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	return sprintf(buf, "1\n");
}
static ssize_t checkreqprot_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	return sprintf(buf, "0\n");
}
static bool selinux_context_authorized(const char *context)
{
	static const char * const categories[] = {
		"s0", "s0:c0", "s0:c0,c1", "s0:c0,c1,c2,c3",
		"s0:c0,c1,c2,c3,c10,c20,c30,c40",
	};
	static const char * const types[] = {
		"app_zygote", "dex2oat", "init", "isolated_app", "kernel",
		"logd", "nobody", "radio", "shell", "system_server",
		"untrusted_app", "usb", "wifi", "zygote",
	};
	static const char * const files[] = {
		"adb_data_file", "apk_data_file", "dex2oat_exec", "proc",
		"proc_process", "proc_security", "rootfs", "selinuxfs",
		"system_data_file", "system_file", "tmpfs",
	};
	char role[16];
	char type[96];
	const char *category;
	const char *cursor;
	size_t i, length;

	if (strncmp(context, "u:", 2))
		return false;
	cursor = strchr(context + 2, ':');
	if (!cursor || cursor == context + 2)
		return false;
	length = cursor - (context + 2);
	if (length >= sizeof(role))
		return false;
	memcpy(role, context + 2, length);
	role[length] = '\0';

	cursor++;
	category = strchr(cursor, ':');
	if (!category || category == cursor)
		return false;
	length = category - cursor;
	if (length >= sizeof(type))
		return false;
	memcpy(type, cursor, length);
	type[length] = '\0';
	category++;

	if (!strcmp(role, "r")) {
		for (i = 0; i < ARRAY_SIZE(types); i++) {
			if (!strcmp(type, types[i]))
				goto found;
		}
		return false;
	}
	if (strcmp(role, "object_r"))
		return false;
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		if (!strcmp(type, files[i]))
			goto found;
	}
	return false;
found:
	for (i = 0; i < ARRAY_SIZE(categories); i++) {
		if (!strcmp(category, categories[i]))
			return true;
	}
	return false;
}
static ssize_t context_store(struct kobject *kobj, struct kobj_attribute *attr,
			     const char *buf, size_t count)
{
	char context[128];
	size_t length = min(count, sizeof(context) - 1);
	bool authorized;

	if (count == 0)
		return 0;
	memcpy(context, buf, length);
	context[length] = '\0';
	strim(context);
	authorized = selinux_context_authorized(context);
	return authorized ? (ssize_t)count : -EINVAL;
}
static int selinux_context_create_file(void)
{
	int ret;

	ret = sysfs_create_file_ns(xenoid_selinux_kobj, &context_attr.attr, NULL);
	if (ret)
		return ret;
	ret = sysfs_chmod_file(xenoid_selinux_kobj, &context_attr.attr, 0666);
	if (ret)
		sysfs_remove_file_ns(xenoid_selinux_kobj, &context_attr.attr, NULL);
	return ret;
}
static void selinux_context_remove_file(void)
{
	sysfs_remove_file_ns(xenoid_selinux_kobj, &context_attr.attr, NULL);
}
static struct kobj_attribute context_attr = __ATTR_WO(context);

struct selinux_named_attr {
	struct kobj_attribute kattr;
	const char *text;
};
static ssize_t selinux_class_show(struct kobject *kobj, struct kobj_attribute *attr,
				  char *buf)
{
	struct selinux_named_attr *named =
		container_of(attr, struct selinux_named_attr, kattr);

	return sysfs_emit(buf, "%s", named->text);
}
#define SELINUX_CLASS_ATTR(_name, _text) \
	static struct selinux_named_attr selinux_attr_##_name = { \
		.kattr = { \
			.attr = { .name = __stringify(_name), .mode = 0444 }, \
			.show = selinux_class_show, \
			.store = NULL, \
		}, \
		.text = _text \
	}
SELINUX_CLASS_ATTR(search, "7\n");
SELINUX_CLASS_ATTR(open, "11\n");
SELINUX_CLASS_ATTR(read, "1\n");
SELINUX_CLASS_ATTR(write, "2\n");
SELINUX_CLASS_ATTR(execute, "4\n");
SELINUX_CLASS_ATTR(execute_no_trans, "9\n");
SELINUX_CLASS_ATTR(associate, "9\n");
SELINUX_CLASS_ATTR(setcurrent, "11\n");
SELINUX_CLASS_ATTR(execmem, "14\n");
SELINUX_CLASS_ATTR(transition, "8\n");
SELINUX_CLASS_ATTR(check_context, "7\n");
#define SELINUX_INDEX_ATTR(_name, _text) \
	static struct selinux_named_attr selinux_index_##_name = { \
		.kattr = { \
			.attr = { .name = "index", .mode = 0444 }, \
			.show = selinux_class_show, \
			.store = NULL, \
		}, \
		.text = _text \
	}
SELINUX_INDEX_ATTR(dir, "5\n");
SELINUX_INDEX_ATTR(fifo_file, "8\n");
SELINUX_INDEX_ATTR(file, "16\n");
SELINUX_INDEX_ATTR(filesystem, "32\n");
SELINUX_INDEX_ATTR(process, "51\n");
SELINUX_INDEX_ATTR(security, "58\n");
struct selinux_class_dir {
	const char *name;
	struct attribute *index;
	struct attribute **attrs;
	struct kobject *kobj;
	struct kobject *perms;
};
static struct attribute *selinux_perm_dir_attrs[] = {
	&selinux_attr_search.kattr.attr, NULL,
};
static struct attribute *selinux_perm_fifo_attrs[] = {
	&selinux_attr_open.kattr.attr, NULL,
};
static struct attribute *selinux_perm_file_attrs[] = {
	&selinux_attr_read.kattr.attr,
	&selinux_attr_write.kattr.attr,
	&selinux_attr_execute.kattr.attr,
	&selinux_attr_execute_no_trans.kattr.attr,
	NULL,
};
static struct attribute *selinux_perm_filesystem_attrs[] = {
	&selinux_attr_associate.kattr.attr, NULL,
};
static struct attribute *selinux_perm_process_attrs[] = {
	&selinux_attr_setcurrent.kattr.attr,
	&selinux_attr_execmem.kattr.attr,
	&selinux_attr_transition.kattr.attr,
	NULL,
};
static struct attribute *selinux_perm_security_attrs[] = {
	&selinux_attr_check_context.kattr.attr, NULL,
};
static struct selinux_class_dir selinux_class_dirs[] = {
	{ "dir", &selinux_index_dir.kattr.attr, selinux_perm_dir_attrs, NULL, NULL },
	{ "fifo_file", &selinux_index_fifo_file.kattr.attr, selinux_perm_fifo_attrs, NULL, NULL },
	{ "file", &selinux_index_file.kattr.attr, selinux_perm_file_attrs, NULL, NULL },
	{ "filesystem", &selinux_index_filesystem.kattr.attr, selinux_perm_filesystem_attrs, NULL, NULL },
	{ "process", &selinux_index_process.kattr.attr, selinux_perm_process_attrs, NULL, NULL },
	{ "security", &selinux_index_security.kattr.attr, selinux_perm_security_attrs, NULL, NULL },
};

/*
 * The host has no loaded SELinux policy, so this node is metadata only.
 * Production eBPF denies Android application opens with EACCES, matching
 * AOSP's untrusted_app neverallow. Trusted callers receive EOPNOTSUPP rather
 * than fabricated access-vector decisions. */
static ssize_t selinux_access_show(struct kobject *kobj,
				   struct kobj_attribute *attr, char *buf)
{
	return 0;
}
static ssize_t selinux_access_store(struct kobject *kobj,
				    struct kobj_attribute *attr,
				    const char *buf, size_t count)
{
	return -EOPNOTSUPP;
}
static struct kobj_attribute selinux_access_attr =
	__ATTR(access, 0644, selinux_access_show, selinux_access_store);
static int selinux_access_create_file(void)
{
	int ret;

	ret = sysfs_create_file_ns(xenoid_selinux_kobj,
				   &selinux_access_attr.attr, NULL);
	if (ret)
		return ret;
	ret = sysfs_chmod_file(xenoid_selinux_kobj, &selinux_access_attr.attr,
			       0666);
	if (ret)
		sysfs_remove_file_ns(xenoid_selinux_kobj,
				     &selinux_access_attr.attr, NULL);
	return ret;
}
static void selinux_access_remove_file(void)
{
	sysfs_remove_file_ns(xenoid_selinux_kobj, &selinux_access_attr.attr,
			     NULL);
}
static void selinux_class_remove_dirs(void);
static int selinux_class_create_dirs(void)
{
	unsigned int i;
	int ret;

	xenoid_selinux_class_kobj = kobject_create_and_add("class",
							 xenoid_selinux_kobj);
	if (!xenoid_selinux_class_kobj)
		return -ENOMEM;
	for (i = 0; i < ARRAY_SIZE(selinux_class_dirs); i++) {
		struct selinux_class_dir *dir = &selinux_class_dirs[i];
		struct kobject *perms;

		dir->kobj = kobject_create_and_add(dir->name,
						   xenoid_selinux_class_kobj);
		if (!dir->kobj) {
			ret = -ENOMEM;
			goto fail;
		}
		ret = sysfs_create_file(dir->kobj, dir->index);
		if (ret)
			goto fail;
		perms = kobject_create_and_add("perms", dir->kobj);
		if (!perms) {
			ret = -ENOMEM;
			goto fail;
		}
		dir->perms = perms;
		ret = sysfs_create_files(perms,
					 (const struct attribute * const *)dir->attrs);
		if (ret)
			goto fail;
	}
	return 0;

fail:
	selinux_class_remove_dirs();
	return ret;
}
static void selinux_class_remove_dirs(void)
{
	unsigned int i;

	for (i = ARRAY_SIZE(selinux_class_dirs); i > 0; i--) {
		struct selinux_class_dir *dir = &selinux_class_dirs[i - 1];

		if (!dir->kobj)
			continue;
		if (dir->perms) {
			sysfs_remove_files(dir->perms,
					   (const struct attribute * const *)dir->attrs);
			kobject_put(dir->perms);
			dir->perms = NULL;
		}
		sysfs_remove_file(dir->kobj, dir->index);
		kobject_put(dir->kobj);
		dir->kobj = NULL;
	}
	if (xenoid_selinux_class_kobj) {
		kobject_put(xenoid_selinux_class_kobj);
		xenoid_selinux_class_kobj = NULL;
	}
}
static ssize_t status_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	u32 values[5] = { 1, 0, 1, 1, 0 };

	memcpy(buf, values, sizeof(values));
	return sizeof(values);
}
static struct kobj_attribute enforce_attr = __ATTR_RO(enforce);
static struct kobj_attribute policyvers_attr = __ATTR_RO(policyvers);
static struct kobj_attribute mls_attr = __ATTR_RO(mls);
static struct kobj_attribute checkreqprot_attr = __ATTR_RO(checkreqprot);
static struct kobj_attribute status_attr = __ATTR_RO(status);
static struct attribute *xenoid_selinux_attrs[] = {
	&enforce_attr.attr,
	&policyvers_attr.attr,
	&mls_attr.attr,
	&checkreqprot_attr.attr,
	&status_attr.attr,
	NULL,
};
ATTRIBUTE_GROUPS(xenoid_selinux);

/* ------------------------------------------------------------------ */
/* Power-supply device names are registered once by the shared module. Reads
 * by the guest Health HAL or sysfs callers select their own netns sample. */
#include <linux/power_supply.h>

static int telemetry_battery_set(const char *value, const struct kernel_param *kp)
{
	struct xenoid_statfs_net *xnet;
	struct xenoid_battery_sample sample;
	unsigned long flags;
	char extra;

	(void)kp;
	if (!current_net_is_xenoid_android_runtime())
		return -EPERM;
	xnet = xenoid_statfs_net_state();
	if (!xnet)
		return -ENODEV;
	if (sscanf(value, "%d %d %d %d %d %d %d %d %d %d %d %c",
		   &sample.level, &sample.voltage_mv, &sample.temperature_deci_c,
		   &sample.status, &sample.plugged, &sample.health, &sample.present,
		   &sample.charge_full_design_uah, &sample.charge_full_uah,
		   &sample.charge_counter_uah, &sample.current_ua, &extra) != 11 ||
	    !xenoid_battery_sample_valid(&sample))
		return -EINVAL;
	spin_lock_irqsave(&xnet->telemetry_lock, flags);
	xnet->battery = sample;
	spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
	return 0;
}

static const struct kernel_param_ops telemetry_battery_ops = {
	.set = telemetry_battery_set,
};
module_param_cb(telemetry_battery, &telemetry_battery_ops, NULL, 0200);

static int xb_status(int status)
{
    switch (status) {
    case 2: return POWER_SUPPLY_STATUS_CHARGING;
    case 3: return POWER_SUPPLY_STATUS_DISCHARGING;
    case 4: return POWER_SUPPLY_STATUS_NOT_CHARGING;
    case 5: return POWER_SUPPLY_STATUS_FULL;
    default: return POWER_SUPPLY_STATUS_UNKNOWN;
    }
}

static int xb_health(int health)
{
    switch (health) {
    case 2: return POWER_SUPPLY_HEALTH_GOOD;
    case 3: return POWER_SUPPLY_HEALTH_OVERHEAT;
    case 4: return POWER_SUPPLY_HEALTH_DEAD;
    case 5: return POWER_SUPPLY_HEALTH_OVERVOLTAGE;
    case 6: return POWER_SUPPLY_HEALTH_UNSPEC_FAILURE;
    case 7: return POWER_SUPPLY_HEALTH_COLD;
    default: return POWER_SUPPLY_HEALTH_UNKNOWN;
    }
}

static enum power_supply_property xb_props[] = {
    POWER_SUPPLY_PROP_STATUS, POWER_SUPPLY_PROP_PRESENT, POWER_SUPPLY_PROP_CAPACITY,
    POWER_SUPPLY_PROP_VOLTAGE_NOW, POWER_SUPPLY_PROP_TEMP, POWER_SUPPLY_PROP_HEALTH,
    POWER_SUPPLY_PROP_TECHNOLOGY, POWER_SUPPLY_PROP_CHARGE_TYPE,
    POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN, POWER_SUPPLY_PROP_CHARGE_FULL,
    POWER_SUPPLY_PROP_CHARGE_COUNTER, POWER_SUPPLY_PROP_CURRENT_NOW,
    POWER_SUPPLY_PROP_CAPACITY_LEVEL, POWER_SUPPLY_PROP_ONLINE,
};
static int xb_get_property(struct power_supply *psy, enum power_supply_property psp,
                           union power_supply_propval *val)
{
    struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
    struct xenoid_battery_sample sample;
    unsigned long flags;

    if (!xnet || !current_net_is_xenoid_android_runtime())
        return -ENODATA;
    spin_lock_irqsave(&xnet->telemetry_lock, flags);
    sample = xnet->battery;
    spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
    switch (psp) {
    case POWER_SUPPLY_PROP_STATUS:      val->intval = xb_status(sample.status); break;
    case POWER_SUPPLY_PROP_PRESENT:     val->intval = sample.present; break;
    case POWER_SUPPLY_PROP_CAPACITY:    val->intval = sample.level; break;
    case POWER_SUPPLY_PROP_VOLTAGE_NOW: val->intval = sample.voltage_mv * 1000; break;
    case POWER_SUPPLY_PROP_TEMP:        val->intval = sample.temperature_deci_c; break;
    case POWER_SUPPLY_PROP_HEALTH:      val->intval = xb_health(sample.health); break;
    case POWER_SUPPLY_PROP_TECHNOLOGY:  val->intval = POWER_SUPPLY_TECHNOLOGY_LION; break;
    case POWER_SUPPLY_PROP_CHARGE_TYPE:
        val->intval = sample.status == 2
            ? POWER_SUPPLY_CHARGE_TYPE_STANDARD : POWER_SUPPLY_CHARGE_TYPE_UNKNOWN;
        break;
    case POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN:
        val->intval = sample.charge_full_design_uah;
        break;
    case POWER_SUPPLY_PROP_CHARGE_FULL:
        val->intval = sample.charge_full_uah;
        break;
    case POWER_SUPPLY_PROP_CHARGE_COUNTER:
        val->intval = sample.charge_counter_uah;
        break;
    case POWER_SUPPLY_PROP_CURRENT_NOW:
        val->intval = sample.current_ua;
        break;
    case POWER_SUPPLY_PROP_ONLINE:
        val->intval = sample.present;
        break;
    case POWER_SUPPLY_PROP_CAPACITY_LEVEL:
        val->intval = sample.level <= 5 ? POWER_SUPPLY_CAPACITY_LEVEL_CRITICAL :
                      sample.level <= 15 ? POWER_SUPPLY_CAPACITY_LEVEL_LOW :
                      sample.level >= 100 ? POWER_SUPPLY_CAPACITY_LEVEL_FULL :
                      sample.level >= 90 ? POWER_SUPPLY_CAPACITY_LEVEL_HIGH :
                      POWER_SUPPLY_CAPACITY_LEVEL_NORMAL;
        break;
    default: return -EINVAL;
    }
    return 0;
}
static const struct power_supply_desc xb_desc = {
    .name = "battery",
    .type = POWER_SUPPLY_TYPE_BATTERY,
    .properties = xb_props,
    .num_properties = ARRAY_SIZE(xb_props),
    .get_property = xb_get_property,
};

static enum power_supply_property charger_props[] = { POWER_SUPPLY_PROP_ONLINE };

static int xb_charger_get_property(struct power_supply *psy, enum power_supply_property psp,
                                  union power_supply_propval *val)
{
    struct xenoid_statfs_net *xnet = xenoid_statfs_net_state();
    unsigned long flags;
    int plugged = 0;

    if (psp != POWER_SUPPLY_PROP_ONLINE)
        return -EINVAL;
    if (xnet && current_net_is_xenoid_android_runtime()) {
        spin_lock_irqsave(&xnet->telemetry_lock, flags);
        plugged = xnet->battery.plugged;
        spin_unlock_irqrestore(&xnet->telemetry_lock, flags);
    }
    val->intval = plugged &&
        ((plugged == 1 && psy->desc->type == POWER_SUPPLY_TYPE_MAINS) ||
         (plugged == 2 && psy->desc->type == POWER_SUPPLY_TYPE_USB) ||
         (plugged == 4 && psy->desc->type == POWER_SUPPLY_TYPE_WIRELESS));
    return 0;
}

/* These remain present across a charge-state transition: Health discovers
 * available charger paths once at initialization. Distinct device names
 * avoid intercepting any real supplies on a Linux ARM64 host. */
#define CHARGER(name_str, supply_type) { \
    .name = name_str, .type = supply_type, .properties = charger_props, \
    .num_properties = ARRAY_SIZE(charger_props), .get_property = xb_charger_get_property, \
}
static const struct power_supply_desc xb_chargers[] = {
    CHARGER("gs101-ac", POWER_SUPPLY_TYPE_MAINS),
    CHARGER("gs101-usb", POWER_SUPPLY_TYPE_USB),
    CHARGER("gs101-wireless", POWER_SUPPLY_TYPE_WIRELESS),
};
#undef CHARGER
static struct power_supply *xb_psy;
static struct power_supply *xb_charger_devices[ARRAY_SIZE(xb_chargers)];

/* ------------------------------------------------------------------ */
/* init / exit                                                         */
/* ------------------------------------------------------------------ */
static struct kretprobe *rprobes[] = {
    &maps_seq_kp, &smaps_seq_kp,
    &mountinfo_seq_kp, &mounts_seq_kp, &mountstats_seq_kp,
    &statfs_kp,
    &meminfo_seq_kp, &interrupts_seq_kp, &interrupts_next_kp, &softirqs_seq_kp,
    &diskstats_seq_kp, &directory_kp,
};
static struct kretprobe *seclabel_rprobes[] = {
    &igs_kp, &vfs_xattr_kp, &aa_gpa_kp, &tiocsti_kp,
    &ashmem_ioctl_kp, &netlink_send_kp,
};
static unsigned int rprobes_registered;
static unsigned int seclabel_rprobes_registered;
static struct kretprobe *sysinfo_registered;
static bool user_statfs_registered;
static bool fd_statfs_registered;
static bool binder_transaction_registered;
static bool selinux_groups_registered;
static bool selinux_context_registered;
static bool selinux_access_registered;
static bool selinux_class_registered;

static void unregister_protection(void)
{
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE(xb_charger_devices); i++) {
        if (xb_charger_devices[i]) {
            power_supply_unregister(xb_charger_devices[i]);
            xb_charger_devices[i] = NULL;
        }
    }
    if (xb_psy) {
        power_supply_unregister(xb_psy);
        xb_psy = NULL;
    }
    while (rprobes_registered > 0) {
        rprobes_registered--;
        unregister_kretprobe(rprobes[rprobes_registered]);
    }
    if (fd_statfs_registered) {
        unregister_kretprobe(&fd_statfs_kp);
        fd_statfs_registered = false;
    }
    if (user_statfs_registered) {
        unregister_kretprobe(&user_statfs_kp);
        user_statfs_registered = false;
    }
    if (sysinfo_registered) {
        unregister_kretprobe(sysinfo_registered);
        sysinfo_registered = NULL;
    }
    if (binder_transaction_registered) {
        unregister_kprobe(&binder_transaction_kp);
        binder_transaction_registered = false;
    }
    while (seclabel_rprobes_registered > 0) {
        seclabel_rprobes_registered--;
        unregister_kretprobe(seclabel_rprobes[seclabel_rprobes_registered]);
    }
    if (selinux_class_registered) {
        selinux_class_remove_dirs();
        selinux_class_registered = false;
    }
    if (xenoid_selinux_kobj) {
        if (selinux_access_registered) {
            selinux_access_remove_file();
            selinux_access_registered = false;
        }
        if (selinux_context_registered) {
            selinux_context_remove_file();
            selinux_context_registered = false;
        }
        if (selinux_groups_registered) {
            sysfs_remove_groups(xenoid_selinux_kobj, xenoid_selinux_groups);
            selinux_groups_registered = false;
        }
        kobject_put(xenoid_selinux_kobj);
        xenoid_selinux_kobj = NULL;
    }
}

static int __init xenoid_kmod_init(void)
{
    unsigned int i;
    int ret;

    if (!deployment_digest_valid()) {
        pr_err("xenoid_kmod: missing or invalid shared protection digest\n");
        return -EINVAL;
    }

    ret = register_pernet_subsys(&xenoid_statfs_net_ops);
    if (ret) {
        pr_err("xenoid_kmod: required per-net statfs state failed: %d\n", ret);
        return ret;
    }
    WRITE_ONCE(xenoid_statfs_pernet_registered, true);

    for (i = 0; i < ARRAY_SIZE(seclabel_rprobes); i++) {
        ret = register_kretprobe(seclabel_rprobes[i]);
        if (ret) {
            pr_err("xenoid_kmod: required probe %s failed: %d\n",
                   seclabel_rprobes[i]->kp.symbol_name, ret);
            goto fail;
        }
        seclabel_rprobes_registered++;
    }

    ret = register_kprobe(&binder_transaction_kp);
    if (ret) {
        pr_err("xenoid_kmod: required binder probe failed: %d\n", ret);
        goto fail;
    }
    binder_transaction_registered = true;

    xenoid_selinux_kobj = kobject_create_and_add("selinux", fs_kobj);
    if (!xenoid_selinux_kobj) {
        ret = -ENOMEM;
        pr_err("xenoid_kmod: required selinux kobject failed\n");
        goto fail;
    }
    ret = sysfs_create_groups(xenoid_selinux_kobj, xenoid_selinux_groups);
    if (ret) {
        pr_err("xenoid_kmod: required selinux attributes failed: %d\n", ret);
        goto fail;
    }
    selinux_groups_registered = true;
    /* Stock selinuxfs marks enforce and checkreqprot writable for root. */
    sysfs_chmod_file(xenoid_selinux_kobj, &enforce_attr.attr, 0644);
    sysfs_chmod_file(xenoid_selinux_kobj, &checkreqprot_attr.attr, 0644);
    ret = selinux_context_create_file();
    if (ret) {
        pr_err("xenoid_kmod: required selinux context node failed: %d\n", ret);
        goto fail;
    }
    selinux_context_registered = true;
    ret = selinux_access_create_file();
    if (ret) {
        pr_err("xenoid_kmod: required selinux access node failed: %d\n", ret);
        goto fail;
    }
    selinux_access_registered = true;
    ret = selinux_class_create_dirs();
    if (ret) {
        pr_err("xenoid_kmod: required selinux class nodes failed: %d\n", ret);
        goto fail;
    }
    selinux_class_registered = true;
    BUILD_BUG_ON(!__builtin_types_compatible_p(
        typeof(vfs_statfs),
        int(const struct path *, struct kstatfs *)));
    BUILD_BUG_ON(!__builtin_types_compatible_p(
        typeof(user_statfs),
        int(const char __user *, struct kstatfs *)));
    BUILD_BUG_ON(!__builtin_types_compatible_p(
        typeof(fd_statfs),
        int(int, struct kstatfs *)));
    statfs_cloned_abi = false;
    statfs_dentry_wrapper = false;
    statfs_needs_clone_success = false;
    if (!strcmp(statfs_symbol, "statfs_by_dentry") &&
        !strcmp(statfs_abi, "dentry_wrapper_int")) {
        statfs_dentry_wrapper = true;
        statfs_needs_clone_success = true;
    } else if (strcmp(statfs_symbol, "vfs_statfs") == 0 ||
               strncmp(statfs_symbol, "vfs_statfs.", 11) == 0) {
        if (!strcmp(statfs_abi, "path_void")) {
            statfs_cloned_abi = false;
            statfs_needs_clone_success = false;
        } else if (!strcmp(statfs_abi, "path_int")) {
            statfs_cloned_abi = false;
            statfs_needs_clone_success = true;
        } else if (!strcmp(statfs_abi, "vfsmount_void")) {
            statfs_cloned_abi = true;
            statfs_needs_clone_success = false;
        } else if (!strcmp(statfs_abi, "vfsmount_int")) {
            statfs_cloned_abi = true;
            statfs_needs_clone_success = true;
        } else {
            pr_err("xenoid_kmod: unverified vfs_statfs ABI: %s\n", statfs_abi);
            ret = -EINVAL;
            goto fail;
        }
    } else {
        pr_err("xenoid_kmod: unsupported statfs symbol/ABI: %s (%s)\n",
               statfs_symbol, statfs_abi);
        ret = -EINVAL;
        goto fail;
    }

    if (statfs_dentry_wrapper) {
        ret = register_kretprobe(&user_statfs_kp);
        if (ret) {
            pr_err("xenoid_kmod: required probe user_statfs failed: %d\n", ret);
            goto fail;
        }
        user_statfs_registered = true;
        ret = register_kretprobe(&fd_statfs_kp);
        if (ret) {
            pr_err("xenoid_kmod: required probe fd_statfs failed: %d\n", ret);
            goto fail;
        }
        fd_statfs_registered = true;
    }

    for (i = 0; i < ARRAY_SIZE(rprobes); i++) {
        ret = register_kretprobe(rprobes[i]);
        if (ret) {
            pr_err("xenoid_kmod: required probe %s failed: %d\n",
                   rprobes[i]->kp.symbol_name, ret);
            goto fail;
        }
        rprobes_registered++;
    }


    for (i = 0; i < ARRAY_SIZE(sysinfo_kprobes); i++) {
        ret = register_kretprobe(&sysinfo_kprobes[i]);
        if (!ret) {
            sysinfo_registered = &sysinfo_kprobes[i];
            break;
        }
    }
    if (!sysinfo_registered) {
        pr_err("xenoid_kmod: required sysinfo producer probe unavailable\n");
        ret = -ENOENT;
        goto fail;
    }

    xb_psy = power_supply_register(NULL, &xb_desc, NULL);
    if (IS_ERR(xb_psy)) {
        ret = PTR_ERR(xb_psy);
        xb_psy = NULL;
        pr_err("xenoid_kmod: required power supply failed: %d\n", ret);
        goto fail;
    }
    for (i = 0; i < ARRAY_SIZE(xb_chargers); i++) {
        struct power_supply *charger = power_supply_register(NULL, &xb_chargers[i], NULL);

        if (IS_ERR(charger)) {
            ret = PTR_ERR(charger);
            pr_err("xenoid_kmod: required charger supply failed: %d\n", ret);
            goto fail;
        }
        xb_charger_devices[i] = charger;
    }

    pr_info("xenoid_kmod: loaded with %u required probes\n",
            rprobes_registered + seclabel_rprobes_registered + 2);
    return 0;

fail:
    unregister_protection();
    unregister_statfs_pernet();
    return ret ? ret : -EINVAL;
}

static void __exit xenoid_kmod_exit(void)
{
    unregister_protection();
    unregister_statfs_pernet();
    pr_info("xenoid_kmod: unloaded\n");
}

module_init(xenoid_kmod_init);
module_exit(xenoid_kmod_exit);
