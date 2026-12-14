// Engine-host loader for the Xenoid shared eBPF LSM protection unit (v2).
// Commands:
//   stage TX INPUT ARTIFACT
//   prove TX INPUT ARTIFACT
//   activate TX INPUT ARTIFACT
//   discard TX
//   load INPUT ARTIFACT
//   register-scope NETNS_COOKIE CONTAINER_ID [CGROUP_PATH]
//   unregister-scope CONTAINER_ID
//   status
//   unload
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "xenoid_pathhide.skel.h"

#define PIN_BASE "/sys/fs/bpf/xenoid-shared"
#define PIN_CURRENT PIN_BASE "/current"
#define PIN_TRANSACTIONS PIN_BASE "/transactions"
#define LEGACY_PIN_DIR "/sys/fs/bpf/xenoid"
#define LOCK_PATH "/run/lock/xenoid-ebpf-loader.lock"
#define PATH_CAP 320
#define LSM_PROG_COUNT 9
#define PROG_COUNT 11
#define XENOID_CGROUP_SLOTS 512
#define XENOID_SCOPE_MAX_ENTRIES 256
#define XENOID_CGROUP_PATH_MAX 256
#define XENOID_SCOPE_COOKIE_MATCH 1ULL
#define XENOID_SCOPE_CGROUP_MATCH 2ULL
#define XENOID_SCOPE_QCOM_SM      4ULL
#define XENOID_SCOPE_REQUIRED (XENOID_SCOPE_COOKIE_MATCH | XENOID_SCOPE_CGROUP_MATCH)

#ifndef SO_NETNS_COOKIE
#define SO_NETNS_COOKIE 71
#endif
#ifndef NETLINK_SOCK_DIAG
#define NETLINK_SOCK_DIAG 4
#endif
#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 1
#endif
#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270UL
#endif

static const char *const link_pin_names[] = {
	"file_open_link",
	"inode_getattr_link",
	"inode_permission_link",
	"inode_readlink_link",
	"socket_create_link",
	"ptrace_access_check_link",
	"path_unlink_link",
	"path_rmdir_link",
	"path_rename_link",
	"uname_entry_link",
	"uname_return_link",
};
_Static_assert(sizeof(link_pin_names) / sizeof(link_pin_names[0]) == PROG_COUNT,
	       "link_pin_names must match PROG_COUNT");

static const char *const link_json_names[] = {
	"fileOpen",
	"inodeGetattr",
	"inodePermission",
	"inodeReadlink",
	"socketCreate",
	"ptraceAccessCheck",
	"pathUnlink",
	"pathRmdir",
	"pathRename",
	"unameEntry",
	"unameReturn",
};
_Static_assert(sizeof(link_json_names) / sizeof(link_json_names[0]) == PROG_COUNT,
	       "link_json_names must match PROG_COUNT");

static const char *const all_pin_names[] = {
	"file_open_link",
	"inode_getattr_link",
	"inode_permission_link",
	"inode_readlink_link",
	"socket_create_link",
	"ptrace_access_check_link",
	"path_unlink_link",
	"path_rmdir_link",
	"path_rename_link",
	"uname_entry_link",
	"uname_return_link",
	"deny_count",
	"policy_identity",
	"runtime_scopes",
	"runtime_cgroups",
	/* Legacy v1 pin names cleaned during v1->v2 swap or unload */
	"path_link",
	"selinux_permission_link",
	"readlinkat_link",
	"openat_opath_link",
	"openat2_opath_link",
};
struct policy_identity_value {
	uint8_t input_digest[32];
	uint8_t artifact_digest[32];
	uint32_t program_ids[PROG_COUNT];
	uint8_t program_tags[PROG_COUNT][8];
	uint32_t attach_mode;
};

struct runtime_scope_value {
	uint64_t flags;
	uint64_t registered_ns;
	uint8_t container_id[64];
	uint32_t cgroup_slot;
	uint32_t reserved;
	char cgroup_path[XENOID_CGROUP_PATH_MAX];
	char uname_release[65];
	char uname_version[65];
	uint8_t uname_pad[6];
};
_Static_assert(sizeof(struct runtime_scope_value) == 480,
	       "runtime_scope_value layout must match BPF struct");

enum attach_mode {
	MODE_LSM = 0,
};

static char observed_program_tags[1024];

static void program_tags_hex(const uint8_t tags[PROG_COUNT][8],
			     char out[1024])
{
	static const char digits[] = "0123456789abcdef";
	size_t offset = 0;
	size_t i;

	out[0] = '\0';
	for (i = 0; i < PROG_COUNT; i++) {
		char hex[17];
		size_t j;
		int written;

		for (j = 0; j < 8; j++) {
			uint8_t value = tags[i][j];
			hex[j * 2] = digits[value >> 4];
			hex[j * 2 + 1] = digits[value & 15];
		}
		hex[16] = '\0';
		written = snprintf(out + offset, 1024 - offset, "%s\"%s\":\"%s\"",
				   i ? "," : "", link_json_names[i], hex);
		if (written < 0 || (size_t)written >= 1024 - offset) {
			out[0] = '\0';
			return;
		}
		offset += (size_t)written;
	}
}

static int valid_hex(const char *value, size_t length)
{
	size_t i;

	if (!value || strlen(value) != length)
		return 0;
	for (i = 0; i < length; i++) {
		if (value[i] < '0' || value[i] > '9') {
			if (value[i] < 'a' || value[i] > 'f')
				return 0;
		}
	}
	return 1;
}

static int digest_bytes(const char *hex, uint8_t out[32])
{
	size_t i;

	if (!valid_hex(hex, 64))
		return -EINVAL;
	for (i = 0; i < 32; i++) {
		unsigned int value;
		if (sscanf(hex + i * 2, "%2x", &value) != 1)
			return -EINVAL;
		out[i] = (uint8_t)value;
	}
	return 0;
}

static void digest_hex(const uint8_t value[32], char out[65])
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < 32; i++) {
		out[i * 2] = digits[value[i] >> 4];
		out[i * 2 + 1] = digits[value[i] & 15];
	}
	out[64] = '\0';
}

static int pin_path(char out[PATH_CAP], const char *dir, const char *name)
{
	int written = snprintf(out, PATH_CAP, "%s/%s", dir, name);
	return written > 0 && written < PATH_CAP ? 0 : -ENAMETOOLONG;
}

static uint32_t count_scopes_for_dir(const char *dir)
{
	char path[PATH_CAP];
	uint64_t key = 0, next_key = 0;
	uint32_t count = 0;
	int fd;

	if (pin_path(path, dir, "runtime_scopes"))
		return 0;
	fd = bpf_obj_get(path);
	if (fd < 0)
		return 0;
	if (bpf_map_get_next_key(fd, NULL, &next_key) == 0) {
		do {
			count++;
			key = next_key;
		} while (count < 256 && bpf_map_get_next_key(fd, &key, &next_key) == 0);
	}
	close(fd);
	return count;
}

static void emit_status(int ok, int loaded, const char *digest,
			const char *artifact_digest, const char *attach,
			uint32_t scope_count, const char *error,
			int replacement_requires_maintenance)
{
	printf("{\"schema\":\"dev.xenoid.ebpf-deployment/v2\","
	       "\"ok\":%s,\"loaded\":%s,\"digest\":",
	       ok ? "true" : "false", loaded ? "true" : "false");
	if (digest)
		printf("\"%s\"", digest);
	else
		printf("null");
	printf(",\"artifactSha256\":");
	if (artifact_digest)
		printf("\"%s\"", artifact_digest);
	else
		printf("null");
	printf(",\"programTags\":");
	if (loaded && observed_program_tags[0])
		printf("{%s}", observed_program_tags);
	else
		printf("null");
	printf(",\"attach\":");
	if (attach)
		printf("\"%s\"", attach);
	else
		printf("null");
	printf(",\"scopeCount\":%u,\"links\":%s,\"maps\":%s,\"probes\":%s,"
	       "\"replacementRequiresMaintenance\":%s,\"error\":",
	       loaded ? scope_count : 0U,
	       loaded ? "[\"fileOpen\",\"inodeGetattr\",\"inodePermission\","
			"\"inodeReadlink\",\"socketCreate\",\"ptraceAccessCheck\","
			"\"pathUnlink\",\"pathRmdir\",\"pathRename\","
			"\"unameEntry\",\"unameReturn\"]" : "[]",
	       loaded ? "[\"denyCount\",\"policyIdentity\",\"runtimeScopes\",\"runtimeCgroups\"]" : "[]",
	       loaded ? "[\"linkInventory\",\"unregisteredScopeAllow\",\"registeredScopeDeny\",\"hostPrivilegedAllow\",\"androidSecondUserDeny\"]" : "[]",
	       replacement_requires_maintenance ? "true" : "false");
	if (error)
		printf("\"%s\"", error);
	else
		printf("null");
	printf("}\n");
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

static int ensure_directory(const char *path, mode_t mode)
{
	struct stat st;

	if (mkdir(path, mode) < 0 && errno != EEXIST)
		return -errno;
	if (lstat(path, &st) < 0)
		return -errno;
	if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode) || st.st_uid != 0)
		return -EPERM;
	if (chmod(path, mode) < 0)
		return -errno;
	return 0;
}

static int ensure_pin_roots(void)
{
	int err;

	if (access("/sys/fs/bpf", F_OK) != 0)
		return -ENOENT;
	err = ensure_directory(PIN_BASE, 0700);
	if (err)
		return err;
	return ensure_directory(PIN_TRANSACTIONS, 0700);
}

static int clear_pin_dir(const char *dir)
{
	char path[PATH_CAP];
	size_t i;
	int failed = 0;

	for (i = 0; i < sizeof(all_pin_names) / sizeof(all_pin_names[0]); i++) {
		if (pin_path(path, dir, all_pin_names[i])) {
			failed = 1;
			continue;
		}
		if (unlink(path) < 0 && errno != ENOENT)
			failed = 1;
		if (access(path, F_OK) == 0 || errno != ENOENT)
			failed = 1;
	}
	if (rmdir(dir) < 0 && errno != ENOENT)
		failed = 1;
	return failed ? -EIO : 0;
}

static int clear_legacy_pins(void)
{
	static const char *const names[] = {
		"pathhide_link", "selinux_permission_link", "deny_count",
		"uname_link", "uname_k_link",
	};
	char path[PATH_CAP];
	size_t i;
	int failed = 0;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		if (pin_path(path, LEGACY_PIN_DIR, names[i]) ||
		    (unlink(path) < 0 && errno != ENOENT))
			failed = 1;
	}
	if (unlink("/var/tmp/xenoid-ebpf-state.json") < 0 && errno != ENOENT)
		failed = 1;
	if (rmdir(LEGACY_PIN_DIR) < 0 && errno != ENOENT)
		failed = 1;
	return failed ? -EIO : 0;
}

static int bpf_lsm_and_btf_active(void)
{
	FILE *file;
	char active[512] = {};
	char *entry;

	if (access("/sys/kernel/btf/vmlinux", R_OK) != 0)
		return 0;
	file = fopen("/sys/kernel/security/lsm", "r");
	if (!file)
		return 0;
	if (!fgets(active, sizeof(active), file)) {
		fclose(file);
		return 0;
	}
	fclose(file);
	for (entry = strtok(active, ",\n"); entry; entry = strtok(NULL, ",\n"))
		if (!strcmp(entry, "bpf"))
			return 1;
	return 0;
}

static int identity_for_dir(const char *dir, struct policy_identity_value *identity)
{
	struct bpf_map_info info = {};
	uint32_t length = sizeof(info);
	char path[PATH_CAP];
	uint32_t key = 0;
	int fd;
	int err = 0;

	if (pin_path(path, dir, "policy_identity"))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(path);
	if (fd < 0)
		return -errno;
	if (bpf_obj_get_info_by_fd(fd, &info, &length) < 0 ||
	    info.type != BPF_MAP_TYPE_ARRAY ||
	    info.key_size != sizeof(key) ||
	    info.value_size != sizeof(*identity) ||
	    info.max_entries != 1)
		err = -EINVAL;
	else if (bpf_map_lookup_elem(fd, &key, identity) < 0)
		err = -errno;
	close(fd);
	return err;
}

static int validate_map(const char *dir, const char *name, uint32_t map_type,
			uint32_t key_size, uint32_t value_size,
			uint32_t max_entries)
{
	struct bpf_map_info info = {};
	uint32_t length = sizeof(info);
	char path[PATH_CAP];
	int fd;

	if (pin_path(path, dir, name))
		return 0;
	fd = bpf_obj_get(path);
	if (fd < 0)
		return 0;
	if (bpf_obj_get_info_by_fd(fd, &info, &length) < 0) {
		close(fd);
		return 0;
	}
	close(fd);
	return info.type == map_type && info.key_size == key_size &&
	       info.value_size == value_size && info.max_entries == max_entries;
}

static int validate_link(const char *dir, const char *name,
			 uint32_t expected_id, const uint8_t expected_tag[8],
			 uint32_t expected_link_type, uint32_t expected_prog_type,
			 uint32_t expected_attach_type)
{
	struct bpf_link_info link_info = {};
	struct bpf_prog_info prog_info = {};
	uint32_t length = sizeof(link_info);
	char path[PATH_CAP];
	int link_fd;
	int prog_fd;
	int ok;

	if (pin_path(path, dir, name))
		return 0;
	link_fd = bpf_obj_get(path);
	if (link_fd < 0)
		return 0;
	if (bpf_obj_get_info_by_fd(link_fd, &link_info, &length) < 0 ||
	    !link_info.prog_id || link_info.prog_id != expected_id ||
	    link_info.type != expected_link_type) {
		close(link_fd);
		return 0;
	}
	close(link_fd);
	prog_fd = bpf_prog_get_fd_by_id(link_info.prog_id);
	if (prog_fd < 0)
		return 0;
	length = sizeof(prog_info);
	ok = bpf_obj_get_info_by_fd(prog_fd, &prog_info, &length) == 0 &&
	     prog_info.type == expected_prog_type &&
	     (link_info.type != BPF_LINK_TYPE_TRACING ||
	      link_info.tracing.attach_type == expected_attach_type) &&
	     prog_info.id == expected_id &&
	     memcmp(prog_info.tag, expected_tag, sizeof(prog_info.tag)) == 0;
	close(prog_fd);
	return ok;
}

static int status_for_dir(const char *dir, char digest[65],
			  char artifact_digest[65])
{
	struct policy_identity_value identity = {};
	size_t i;
	int err;

	if (!bpf_lsm_and_btf_active())
		return 0;
	err = identity_for_dir(dir, &identity);
	if (err || identity.attach_mode != MODE_LSM)
		return 0;
	if (!validate_map(dir, "deny_count", BPF_MAP_TYPE_ARRAY,
			  sizeof(uint32_t), sizeof(uint64_t), 1) ||
	    !validate_map(dir, "policy_identity", BPF_MAP_TYPE_ARRAY,
			  sizeof(uint32_t), sizeof(struct policy_identity_value), 1) ||
	    !validate_map(dir, "runtime_scopes", BPF_MAP_TYPE_HASH,
			  sizeof(uint64_t), sizeof(struct runtime_scope_value),
			  XENOID_SCOPE_MAX_ENTRIES) ||
	    !validate_map(dir, "runtime_cgroups", BPF_MAP_TYPE_CGROUP_ARRAY,
			  sizeof(uint32_t), sizeof(uint32_t), XENOID_CGROUP_SLOTS))
		return 0;

	for (i = 0; i < PROG_COUNT; i++) {
		uint32_t link_type;
		uint32_t prog_type;
		uint32_t attach_type;

		if (i >= LSM_PROG_COUNT) {
			/* uname_entry_link / uname_return_link */
			link_type = BPF_LINK_TYPE_PERF_EVENT;
			prog_type = BPF_PROG_TYPE_KPROBE;
			attach_type = 0;
		} else {
			/* BPF LSM MAC hooks */
			link_type = BPF_LINK_TYPE_TRACING;
			prog_type = BPF_PROG_TYPE_LSM;
			attach_type = BPF_LSM_MAC;
		}
		if (!validate_link(dir, link_pin_names[i], identity.program_ids[i],
				   identity.program_tags[i], link_type, prog_type,
				   attach_type))
			return 0;
	}
	program_tags_hex(identity.program_tags, observed_program_tags);
	digest_hex(identity.input_digest, digest);
	digest_hex(identity.artifact_digest, artifact_digest);
	return 1;
}

static int pin_link(struct bpf_link *link, const char *dir, const char *name)
{
	char path[PATH_CAP];
	int err = pin_path(path, dir, name);
	return err ? err : bpf_link__pin(link, path);
}

static int pin_map(struct bpf_map *map, const char *dir, const char *name)
{
	char path[PATH_CAP];
	int err = pin_path(path, dir, name);
	return err ? err : bpf_map__pin(map, path);
}

static int open_validated_cgroup2(const char *cgroup_path, int *out_fd)
{
	struct statfs sf;
	struct stat st, root_st;
	int fd;

	if (!cgroup_path || cgroup_path[0] != '/' ||
	    strlen(cgroup_path) >= XENOID_CGROUP_PATH_MAX)
		return -EINVAL;
	fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (fstatfs(fd, &sf) < 0 ||
	    (unsigned long)sf.f_type != CGROUP2_SUPER_MAGIC) {
		close(fd);
		return -EINVAL;
	}
	if (fstat(fd, &st) < 0 || stat("/sys/fs/cgroup", &root_st) < 0 ||
	    (st.st_dev == root_st.st_dev && st.st_ino == root_st.st_ino)) {
		close(fd);
		return -EPERM;
	}
	*out_fd = fd;
	return 0;
}

static int register_scope_in_maps(int scopes_fd, int cgroups_fd,
				  uint64_t net_cookie, const char *container_id,
				  const char *cgroup_path,
				  const char *uname_release,
				  const char *uname_version,
				  const char *soc_family,
				  uint32_t *out_slot,
				  const char **out_error)
{
	uint8_t used_slots[XENOID_CGROUP_SLOTS] = {};
	uint64_t stale_keys[XENOID_SCOPE_MAX_ENTRIES];
	uint32_t stale_slots[XENOID_SCOPE_MAX_ENTRIES];
	size_t stale_n = 0, idx;
	int has_old_same = 0;
	struct runtime_scope_value old_same_val = {};
	struct runtime_scope_value val = {};
	struct runtime_scope_value verify = {};
	struct timespec ts = {};
	uint64_t k = 0, nk = 0;
	uint32_t slot = UINT32_MAX;
	int cgroup_fd = -1;
	int err;

	if (net_cookie <= 1) {
		*out_error = "ebpf_scope_host_netns_forbidden";
		return -EPERM;
	}
	if (!valid_hex(container_id, 64)) {
		*out_error = "ebpf_scope_request_invalid";
		return -EINVAL;
	}
	if (!cgroup_path || !*cgroup_path) {
		*out_error = "ebpf_scope_cgroup_required";
		return -EINVAL;
	}
	err = open_validated_cgroup2(cgroup_path, &cgroup_fd);
	if (err) {
		*out_error = "ebpf_scope_cgroup_unavailable";
		return err;
	}

	/* Scan runtime_scopes to discover occupied cgroup slots without calling
	 * unsupported userspace lookup on BPF_MAP_TYPE_CGROUP_ARRAY. */
	if (bpf_map_get_next_key(scopes_fd, NULL, &nk) == 0) {
		unsigned int guard = 0;
		do {
			struct runtime_scope_value cur = {};
			if (bpf_map_lookup_elem(scopes_fd, &nk, &cur) == 0) {
				if (cur.cgroup_slot < XENOID_CGROUP_SLOTS)
					used_slots[cur.cgroup_slot] = 1;
				if (nk == net_cookie) {
					has_old_same = 1;
					old_same_val = cur;
				} else if (memcmp(cur.container_id, container_id, 64) == 0 &&
					   stale_n < XENOID_SCOPE_MAX_ENTRIES) {
					stale_keys[stale_n] = nk;
					stale_slots[stale_n] = cur.cgroup_slot;
					stale_n++;
				}
			}
			k = nk;
		} while (++guard < XENOID_SCOPE_MAX_ENTRIES &&
			 bpf_map_get_next_key(scopes_fd, &k, &nk) == 0);
	}

	for (idx = 0; idx < XENOID_CGROUP_SLOTS; idx++) {
		if (!used_slots[idx]) {
			slot = (uint32_t)idx;
			break;
		}
	}
	if (slot == UINT32_MAX) {
		close(cgroup_fd);
		*out_error = "ebpf_scope_cgroup_capacity";
		return -ENOSPC;
	}

	/* Kernel fd-array maps accept only BPF_ANY for update_elem. */
	if (bpf_map_update_elem(cgroups_fd, &slot, &cgroup_fd, BPF_ANY) < 0) {
		err = -errno;
		close(cgroup_fd);
		*out_error = "ebpf_scope_cgroup_unavailable";
		return err;
	}

	clock_gettime(CLOCK_MONOTONIC, &ts);
	val.flags = XENOID_SCOPE_REQUIRED |
		((soc_family && !strcmp(soc_family, "qcom_sm")) ? XENOID_SCOPE_QCOM_SM : 0ULL);
	val.registered_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
	memcpy(val.container_id, container_id, 64);
	val.cgroup_slot = slot;
	val.reserved = 0;
	snprintf(val.cgroup_path, sizeof(val.cgroup_path), "%s", cgroup_path);
	if (uname_release && uname_release[0])
		snprintf(val.uname_release, sizeof(val.uname_release), "%s", uname_release);
	if (uname_version && uname_version[0])
		snprintf(val.uname_version, sizeof(val.uname_version), "%s", uname_version);

	if (bpf_map_update_elem(scopes_fd, &net_cookie, &val, BPF_ANY) < 0) {
		err = -errno;
		bpf_map_delete_elem(cgroups_fd, &slot);
		close(cgroup_fd);
		*out_error = "ebpf_scope_register_failed";
		return err;
	}
	if (bpf_map_lookup_elem(scopes_fd, &net_cookie, &verify) < 0 ||
	    verify.flags != val.flags ||
	    verify.cgroup_slot != slot ||
	    memcmp(verify.container_id, container_id, 64) != 0 ||
	    strcmp(verify.cgroup_path, val.cgroup_path) != 0) {
		if (has_old_same)
			bpf_map_update_elem(scopes_fd, &net_cookie, &old_same_val, BPF_ANY);
		else
			bpf_map_delete_elem(scopes_fd, &net_cookie);
		bpf_map_delete_elem(cgroups_fd, &slot);
		close(cgroup_fd);
		*out_error = "ebpf_scope_register_failed";
		return -EIO;
	}

	/* Evict stale netns keys and replaced cgroup slots only after the new
	 * scope entry is live and verified. */
	if (has_old_same && old_same_val.cgroup_slot < XENOID_CGROUP_SLOTS &&
	    old_same_val.cgroup_slot != slot)
		bpf_map_delete_elem(cgroups_fd, &old_same_val.cgroup_slot);
	for (idx = 0; idx < stale_n; idx++) {
		bpf_map_delete_elem(scopes_fd, &stale_keys[idx]);
		if (stale_slots[idx] < XENOID_CGROUP_SLOTS && stale_slots[idx] != slot)
			bpf_map_delete_elem(cgroups_fd, &stale_slots[idx]);
	}

	close(cgroup_fd);
	if (out_slot)
		*out_slot = slot;
	return 0;
}

static size_t unregister_scope_in_maps(int scopes_fd, int cgroups_fd,
				       const char *container_id)
{
	uint64_t del_keys[XENOID_SCOPE_MAX_ENTRIES];
	uint8_t still_used[XENOID_CGROUP_SLOTS] = {};
	size_t del_n = 0, idx;
	uint64_t k = 0, nk = 0;

	if (bpf_map_get_next_key(scopes_fd, NULL, &nk) == 0) {
		unsigned int guard = 0;
		do {
			struct runtime_scope_value cur = {};
			if (bpf_map_lookup_elem(scopes_fd, &nk, &cur) == 0 &&
			    memcmp(cur.container_id, container_id, 64) == 0 &&
			    del_n < XENOID_SCOPE_MAX_ENTRIES) {
				del_keys[del_n++] = nk;
			}
			k = nk;
		} while (++guard < XENOID_SCOPE_MAX_ENTRIES &&
			 bpf_map_get_next_key(scopes_fd, &k, &nk) == 0);
	}
	for (idx = 0; idx < del_n; idx++)
		bpf_map_delete_elem(scopes_fd, &del_keys[idx]);

	if (cgroups_fd >= 0) {
		if (bpf_map_get_next_key(scopes_fd, NULL, &nk) == 0) {
			unsigned int guard = 0;
			do {
				struct runtime_scope_value cur = {};
				if (bpf_map_lookup_elem(scopes_fd, &nk, &cur) == 0 &&
				    cur.cgroup_slot < XENOID_CGROUP_SLOTS) {
					still_used[cur.cgroup_slot] = 1;
				}
				k = nk;
			} while (++guard < XENOID_SCOPE_MAX_ENTRIES &&
				 bpf_map_get_next_key(scopes_fd, &k, &nk) == 0);
		}
		for (idx = 0; idx < XENOID_CGROUP_SLOTS; idx++) {
			if (!still_used[idx]) {
				uint32_t s = (uint32_t)idx;
				bpf_map_delete_elem(cgroups_fd, &s);
			}
		}
	}
	return del_n;
}

static void copy_active_scopes_if_present(int dst_scopes_fd, int dst_cgroups_fd)
{
	char src_path[PATH_CAP];
	struct bpf_map_info info = {};
	uint32_t len = sizeof(info);
	uint64_t key = 0, next_key = 0;
	int src_fd;

	if (pin_path(src_path, PIN_CURRENT, "runtime_scopes"))
		return;
	src_fd = bpf_obj_get(src_path);
	if (src_fd < 0)
		return;
	if (bpf_obj_get_info_by_fd(src_fd, &info, &len) == 0 &&
	    info.type == BPF_MAP_TYPE_HASH &&
	    info.key_size == sizeof(uint64_t) &&
	    (info.value_size == sizeof(struct runtime_scope_value) ||
	     info.value_size == 344u)) {
		if (bpf_map_get_next_key(src_fd, NULL, &next_key) == 0) {
			unsigned int guard = 0;
			do {
				struct runtime_scope_value val = {};
				if (bpf_map_lookup_elem(src_fd, &next_key, &val) == 0 &&
				    next_key > 1 && val.cgroup_path[0] == '/') {
					char cid[65];
					const char *err_code = NULL;
					val.cgroup_path[XENOID_CGROUP_PATH_MAX - 1] = '\0';
					memcpy(cid, val.container_id, 64);
					cid[64] = '\0';
					val.uname_release[sizeof(val.uname_release) - 1] = '\0';
					val.uname_version[sizeof(val.uname_version) - 1] = '\0';
					(void)register_scope_in_maps(dst_scopes_fd,
								     dst_cgroups_fd,
								     next_key, cid,
								     val.cgroup_path,
								     val.uname_release,
								     val.uname_version,
								     (val.flags & XENOID_SCOPE_QCOM_SM) ? "qcom_sm" : NULL,
								     NULL, &err_code);
				}
				key = next_key;
			} while (++guard < XENOID_SCOPE_MAX_ENTRIES &&
				 bpf_map_get_next_key(src_fd, &key, &next_key) == 0);
		}
	}
	close(src_fd);
}

static int stage_lsm(const char *dir, const char *digest,
		     const char *artifact_digest)
{
	struct xenoid_pathhide_bpf *skel;
	struct bpf_link *links[PROG_COUNT] = {};
	struct policy_identity_value identity = { .attach_mode = MODE_LSM };
	uint32_t key = 0;
	size_t i;
	int err;

	err = digest_bytes(digest, identity.input_digest);
	if (!err)
		err = digest_bytes(artifact_digest, identity.artifact_digest);
	if (err)
		return err;

	skel = xenoid_pathhide_bpf__open();
	if (!skel)
		return errno ? -errno : -ENOMEM;

	err = xenoid_pathhide_bpf__load(skel);
	if (err)
		goto out;

	{
		struct bpf_program *programs[] = {
			skel->progs.xenoid_lsm_file_open,
			skel->progs.xenoid_lsm_inode_getattr,
			skel->progs.xenoid_lsm_inode_permission,
			skel->progs.xenoid_lsm_inode_readlink,
			skel->progs.xenoid_lsm_socket_create,
			skel->progs.xenoid_lsm_ptrace_access_check,
			skel->progs.xenoid_lsm_path_unlink,
			skel->progs.xenoid_lsm_path_rmdir,
			skel->progs.xenoid_lsm_path_rename,
			skel->progs.xenoid_k_newuname,
			skel->progs.xenoid_kret_newuname,
		};
		_Static_assert(sizeof(programs) / sizeof(programs[0]) == PROG_COUNT,
			       "programs array must match PROG_COUNT");

		copy_active_scopes_if_present(bpf_map__fd(skel->maps.runtime_scopes),
					      bpf_map__fd(skel->maps.runtime_cgroups));

		for (i = 0; i < PROG_COUNT; i++) {
			struct bpf_prog_info info = {};
			uint32_t length = sizeof(info);

			links[i] = bpf_program__attach(programs[i]);
			err = libbpf_get_error(links[i]);
			if (err) {
				links[i] = NULL;
				goto out;
			}
			if (bpf_obj_get_info_by_fd(bpf_program__fd(programs[i]),
						   &info, &length) < 0) {
				err = -errno;
				goto out;
			}
			identity.program_ids[i] = info.id;
			memcpy(identity.program_tags[i], info.tag, sizeof(info.tag));
		}
	}

	if (bpf_map_update_elem(bpf_map__fd(skel->maps.policy_identity), &key,
				&identity, BPF_ANY) < 0) {
		err = -errno;
		goto out;
	}

	for (i = 0; i < PROG_COUNT && !err; i++)
		err = pin_link(links[i], dir, link_pin_names[i]);
	if (!err)
		err = pin_map(skel->maps.deny_count, dir, "deny_count");
	if (!err)
		err = pin_map(skel->maps.policy_identity, dir, "policy_identity");
	if (!err)
		err = pin_map(skel->maps.runtime_scopes, dir, "runtime_scopes");
	if (!err)
		err = pin_map(skel->maps.runtime_cgroups, dir, "runtime_cgroups");

out:
	if (err)
		clear_pin_dir(dir);
	for (i = 0; i < PROG_COUNT; i++)
		bpf_link__destroy(links[i]);
	xenoid_pathhide_bpf__destroy(skel);
	return err;
}

static int transaction_dir(char out[PATH_CAP], const char *transaction)
{
	if (!valid_hex(transaction, 32))
		return -EINVAL;
	return pin_path(out, PIN_TRANSACTIONS, transaction);
}

static int reconcile_transactions(void)
{
	DIR *directory;
	struct dirent *entry;
	int err = 0;

	directory = opendir(PIN_TRANSACTIONS);
	if (!directory)
		return errno == ENOENT ? 0 : -errno;
	while ((entry = readdir(directory)) != NULL) {
		char path[PATH_CAP];
		const char *transaction = entry->d_name;

		if (!strcmp(transaction, ".") || !strcmp(transaction, ".."))
			continue;
		if (!strncmp(transaction, "rollback-", 9)) {
			transaction += 9;
			if (!valid_hex(transaction, 32) ||
			    snprintf(path, sizeof(path), "%s/%s", PIN_TRANSACTIONS,
				     entry->d_name) >= (int)sizeof(path)) {
				err = -EINVAL;
				break;
			}
			if (access(PIN_CURRENT, F_OK) == 0) {
				if (clear_pin_dir(path)) {
					err = -EIO;
					break;
				}
			} else if (rename(path, PIN_CURRENT) < 0) {
				err = -errno;
				break;
			}
			continue;
		}
		if (!valid_hex(transaction, 32) ||
		    transaction_dir(path, transaction)) {
			err = -EINVAL;
			break;
		}
		if (clear_pin_dir(path)) {
			err = -EIO;
			break;
		}
	}
	closedir(directory);
	return err;
}

static int transactions_empty(void)
{
	DIR *directory;
	struct dirent *entry;
	int empty = 1;

	directory = opendir(PIN_TRANSACTIONS);
	if (!directory)
		return errno == ENOENT;
	while ((entry = readdir(directory)) != NULL)
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
			empty = 0;
			break;
		}
	closedir(directory);
	return empty;
}

static int discard_all_transactions(void)
{
	DIR *directory;
	struct dirent *entry;
	int err = 0;

	directory = opendir(PIN_TRANSACTIONS);
	if (!directory)
		return errno == ENOENT ? 0 : -errno;
	while ((entry = readdir(directory)) != NULL) {
		char path[PATH_CAP];
		const char *transaction = entry->d_name;

		if (!strcmp(transaction, ".") || !strcmp(transaction, ".."))
			continue;
		if (!strncmp(transaction, "rollback-", 9))
			transaction += 9;
		if (!valid_hex(transaction, 32) ||
		    snprintf(path, sizeof(path), "%s/%s", PIN_TRANSACTIONS,
			     entry->d_name) >= (int)sizeof(path)) {
			err = -EINVAL;
			break;
		}
		if (clear_pin_dir(path)) {
			err = -EIO;
			break;
		}
	}
	closedir(directory);
	return err;
}

static unsigned long long deny_count_for_dir(const char *dir)
{
	char path[PATH_CAP];
	uint32_t key = 0;
	uint64_t value = 0;
	int fd;

	if (pin_path(path, dir, "deny_count"))
		return 0;
	fd = bpf_obj_get(path);
	if (fd < 0)
		return 0;
	bpf_map_lookup_elem(fd, &key, &value);
	close(fd);
	return (unsigned long long)value;
}

static uint64_t current_netns_cookie(void)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	uint64_t cookie = 0;
	socklen_t len = sizeof(cookie);

	if (s < 0)
		return 0;
	if (getsockopt(s, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &len) < 0 ||
	    len != sizeof(cookie))
		cookie = 0;
	close(s);
	return cookie;
}

static int join_cgroup_procs(const char *cgroup_path)
{
	char procs_path[PATH_CAP];
	char pid_text[32];
	int fd, len;

	if (snprintf(procs_path, sizeof(procs_path), "%s/cgroup.procs",
		     cgroup_path) >= (int)sizeof(procs_path))
		return -ENAMETOOLONG;
	len = snprintf(pid_text, sizeof(pid_text), "%d\n", (int)getpid());
	if (len <= 0 || len >= (int)sizeof(pid_text))
		return -EINVAL;
	fd = open(procs_path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (write(fd, pid_text, (size_t)len) != len) {
		int saved = errno;
		close(fd);
		return -saved;
	}
	close(fd);
	return 0;
}

static int run_proof_child(const char *label, int (*fn)(void *), void *ctx)
{
	int status = 0;
	pid_t child = fork();

	if (child < 0)
		return -errno;
	if (child == 0) {
		int code = fn(ctx);
		_exit(code & 0xff);
	}
	if (waitpid(child, &status, 0) < 0)
		return -errno;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "xenoid-ebpf: proof '%s' failed status=%d exit=%d\n",
			label, status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return -EACCES;
	}
	return 0;
}

struct scope_proof_env {
	int directory_fd;
	int long_root_fd;
	int near_max_dirfd;
	int over_max_dirfd;
	int over_max_ok_fd;
	int over_max_hidden_fd;
	int proof_netns_fd;
	int selinux_root_readable;
	const char *proof_cg_path;
	const char *mount_proof_path;
	const char *file_name;
	const char *link_name;
	const char *dir_name;
	const char *dir_inner_rel;
	const char *valid_255_name;
	const char *hidden_255_name;
};

static int proof_unregistered_host_uid10000(void *arg)
{
	struct scope_proof_env *e = arg;
	struct stat st;
	struct utsname uts = {};
	char lbuf[64] = {};
	int pfd;

	if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000))
		return 10;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd < 0)
		return 11;
	close(pfd);
	if (fstatat(e->directory_fd, e->file_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
		return 12;
	if (faccessat(e->directory_fd, e->file_name, F_OK, 0) < 0)
		return 13;
	if (readlinkat(e->directory_fd, e->link_name, lbuf, sizeof(lbuf)) <= 0)
		return 14;
	pfd = openat(e->over_max_dirfd, "over-max-ok", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 15;
	close(pfd);
	pfd = openat(e->over_max_dirfd, "frida-over-max", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 16;
	close(pfd);
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 18;
	close(pfd);
	if (uname(&uts) < 0 || !strncmp(uts.release, "5.10.107-android13", 18))
		return 17;
	return 0;
}

static int proof_cookie_only_outside_cgroup(void *arg)
{
	struct scope_proof_env *e = arg;
	struct utsname uts = {};
	int pfd;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 20;
	if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000))
		return 21;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd < 0)
		return 22;
	close(pfd);
	if (uname(&uts) < 0 || !strncmp(uts.release, "5.10.107-android13", 18))
		return 23;
	return 0;
}

static int proof_cgroup_only_unregistered_netns(void *arg)
{
	struct scope_proof_env *e = arg;
	struct utsname uts = {};
	int pfd;

	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 24;
	if (unshare(CLONE_NEWNET) < 0)
		return 25;
	if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000))
		return 26;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd < 0)
		return 27;
	close(pfd);
	if (uname(&uts) < 0 || !strncmp(uts.release, "5.10.107-android13", 18))
		return 28;
	return 0;
}

static int proof_registered_root_allow(void *arg)
{
	struct scope_proof_env *e = arg;
	int pfd;
	struct stat st;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 30;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 31;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd < 0)
		return 32;
	close(pfd);
	pfd = open("/proc/net/route", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 33;
	close(pfd);
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 38;
	close(pfd);
	/* Privileged maintenance UIDs keep native cgroup/bpf/proc-fs visibility. */
	if (stat("/sys/fs/cgroup", &st) < 0)
		return 180;
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (pfd < 0)
		return 181;
	close(pfd);
	return 0;
}

static int proof_registered_system_allow(void *arg)
{
	struct scope_proof_env *e = arg;
	int pfd;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 34;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 35;
	if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))
		return 36;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd < 0)
		return 37;
	close(pfd);
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 39;
	close(pfd);
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (pfd < 0)
		return 182;
	close(pfd);
	return 0;
}

static int proof_registered_ordinary_app(void *arg)
{
	struct scope_proof_env *e = arg;
	struct stat st;
	struct utsname uts = {};
	char lbuf[64] = {};
	char pid_net_path[96];
	int pfd;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 40;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 41;
	if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000))
		return 42;

	errno = 0;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd >= 0 || errno != ENOENT)
		return 43;

	errno = 0;
	if (fstatat(e->directory_fd, e->file_name, &st, AT_SYMLINK_NOFOLLOW) == 0 ||
	    errno != ENOENT)
		return 44;

	errno = 0;
	if (faccessat(e->directory_fd, e->file_name, F_OK, 0) == 0 ||
	    errno != ENOENT)
		return 45;

	/* Symlink triggers lsm/inode_readlink -> ENOENT. */
	errno = 0;
	if (readlinkat(e->directory_fd, e->link_name, lbuf, sizeof(lbuf)) >= 0 ||
	    errno != ENOENT)
		return 46;

	/* Regular file does not invoke inode_readlink; VFS returns EINVAL. */
	errno = 0;
	if (readlinkat(e->directory_fd, e->file_name, lbuf, sizeof(lbuf)) >= 0 ||
	    errno != EINVAL)
		return 47;

	/* Hidden parent directory blocks lookup via lsm/inode_permission -> ENOENT. */
	errno = 0;
	if (readlinkat(e->directory_fd, e->dir_inner_rel, lbuf, sizeof(lbuf)) >= 0 ||
	    errno != ENOENT)
		return 48;

	errno = 0;
	if (unlinkat(e->directory_fd, e->file_name, 0) == 0 || errno != ENOENT)
		return 49;

	errno = 0;
	if (unlinkat(e->directory_fd, e->dir_name, AT_REMOVEDIR) == 0 || errno != ENOENT)
		return 50;

	errno = 0;
	if (renameat(e->directory_fd, e->file_name, e->directory_fd,
		     ".xenoid-ebpf-rename-target") == 0 || errno != ENOENT)
		return 51;

	if (e->selinux_root_readable) {
		if (access("/sys/fs/selinux/enforce", F_OK) < 0)
			return 52;
		if (stat("/sys/fs/selinux/enforce", &st) < 0)
			return 53;
		errno = 0;
		if (access("/sys/fs/selinux/enforce", R_OK) == 0 || errno != EACCES)
			return 54;
		errno = 0;
		pfd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
		if (pfd >= 0 || errno != EACCES)
			return 55;
	}

	/* Full /proc/net subtree EACCES (including non-socket leaves like route, dev,
	 * directory open, and nested stat entries), while preserving metadata/F_OK,
	 * /proc/self/status, and /proc/self/ns/net. */
	snprintf(pid_net_path, sizeof(pid_net_path), "/proc/%d/net/route", (int)getpid());
	{
		const char *denied_proc_net[] = {
			"/proc/net/tcp",
			"/proc/net/route",
			"/proc/net/dev",
			"/proc/self/net/route",
			"/proc/thread-self/net/route",
			pid_net_path,
		};
		size_t i;
		for (i = 0; i < sizeof(denied_proc_net) / sizeof(denied_proc_net[0]); i++) {
			errno = 0;
			pfd = open(denied_proc_net[i], O_RDONLY | O_CLOEXEC);
			if (pfd >= 0 || errno != EACCES)
				return 56;
		}
	}
	errno = 0;
	pfd = open("/proc/net", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 57;
	if (access("/proc/net/stat/arp_cache", F_OK) == 0) {
		errno = 0;
		pfd = open("/proc/net/stat/arp_cache", O_RDONLY | O_CLOEXEC);
		if (pfd >= 0 || errno != EACCES)
			return 58;
	}
	errno = 0;
	if (access("/proc/net/route", R_OK) == 0 || errno != EACCES)
		return 59;
	if (stat("/proc/net/route", &st) < 0 || access("/proc/net/route", F_OK) < 0)
		return 60;
	pfd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 61;
	close(pfd);
	if (readlink("/proc/self/ns/net", lbuf, sizeof(lbuf)) <= 0)
		return 62;
	pfd = open("/proc/meminfo", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 63;
	close(pfd);
	/* AOSP 13 app_neverallows.te denies proc_version to all_untrusted_apps. */
	errno = 0;
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 95;
	errno = 0;
	if (stat("/proc/version", &st) == 0 || errno != EACCES)
		return 96;
	errno = 0;
	if (access("/proc/version", R_OK) == 0 || errno != EACCES)
		return 97;

	/* AOSP 13 cgroup_v2 and fs_bpf neverallow for untrusted_app_all.
	 * These paths expose per-UID cgroup directories (including the hidden
	 * daemon UID) and bpffs maps on this engine-host. */
	{
		static const char *const denied_paths[] = {
			"/sys/fs/cgroup", "/sys/fs/bpf", "/proc/fs", "/sys/fs/ext4",
		};
		int i;

		for (i = 0; i < (int)(sizeof(denied_paths) / sizeof(denied_paths[0])); i++) {
			errno = 0;
			if (stat(denied_paths[i], &st) == 0 || errno != EACCES)
				return 190 + i;
			errno = 0;
			pfd = open(denied_paths[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (pfd >= 0 || errno != EACCES)
				return 195 + i;
		}
	}
	errno = 0;
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (pfd >= 0 || errno != EACCES)
		return 200;
	errno = 0;
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
	if (pfd >= 0 || errno != EACCES)
		return 201;
	/* NETLINK_ROUTE remains available to unprivileged apps (netdomain). */
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (pfd < 0)
		return 202;
	close(pfd);

	if (uname(&uts) < 0 ||
	    strncmp(uts.release, "5.10.107-android13", 18) != 0)
		return 64;

	/* Valid 255-byte component, summary/shim non-hidden name, 255-byte tail-hidden
	 * component, and near/over-PATH_MAX dirfd positive + negative cases. */
	pfd = openat(e->long_root_fd, e->valid_255_name, O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 65;
	close(pfd);
	if (fstatat(e->long_root_fd, e->valid_255_name, &st, 0) < 0)
		return 66;
	pfd = openat(e->long_root_fd, "summary_shim_legit", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 73;
	close(pfd);
	pfd = openat(e->long_root_fd, "sub_a/../summary_shim_legit",
		     O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 101;
	close(pfd);
	if (fstatat(e->long_root_fd, "sub_a/../summary_shim_legit", &st, 0) < 0)
		return 102;
	errno = 0;
	pfd = openat(e->long_root_fd, "memfd:frida", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 103;
	{
		int mfd = memfd_create("xenoid-proof-memfd", MFD_CLOEXEC);
		int pfds[2] = { -1, -1 };

		if (mfd < 0 || fstat(mfd, &st) < 0) {
			if (mfd >= 0)
				close(mfd);
			return 104;
		}
		close(mfd);
		if (pipe2(pfds, O_CLOEXEC) < 0 || fstat(pfds[0], &st) < 0) {
			if (pfds[0] >= 0)
				close(pfds[0]);
			if (pfds[1] >= 0)
				close(pfds[1]);
			return 105;
		}
		close(pfds[0]);
		close(pfds[1]);
	}
	errno = 0;
	pfd = openat(e->long_root_fd, e->hidden_255_name, O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 74;
	pfd = openat(e->near_max_dirfd, "ok-leaf", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 67;
	close(pfd);
	if (fstatat(e->near_max_dirfd, "ok-leaf", &st, 0) < 0)
		return 68;
	errno = 0;
	pfd = openat(e->near_max_dirfd, "frida-deep", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 69;
	pfd = openat(e->over_max_dirfd, "over-max-ok", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 70;
	close(pfd);
	if (fstatat(e->over_max_dirfd, "over-max-ok", &st, 0) < 0)
		return 71;
	if (fstatat(e->over_max_ok_fd, "", &st, AT_EMPTY_PATH) < 0)
		return 106;
	errno = 0;
	pfd = openat(e->over_max_dirfd, "frida-over-max", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 72;
	errno = 0;
	if (fstatat(e->over_max_dirfd, "frida-over-max", &st, 0) == 0 ||
	    errno != ENOENT)
		return 107;
	errno = 0;
	if (fstatat(e->over_max_hidden_fd, "", &st, AT_EMPTY_PATH) == 0 ||
	    errno != ENOENT)
		return 108;

	return 0;
}

static int proof_registered_second_user_app(void *arg)
{
	struct scope_proof_env *e = arg;
	struct stat st;
	int pfd;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 75;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 76;
	if (setresgid(110000, 110000, 110000) || setresuid(110000, 110000, 110000))
		return 77;
	errno = 0;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd >= 0 || errno != ENOENT)
		return 78;
	errno = 0;
	pfd = open("/proc/net/route", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 79;
	errno = 0;
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 98;
	errno = 0;
	if (stat("/proc/version", &st) == 0 || errno != EACCES)
		return 99;
	return 0;
}

static int proof_registered_isolated_app(void *arg)
{
	struct scope_proof_env *e = arg;
	struct stat st;
	int pfd, proc_fd, self_fd;
	DIR *dirp;
	struct dirent *de;
	int seen_fd = 0;
	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 80;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 81;
	if (setresgid(99000, 99000, 99000) || setresuid(99000, 99000, 99000))
		return 82;

	errno = 0;
	pfd = openat(e->directory_fd, e->file_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (pfd >= 0 || errno != ENOENT)
		return 83;
	errno = 0;
	pfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (pfd >= 0 || errno != EACCES)
		return 84;
	pfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (pfd < 0)
		return 85;
	close(pfd);
	errno = 0;
	if (ptrace(PTRACE_ATTACH, getppid(), NULL, NULL) == 0 || errno != EPERM)
		return 86;

	/* Positive procfs cases required by Chromium/WebView sandboxed renderers
	 * and AOSP 13 app.te: /proc/ directory open, descriptor-relative self/fd
	 * enumeration, and /proc/meminfo remain permitted, while /proc/version is
	 * denied with EACCES per AOSP 13 app_neverallows.te. */
	proc_fd = open("/proc/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (proc_fd < 0)
		return 87;
	self_fd = openat(proc_fd, "self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (self_fd < 0) {
		close(proc_fd);
		return 88;
	}
	dirp = fdopendir(self_fd);
	if (!dirp) {
		close(self_fd);
		close(proc_fd);
		return 89;
	}
	while ((de = readdir(dirp)) != NULL) {
		if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
			seen_fd = 1;
			break;
		}
	}
	closedir(dirp);
	if (!seen_fd) {
		close(proc_fd);
		return 90;
	}
	errno = 0;
	pfd = openat(proc_fd, "version", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES) {
		if (pfd >= 0)
			close(pfd);
		close(proc_fd);
		return 91;
	}
	errno = 0;
	if (fstatat(proc_fd, "version", &st, 0) == 0 || errno != EACCES) {
		close(proc_fd);
		return 161;
	}
	close(proc_fd);

	errno = 0;
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 162;
	errno = 0;
	if (stat("/proc/version", &st) == 0 || errno != EACCES)
		return 163;
	errno = 0;
	if (access("/proc/version", R_OK) == 0 || errno != EACCES)
		return 164;
	pfd = open("/proc/meminfo", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 92;
	close(pfd);
	/* Negative /proc/net checks for isolated app */
	errno = 0;
	pfd = open("/proc/net/tcp", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 93;
	errno = 0;
	pfd = open("/proc/net/route", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 94;

	/* AOSP 13 isolated_app has no allow on cgroup_v2 or fs_bpf. */
	{
		static const char *const denied_paths[] = {
			"/sys/fs/cgroup", "/sys/fs/bpf", "/proc/fs", "/sys/fs/ext4",
		};
		int i;

		for (i = 0; i < (int)(sizeof(denied_paths) / sizeof(denied_paths[0])); i++) {
			errno = 0;
			if (stat(denied_paths[i], &st) == 0 || errno != EACCES)
				return 210 + i;
			errno = 0;
			pfd = open(denied_paths[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (pfd >= 0 || errno != EACCES)
				return 215 + i;
		}
	}
	errno = 0;
	pfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (pfd >= 0 || errno != EACCES)
		return 220;

	return 0;
}

static int create_proof_file(int dirfd, const char *name)
{
	struct stat info;
	int fd = openat(dirfd, name,
			O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;
	if (fchmod(fd, 0644) < 0 || fstat(fd, &info) < 0 ||
	    !S_ISREG(info.st_mode) || info.st_uid != 0 ||
	    write(fd, "x", 1) != 1) {
		close(fd);
		unlinkat(dirfd, name, 0);
		return -EIO;
	}
	close(fd);
	return 0;
}

static int make_dir_chain(int root_fd, int depth, const char *seg_name)
{
	int cur = dup(root_fd);
	int d;

	if (cur < 0)
		return -1;
	for (d = 0; d < depth; d++) {
		int next;

		if (mkdirat(cur, seg_name, 0755) < 0) {
			close(cur);
			return -1;
		}
		next = openat(cur, seg_name,
			      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		close(cur);
		if (next < 0)
			return -1;
		cur = next;
	}
	return cur;
}

static int mount_tmpfs_on_subdir(int parent_fd, const char *name)
{
	char target[64];
	int mp_fd;
	int mounted_fd;

	if (mkdirat(parent_fd, name, 0755) < 0)
		return -1;
	mp_fd = openat(parent_fd, name,
		       O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (mp_fd < 0)
		return -1;
	snprintf(target, sizeof(target), "/proc/self/fd/%d", mp_fd);
	if (mount("tmpfs", target, "tmpfs", 0, "size=2m,mode=0755") < 0) {
		close(mp_fd);
		return -1;
	}
	close(mp_fd);
	mounted_fd = openat(parent_fd, name,
			    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	return mounted_fd;
}

/* Exercises resolved-object classification across mount boundaries and bounded
 * unresolved limits inside a private CLONE_NEWNS tmpfs (auto-cleaned on exit):
 * - valid over-PATH_MAX across mounts -> ALLOW
 * - protected mountpoint ancestor on over-PATH_MAX benign leaf -> ENOENT
 * - bind-mounted overlay.d payload -> ALLOW, direct overlay.d -> ENOENT
 * - cross-mount depth > 128 (hits file_open/inode_getattr/path_unlink directly) -> EACCES
 * - single-fs depth > 128 (hits inode_permission/inode_getattr/inode_readlink) -> EACCES
 * - mount hops > 32 on over-PATH_MAX path -> EACCES */
static int proof_registered_path_resolution(void *arg)
{
	struct scope_proof_env *e = arg;
	struct stat st;
	char lbuf[64] = {};
	char seg160[161];
	char seg183[184];
	char seg40[41];
	char seg32[33];
	char seg130[131];
	int base_fd = -1;
	int cross_ok_dirfd = -1, cross_ok_fd = -1, cross_hidden_fd = -1;
	int hidden_mnt_dirfd = -1, hidden_mnt_file_fd = -1;
	int unres_cross_dirfd = -1, unres_cross_file_fd = -1;
	int unres_deep_dirfd = -1, unres_deep_file_fd = -1, unres_deep_link_fd = -1;
	int unres_mnt_dirfd = -1, unres_mnt_file_fd = -1;
	int overlaid_ver_fd = -1;
	int pfd;
	int rc = 0;

	if (setns(e->proof_netns_fd, CLONE_NEWNET) < 0)
		return 110;
	if (join_cgroup_procs(e->proof_cg_path) < 0)
		return 111;
	if (unshare(CLONE_NEWNS) < 0)
		return 112;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		return 113;
	if (mount("tmpfs", e->mount_proof_path, "tmpfs", 0, "size=4m,mode=0755") < 0)
		return 114;
	base_fd = open(e->mount_proof_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (base_fd < 0)
		return 115;

	memset(seg160, 'c', 160);
	seg160[160] = '\0';
	memset(seg183, 'e', 183);
	seg183[183] = '\0';
	memset(seg40, 'u', 40);
	seg40[40] = '\0';
	memset(seg32, 'v', 32);
	seg32[32] = '\0';
	memset(seg130, 'm', 130);
	seg130[130] = '\0';

	/* A: Valid cross-mount over-PATH_MAX (~4900 bytes, ~34 VFS steps < 128). */
	{
		int mid = make_dir_chain(base_fd, 15, seg160);
		int sub_mnt;

		if (mid < 0)
			return 116;
		sub_mnt = mount_tmpfs_on_subdir(mid, "submnt");
		close(mid);
		if (sub_mnt < 0)
			return 117;
		cross_ok_dirfd = make_dir_chain(sub_mnt, 15, seg160);
		close(sub_mnt);
		if (cross_ok_dirfd < 0 ||
		    create_proof_file(cross_ok_dirfd, "cross-ok") < 0 ||
		    create_proof_file(cross_ok_dirfd, "frida-cross") < 0)
			return 118;
		cross_ok_fd = openat(cross_ok_dirfd, "cross-ok", O_RDONLY | O_CLOEXEC);
		cross_hidden_fd = openat(cross_ok_dirfd, "frida-cross",
					 O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (cross_ok_fd < 0 || cross_hidden_fd < 0)
			return 119;
	}

	/* B: Protected mountpoint ancestor with benign over-PATH_MAX child mount. */
	{
		int hanc_fd, hm_root;

		if (mkdirat(base_fd, "frida-mnt-anc", 0755) < 0)
			return 120;
		hanc_fd = openat(base_fd, "frida-mnt-anc",
				 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (hanc_fd < 0)
			return 121;
		hm_root = mount_tmpfs_on_subdir(hanc_fd, "mp");
		close(hanc_fd);
		if (hm_root < 0)
			return 122;
		hidden_mnt_dirfd = make_dir_chain(hm_root, 24, seg183);
		close(hm_root);
		if (hidden_mnt_dirfd < 0 ||
		    create_proof_file(hidden_mnt_dirfd, "benign-under-hidden-mnt") < 0)
			return 123;
		hidden_mnt_file_fd = openat(hidden_mnt_dirfd, "benign-under-hidden-mnt",
					    O_RDONLY | O_CLOEXEC);
		if (hidden_mnt_file_fd < 0)
			return 124;
	}

	/* C: Cross-mount depth > 128 (70 + 70 dirs, >4096 bytes) so single-fs
	 * inode_permission allows (71 < 128) while file_open/inode_getattr/path_unlink
	 * directly hit PATH_CLASS_UNRESOLVED -> EACCES. */
	{
		int top70 = make_dir_chain(base_fd, 70, seg40);
		int sub_mnt;

		if (top70 < 0)
			return 125;
		sub_mnt = mount_tmpfs_on_subdir(top70, "hop");
		close(top70);
		if (sub_mnt < 0)
			return 126;
		unres_cross_dirfd = make_dir_chain(sub_mnt, 70, seg40);
		close(sub_mnt);
		if (unres_cross_dirfd < 0 ||
		    create_proof_file(unres_cross_dirfd, "unresolved-cross-ok") < 0 ||
		    create_proof_file(unres_cross_dirfd, "frida-unresolved-cross") < 0)
			return 127;
		unres_cross_file_fd = openat(unres_cross_dirfd, "unresolved-cross-ok",
					     O_RDONLY | O_CLOEXEC);
		if (unres_cross_file_fd < 0)
			return 128;
	}

	/* D: Single-fs depth > 128 (>4096 bytes) for inode_permission/getattr/readlink. */
	{
		unres_deep_dirfd = make_dir_chain(base_fd, 135, seg32);
		if (unres_deep_dirfd < 0 ||
		    create_proof_file(unres_deep_dirfd, "unresolved-deep-ok") < 0 ||
		    symlinkat("unresolved-deep-ok", unres_deep_dirfd, "unresolved-deep-link") < 0)
			return 129;
		unres_deep_file_fd = openat(unres_deep_dirfd, "unresolved-deep-ok",
					    O_RDONLY | O_CLOEXEC);
		unres_deep_link_fd = openat(unres_deep_dirfd, "unresolved-deep-link",
					    O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (unres_deep_file_fd < 0 || unres_deep_link_fd < 0)
			return 130;
	}

	/* E: 34 stacked mounts (> MAX_MOUNT_HOPS=32) with ~4450-byte path (< 128 steps). */
	{
		int cur = dup(base_fd);
		int m;

		if (cur < 0)
			return 131;
		for (m = 0; m < 34; m++) {
			int next = mount_tmpfs_on_subdir(cur, seg130);
			close(cur);
			if (next < 0)
				return 132;
			cur = next;
		}
		unres_mnt_dirfd = cur;
		if (create_proof_file(unres_mnt_dirfd, "mnt-hop-ok") < 0)
			return 133;
		unres_mnt_file_fd = openat(unres_mnt_dirfd, "mnt-hop-ok",
					   O_RDONLY | O_CLOEXEC);
		if (unres_mnt_file_fd < 0)
			return 134;
	}

	/* F: Bind-mounted overlay.d payload allowed via target, direct overlay.d denied,
	 *    and bind-mounted overlay over /proc/version still denied with EACCES. */
	{
		char src_path[64], dst_path[64];
		int ov_dir, ov_file, ov_ver_file, pub_file;

		if (mkdirat(base_fd, "overlay.d", 0755) < 0)
			return 135;
		ov_dir = openat(base_fd, "overlay.d",
				O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (ov_dir < 0 ||
		    create_proof_file(ov_dir, "payload") < 0 ||
		    create_proof_file(ov_dir, "version") < 0 ||
		    create_proof_file(base_fd, "public_target") < 0)
			return 136;
		ov_file = openat(ov_dir, "payload", O_PATH | O_NOFOLLOW | O_CLOEXEC);
		ov_ver_file = openat(ov_dir, "version", O_PATH | O_NOFOLLOW | O_CLOEXEC);
		pub_file = openat(base_fd, "public_target", O_PATH | O_NOFOLLOW | O_CLOEXEC);
		close(ov_dir);
		if (ov_file < 0 || ov_ver_file < 0 || pub_file < 0)
			return 137;
		snprintf(src_path, sizeof(src_path), "/proc/self/fd/%d", ov_file);
		snprintf(dst_path, sizeof(dst_path), "/proc/self/fd/%d", pub_file);
		if (mount(src_path, dst_path, NULL, MS_BIND, NULL) < 0) {
			close(ov_file);
			close(ov_ver_file);
			close(pub_file);
			return 138;
		}
		snprintf(src_path, sizeof(src_path), "/proc/self/fd/%d", ov_ver_file);
		if (mount(src_path, "/proc/version", NULL, MS_BIND, NULL) < 0) {
			close(ov_file);
			close(ov_ver_file);
			close(pub_file);
			return 165;
		}
		close(ov_file);
		close(ov_ver_file);
		close(pub_file);
		overlaid_ver_fd = open("/proc/version", O_PATH | O_CLOEXEC);
		if (overlaid_ver_fd < 0)
			return 166;
	}

	if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000))
		return 139;

	/* Verify A */
	pfd = openat(cross_ok_dirfd, "cross-ok", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 140;
	close(pfd);
	if (fstatat(cross_ok_dirfd, "cross-ok", &st, 0) < 0)
		return 141;
	if (fstatat(cross_ok_fd, "", &st, AT_EMPTY_PATH) < 0)
		return 142;
	errno = 0;
	pfd = openat(cross_ok_dirfd, "frida-cross", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 143;
	errno = 0;
	if (fstatat(cross_hidden_fd, "", &st, AT_EMPTY_PATH) == 0 || errno != ENOENT)
		return 144;

	/* Verify B */
	errno = 0;
	pfd = openat(hidden_mnt_dirfd, "benign-under-hidden-mnt", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 145;
	errno = 0;
	if (fstatat(hidden_mnt_dirfd, "benign-under-hidden-mnt", &st, 0) == 0 ||
	    errno != ENOENT)
		return 146;
	errno = 0;
	if (fstatat(hidden_mnt_file_fd, "", &st, AT_EMPTY_PATH) == 0 ||
	    errno != ENOENT)
		return 147;

	/* Verify C (explicit UNRESOLVED -> EACCES on file_open/inode_getattr/path_unlink) */
	errno = 0;
	pfd = openat(unres_cross_dirfd, "unresolved-cross-ok", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 148;
	errno = 0;
	if (fstatat(unres_cross_dirfd, "unresolved-cross-ok", &st, 0) == 0 ||
	    errno != EACCES)
		return 149;
	errno = 0;
	if (fstatat(unres_cross_file_fd, "", &st, AT_EMPTY_PATH) == 0 ||
	    errno != EACCES)
		return 150;
	errno = 0;
	if (unlinkat(unres_cross_dirfd, "unresolved-cross-ok", 0) == 0 ||
	    errno != EACCES)
		return 151;
	errno = 0;
	pfd = openat(unres_cross_dirfd, "frida-unresolved-cross", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 152;

	/* Verify D (single-fs depth > 128 -> EACCES) */
	errno = 0;
	pfd = openat(unres_deep_dirfd, "unresolved-deep-ok", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 153;
	errno = 0;
	if (fstatat(unres_deep_file_fd, "", &st, AT_EMPTY_PATH) == 0 ||
	    errno != EACCES)
		return 154;
	errno = 0;
	if (readlinkat(unres_deep_link_fd, "", lbuf, sizeof(lbuf)) >= 0 ||
	    errno != EACCES)
		return 155;

	/* Verify E (mount hops > 32 -> EACCES) */
	errno = 0;
	pfd = openat(unres_mnt_dirfd, "mnt-hop-ok", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 156;
	errno = 0;
	if (fstatat(unres_mnt_file_fd, "", &st, AT_EMPTY_PATH) == 0 ||
	    errno != EACCES)
		return 157;

	/* Verify F (bind-mounted overlay.d payload allowed, direct overlay.d denied,
	 *           bind-mounted /proc/version overlay still denied with EACCES) */
	pfd = openat(base_fd, "public_target", O_RDONLY | O_CLOEXEC);
	if (pfd < 0)
		return 158;
	close(pfd);
	if (fstatat(base_fd, "public_target", &st, 0) < 0)
		return 159;
	errno = 0;
	pfd = openat(base_fd, "overlay.d", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (pfd >= 0 || errno != ENOENT)
		return 160;
	errno = 0;
	pfd = open("/proc/version", O_RDONLY | O_CLOEXEC);
	if (pfd >= 0 || errno != EACCES)
		return 167;
	errno = 0;
	if (stat("/proc/version", &st) == 0 || errno != EACCES)
		return 168;
	errno = 0;
	if (access("/proc/version", R_OK) == 0 || errno != EACCES)
		return 169;
	errno = 0;
	if (fstatat(overlaid_ver_fd, "", &st, AT_EMPTY_PATH) == 0 || errno != EACCES)
		return 170;

	return rc;
}

static void cleanup_dir_chain(int root_fd, int depth, const char *seg_name)
{
	int fds[32];
	int i;

	if (depth <= 0 || depth > 32)
		return;
	fds[0] = openat(root_fd, seg_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fds[0] < 0)
		return;
	for (i = 1; i < depth; i++) {
		fds[i] = openat(fds[i - 1], seg_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (fds[i] < 0)
			break;
	}
	{
		int deepest = i - 1;
		unlinkat(fds[deepest], "over-max-ok", 0);
		unlinkat(fds[deepest], "frida-over-max", 0);
		if (deepest >= 19) {
			unlinkat(fds[19], "ok-leaf", 0);
			unlinkat(fds[19], "frida-deep", 0);
		}
		for (i = deepest; i > 0; i--) {
			close(fds[i]);
			unlinkat(fds[i - 1], seg_name, AT_REMOVEDIR);
		}
		close(fds[0]);
		unlinkat(root_fd, seg_name, AT_REMOVEDIR);
	}
}

/* Prove:
 * 1) unregisteredScopeAllow: host init_net UID 10000 + cookie-only + cgroup-only allowed.
 * 2) hostPrivilegedAllow: root (0) and system (1000) in registered scope allowed.
 * 3) registeredScopeDeny: ordinary (10000), isolated (99000) denied on hidden/selinux/proc-net
 *    while preserving valid 255-byte/near-PATH_MAX/over-PATH_MAX paths and isolated /proc/ + self/fd + meminfo.
 * 4) androidSecondUserDeny: second user ordinary appId (110000) denied independently.
 */
static int run_scope_proofs(const char *dir)
{
	char file_name[96];
	char link_name[96];
	char dir_name[96];
	char dir_inner_rel[112];
	char long_root_name[96];
	char mount_proof_name[96];
	char mount_proof_path[PATH_CAP];
	char valid_255_name[256];
	char hidden_255_name[256];
	char seg_name[185];
	char proof_cg_path[PATH_CAP];
	char proof_cid[65];
	char scopes_path[PATH_CAP];
	char cgroups_path[PATH_CAP];
	unsigned char random[16];
	uint64_t init_cookie;
	uint64_t proof_cookie = 0;
	int directory_fd = -1;
	int hidden_dir_fd = -1;
	int long_root_fd = -1;
	int near_max_dirfd = -1;
	int over_max_dirfd = -1;
	int over_max_ok_fd = -1;
	int over_max_hidden_fd = -1;
	int scopes_fd = -1;
	int cgroups_fd = -1;
	int proof_netns_fd = -1;
	int holder_c2p[2] = { -1, -1 };
	int holder_p2c[2] = { -1, -1 };
	pid_t holder_pid = -1;
	int cg_created = 0;
	int registered = 0;
	int rc = -EIO;
	size_t i;
	const int total_depth = 24; /* 20*184 = ~3700 (near PATH_MAX), 24*184 = ~4450 (> PATH_MAX) */

	init_cookie = current_netns_cookie();
	if (!init_cookie)
		return -ENOENT;
	if (pin_path(scopes_path, dir, "runtime_scopes") ||
	    pin_path(cgroups_path, dir, "runtime_cgroups"))
		return -ENAMETOOLONG;
	scopes_fd = bpf_obj_get(scopes_path);
	cgroups_fd = bpf_obj_get(cgroups_path);
	if (scopes_fd < 0 || cgroups_fd < 0) {
		rc = -errno;
		goto cleanup;
	}

	/* Defensive check: init_net cookie (8-byte key) must never be registered. */
	{
		struct runtime_scope_value check_val = {};
		if (bpf_map_lookup_elem(scopes_fd, &init_cookie, &check_val) == 0) {
			rc = -EPERM;
			goto cleanup;
		}
	}

	if (getrandom(random, sizeof(random), 0) != sizeof(random))
		goto cleanup;
	strcpy(file_name, ".xenoid-ebpf-deny-proof-");
	strcpy(link_name, ".xenoid-ebpf-link-proof-");
	strcpy(dir_name, ".xenoid-ebpf-dir-proof-");
	strcpy(long_root_name, "xproof-");
	strcpy(mount_proof_name, "xmproof-");
	snprintf(proof_cg_path, sizeof(proof_cg_path), "/sys/fs/cgroup/xenoid-ebpf-proof-");
	for (i = 0; i < sizeof(random); i++) {
		char hex[3];
		snprintf(hex, sizeof(hex), "%02x", random[i]);
		strcat(file_name, hex);
		strcat(link_name, hex);
		strcat(dir_name, hex);
		strcat(long_root_name, hex);
		strcat(mount_proof_name, hex);
		strcat(proof_cg_path, hex);
		memcpy(proof_cid + i * 2, hex, 2);
		memcpy(proof_cid + 32 + i * 2, hex, 2);
	}
	proof_cid[64] = '\0';
	snprintf(mount_proof_path, sizeof(mount_proof_path), "/var/tmp/%s", mount_proof_name);
	snprintf(dir_inner_rel, sizeof(dir_inner_rel), "%s/inner", dir_name);
	memset(valid_255_name, 'a', 255);
	valid_255_name[255] = '\0';
	memset(hidden_255_name, 'b', 250);
	memcpy(hidden_255_name + 250, "frida", 5);
	hidden_255_name[255] = '\0';
	memset(seg_name, 'd', 183);
	seg_name[183] = '\0';

	directory_fd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (directory_fd < 0) {
		rc = -errno;
		goto cleanup;
	}
	if (create_proof_file(directory_fd, file_name) < 0)
		goto cleanup;
	if (symlinkat("/dev/null", directory_fd, link_name) < 0)
		goto cleanup;
	if (mkdirat(directory_fd, dir_name, 0755) < 0)
		goto cleanup;
	hidden_dir_fd = openat(directory_fd, dir_name,
			       O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (hidden_dir_fd < 0 || create_proof_file(hidden_dir_fd, "inner") < 0)
		goto cleanup;

	/* Build long-path test tree: 255-byte leaf + nested near/over-PATH_MAX dirs */
	if (mkdirat(directory_fd, long_root_name, 0755) < 0 ||
	    mkdirat(directory_fd, mount_proof_name, 0755) < 0)
		goto cleanup;
	long_root_fd = openat(directory_fd, long_root_name,
			      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (long_root_fd < 0 ||
	    mkdirat(long_root_fd, "sub_a", 0755) < 0 ||
	    create_proof_file(long_root_fd, valid_255_name) < 0 ||
	    create_proof_file(long_root_fd, hidden_255_name) < 0 ||
	    create_proof_file(long_root_fd, "summary_shim_legit") < 0 ||
	    create_proof_file(long_root_fd, "memfd:frida") < 0)
		goto cleanup;
	{
		int cur_fd = dup(long_root_fd);
		int d;
		if (cur_fd < 0)
			goto cleanup;
		for (d = 0; d < total_depth; d++) {
			int next_fd;
			if (mkdirat(cur_fd, seg_name, 0755) < 0) {
				close(cur_fd);
				goto cleanup;
			}
			next_fd = openat(cur_fd, seg_name,
					 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
			close(cur_fd);
			if (next_fd < 0)
				goto cleanup;
			cur_fd = next_fd;
			if (d == 19) {
				near_max_dirfd = dup(cur_fd);
				if (near_max_dirfd < 0 ||
				    create_proof_file(near_max_dirfd, "ok-leaf") < 0 ||
				    create_proof_file(near_max_dirfd, "frida-deep") < 0) {
					close(cur_fd);
					goto cleanup;
				}
			}
		}
		over_max_dirfd = cur_fd;
		if (create_proof_file(over_max_dirfd, "over-max-ok") < 0 ||
		    create_proof_file(over_max_dirfd, "frida-over-max") < 0)
			goto cleanup;
		over_max_ok_fd = openat(over_max_dirfd, "over-max-ok",
					O_RDONLY | O_CLOEXEC);
		over_max_hidden_fd = openat(over_max_dirfd, "frida-over-max",
					    O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (over_max_ok_fd < 0 || over_max_hidden_fd < 0)
			goto cleanup;
	}

	if (mkdir(proof_cg_path, 0755) < 0) {
		rc = -errno;
		goto cleanup;
	}
	cg_created = 1;

	if (pipe2(holder_c2p, O_CLOEXEC) < 0 || pipe2(holder_p2c, O_CLOEXEC) < 0)
		goto cleanup;
	holder_pid = fork();
	if (holder_pid < 0)
		goto cleanup;
	if (holder_pid == 0) {
		uint64_t cookie;
		char done = 0;
		close(holder_c2p[0]);
		close(holder_p2c[1]);
		if (unshare(CLONE_NEWNET) < 0)
			_exit(1);
		cookie = current_netns_cookie();
		if (cookie <= 1)
			_exit(2);
		if (write(holder_c2p[1], &cookie, sizeof(cookie)) != sizeof(cookie))
			_exit(3);
		close(holder_c2p[1]);
		(void)read(holder_p2c[0], &done, 1);
		close(holder_p2c[0]);
		_exit(0);
	}
	close(holder_c2p[1]);
	holder_c2p[1] = -1;
	close(holder_p2c[0]);
	holder_p2c[0] = -1;
	if (read(holder_c2p[0], &proof_cookie, sizeof(proof_cookie)) != sizeof(proof_cookie) ||
	    proof_cookie <= 1 || proof_cookie == init_cookie)
		goto cleanup;
	{
		char ns_path[64];
		snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/net", (int)holder_pid);
		proof_netns_fd = open(ns_path, O_RDONLY | O_CLOEXEC);
		if (proof_netns_fd < 0)
			goto cleanup;
	}

	/* Exercise production bounded free-slot registration API (runtime_scopes + runtime_cgroups). */
	{
		const char *reg_err = NULL;
		uint32_t proof_slot = UINT32_MAX;
		if (register_scope_in_maps(scopes_fd, cgroups_fd, proof_cookie,
					   proof_cid, proof_cg_path, NULL, NULL, NULL,
					   &proof_slot, &reg_err) < 0) {
			fprintf(stderr, "xenoid-ebpf: proof scope register failed: %s\n",
				reg_err ? reg_err : "unknown");
			goto cleanup;
		}
		registered = 1;
	}

	{
		int selinux_readable = 0;
		int sfd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
		if (sfd >= 0) {
			char ch = 0;
			if (read(sfd, &ch, 1) == 1)
				selinux_readable = 1;
			close(sfd);
		}

		struct scope_proof_env env = {
			.directory_fd = directory_fd,
			.long_root_fd = long_root_fd,
			.near_max_dirfd = near_max_dirfd,
			.over_max_dirfd = over_max_dirfd,
			.over_max_ok_fd = over_max_ok_fd,
			.over_max_hidden_fd = over_max_hidden_fd,
			.proof_netns_fd = proof_netns_fd,
			.selinux_root_readable = selinux_readable,
			.proof_cg_path = proof_cg_path,
			.mount_proof_path = mount_proof_path,
			.file_name = file_name,
			.link_name = link_name,
			.dir_name = dir_name,
			.dir_inner_rel = dir_inner_rel,
			.valid_255_name = valid_255_name,
			.hidden_255_name = hidden_255_name,
		};
		unsigned long long before = deny_count_for_dir(dir);
		unsigned long long after;

		if (run_proof_child("unregistered_host_uid10000",
				    proof_unregistered_host_uid10000, &env) < 0 ||
		    run_proof_child("cookie_only_outside_cgroup",
				    proof_cookie_only_outside_cgroup, &env) < 0 ||
		    run_proof_child("cgroup_only_unregistered_netns",
				    proof_cgroup_only_unregistered_netns, &env) < 0 ||
		    run_proof_child("registered_root_allow",
				    proof_registered_root_allow, &env) < 0 ||
		    run_proof_child("registered_system_allow",
				    proof_registered_system_allow, &env) < 0 ||
		    run_proof_child("registered_ordinary_app",
				    proof_registered_ordinary_app, &env) < 0 ||
		    run_proof_child("registered_path_resolution",
				    proof_registered_path_resolution, &env) < 0 ||
		    run_proof_child("registered_second_user_app",
				    proof_registered_second_user_app, &env) < 0 ||
		    run_proof_child("registered_isolated_app",
				    proof_registered_isolated_app, &env) < 0) {
			rc = -EACCES;
			goto cleanup;
		}

		after = deny_count_for_dir(dir);
		if (after >= before + 10) {
			rc = 0;
		} else {
			fprintf(stderr,
				"xenoid-ebpf: deny_count delta insufficient before=%llu after=%llu\n",
				before, after);
			rc = -EIO;
		}
	}

cleanup:
	if (registered)
		(void)unregister_scope_in_maps(scopes_fd, cgroups_fd, proof_cid);
	if (holder_p2c[1] >= 0) {
		char done = '1';
		(void)write(holder_p2c[1], &done, 1);
		close(holder_p2c[1]);
	}
	if (holder_p2c[0] >= 0)
		close(holder_p2c[0]);
	if (holder_c2p[0] >= 0)
		close(holder_c2p[0]);
	if (holder_c2p[1] >= 0)
		close(holder_c2p[1]);
	if (holder_pid > 0) {
		int st = 0;
		waitpid(holder_pid, &st, 0);
	}
	if (proof_netns_fd >= 0)
		close(proof_netns_fd);
	if (cg_created) {
		struct timespec retry_ts = { .tv_sec = 0, .tv_nsec = 5000000L };
		for (i = 0; i < 20; i++) {
			if (rmdir(proof_cg_path) == 0 || errno == ENOENT)
				break;
			nanosleep(&retry_ts, NULL);
		}
	}
	if (over_max_hidden_fd >= 0)
		close(over_max_hidden_fd);
	if (over_max_ok_fd >= 0)
		close(over_max_ok_fd);
	if (over_max_dirfd >= 0)
		close(over_max_dirfd);
	if (near_max_dirfd >= 0)
		close(near_max_dirfd);
	if (long_root_fd >= 0) {
		cleanup_dir_chain(long_root_fd, total_depth, seg_name);
		unlinkat(long_root_fd, "sub_a", AT_REMOVEDIR);
		unlinkat(long_root_fd, valid_255_name, 0);
		unlinkat(long_root_fd, hidden_255_name, 0);
		unlinkat(long_root_fd, "summary_shim_legit", 0);
		unlinkat(long_root_fd, "memfd:frida", 0);
		close(long_root_fd);
	}
	if (hidden_dir_fd >= 0) {
		unlinkat(hidden_dir_fd, "inner", 0);
		close(hidden_dir_fd);
	}
	if (directory_fd >= 0) {
		unlinkat(directory_fd, mount_proof_name, AT_REMOVEDIR);
		unlinkat(directory_fd, long_root_name, AT_REMOVEDIR);
		unlinkat(directory_fd, dir_name, AT_REMOVEDIR);
		unlinkat(directory_fd, link_name, 0);
		unlinkat(directory_fd, file_name, 0);
		close(directory_fd);
	}
	if (cgroups_fd >= 0)
		close(cgroups_fd);
	if (scopes_fd >= 0)
		close(scopes_fd);
	return rc;
}

static int cmd_stage(const char *transaction, const char *digest,
		     const char *artifact_digest)
{
	char dir[PATH_CAP];
	char current_digest[65] = {};
	char current_artifact[65] = {};
	char verify_digest[65] = {};
	char verify_artifact[65] = {};
	int err;
	int current_loaded;

	if (!valid_hex(digest, 64) || !valid_hex(artifact_digest, 64) ||
	    transaction_dir(dir, transaction)) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_request_invalid", 0);
		return 2;
	}
	if (!bpf_lsm_and_btf_active()) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_lsm_unavailable", 0);
		return 1;
	}
	err = ensure_pin_roots();
	if (err || reconcile_transactions()) {
		emit_status(0, 0, NULL, NULL, NULL, 0,
			    err ? "ebpf_pin_root_invalid" : "ebpf_transaction_conflict",
			    0);
		return 1;
	}
	if (clear_pin_dir(dir)) {
		emit_status(0, 0, NULL, NULL, NULL, 0,
			    "ebpf_transaction_discard_unverified", 0);
		return 1;
	}
	current_loaded = status_for_dir(PIN_CURRENT, current_digest, current_artifact);
	if (ensure_directory(dir, 0700) == 0 &&
	    stage_lsm(dir, digest, artifact_digest) == 0 &&
	    status_for_dir(dir, verify_digest, verify_artifact) &&
	    !strcmp(verify_digest, digest) &&
	    !strcmp(verify_artifact, artifact_digest)) {
		emit_status(1, 1, digest, artifact_digest, "lsm",
			    count_scopes_for_dir(dir), NULL, 0);
		return 0;
	}
	clear_pin_dir(dir);
	emit_status(0, current_loaded,
		    current_loaded ? current_digest : NULL,
		    current_loaded ? current_artifact : NULL,
		    current_loaded ? "lsm" : NULL,
		    current_loaded ? count_scopes_for_dir(PIN_CURRENT) : 0,
		    current_loaded ? "ebpf_attach_not_coexistent" : "ebpf_attach_failed",
		    current_loaded);
	return 1;
}

static int cmd_prove(const char *transaction, const char *expected_digest,
		     const char *expected_artifact)
{
	char dir[PATH_CAP];
	char digest[65] = {};
	char artifact[65] = {};

	if (!valid_hex(expected_digest, 64) ||
	    !valid_hex(expected_artifact, 64) ||
	    transaction_dir(dir, transaction) ||
	    !status_for_dir(dir, digest, artifact) ||
	    strcmp(digest, expected_digest) ||
	    strcmp(artifact, expected_artifact)) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_stage_invalid", 0);
		return 1;
	}
	if (run_scope_proofs(dir) != 0) {
		emit_status(0, 1, digest, artifact, "lsm",
			    count_scopes_for_dir(dir), "ebpf_deny_proof_failed", 0);
		return 1;
	}
	emit_status(1, 1, digest, artifact, "lsm",
		    count_scopes_for_dir(dir), NULL, 0);
	return 0;
}

static int cmd_activate(const char *transaction, const char *expected_digest,
			const char *expected_artifact)
{
	char stage[PATH_CAP];
	char rollback[PATH_CAP];
	char digest[65] = {};
	char artifact[65] = {};
	int had_current;

	if (!valid_hex(expected_digest, 64) ||
	    !valid_hex(expected_artifact, 64) ||
	    transaction_dir(stage, transaction) ||
	    snprintf(rollback, sizeof(rollback), "%s/rollback-%s",
		     PIN_TRANSACTIONS, transaction) >= (int)sizeof(rollback) ||
	    !status_for_dir(stage, digest, artifact) ||
	    strcmp(digest, expected_digest) ||
	    strcmp(artifact, expected_artifact)) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_stage_invalid", 0);
		return 1;
	}
	if (clear_pin_dir(rollback)) {
		emit_status(0, 0, NULL, NULL, NULL, 0,
			    "ebpf_rollback_unverified", 0);
		return 1;
	}
	had_current = access(PIN_CURRENT, F_OK) == 0;
	if (had_current && rename(PIN_CURRENT, rollback) < 0) {
		emit_status(0, 1, NULL, NULL, NULL, 0,
			    "ebpf_atomic_swap_unavailable", 1);
		return 1;
	}
	if (rename(stage, PIN_CURRENT) < 0) {
		if (had_current && rename(rollback, PIN_CURRENT) < 0)
			emit_status(0, 0, NULL, NULL, NULL, 0,
				    "ebpf_rollback_unverified", 0);
		else
			emit_status(0, had_current, NULL, NULL, NULL, 0,
				    "ebpf_atomic_swap_unavailable", 1);
		return 1;
	}
	memset(digest, 0, sizeof(digest));
	memset(artifact, 0, sizeof(artifact));
	if (!status_for_dir(PIN_CURRENT, digest, artifact) ||
	    strcmp(digest, expected_digest) ||
	    strcmp(artifact, expected_artifact)) {
		clear_pin_dir(PIN_CURRENT);
		if (had_current && rename(rollback, PIN_CURRENT) < 0)
			emit_status(0, 0, NULL, NULL, NULL, 0,
				    "ebpf_rollback_unverified", 0);
		else
			emit_status(0, had_current, NULL, NULL, NULL, 0,
				    "ebpf_activation_unverified", 0);
		return 1;
	}
	if (had_current && clear_pin_dir(rollback)) {
		emit_status(0, 1, digest, artifact, "lsm",
			    count_scopes_for_dir(PIN_CURRENT),
			    "ebpf_rollback_unverified", 0);
		return 1;
	}
	if (clear_legacy_pins()) {
		emit_status(0, 1, digest, artifact, "lsm",
			    count_scopes_for_dir(PIN_CURRENT),
			    "ebpf_legacy_detach_unverified", 0);
		return 1;
	}
	emit_status(1, 1, digest, artifact, "lsm",
		    count_scopes_for_dir(PIN_CURRENT), NULL, 0);
	return 0;
}

static int cmd_discard(const char *transaction)
{
	char dir[PATH_CAP];

	if (transaction_dir(dir, transaction)) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_request_invalid", 0);
		return 2;
	}
	if (clear_pin_dir(dir) || access(dir, F_OK) == 0 || errno != ENOENT) {
		emit_status(0, 0, NULL, NULL, NULL, 0,
			    "ebpf_transaction_discard_unverified", 0);
		return 1;
	}
	emit_status(1, 0, NULL, NULL, NULL, 0, NULL, 0);
	return 0;
}

static int cmd_register_scope(const char *cookie_text, const char *container_id,
			      const char *cgroup_path,
			      const char *uname_release,
			      const char *uname_version,
			      const char *soc_family)
{
	char digest[65] = {};
	char artifact[65] = {};
	char scopes_path[PATH_CAP];
	char cgroups_path[PATH_CAP];
	unsigned long long parsed;
	char *end = NULL;
	uint64_t net_cookie;
	uint32_t slot = 0;
	const char *err_code = "ebpf_scope_register_failed";
	int scopes_fd = -1;
	int cgroups_fd = -1;

	if (!cookie_text || !*cookie_text || !valid_hex(container_id, 64)) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_request_invalid\"}\n");
		return 2;
	}
	if (!cgroup_path || !*cgroup_path) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_cgroup_required\"}\n");
		return 2;
	}
	errno = 0;
	parsed = strtoull(cookie_text, &end, 10);
	if (errno || !end || *end != '\0' || parsed == 0) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_request_invalid\"}\n");
		return 2;
	}
	net_cookie = (uint64_t)parsed;
	if (net_cookie == 1) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_host_netns_forbidden\"}\n");
		return 1;
	}
	if (!status_for_dir(PIN_CURRENT, digest, artifact) ||
	    pin_path(scopes_path, PIN_CURRENT, "runtime_scopes") ||
	    pin_path(cgroups_path, PIN_CURRENT, "runtime_cgroups")) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_not_loaded\"}\n");
		return 1;
	}
	scopes_fd = bpf_obj_get(scopes_path);
	cgroups_fd = bpf_obj_get(cgroups_path);
	if (scopes_fd < 0 || cgroups_fd < 0) {
		if (cgroups_fd >= 0)
			close(cgroups_fd);
		if (scopes_fd >= 0)
			close(scopes_fd);
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_map_unavailable\"}\n");
		return 1;
	}

	if (register_scope_in_maps(scopes_fd, cgroups_fd, net_cookie,
				   container_id, cgroup_path,
				   uname_release, uname_version, soc_family, &slot,
				   &err_code) < 0) {
		close(cgroups_fd);
		close(scopes_fd);
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"%s\"}\n",
		       err_code);
		return 1;
	}
	close(cgroups_fd);
	close(scopes_fd);
	printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":true,\"action\":\"register\",\"netnsCookie\":%llu,\"cgroupSlot\":%u,\"scopeCount\":%u}\n",
	       (unsigned long long)net_cookie, slot,
	       count_scopes_for_dir(PIN_CURRENT));
	return 0;
}

static int cmd_unregister_scope(const char *container_id)
{
	char scopes_path[PATH_CAP];
	char cgroups_path[PATH_CAP];
	size_t del_n;
	int scopes_fd;
	int cgroups_fd;

	if (!valid_hex(container_id, 64)) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_request_invalid\"}\n");
		return 2;
	}
	if (pin_path(scopes_path, PIN_CURRENT, "runtime_scopes") ||
	    pin_path(cgroups_path, PIN_CURRENT, "runtime_cgroups")) {
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":false,\"error\":\"ebpf_scope_request_invalid\"}\n");
		return 1;
	}
	scopes_fd = bpf_obj_get(scopes_path);
	cgroups_fd = bpf_obj_get(cgroups_path);
	if (scopes_fd < 0) {
		if (cgroups_fd >= 0)
			close(cgroups_fd);
		printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":true,\"action\":\"unregister\",\"removed\":0,\"scopeCount\":0}\n");
		return 0;
	}
	del_n = unregister_scope_in_maps(scopes_fd, cgroups_fd, container_id);
	if (cgroups_fd >= 0)
		close(cgroups_fd);
	close(scopes_fd);
	printf("{\"schema\":\"dev.xenoid.ebpf-scope/v2\",\"ok\":true,\"action\":\"unregister\",\"removed\":%zu,\"scopeCount\":%u}\n",
	       del_n, count_scopes_for_dir(PIN_CURRENT));
	return 0;
}

static int cmd_status(void)
{
	char digest[65] = {};
	char artifact[65] = {};

	if (!bpf_lsm_and_btf_active()) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_lsm_unavailable", 0);
		return 1;
	}
	if (!status_for_dir(PIN_CURRENT, digest, artifact)) {
		emit_status(0, 0, NULL, NULL, NULL, 0, "ebpf_not_loaded", 0);
		return 1;
	}
	if (!transactions_empty()) {
		emit_status(0, 1, digest, artifact, "lsm",
			    count_scopes_for_dir(PIN_CURRENT),
			    "ebpf_transaction_pending", 0);
		return 1;
	}
	if (run_scope_proofs(PIN_CURRENT) != 0) {
		emit_status(0, 1, digest, artifact, "lsm",
			    count_scopes_for_dir(PIN_CURRENT),
			    "ebpf_deny_proof_failed", 0);
		return 1;
	}
	emit_status(1, 1, digest, artifact, "lsm",
		    count_scopes_for_dir(PIN_CURRENT), NULL, 0);
	return 0;
}

static void clear_transactions(void)
{
	rmdir(PIN_TRANSACTIONS);
}

static int cmd_unload(void)
{
	if (discard_all_transactions()) {
		emit_status(0, 1, NULL, NULL, NULL, 0,
			    "ebpf_transaction_conflict", 0);
		return 1;
	}
	if (clear_pin_dir(PIN_CURRENT)) {
		emit_status(0, 1, NULL, NULL, NULL, 0,
			    "ebpf_unload_unverified", 0);
		return 1;
	}
	clear_transactions();
	if (clear_legacy_pins()) {
		emit_status(0, 1, NULL, NULL, NULL, 0,
			    "ebpf_unload_unverified", 0);
		return 1;
	}
	rmdir(PIN_BASE);
	if (access(PIN_BASE, F_OK) == 0 ||
	    access(PIN_CURRENT, F_OK) == 0 ||
	    access(LEGACY_PIN_DIR, F_OK) == 0) {
		emit_status(0, 1, NULL, NULL, NULL, 0,
			    "ebpf_unload_unverified", 0);
		return 1;
	}
	emit_status(1, 0, NULL, NULL, NULL, 0, NULL, 0);
	return 0;
}

static int cmd_load(const char *digest, const char *artifact_digest)
{
	char transaction[33];
	unsigned long long value =
		((unsigned long long)time(NULL) << 32) ^
		(unsigned long long)getpid();

	snprintf(transaction, sizeof(transaction), "%032llx", value);
	if (cmd_stage(transaction, digest, artifact_digest))
		return 1;
	if (cmd_prove(transaction, digest, artifact_digest)) {
		cmd_discard(transaction);
		return 1;
	}
	if (cmd_activate(transaction, digest, artifact_digest)) {
		cmd_discard(transaction);
		return 1;
	}
	return 0;
}

static void usage(const char *program)
{
	fprintf(stderr,
		"usage: %s stage TX INPUT ARTIFACT|prove TX INPUT ARTIFACT|"
		"activate TX INPUT ARTIFACT|discard TX|load INPUT ARTIFACT|"
		"register-scope NETNS_COOKIE CONTAINER_ID CGROUP_PATH|"
		"unregister-scope CONTAINER_ID|status|unload\n",
		program);
}

int main(int argc, char **argv)
{
	int lock_fd;
	struct stat lock_stat;
	int result = 2;

	lock_fd = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (lock_fd < 0 || fstat(lock_fd, &lock_stat) < 0 ||
	    !S_ISREG(lock_stat.st_mode) || lock_stat.st_uid != 0 ||
	    (lock_stat.st_mode & 0777) != 0600 || lock_stat.st_nlink != 1 ||
	    flock(lock_fd, LOCK_EX) < 0) {
		if (lock_fd >= 0)
			close(lock_fd);
		emit_status(0, 0, NULL, NULL, NULL, 0,
			    "ebpf_loader_lock_failed", 0);
		return 1;
	}
	libbpf_set_print(libbpf_print_fn);
	if (argc == 2 && !strcmp(argv[1], "status"))
		result = cmd_status();
	else if (argc == 2 && !strcmp(argv[1], "unload"))
		result = cmd_unload();
	else if (argc == 3 && !strcmp(argv[1], "discard"))
		result = cmd_discard(argv[2]);
	else if (argc == 3 && !strcmp(argv[1], "unregister-scope"))
		result = cmd_unregister_scope(argv[2]);
	else if (argc == 4 && !strcmp(argv[1], "register-scope"))
		result = cmd_register_scope(argv[2], argv[3], NULL, NULL, NULL, NULL);
	else if (argc == 5 && !strcmp(argv[1], "register-scope"))
		result = cmd_register_scope(argv[2], argv[3], argv[4], NULL, NULL, NULL);
	else if (argc == 6 && !strcmp(argv[1], "register-scope"))
		result = cmd_register_scope(argv[2], argv[3], argv[4], argv[5], NULL, NULL);
	else if (argc == 7 && !strcmp(argv[1], "register-scope"))
		result = cmd_register_scope(argv[2], argv[3], argv[4], argv[5], argv[6], NULL);
	else if (argc == 8 && !strcmp(argv[1], "register-scope"))
		result = cmd_register_scope(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7]);
	else if (argc == 4 && !strcmp(argv[1], "load"))
		result = cmd_load(argv[2], argv[3]);
	else if (argc == 5 && !strcmp(argv[1], "stage"))
		result = cmd_stage(argv[2], argv[3], argv[4]);
	else if (argc == 5 && !strcmp(argv[1], "prove"))
		result = cmd_prove(argv[2], argv[3], argv[4]);
	else if (argc == 5 && !strcmp(argv[1], "activate"))
		result = cmd_activate(argv[2], argv[3], argv[4]);
	else
		usage(argv[0]);
	flock(lock_fd, LOCK_UN);
	close(lock_fd);
	return result;
}
