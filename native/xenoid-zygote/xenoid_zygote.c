// libxenoid_zygote.c — zygote framework and process-surface compatibility.
// The production app_process64 loads this together with xenoid_shim.c as an
// ordinary leading DT_NEEDED dependency. This keeps linker preload state empty
// while preserving one process-wide implementation for zygote descendants.
//
// Layering rule: ro.hardware=raven is correct before zygote startup because the
// runtime image publishes the base graphics implementation under Raven HAL
// names. Apps and system_server therefore share one hardware identity.
// EGL/Vulkan driver-selection properties stay real even inside apps: the
// loaders run in those processes. xenoid_gles_vk.c presents graphics identity
// after real API dispatch instead, without changing driver selection.
//
// Android 13 note: SystemProperties.get (the Build.* path) resolves values via
// __system_property_find + __system_property_read_callback, NOT
// __system_property_get. Both are interposed below, and the staged DRM identity
// property is hidden from app readers on every libc read path (find, get,
// read_callback enumeration, foreach).
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include "../xenoid-hide/xenoid_policy.h"
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#ifdef __linux__
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif

extern void *dlsym(void *handle, const char *symbol);
#define RTLD_NEXT ((void*)-1)

#define XENOID_PROP_NAME_MAX  32u
#define XENOID_PROP_VALUE_MAX 92u
#define XENOID_PROP_SERIAL(val_len, ver) \
  ((((uint32_t)(val_len)) << 24) | ((uint32_t)(ver) & 0x0000fffeu))

typedef int (*spg_t)(const char*, char*);
typedef const void *(*spf_t)(const char*);
typedef int (*spr_t)(const void*, char*, char*);
typedef void (*rcb_cb_t)(void*, const char*, const char*, uint32_t);
typedef void (*rcb_t)(const void*, rcb_cb_t, void*);
typedef void (*foreach_cb_t)(const void*, void*);
typedef int (*foreach_t)(foreach_cb_t, void*);
typedef uint32_t (*serial_t)(const void*);
typedef _Bool (*wait_t)(const void*, uint32_t, uint32_t*, const struct timespec*);

#ifdef __linux__
/* Stock Android permits getpriority()/setpriority(), but PRIO_USER otherwise
 * reveals every active UID without consulting procfs or PackageManager.
 * Preserve process and process-group operations while making the cross-UID
 * oracle uniformly ESRCH for ordinary and isolated apps. Both filters run
 * during zygote specialization before the UID/capability drop, so raw syscalls
 * follow the same rule without relying on libc interposition or a userspace
 * NO_NEW_PRIVS assumption. */
typedef _Bool (*app_seccomp_filter_t)(void);

static _Bool install_uid_priority_seccomp(app_seccomp_filter_t real_filter) {
  if (!real_filter || !real_filter()) return 0;
  struct sock_filter instructions[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpriority, 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setpriority, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PRIO_USER, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ESRCH & SECCOMP_RET_DATA)),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog program = {
    .len = (unsigned short)(sizeof(instructions) / sizeof(instructions[0])),
    .filter = instructions,
  };
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

/* libandroid_runtime calls these C++-mangled bionic symbols through the PLT.
 * This library is app_process64's leading ordinary DT_NEEDED dependency, so it
 * extends the stock installation without patching framework binaries. */
_Bool xenoid_app_seccomp_filter(void) __asm__("_Z22set_app_seccomp_filterv");
_Bool xenoid_app_seccomp_filter(void) {
  app_seccomp_filter_t real_filter =
      (app_seccomp_filter_t)dlsym(RTLD_NEXT, "_Z22set_app_seccomp_filterv");
  return install_uid_priority_seccomp(real_filter);
}

_Bool xenoid_app_zygote_seccomp_filter(void) __asm__("_Z29set_app_zygote_seccomp_filterv");
_Bool xenoid_app_zygote_seccomp_filter(void) {
  app_seccomp_filter_t real_filter =
      (app_seccomp_filter_t)dlsym(RTLD_NEXT, "_Z29set_app_zygote_seccomp_filterv");
  return install_uid_priority_seccomp(real_filter);
}
#endif

static spg_t real_get;
static spf_t real_find;
static spr_t real_read;
static rcb_t real_rcb;
static foreach_t real_foreach;
static serial_t real_serial;
static wait_t real_wait;
static char g_baked_hw[64] = "raven";
static char g_baked_sku[64] = "G8V0U";
static char g_baked_platform[64] = "gs101";
static pthread_once_t prop_symbols_once = PTHREAD_ONCE_INIT;

static void load_baked_prop(const char *key, char *dst, size_t cap) {
  if (!real_get || !key || !dst || cap == 0) return;
  char raw[XENOID_PROP_VALUE_MAX];
  raw[0] = '\0';
  int n = real_get(key, raw);
  if (n > 0 && raw[0] && strcmp(raw, "redroid") != 0 && strcmp(raw, "ranchu") != 0) {
    snprintf(dst, cap, "%s", raw);
  }
}

static void resolve_prop_symbols_once(void) {
  if (!real_get) real_get = (spg_t)dlsym(RTLD_NEXT, "__system_property_get");
  if (!real_find) real_find = (spf_t)dlsym(RTLD_NEXT, "__system_property_find");
  if (!real_read) real_read = (spr_t)dlsym(RTLD_NEXT, "__system_property_read");
  if (!real_rcb) real_rcb = (rcb_t)dlsym(RTLD_NEXT, "__system_property_read_callback");
  if (!real_foreach) real_foreach = (foreach_t)dlsym(RTLD_NEXT, "__system_property_foreach");
  if (!real_serial) real_serial = (serial_t)dlsym(RTLD_NEXT, "__system_property_serial");
  if (!real_wait) real_wait = (wait_t)dlsym(RTLD_NEXT, "__system_property_wait");
  load_baked_prop("ro.hardware", g_baked_hw, sizeof(g_baked_hw));
  load_baked_prop("ro.boot.hardware.sku", g_baked_sku, sizeof(g_baked_sku));
  load_baked_prop("ro.board.platform", g_baked_platform, sizeof(g_baked_platform));
}

static void resolve_prop_symbols(void) {
  pthread_once(&prop_symbols_once, resolve_prop_symbols_once);
}

static size_t copy_bounded(char *dst, const char *src, size_t cap) {
  if (!src) src = "";
  if (cap == 0) return 0;
  size_t len = strlen(src);
  size_t copy = len < (cap - 1) ? len : (cap - 1);
  if (dst) {
    memcpy(dst, src, copy);
    dst[copy] = '\0';
  }
  return copy;
}

static uint32_t make_spoof_serial(const char *name, const char *value, uint32_t orig_serial) {
  size_t len = value ? strlen(value) : 0u;
  if (len >= XENOID_PROP_VALUE_MAX) len = XENOID_PROP_VALUE_MAX - 1u;
  uint32_t ver = (name && !strncmp(name, "ro.", 3))
      ? 0u
      : ((orig_serial & 0x0000fffeu) ? (orig_serial & 0x0000fffeu) : 2u);
  return XENOID_PROP_SERIAL(len, ver);
}

static const char *spoof_value_uid(const char *name, int is_app){
  if (!name) return NULL;
  if (is_app) {
    const struct xenoid_hide_policy *policy = xenoid_policy_current();
    const char *override = xenoid_policy_property(policy, name);
    if (override) return override;
    if (!policy->hide_adb && xenoid_policy_adb_property(name)) return NULL;
  }
  /* Build.HARDWARE matches the Raven identity. The runtime image provides
     raven-named gralloc/HWC modules before graphics initialization.
     Canonical Build strings (ro.build.*, ro.product.*, ro.bootloader) come
     from baked build.prop + xenoid-prop-area; EGL/Vulkan driver-selection
     properties (ro.hardware.egl, ro.hardware.vulkan) and service.adb.tcp.port
     retain their real working values. */
  switch (name[0]) {
  case 'r':
    if (name[1] != 'o' || name[2] != '.') return NULL;
    if (!strncmp(name + 3, "hardware", 8)) {
      const char *tail = name + 11;
      if (*tail == '\0') return g_baked_hw;
      if (*tail != '.') return NULL;
      tail++;
      if (!strcmp(tail, "sku")) return g_baked_sku;
      if (!is_app) return NULL;
      if (!strcmp(tail, "gralloc") || !strcmp(tail, "graphics") ||
          !strcmp(tail, "audio") || !strcmp(tail, "hwcomposer") ||
          !strcmp(tail, "audio.primary") || !strcmp(tail, "camera") ||
          !strcmp(tail, "sensors") || !strcmp(tail, "gnss") ||
          !strcmp(tail, "biometrics.fingerprint"))
        return g_baked_hw;
      return NULL;
    }
    if (!strcmp(name + 3, "boot.hardware")) return g_baked_hw;
    if (!strcmp(name + 3, "boot.hardware.sku")) return g_baked_sku;
    if (!strcmp(name + 3, "board.platform")) return g_baked_platform;
    if (!strcmp(name + 3, "debuggable")) return "0";
    if (!strcmp(name + 3, "adb.secure")) return "1";
    if (is_app && !strncmp(name + 3, "crypto.", 7)) {
      if (!strcmp(name + 10, "state")) return "encrypted";
      if (!strcmp(name + 10, "type")) return "file";
    }
    return NULL;
  case 's':
    if (!strcmp(name, "service.adb.tls.port")) return "-1";
    if (!strcmp(name, "sys.usb.config") || !strcmp(name, "sys.usb.state")) return "mtp";
    return NULL;
  case 'i':
    if (!strcmp(name, "init.svc.adbd")) return "stopped";
    return NULL;
  case 'p':
    if (!strcmp(name, "persist.sys.usb.config")) return "mtp";
    return NULL;
  default:
    return NULL;
  }
}

/* Internal staging, emulator, container, and branded service properties must
   behave as nonexistent inside unprivileged app processes on every libc read
   path (find, get, read_callback, foreach). Non-app contexts (shell/adbd/root/
   system_server) are unaffected by construction, and xenoid_drm.c reads
   persist.xenoid.drm.id through RTLD_NEXT real symbols directly. */
static int xenoid_property_hidden_uid(const char *name, int is_app){
  if (!name || !is_app) return 0;
  switch (name[0]) {
  case 'p':
    return !strncmp(name, "persist.xenoid.", 15) ||
           !strncmp(name, "persist.redroid.", 16);
  case 'r':
    if (name[1] != 'o' || name[2] != '.') return 0;
    if (!strncmp(name + 3, "boot.", 5)) {
      const char *tail = name + 8;
      return !strncmp(tail, "redroid_", 8) ||
             !strcmp(tail, "use_redroid_c2") ||
             !strcmp(tail, "use_memfd") ||
             !strcmp(tail, "qemu");
    }
    if (!strncmp(name + 3, "redroid.", 8)) return 1;
    if (!strncmp(name + 3, "kernel.", 7)) {
      const char *tail = name + 10;
      return !strncmp(tail, "redroid.", 8) || !strcmp(tail, "qemu");
    }
    if (!strncmp(name + 3, "boottime.", 9)) {
      const char *tail = name + 12;
      size_t tlen = strlen(tail);
      return !strncmp(tail, "redroid", 7) || !strncmp(tail, "xenoid", 6) ||
             !strncmp(tail, "vendor.xenoid", 13) ||
             (!strncmp(tail, "vendor.", 7) &&
              ((tlen > 6 && !strcmp(tail + tlen - 6, "-sysfs")) ||
               (tlen > 6 && !strcmp(tail + tlen - 6, "-props"))));
    }
    return 0;
  case 'v':
    return !strncmp(name, "vendor.redroid.", 15) ||
           !strcmp(name, "vendor.rild.libpath");
  case 'i':
    if (!strncmp(name, "init.svc.", 9)) {
      const char *tail = name + 9;
      size_t tlen = strlen(tail);
      return !strncmp(tail, "redroid", 7) || !strncmp(tail, "xenoid", 6) ||
             !strncmp(tail, "vendor.xenoid", 13) ||
             (!strncmp(tail, "vendor.", 7) &&
              ((tlen > 6 && !strcmp(tail + tlen - 6, "-sysfs")) ||
               (tlen > 6 && !strcmp(tail + tlen - 6, "-props"))));
    }
    if (!strncmp(name, "init.svc_debug_pid.", 19)) {
      const char *tail = name + 19;
      size_t tlen = strlen(tail);
      return !strncmp(tail, "redroid", 7) || !strncmp(tail, "xenoid", 6) ||
             !strncmp(tail, "vendor.xenoid", 13) ||
             (!strncmp(tail, "vendor.", 7) &&
              ((tlen > 6 && !strcmp(tail + tlen - 6, "-sysfs")) ||
               (tlen > 6 && !strcmp(tail + tlen - 6, "-props"))));
    }
    return 0;
  default:
    return 0;
  }
}

static int xenoid_property_hidden(const char *name){
  return xenoid_property_hidden_uid(name, getuid() >= 10000);
}

int __system_property_get(const char *name, char *value){
  resolve_prop_symbols();
  int is_app = getuid() >= 10000;
  if (xenoid_property_hidden_uid(name, is_app)) { if (value) value[0] = 0; return 0; }
  const char *sv = spoof_value_uid(name, is_app);
  if (sv) return (int)copy_bounded(value, sv, XENOID_PROP_VALUE_MAX);
  if (real_get) return real_get(name, value);
  if (value) value[0] = 0;
  return 0;
}

/* Android 13 Bionic prop_info ABI layout: 4-byte-aligned atomic serial at +0,
   value[92] at +4, NUL-terminated property name at +96. Keeping synthetic
   records in writable .data with exact Bionic layout guarantees that even
   callers resolving real libc __system_property_read / _serial / _wait
   directly never fault on ARM64 LDAR alignment or read stray bytes. */
struct xenoid_prop_record {
  uint32_t serial;
  char value[XENOID_PROP_VALUE_MAX];
  char name[64];
} __attribute__((aligned(4)));

_Static_assert(offsetof(struct xenoid_prop_record, serial) == 0, "prop_info serial offset");
_Static_assert(offsetof(struct xenoid_prop_record, value) == 4, "prop_info value offset");
_Static_assert(offsetof(struct xenoid_prop_record, name) == 96, "prop_info name offset");
_Static_assert(_Alignof(struct xenoid_prop_record) >= 4, "prop_info alignment");

static struct xenoid_prop_record xenoid_prop_token_tls = {
  XENOID_PROP_SERIAL(2u, 2u), "-1", "service.adb.tls.port"
};
static struct xenoid_prop_record xenoid_prop_token_tls_enable = {
  XENOID_PROP_SERIAL(0u, 2u), "", "persist.adb.tls_server.enable"
};
static struct xenoid_prop_record xenoid_prop_token_crypto_state = {
  XENOID_PROP_SERIAL(9u, 0u), "encrypted", "ro.crypto.state"
};
static struct xenoid_prop_record xenoid_prop_token_crypto_type = {
  XENOID_PROP_SERIAL(4u, 0u), "file", "ro.crypto.type"
};

static const struct xenoid_prop_record *lookup_synthetic_record(const void *pi) {
  if (pi == &xenoid_prop_token_tls) return &xenoid_prop_token_tls;
  if (pi == &xenoid_prop_token_tls_enable) return &xenoid_prop_token_tls_enable;
  if (pi == &xenoid_prop_token_crypto_state) return &xenoid_prop_token_crypto_state;
  if (pi == &xenoid_prop_token_crypto_type) return &xenoid_prop_token_crypto_type;
  return NULL;
}

static const void *synthetic_prop_token_uid(const char *name, int is_app){
  if (!name) return NULL;
  switch (name[0]) {
  case 's':
    if (strcmp(name, "service.adb.tls.port") != 0) return NULL;
    break;
  case 'p':
    if (strcmp(name, "persist.adb.tls_server.enable") != 0) return NULL;
    break;
  case 'r':
    if (!is_app || (strcmp(name, "ro.crypto.state") != 0 &&
                    strcmp(name, "ro.crypto.type") != 0))
      return NULL;
    break;
  default:
    return NULL;
  }
  if (is_app) {
    const struct xenoid_hide_policy *policy = xenoid_policy_current();
    if (xenoid_policy_property(policy, name)) return NULL;
    if (!policy->hide_adb && xenoid_policy_adb_property(name)) return NULL;
  }
  if (name[0] == 's') return &xenoid_prop_token_tls;
  if (name[0] == 'p') return &xenoid_prop_token_tls_enable;
  return name[10] == 's' ? &xenoid_prop_token_crypto_state : &xenoid_prop_token_crypto_type;
}
const void *__system_property_find(const char *name){
  resolve_prop_symbols();
  int is_app = getuid() >= 10000;
  if (xenoid_property_hidden_uid(name, is_app)) return NULL;
  const void *token = synthetic_prop_token_uid(name, is_app);
  if (token) return token;
  return real_find ? real_find(name) : NULL;
}

/* Wrap the caller's callback so we see the real (name,value) the system read
   back, then substitute spoofed identity values. Avoids needing
   __system_property_get_name (not reliably resolvable via RTLD_NEXT). */
struct rcb_wrap { rcb_cb_t cb; void *cookie; };
static void rcb_wrap_cb(void *cookie, const char *name, const char *value, uint32_t serial){
  struct rcb_wrap *w = (struct rcb_wrap *)cookie;
  int is_app = getuid() >= 10000;
  if (xenoid_property_hidden_uid(name, is_app)) { w->cb(w->cookie, name, "", 0u); return; }
  const char *sv = spoof_value_uid(name, is_app);
  w->cb(w->cookie, name, sv ? sv : value, sv ? make_spoof_serial(name, sv, serial) : serial);
}

void __system_property_read_callback(const void *pi, rcb_cb_t cb, void *cookie){
  if (!cb || !pi) return;
  const struct xenoid_prop_record *rec = lookup_synthetic_record(pi);
  if (rec) { cb(cookie, rec->name, rec->value, rec->serial); return; }
  resolve_prop_symbols();
  if (!real_rcb) return;
  struct rcb_wrap w; w.cb = cb; w.cookie = cookie;
  real_rcb(pi, rcb_wrap_cb, &w);
}

struct prop_capture {
  int captured;
  uint32_t serial;
  char name[256];
  char value[XENOID_PROP_VALUE_MAX];
};
static void capture_prop_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
  struct prop_capture *cap = (struct prop_capture *)cookie;
  cap->captured = 1;
  cap->serial = serial;
  copy_bounded(cap->name, name, sizeof(cap->name));
  copy_bounded(cap->value, value, sizeof(cap->value));
}

int __system_property_read(const void *pi, char *name, char *value){
  if (!pi) {
    if (name) name[0] = '\0';
    if (value) value[0] = '\0';
    return 0;
  }
  const struct xenoid_prop_record *rec = lookup_synthetic_record(pi);
  if (rec) {
    if (name) copy_bounded(name, rec->name, XENOID_PROP_NAME_MAX);
    return (int)copy_bounded(value, rec->value, XENOID_PROP_VALUE_MAX);
  }
  resolve_prop_symbols();
  struct prop_capture cap;
  cap.captured = 0;
  cap.serial = 0u;
  cap.name[0] = '\0';
  cap.value[0] = '\0';
  if (real_rcb) real_rcb(pi, capture_prop_cb, &cap);
  if (cap.captured) {
    int is_app = getuid() >= 10000;
    if (xenoid_property_hidden_uid(cap.name, is_app)) {
      if (name) name[0] = '\0';
      if (value) value[0] = '\0';
      return 0;
    }
    const char *sv = spoof_value_uid(cap.name, is_app);
    if (sv) {
      if (name) copy_bounded(name, cap.name, XENOID_PROP_NAME_MAX);
      return (int)copy_bounded(value, sv, XENOID_PROP_VALUE_MAX);
    }
  }
  if (real_read) return real_read(pi, name, value);
  if (cap.captured) {
    if (name) copy_bounded(name, cap.name, XENOID_PROP_NAME_MAX);
    return (int)copy_bounded(value, cap.value, XENOID_PROP_VALUE_MAX);
  }
  if (name) name[0] = '\0';
  if (value) value[0] = '\0';
  return 0;
}

uint32_t __system_property_serial(const void *pi){
  if (!pi) return 0u;
  const struct xenoid_prop_record *rec = lookup_synthetic_record(pi);
  if (rec) return rec->serial;
  resolve_prop_symbols();
  struct prop_capture cap;
  cap.captured = 0;
  cap.serial = 0u;
  cap.name[0] = '\0';
  cap.value[0] = '\0';
  if (real_rcb) real_rcb(pi, capture_prop_cb, &cap);
  if (cap.captured) {
    int is_app = getuid() >= 10000;
    if (xenoid_property_hidden_uid(cap.name, is_app)) return 0u;
    const char *sv = spoof_value_uid(cap.name, is_app);
    if (sv) return make_spoof_serial(cap.name, sv, cap.serial);
  }
  return real_serial ? real_serial(pi) : cap.serial;
}

_Bool __system_property_wait(const void *pi, uint32_t old_serial,
                             uint32_t *new_serial_ptr,
                             const struct timespec *relative_timeout){
  resolve_prop_symbols();
  const struct xenoid_prop_record *rec = lookup_synthetic_record(pi);
  if (rec && rec->serial != old_serial) {
    if (new_serial_ptr) *new_serial_ptr = rec->serial;
    return 1;
  }
  return real_wait ? real_wait(pi, old_serial, new_serial_ptr, relative_timeout) : 0;
}

/* Legacy enumeration must not surface hidden staging/runtime properties
   either. The caller's callback runs only for entries whose real name
   survives the filter; names are read through the REAL read_callback. */
struct foreach_wrap { foreach_cb_t cb; void *cookie; int hidden; };
static void foreach_name_cb(void *cookie, const char *name, const char *value, uint32_t serial){
  (void)value; (void)serial;
  ((struct foreach_wrap *)cookie)->hidden = xenoid_property_hidden(name);
}
static void foreach_wrap_cb(const void *pi, void *cookie){
  struct foreach_wrap *w = (struct foreach_wrap *)cookie;
  w->hidden = 0;
  if (real_rcb) real_rcb(pi, foreach_name_cb, w);
  if (w->hidden) return;
  w->cb(pi, w->cookie);
}
int __system_property_foreach(foreach_cb_t propfn, void *cookie){
  resolve_prop_symbols();
  if (!real_foreach) { errno = ENOSYS; return -1; }
  if (!propfn) return real_foreach(propfn, cookie);
  struct foreach_wrap w; w.cb = propfn; w.cookie = cookie; w.hidden = 0;
  return real_foreach(foreach_wrap_cb, &w);
}

struct find_nth_state { unsigned target; unsigned current; const void *found; };
static void find_nth_cb(const void *pi, void *cookie) {
  struct find_nth_state *s = (struct find_nth_state *)cookie;
  if (!s->found && s->current == s->target) s->found = pi;
  s->current++;
}
const void *__system_property_find_nth(unsigned n) {
  struct find_nth_state s = { n, 0u, NULL };
  if (__system_property_foreach(find_nth_cb, &s) != 0) return NULL;
  return s.found;
}


static void apply_zygote_mount_view(void){
  if (getuid() != 0) return;
  pid_t pid = fork();
  if (pid == 0) {
    execl("/system/bin/xenoid-overlay-helper", "xenoid-overlay-helper", "apply",
          (char *)NULL);
    _exit(127);
  }
  if (pid < 0) _exit(127);

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    _exit(127);
}

__attribute__((constructor)) static void xenoid_zygote_init(void){
  (void)xenoid_policy_current();
  /* Android creates a private mount namespace for zygote. Mounting only from
     init leaves raw app syscalls on the unmodified proc/sysfs view. Apply the
     same overlays here before app_process forks system_server or app children.
     Other executables (for example getprop) load this library solely for the
     property interposers and must not enter the zygote mount path. */
  char executable[256];
  ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
  int mount_process = 1;
  if (length > 0) {
    executable[length] = 0;
    const char *base = strrchr(executable, '/');
    base = base ? base + 1 : executable;
    mount_process = !strncmp(base, "app_process", 11) || !strncmp(base, "zygote", 6);
  }
  if (mount_process) apply_zygote_mount_view();
}
