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
#include <stdint.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>
#ifdef __linux__
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif

extern void *dlsym(void *handle, const char *symbol);
#define RTLD_NEXT ((void*)-1)

typedef int (*spg_t)(const char*, char*);
typedef const void *(*spf_t)(const char*);
typedef void (*rcb_cb_t)(void*, const char*, const char*, uint32_t);
typedef void (*rcb_t)(const void*, rcb_cb_t, void*);
typedef void (*foreach_cb_t)(const void*, void*);
typedef int (*foreach_t)(foreach_cb_t, void*);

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
static rcb_t real_rcb;
static foreach_t real_foreach;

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
      if (*tail == '\0') return "raven";
      if (*tail != '.') return NULL;
      tail++;
      if (!strcmp(tail, "sku")) return "G8V0U";
      if (!is_app) return NULL;
      if (!strcmp(tail, "gralloc") || !strcmp(tail, "graphics") ||
          !strcmp(tail, "audio") || !strcmp(tail, "hwcomposer") ||
          !strcmp(tail, "audio.primary") || !strcmp(tail, "camera") ||
          !strcmp(tail, "sensors") || !strcmp(tail, "gnss") ||
          !strcmp(tail, "biometrics.fingerprint"))
        return "raven";
      return NULL;
    }
    if (!strcmp(name + 3, "boot.hardware")) return "raven";
    if (!strcmp(name + 3, "boot.hardware.sku")) return "G8V0U";
    if (!strcmp(name + 3, "board.platform")) return "gs101";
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
      return !strncmp(tail, "redroid", 7) || !strncmp(tail, "xenoid", 6);
    }
    return 0;
  case 'v':
    return !strncmp(name, "vendor.redroid.", 15) ||
           !strcmp(name, "vendor.rild.libpath");
  case 'i':
    return !strncmp(name, "init.svc.redroid", 16) ||
           !strncmp(name, "init.svc.xenoid", 15);
  default:
    return 0;
  }
}

static int xenoid_property_hidden(const char *name){
  return xenoid_property_hidden_uid(name, getuid() >= 10000);
}

int __system_property_get(const char *name, char *value){
  if (!real_get) real_get = (spg_t)dlsym(RTLD_NEXT, "__system_property_get");
  int is_app = getuid() >= 10000;
  if (xenoid_property_hidden_uid(name, is_app)) { if (value) value[0] = 0; return 0; }
  const char *sv = spoof_value_uid(name, is_app);
  if (sv) { size_t n = strlen(sv); memcpy(value, sv, n + 1); return (int)n; }
  if (real_get) return real_get(name, value);
  if (value) value[0] = 0;
  return 0;
}

/* Android 13 SystemProperties.get is find → read_callback. Synthesize private
   tokens for values whose real prop_info must remain absent from privileged
   processes; crypto tokens are exposed only after a child enters an app UID. */
static const char xenoid_prop_token_tls;
static const char xenoid_prop_token_tls_enable;
static const char xenoid_prop_token_crypto_state;
static const char xenoid_prop_token_crypto_type;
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
  if (!real_find) real_find = (spf_t)dlsym(RTLD_NEXT, "__system_property_find");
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
  w->cb(w->cookie, name, sv ? sv : value, sv ? 2u : serial);
}

void __system_property_read_callback(const void *pi, rcb_cb_t cb, void *cookie){
  if (!cb) return;
  if (pi == &xenoid_prop_token_tls) { cb(cookie, "service.adb.tls.port", "-1", 2u); return; }
  if (pi == &xenoid_prop_token_tls_enable) { cb(cookie, "persist.adb.tls_server.enable", "", 2u); return; }
  if (pi == &xenoid_prop_token_crypto_state) { cb(cookie, "ro.crypto.state", "encrypted", 2u); return; }
  if (pi == &xenoid_prop_token_crypto_type) { cb(cookie, "ro.crypto.type", "file", 2u); return; }
  if (!real_rcb) real_rcb = (rcb_t)dlsym(RTLD_NEXT, "__system_property_read_callback");
  if (!real_rcb) return;
  struct rcb_wrap w; w.cb = cb; w.cookie = cookie;
  real_rcb(pi, rcb_wrap_cb, &w);
}

/* Legacy enumeration must not surface the hidden DRM identity property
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
  if (!real_rcb) real_rcb = (rcb_t)dlsym(RTLD_NEXT, "__system_property_read_callback");
  if (real_rcb) real_rcb(pi, foreach_name_cb, w);
  if (w->hidden) return;
  w->cb(pi, w->cookie);
}
int __system_property_foreach(foreach_cb_t propfn, void *cookie){
  if (!real_foreach) real_foreach = (foreach_t)dlsym(RTLD_NEXT, "__system_property_foreach");
  if (!real_foreach) { errno = ENOSYS; return -1; }
  if (!propfn) return real_foreach(propfn, cookie);
  struct foreach_wrap w; w.cb = propfn; w.cookie = cookie; w.hidden = 0;
  return real_foreach(foreach_wrap_cb, &w);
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
