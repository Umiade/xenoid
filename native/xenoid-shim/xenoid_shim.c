#define _GNU_SOURCE
#include "../xenoid-hide/xenoid_policy.h"
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/sysinfo.h>
#endif

typedef long (*sysconf_t)(int);
#ifdef XENOID_ENABLE_PROPERTY_GET
typedef int (*prop_get_t)(const char *, char *);
typedef void (*xenoid_prop_cb_t)(void *cookie, const char *name, const char *value, unsigned int serial);
typedef void (*xenoid_prop_read_callback_t)(const void *pi, xenoid_prop_cb_t cb, void *cookie);
#endif

static int xenoid_reader_is_app_uid(void) {
  static int cached_app_uid;
  const char *force;
  if (cached_app_uid) return 1;
  force = getenv("XENOID_TEST_FORCE_APP_UID");
  if ((force && !strcmp(force, "1")) || getuid() >= 10000) {
    cached_app_uid = 1;
    return 1;
  }
  return 0;
}

/* Kernel owns path hiding (BPF LSM), directory filtering (iterate_dir),
   mount/maps/status/affinity/statfs/sysinfo/uname (xenoid_kmod + BPF),
   and real process/linker tables. Keep only kernel-coherent sysconf
   alignment and LD_PRELOAD scrubbing here. */
long sysconf(int name) {
#if defined(__linux__)
  if (name == _SC_PHYS_PAGES || name == _SC_AVPHYS_PAGES) {
    struct sysinfo info;
    if (sysinfo(&info)) return -1;
    return (long)((unsigned long long)(name == _SC_PHYS_PAGES ? info.totalram : info.freeram) *
                  info.mem_unit / (unsigned long long)getpagesize());
  }
#endif
  sysconf_t real = (sysconf_t)dlsym(RTLD_NEXT, "sysconf");
  return real ? real(name) : -1;
}

/* Remove LD_PRELOAD after initialization so child environments stay clean. */
extern char **environ;
__attribute__((constructor)) static void xenoid_shim_scrub_preload(void) {
#ifndef XENOID_COMBINED_SHIM
  (void)xenoid_policy_current();
#endif
  for (char **e = environ; e && *e; ++e) {
    if (strncmp(*e, "LD_PRELOAD=", 11) == 0) {
      memset(*e, ' ', strlen(*e));
      break;
    }
  }
  unsetenv("LD_PRELOAD");
}

#ifdef XENOID_ENABLE_PROPERTY_GET
struct xenoid_prop_kv { const char *k; const char *v; };
static const struct xenoid_prop_kv xenoid_prop_spoofs[] = {
  {"ro.debuggable", "0"}, {"ro.secure", "1"}, {"ro.adb.secure", "1"},
  {"ro.crypto.state", "encrypted"}, {"ro.crypto.type", "file"},
  {"service.adb.tcp.port", "-1"}, {"service.adb.tls.port", "-1"}, {"init.svc.adbd", "stopped"},
  {"ro.product.brand", "google"}, {"ro.product.manufacturer", "Google"},
  {"ro.product.model", "Pixel 6 Pro"}, {"ro.product.device", "raven"}, {"ro.product.name", "raven"},
  {"ro.build.fingerprint", "google/raven/raven:13/TP1A.221005.002/9012097:user/release-keys"},
  {"ro.build.id", "TP1A.221005.002"}, {"ro.build.version.incremental", "9012097"},
  {"ro.build.description", "raven-user 13 TP1A.221005.002 9012097 release-keys"},
  {"ro.build.tags", "release-keys"}, {"ro.build.type", "user"},
  {"ro.bootloader", "slider-1.2-8895132"}, {"ro.product.first_api_level", "31"},
  {"ro.hardware", "raven"}, {"ro.boot.hardware", "raven"}, {"ro.product.board", "raven"},
  {"ro.board.platform", "gs101"}, {"ro.hardware.sku", "G8V0U"}, {"ro.boot.hardware.sku", "G8V0U"},
  {NULL, NULL}
};

static const char *xenoid_prop_spoof(const char *name) {
  if (!name) return NULL;
  if (xenoid_reader_is_app_uid()) {
    const struct xenoid_hide_policy *policy = xenoid_policy_current();
    const char *override = xenoid_policy_property(policy, name);
    if (override) return override;
    if (!policy->hide_adb && xenoid_policy_adb_property(name)) return NULL;
  } else if (!strcmp(name, "ro.crypto.state") || !strcmp(name, "ro.crypto.type")) {
    return NULL;
  }
  for (int i = 0; xenoid_prop_spoofs[i].k; i++) {
    if (!strcmp(name, xenoid_prop_spoofs[i].k)) return xenoid_prop_spoofs[i].v;
  }
  return NULL;
}

int __system_property_get(const char *name, char *value) {
  const char *spoof = xenoid_prop_spoof(name);
  if (spoof) {
    size_t len = strlen(spoof);
    if (len >= 92u) len = 91u;
    if (value) {
      memcpy(value, spoof, len);
      value[len] = '\0';
    }
    return (int)len;
  }
  prop_get_t real = (prop_get_t)dlsym(RTLD_NEXT, "__system_property_get");
  return real ? real(name, value) : 0;
}

struct xenoid_prop_cb_wrap { xenoid_prop_cb_t cb; void *cookie; };
static void xenoid_prop_cb_wrap_call(void *cookie, const char *name, const char *value, unsigned int serial) {
  struct xenoid_prop_cb_wrap *w = (struct xenoid_prop_cb_wrap *)cookie;
  const char *spoof = xenoid_prop_spoof(name);
  w->cb(w->cookie, name, spoof ? spoof : value, serial);
}

void __system_property_read_callback(const void *pi, xenoid_prop_cb_t cb, void *cookie) {
  xenoid_prop_read_callback_t real = (xenoid_prop_read_callback_t)dlsym(RTLD_NEXT, "__system_property_read_callback");
  if (!real || !cb) { if (real) real(pi, cb, cookie); return; }
  struct xenoid_prop_cb_wrap w = {cb, cookie};
  real(pi, xenoid_prop_cb_wrap_call, &w);
}
#endif
