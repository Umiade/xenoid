// Raven graphics identity for app-visible Android 13 GLES/Vulkan queries.
// Rendering, formats, queues and feature support remain with the real guest or
// DRM driver. System processes keep the unmodified loader/dispatch path.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include <unistd.h>

#define EGL_EGLEXT_PROTOTYPES
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan.h>

struct xenoid_gpu_profile {
  char vendor[64];
  char renderer[128];
  char gl_version[128];
  char gl_version31[128];
  char glsl_version[64];
  char glsl_version31[64];
  char vk_driver_name[128];
  char vk_driver_info[128];
  uint32_t vk_vendor_id;
  uint32_t vk_device_id;
  uint32_t vk_driver_id;
  uint32_t vk_driver_version;
};

/* Static defaults match Pixel 6 Pro (raven / Mali-G78). In production,
   xenoid_gpu_profile_ctor() loads archetype overrides once while running as
   uid=0 inside Zygote so forked app / isolated_app processes inherit them via
   CoW memory without ever touching BPF-hidden /data/local/tmp/xenoid-* paths. */
static struct xenoid_gpu_profile g_gpu = {
  "ARM",
  "Mali-G78",
  "OpenGL ES 3.2 v1.r32p1-01eac0.c6926092e54f8a1b7d3c2e10",
  "OpenGL ES 3.1 v1.r32p1-01eac0.c6926092e54f8a1b7d3c2e10",
  "OpenGL ES GLSL ES 3.20",
  "OpenGL ES GLSL ES 3.10",
  "ARM Mali-G78",
  "Mali-G78 r32p1-01eac0 Android 13 Raven",
  0x13B5u,
  0x90910010u,
  (uint32_t)VK_DRIVER_ID_ARM_PROPRIETARY,
  VK_MAKE_VERSION(32, 1, 0),
};

#ifndef XENOID_GRAPHICS_TEST
static void load_gpu_field(const char *leaf, char *dst, size_t dst_size) {
  char path[256];
  int written = snprintf(path, sizeof(path), "/data/local/tmp/xenoid-profile/%s", leaf);
  if (written <= 0 || (size_t)written >= sizeof(path)) return;
  FILE *f = fopen(path, "re");
  if (!f) return;
  char buf[256];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  buf[n] = '\0';
  while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
  if (buf[0]) snprintf(dst, dst_size, "%s", buf);
  fclose(f);
}

static int load_gpu_u32(const char *leaf, uint32_t *out) {
  char buf[64];
  buf[0] = '\0';
  load_gpu_field(leaf, buf, sizeof(buf));
  if (!buf[0]) return 0;
  char *end = NULL;
  unsigned long v = strtoul(buf, &end, 0);
  if (!end || *end != '\0') return 0;
  *out = (uint32_t)v;
  return 1;
}

__attribute__((constructor)) static void xenoid_gpu_profile_ctor(void) {
  if (getuid() != 0) return;
  load_gpu_field("gpu_vendor", g_gpu.vendor, sizeof(g_gpu.vendor));
  load_gpu_field("gpu_renderer", g_gpu.renderer, sizeof(g_gpu.renderer));
  load_gpu_field("gpu_glVersion", g_gpu.gl_version, sizeof(g_gpu.gl_version));
  load_gpu_field("gpu_glVersion31", g_gpu.gl_version31, sizeof(g_gpu.gl_version31));
  load_gpu_field("gpu_glslVersion", g_gpu.glsl_version, sizeof(g_gpu.glsl_version));
  load_gpu_field("gpu_glslVersion31", g_gpu.glsl_version31, sizeof(g_gpu.glsl_version31));
  load_gpu_field("gpu_vkDriverName", g_gpu.vk_driver_name, sizeof(g_gpu.vk_driver_name));
  load_gpu_field("gpu_vkDriverInfo", g_gpu.vk_driver_info, sizeof(g_gpu.vk_driver_info));
  (void)load_gpu_u32("gpu_vkVendorId", &g_gpu.vk_vendor_id);
  (void)load_gpu_u32("gpu_vkDeviceId", &g_gpu.vk_device_id);
  (void)load_gpu_u32("gpu_vkDriverId", &g_gpu.vk_driver_id);
  uint32_t maj = 0, min = 0;
  if (load_gpu_u32("gpu_vkDriverVersionMajor", &maj) &&
      load_gpu_u32("gpu_vkDriverVersionMinor", &min)) {
    g_gpu.vk_driver_version = VK_MAKE_VERSION(maj, min, 0);
  }
}
#endif

#ifdef XENOID_GRAPHICS_TEST
#define XENOID_PUBLIC_DLSYM xenoid_test_dlsym
#else
#define XENOID_PUBLIC_DLSYM dlsym
extern void *__loader_dlsym(void *, const char *, const void *);
#endif

static pthread_once_t graphics_once = PTHREAD_ONCE_INIT;
static pthread_key_t graphics_tls_key;
static int graphics_tls_key_ready;
static const GLubyte *(*real_gl_string)(GLenum);

struct graphics_ext_tls {
  char gl_extensions[4][8192];
  unsigned gl_extension_slot;
  char egl_extensions[4][4096];
  unsigned egl_extension_slot;
};

static struct graphics_ext_tls *get_ext_tls(void) {
  if (!graphics_tls_key_ready) return NULL;
  struct graphics_ext_tls *tls = (struct graphics_ext_tls *)pthread_getspecific(graphics_tls_key);
  if (!tls) {
    tls = (struct graphics_ext_tls *)calloc(1, sizeof(*tls));
    if (!tls) return NULL;
    if (pthread_setspecific(graphics_tls_key, tls) != 0) {
      free(tls);
      return NULL;
    }
  }
  return tls;
}
static const GLubyte *(*real_gl_stringi)(GLenum, GLuint);
static void (*real_gl_int)(GLenum, GLint *);
static void (*real_gl_float)(GLenum, GLfloat *);
static void (*real_gl_bool)(GLenum, GLboolean *);
static void (*real_gl_int64)(GLenum, GLint64 *);
static const char *(*real_egl_string)(EGLDisplay, EGLint);
static EGLContext (*real_egl_current)(void);
static __eglMustCastToProperFunctionPointerType (*real_egl_proc)(const char *);
static void (*real_vk_props)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
static void (*real_vk_props2)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
static VkResult (*real_vk_dev_exts)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *);
static PFN_vkVoidFunction (*real_vk_instance_proc)(VkInstance, const char *);
static void (*real_vk_destroy)(VkInstance, const VkAllocationCallbacks *);
static PFN_vkVoidFunction real_vk_global_proc;
#ifndef XENOID_GRAPHICS_TEST
static int (*real_prop_get_raw)(const char *, char *);
#endif

static void *next_symbol(void *handle, const char *name) {
#ifdef XENOID_GRAPHICS_TEST
  return dlsym(handle, name);
#else
  return __loader_dlsym(handle, name, (const void *)&next_symbol);
#endif
}
static int app_reader(void) { return getuid() >= 10000; }

/* Platform graphics drivers (ANGLE/Mesa/Vulkan ICDs) and Android's internal
   Skia 2D compositor (libhwui) query driver identity to configure internal
   pipeline workarounds and never expose GPU strings to apps. Lying to them
   corrupts driver/shader selection (e.g. ANGLE enabling ARM Mali Vulkan
   workarounds on SwiftShader and breaking Skia path/circle/text rendering). */
static int caller_is_platform_graphics(const void *addr) {
#ifdef XENOID_GRAPHICS_TEST
  (void)addr;
  return 0;
#else
  Dl_info info;
  if (!addr || !dladdr(addr, &info) || !info.dli_fname) return 0;
  const char *p = info.dli_fname;
  return !strncmp(p, "/vendor/lib64/egl/", 18)
      || !strncmp(p, "/vendor/lib/egl/", 16)
      || !strncmp(p, "/vendor/lib64/hw/vulkan.", 24)
      || !strncmp(p, "/vendor/lib/hw/vulkan.", 22)
      || !strcmp(p, "/system/lib64/libhwui.so")
      || !strcmp(p, "/system/lib/libhwui.so")
      || !strcmp(p, "/system/lib64/libvulkan.so")
      || !strcmp(p, "/system/lib/libvulkan.so");
#endif
}

static int spoof_for_caller(const void *addr) {
  return app_reader() && !caller_is_platform_graphics(addr);
}

static void resolve_graphics(void) {
  real_gl_string = (const GLubyte *(*)(GLenum))next_symbol(RTLD_NEXT, "glGetString");
  real_gl_stringi = (const GLubyte *(*)(GLenum, GLuint))next_symbol(RTLD_NEXT, "glGetStringi");
  real_gl_int = (void (*)(GLenum, GLint *))next_symbol(RTLD_NEXT, "glGetIntegerv");
  real_gl_float = (void (*)(GLenum, GLfloat *))next_symbol(RTLD_NEXT, "glGetFloatv");
  real_gl_bool = (void (*)(GLenum, GLboolean *))next_symbol(RTLD_NEXT, "glGetBooleanv");
  real_gl_int64 = (void (*)(GLenum, GLint64 *))next_symbol(RTLD_NEXT, "glGetInteger64v");
  real_egl_string = (const char *(*)(EGLDisplay, EGLint))next_symbol(RTLD_NEXT, "eglQueryString");
  real_egl_current = (EGLContext (*)(void))next_symbol(RTLD_NEXT, "eglGetCurrentContext");
  real_egl_proc = (__eglMustCastToProperFunctionPointerType (*)(const char *))next_symbol(RTLD_NEXT, "eglGetProcAddress");
  real_vk_instance_proc = (PFN_vkVoidFunction (*)(VkInstance, const char *))next_symbol(RTLD_NEXT, "vkGetInstanceProcAddr");
  real_vk_props = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))next_symbol(RTLD_NEXT, "vkGetPhysicalDeviceProperties");
  real_vk_props2 = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))next_symbol(RTLD_NEXT, "vkGetPhysicalDeviceProperties2");
  real_vk_dev_exts = (VkResult (*)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *))next_symbol(RTLD_NEXT, "vkEnumerateDeviceExtensionProperties");
  real_vk_destroy = (void (*)(VkInstance, const VkAllocationCallbacks *))next_symbol(RTLD_NEXT, "vkDestroyInstance");
#ifndef XENOID_GRAPHICS_TEST
  real_prop_get_raw = (int (*)(const char *, char *))next_symbol(RTLD_NEXT, "__system_property_get");
#endif
  if (!real_vk_instance_proc || !real_vk_props || !real_vk_props2 || !real_vk_dev_exts || !real_vk_destroy) {
    void *loader = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (loader) {
      if (!real_vk_instance_proc)
        real_vk_instance_proc = (PFN_vkGetInstanceProcAddr)next_symbol(loader, "vkGetInstanceProcAddr");
      if (!real_vk_props)
        real_vk_props = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))next_symbol(loader, "vkGetPhysicalDeviceProperties");
      if (!real_vk_props2)
        real_vk_props2 = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))next_symbol(loader, "vkGetPhysicalDeviceProperties2");
      if (!real_vk_dev_exts)
        real_vk_dev_exts = (VkResult (*)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *))next_symbol(loader, "vkEnumerateDeviceExtensionProperties");
      if (!real_vk_destroy)
        real_vk_destroy = (void (*)(VkInstance, const VkAllocationCallbacks *))next_symbol(loader, "vkDestroyInstance");
    }
  }
  if (real_vk_instance_proc)
    real_vk_global_proc = real_vk_instance_proc(VK_NULL_HANDLE, "vkGetInstanceProcAddr");
  if (pthread_key_create(&graphics_tls_key, free) == 0)
    graphics_tls_key_ready = 1;
}

static void prepare(void) { pthread_once(&graphics_once, resolve_graphics); }
static void copy_text(char *target, size_t size, const char *source) {
  snprintf(target, size, "%s", source);
}
static int hidden_graphics_token(const char *token) {
  return token && (strcasestr(token, "SwiftShader") || strcasestr(token, "google")
      || strcasestr(token, "emulator") || strcasestr(token, "android_goldfish")
      || strcasestr(token, "angle") || strcasestr(token, "mesa")
      || strcasestr(token, "llvmpipe") || strcasestr(token, "lavapipe"));
}

static const char *filtered_extensions(const char *actual, char *output, size_t capacity) {
  if (!actual) return NULL;
  if (strlen(actual) >= capacity) return "";
  copy_text(output, capacity, actual);
  char *save = NULL;
  char *token = strtok_r(output, " \t\r\n", &save);
  size_t used = 0;
  while (token) {
    if (!hidden_graphics_token(token)) {
      size_t length = strlen(token);
      if (used) output[used++] = ' ';
      memmove(output + used, token, length);
      used += length;
    }
    token = strtok_r(NULL, " \t\r\n", &save);
  }
  output[used] = 0;
  return output;
}

static int filtered_count_if_available(int actual) {
  if (actual <= 0) return actual;
  if (real_egl_current && real_egl_current() == EGL_NO_CONTEXT) return -1;
  if (!real_gl_stringi || !real_gl_stringi(GL_EXTENSIONS, 0)) return -1;
  int visible = 0;
  for (int index = 0; index < actual; index++) {
    const GLubyte *token = real_gl_stringi(GL_EXTENSIONS, (GLuint)index);
    if (token && !hidden_graphics_token((const char *)token)) visible++;
  }
  return visible;
}

static int software_banner(const char *actual) {
  return actual && (strcasestr(actual, "ANGLE") || strcasestr(actual, "SwiftShader")
      || strcasestr(actual, "Google") || strcasestr(actual, "Mesa")
      || strcasestr(actual, "llvmpipe") || strcasestr(actual, "lavapipe"));
}

const GLubyte *glGetString(GLenum name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  const GLubyte *actual = real_gl_string ? real_gl_string(name) : NULL;
  if (!actual) return actual;
  if (name != GL_VENDOR && name != GL_RENDERER && name != GL_VERSION &&
      name != GL_SHADING_LANGUAGE_VERSION && name != GL_EXTENSIONS)
    return actual;
  if (!spoof_for_caller(caller)) return actual;
  if (name == GL_VENDOR) return (const GLubyte *)g_gpu.vendor;
  if (name == GL_RENDERER) return (const GLubyte *)g_gpu.renderer;
  if (name == GL_VERSION) {
    if (!strncmp((const char *)actual, "OpenGL ES 3.2", 13))
      return (const GLubyte *)g_gpu.gl_version;
    if (!strncmp((const char *)actual, "OpenGL ES 3.1", 13) && software_banner((const char *)actual))
      return (const GLubyte *)g_gpu.gl_version31;
  }
  if (name == GL_SHADING_LANGUAGE_VERSION) {
    if (!strncmp((const char *)actual, "OpenGL ES GLSL ES 3.20", 22))
      return (const GLubyte *)g_gpu.glsl_version;
    if (!strncmp((const char *)actual, "OpenGL ES GLSL ES 3.10", 22) && software_banner((const char *)actual))
      return (const GLubyte *)g_gpu.glsl_version31;
  }
  if (name == GL_EXTENSIONS) {
    struct graphics_ext_tls *tls = get_ext_tls();
    if (!tls) return (const GLubyte *)"";
    return (const GLubyte *)filtered_extensions((const char *)actual,
        tls->gl_extensions[tls->gl_extension_slot++ & 3], sizeof(tls->gl_extensions[0]));
  }
  return actual;
}

struct stringi_cursor {
  EGLContext ctx;
  GLuint next_visible;
  GLuint next_actual;
};
static _Thread_local struct stringi_cursor gl_ext_cursor;

const GLubyte *glGetStringi(GLenum name, GLuint index) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (name != GL_EXTENSIONS || !spoof_for_caller(caller))
    return real_gl_stringi ? real_gl_stringi(name, index) : NULL;
  if (!real_gl_stringi) return NULL;
  EGLContext ctx = real_egl_current ? real_egl_current() : EGL_NO_CONTEXT;
  GLuint visible = 0;
  GLuint actual = 0;
  if (index > 0 && ctx != EGL_NO_CONTEXT &&
      ctx == gl_ext_cursor.ctx && index == gl_ext_cursor.next_visible) {
    visible = gl_ext_cursor.next_visible;
    actual = gl_ext_cursor.next_actual;
  }
  for (; actual < 4096; actual++) {
    const GLubyte *extension = real_gl_stringi(name, actual);
    if (!extension) {
      gl_ext_cursor.ctx = EGL_NO_CONTEXT;
      return NULL;
    }
    if (hidden_graphics_token((const char *)extension)) continue;
    if (visible++ == index) {
      gl_ext_cursor.ctx = ctx;
      gl_ext_cursor.next_visible = visible;
      gl_ext_cursor.next_actual = actual + 1;
      return extension;
    }
  }
  gl_ext_cursor.ctx = EGL_NO_CONTEXT;
  return NULL;
}

void glGetIntegerv(GLenum name, GLint *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_int) return;
  real_gl_int(name, value);
  if (name == GL_NUM_EXTENSIONS && value && spoof_for_caller(caller)) {
    int filtered = filtered_count_if_available(*value);
    if (filtered >= 0) *value = filtered;
  }
}
void glGetFloatv(GLenum name, GLfloat *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_float) return;
  real_gl_float(name, value);
  if (name == GL_NUM_EXTENSIONS && value && spoof_for_caller(caller)) {
    int filtered = filtered_count_if_available((int)*value);
    if (filtered >= 0) *value = (GLfloat)filtered;
  }
}
void glGetBooleanv(GLenum name, GLboolean *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_bool) return;
  real_gl_bool(name, value);
  if (name == GL_NUM_EXTENSIONS && value && *value && real_gl_int && spoof_for_caller(caller)) {
    GLint actual = 0;
    real_gl_int(GL_NUM_EXTENSIONS, &actual);
    int filtered = filtered_count_if_available((int)actual);
    if (filtered >= 0) *value = filtered > 0 ? GL_TRUE : GL_FALSE;
  }
}
void glGetInteger64v(GLenum name, GLint64 *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_int64) return;
  real_gl_int64(name, value);
  if (name == GL_NUM_EXTENSIONS && value && spoof_for_caller(caller)) {
    int filtered = filtered_count_if_available((int)*value);
    if (filtered >= 0) *value = (GLint64)filtered;
  }
}

const char *eglQueryString(EGLDisplay display, EGLint name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  const char *actual = real_egl_string ? real_egl_string(display, name) : NULL;
  if (!actual) return actual;
  if (name != EGL_VENDOR && name != EGL_EXTENSIONS) return actual;
  if (!spoof_for_caller(caller)) return actual;
  if (name == EGL_VENDOR) return g_gpu.vendor;
  if (name == EGL_EXTENSIONS) {
    struct graphics_ext_tls *tls = get_ext_tls();
    if (!tls) return "";
    return filtered_extensions(actual,
        tls->egl_extensions[tls->egl_extension_slot++ & 3], sizeof(tls->egl_extensions[0]));
  }
  return actual;
}

static uint64_t splitmix64_step(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

static void derive_uuid16(const char *domain, const char *salt, uint8_t out[VK_UUID_SIZE]) {
  uint64_t h1 = 0xcbf29ce484222325ULL;
  uint64_t h2 = 0x84222325cbf29ce4ULL;
  for (const unsigned char *p = (const unsigned char *)domain; p && *p; p++) {
    h1 = (h1 ^ *p) * 0x100000001b3ULL;
    h2 = (h2 ^ (uint64_t)(*p + 31u)) * 0x100000001b3ULL;
  }
  h1 ^= 0xffULL; h2 ^= 0x55ULL;
  for (const unsigned char *p = (const unsigned char *)salt; p && *p; p++) {
    h1 = (h1 ^ *p) * 0x100000001b3ULL;
    h2 = (h2 ^ (uint64_t)(*p + 17u)) * 0x100000001b3ULL;
  }
  uint64_t lo = splitmix64_step(h1 ^ (uint64_t)g_gpu.vk_device_id);
  uint64_t hi = splitmix64_step(h2 ^ ((uint64_t)g_gpu.vk_driver_version << 16));
  for (int i = 0; i < 8; i++) {
    out[i] = (uint8_t)((lo >> (i * 8)) & 0xffu);
    out[8 + i] = (uint8_t)((hi >> (i * 8)) & 0xffu);
  }
  out[6] = (uint8_t)((out[6] & 0x0fu) | 0x40u);
  out[8] = (uint8_t)((out[8] & 0x3fu) | 0x80u);
}

static void read_instance_device_seed(char *out, size_t out_size) {
#ifndef XENOID_GRAPHICS_TEST
  if (real_prop_get_raw) {
    char raw[92];
    raw[0] = '\0';
    int n = real_prop_get_raw("persist.xenoid.drm.id", raw);
    if (n > 0 && raw[0]) {
      snprintf(out, out_size, "%s", raw);
      return;
    }
  }
#endif
  snprintf(out, out_size, "xenoid-gpu-%08x-%08x", g_gpu.vk_vendor_id, g_gpu.vk_device_id);
}

static void normalize_properties(VkPhysicalDeviceProperties *properties) {
  if (!app_reader()) return;
  properties->vendorID = g_gpu.vk_vendor_id;
  properties->deviceID = g_gpu.vk_device_id;
  properties->deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  copy_text(properties->deviceName, sizeof(properties->deviceName), g_gpu.renderer);
  properties->driverVersion = g_gpu.vk_driver_version;
  if (properties->apiVersion > VK_API_VERSION_1_1) properties->apiVersion = VK_API_VERSION_1_1;
  derive_uuid16("xenoid-vk-pipeline-cache/v1", g_gpu.vk_driver_info, properties->pipelineCacheUUID);
}
static VkBaseOutStructure *find_chain(void *root, VkStructureType type) {
  VkBaseOutStructure *current = (VkBaseOutStructure *)root;
  while (current) {
    if (current->sType == type) return current;
    current = current->pNext;
  }
  return NULL;
}
static void normalize_properties2(VkPhysicalDeviceProperties2 *properties) {
  normalize_properties(&properties->properties);
  if (!app_reader()) return;
  VkBaseOutStructure *base = find_chain(properties, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES);
  if (base) {
    VkPhysicalDeviceDriverProperties *driver = (VkPhysicalDeviceDriverProperties *)base;
    driver->driverID = (VkDriverId)g_gpu.vk_driver_id;
    copy_text(driver->driverName, sizeof(driver->driverName), g_gpu.vk_driver_name);
    copy_text(driver->driverInfo, sizeof(driver->driverInfo), g_gpu.vk_driver_info);
  }
  VkBaseOutStructure *id_base = find_chain(properties, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES);
  if (id_base) {
    VkPhysicalDeviceIDProperties *ids = (VkPhysicalDeviceIDProperties *)id_base;
    char seed[96];
    read_instance_device_seed(seed, sizeof(seed));
    derive_uuid16("xenoid-vk-device-uuid/v1", seed, ids->deviceUUID);
    derive_uuid16("xenoid-vk-driver-uuid/v1", g_gpu.vk_driver_info, ids->driverUUID);
  }
}

static VkResult filter_vk_device_extensions(
    VkResult (*fn)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *),
    VkPhysicalDevice device, const char *layer, uint32_t *count,
    VkExtensionProperties *props, const void *caller) {
  if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
  if (!count || !spoof_for_caller(caller)) return fn(device, layer, count, props);
  uint32_t total = 0;
  VkResult qr = fn(device, layer, &total, NULL);
  if (qr != VK_SUCCESS) return qr;
  if (total == 0) {
    *count = 0;
    return VK_SUCCESS;
  }
  VkExtensionProperties *all = (VkExtensionProperties *)calloc(total, sizeof(*all));
  if (!all) return fn(device, layer, count, props);
  uint32_t fetched = total;
  qr = fn(device, layer, &fetched, all);
  if (qr != VK_SUCCESS && qr != VK_INCOMPLETE) {
    free(all);
    return qr;
  }
  uint32_t visible = 0;
  if (!props) {
    for (uint32_t i = 0; i < fetched; i++) {
      if (!hidden_graphics_token(all[i].extensionName)) visible++;
    }
    *count = visible;
    free(all);
    return VK_SUCCESS;
  }
  uint32_t cap = *count;
  uint32_t copied = 0;
  for (uint32_t i = 0; i < fetched; i++) {
    if (hidden_graphics_token(all[i].extensionName)) continue;
    visible++;
    if (copied < cap) props[copied++] = all[i];
  }
  *count = copied;
  free(all);
  return copied < visible ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult vkEnumerateDeviceExtensionProperties(
    VkPhysicalDevice device, const char *pLayerName,
    uint32_t *pPropertyCount, VkExtensionProperties *pProperties) {
  const void *caller = __builtin_return_address(0);
  prepare();
  return filter_vk_device_extensions(
      real_vk_dev_exts, device, pLayerName, pPropertyCount, pProperties, caller);
}

void vkGetPhysicalDeviceProperties(VkPhysicalDevice device, VkPhysicalDeviceProperties *properties) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (real_vk_props && properties) {
    real_vk_props(device, properties);
    if (spoof_for_caller(caller)) normalize_properties(properties);
  }
}
void vkGetPhysicalDeviceProperties2(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *properties) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (real_vk_props2 && properties) {
    real_vk_props2(device, properties);
    if (spoof_for_caller(caller)) normalize_properties2(properties);
  }
}

/* Static RX trampoline pools keyed by unique real function pointer (not by
   VkInstance), paired with a dynamically grown (instance, slot) ref table.
   On real Android libvulkan.so, all instances share at most 3 internal loader
   targets; even synthetic multi-ICD/layer drivers with up to 128 distinct
   concurrent targets are wrapped without any RWX pages or fixed instance cap.
   If every distinct-target slot is simultaneously live, fall back to real
   rather than returning NULL. */
#define VK_PROPS_SLOTS 128
#define VK_DESTROY_SLOTS 8
#define VK_KIND_PROPS 1
#define VK_KIND_PROPS2 2
#define VK_KIND_DESTROY 3
#define VK_KIND_DEV_EXTS 4

struct vk_props_slot {
  void (*target)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
  uint32_t refs;
};
struct vk_props2_slot {
  void (*target)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
  uint32_t refs;
};
struct vk_dev_exts_slot {
  VkResult (*target)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *);
  uint32_t refs;
};
struct vk_destroy_slot {
  void (*target)(VkInstance, const VkAllocationCallbacks *);
  uint32_t refs;
};
struct vk_inst_binding {
  VkInstance instance;
  uint8_t kind;
  uint16_t slot;
};

static struct vk_props_slot vk_props_slots[VK_PROPS_SLOTS];
static struct vk_props2_slot vk_props2_slots[VK_PROPS_SLOTS];
static struct vk_dev_exts_slot vk_dev_exts_slots[VK_PROPS_SLOTS];
static struct vk_destroy_slot vk_destroy_slots[VK_DESTROY_SLOTS];
static struct vk_inst_binding *vk_bindings;
static size_t vk_binding_count;
static size_t vk_binding_cap;
static pthread_mutex_t vk_slot_lock = PTHREAD_MUTEX_INITIALIZER;

static void release_instance_bindings(VkInstance instance) {
  if (!instance) return;
  pthread_mutex_lock(&vk_slot_lock);
  size_t i = 0;
  while (i < vk_binding_count) {
    if (vk_bindings[i].instance == instance) {
      uint8_t kind = vk_bindings[i].kind;
      uint16_t slot = vk_bindings[i].slot;
      if (kind == VK_KIND_PROPS && slot < VK_PROPS_SLOTS && vk_props_slots[slot].refs > 0)
        vk_props_slots[slot].refs--;
      else if (kind == VK_KIND_PROPS2 && slot < VK_PROPS_SLOTS && vk_props2_slots[slot].refs > 0)
        vk_props2_slots[slot].refs--;
      else if (kind == VK_KIND_DEV_EXTS && slot < VK_PROPS_SLOTS && vk_dev_exts_slots[slot].refs > 0)
        vk_dev_exts_slots[slot].refs--;
      else if (kind == VK_KIND_DESTROY && slot < VK_DESTROY_SLOTS && vk_destroy_slots[slot].refs > 0)
        vk_destroy_slots[slot].refs--;
      vk_bindings[i] = vk_bindings[--vk_binding_count];
    } else {
      i++;
    }
  }
  pthread_mutex_unlock(&vk_slot_lock);
}

static int record_instance_binding_locked(VkInstance instance, uint8_t kind, uint16_t slot) {
  if (!instance) return 0;
  for (size_t i = 0; i < vk_binding_count; i++) {
    if (vk_bindings[i].instance == instance && vk_bindings[i].kind == kind
        && vk_bindings[i].slot == slot) {
      return 0;
    }
  }
  if (vk_binding_count == vk_binding_cap) {
    size_t next_cap = vk_binding_cap ? vk_binding_cap * 2 : 32;
    struct vk_inst_binding *grown = (struct vk_inst_binding *)realloc(
        vk_bindings, next_cap * sizeof(*vk_bindings));
    if (!grown) return -1;
    vk_bindings = grown;
    vk_binding_cap = next_cap;
  }
  vk_bindings[vk_binding_count++] = (struct vk_inst_binding){instance, kind, slot};
  return 1;
}

#define VK_DO_16(M, BASE, P) \
  M(BASE+0, P##0)   M(BASE+1, P##1)   M(BASE+2, P##2)   M(BASE+3, P##3) \
  M(BASE+4, P##4)   M(BASE+5, P##5)   M(BASE+6, P##6)   M(BASE+7, P##7) \
  M(BASE+8, P##8)   M(BASE+9, P##9)   M(BASE+10, P##a)  M(BASE+11, P##b) \
  M(BASE+12, P##c)  M(BASE+13, P##d)  M(BASE+14, P##e)  M(BASE+15, P##f)
#define VK_DO_128(M) \
  VK_DO_16(M, 0, x0_)   VK_DO_16(M, 16, x1_)  VK_DO_16(M, 32, x2_)  VK_DO_16(M, 48, x3_) \
  VK_DO_16(M, 64, x4_)  VK_DO_16(M, 80, x5_)  VK_DO_16(M, 96, x6_)  VK_DO_16(M, 112, x7_)
#define VK_DO_8(M) M(0, 0) M(1, 1) M(2, 2) M(3, 3) M(4, 4) M(5, 5) M(6, 6) M(7, 7)
#define VK_SLOT_FN_PROPS(IDX, TAG) \
  static void vk_props_tramp_##TAG(VkPhysicalDevice d, VkPhysicalDeviceProperties *p) { \
    const void *caller = __builtin_return_address(0); \
    void (*fn)(VkPhysicalDevice, VkPhysicalDeviceProperties *) = __atomic_load_n(&vk_props_slots[IDX].target, __ATOMIC_ACQUIRE); \
    if (fn && p) { fn(d, p); if (spoof_for_caller(caller)) normalize_properties(p); } \
  }
#define VK_SLOT_FN_PROPS2(IDX, TAG) \
  static void vk_props2_tramp_##TAG(VkPhysicalDevice d, VkPhysicalDeviceProperties2 *p) { \
    const void *caller = __builtin_return_address(0); \
    void (*fn)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *) = __atomic_load_n(&vk_props2_slots[IDX].target, __ATOMIC_ACQUIRE); \
    if (fn && p) { fn(d, p); if (spoof_for_caller(caller)) normalize_properties2(p); } \
  }
#define VK_SLOT_FN_DEV_EXTS(IDX, TAG) \
  static VkResult vk_dev_exts_tramp_##TAG(VkPhysicalDevice d, const char *l, uint32_t *c, VkExtensionProperties *p) { \
    const void *caller = __builtin_return_address(0); \
    VkResult (*fn)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *) = __atomic_load_n(&vk_dev_exts_slots[IDX].target, __ATOMIC_ACQUIRE); \
    return filter_vk_device_extensions(fn, d, l, c, p, caller); \
  }
#define VK_SLOT_FN_DESTROY(IDX, TAG) \
  static void vk_destroy_tramp_##TAG(VkInstance inst, const VkAllocationCallbacks *alloc) { \
    void (*fn)(VkInstance, const VkAllocationCallbacks *) = __atomic_load_n(&vk_destroy_slots[IDX].target, __ATOMIC_ACQUIRE); \
    if (fn) fn(inst, alloc); \
    release_instance_bindings(inst); \
  }
#define VK_SLOT_PTR_PROPS(IDX, TAG) vk_props_tramp_##TAG,
#define VK_SLOT_PTR_PROPS2(IDX, TAG) vk_props2_tramp_##TAG,
#define VK_SLOT_PTR_DEV_EXTS(IDX, TAG) vk_dev_exts_tramp_##TAG,
#define VK_SLOT_PTR_DESTROY(IDX, TAG) vk_destroy_tramp_##TAG,

VK_DO_128(VK_SLOT_FN_PROPS)
VK_DO_128(VK_SLOT_FN_PROPS2)
VK_DO_128(VK_SLOT_FN_DEV_EXTS)
VK_DO_8(VK_SLOT_FN_DESTROY)

static void (*const vk_props_tramps[VK_PROPS_SLOTS])(VkPhysicalDevice, VkPhysicalDeviceProperties *) = {
  VK_DO_128(VK_SLOT_PTR_PROPS)
};
static void (*const vk_props2_tramps[VK_PROPS_SLOTS])(VkPhysicalDevice, VkPhysicalDeviceProperties2 *) = {
  VK_DO_128(VK_SLOT_PTR_PROPS2)
};
static VkResult (*const vk_dev_exts_tramps[VK_PROPS_SLOTS])(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *) = {
  VK_DO_128(VK_SLOT_PTR_DEV_EXTS)
};
static void (*const vk_destroy_tramps[VK_DESTROY_SLOTS])(VkInstance, const VkAllocationCallbacks *) = {
  VK_DO_8(VK_SLOT_PTR_DESTROY)
};

#undef VK_SLOT_PTR_DESTROY
#undef VK_SLOT_PTR_DEV_EXTS
#undef VK_SLOT_PTR_PROPS2
#undef VK_SLOT_PTR_PROPS
#undef VK_SLOT_FN_DESTROY
#undef VK_SLOT_FN_DEV_EXTS
#undef VK_SLOT_FN_PROPS2
#undef VK_SLOT_FN_PROPS
#undef VK_DO_8
#undef VK_DO_128
#undef VK_DO_16

void vkDestroyInstance(VkInstance instance, const VkAllocationCallbacks *allocator) {
  prepare();
  if (real_vk_destroy) real_vk_destroy(instance, allocator);
  else if (real_vk_instance_proc) {
    PFN_vkDestroyInstance destroy = (PFN_vkDestroyInstance)real_vk_instance_proc(instance, "vkDestroyInstance");
    if (destroy) destroy(instance, allocator);
  }
  release_instance_bindings(instance);
}

static PFN_vkVoidFunction wrap_vk_props_slot(VkInstance instance, PFN_vkVoidFunction real) {
  void (*target)(VkPhysicalDevice, VkPhysicalDeviceProperties *) =
      (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))real;
  pthread_mutex_lock(&vk_slot_lock);
  int slot = -1;
  int free_empty = -1;
  int free_zero = -1;
  for (int i = 0; i < VK_PROPS_SLOTS; i++) {
    if (vk_props_slots[i].target == target) { slot = i; break; }
    if (!vk_props_slots[i].target && free_empty < 0) free_empty = i;
    if (vk_props_slots[i].refs == 0 && free_zero < 0) free_zero = i;
  }
  if (slot < 0) slot = free_empty >= 0 ? free_empty : free_zero;
  if (slot < 0) { pthread_mutex_unlock(&vk_slot_lock); return real; }
  __atomic_store_n(&vk_props_slots[slot].target, target, __ATOMIC_RELEASE);
  int added = record_instance_binding_locked(instance, VK_KIND_PROPS, (uint16_t)slot);
  if (added > 0) vk_props_slots[slot].refs++;
  pthread_mutex_unlock(&vk_slot_lock);
  return (PFN_vkVoidFunction)vk_props_tramps[slot];
}

static PFN_vkVoidFunction wrap_vk_props2_slot(VkInstance instance, PFN_vkVoidFunction real) {
  void (*target)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *) =
      (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))real;
  pthread_mutex_lock(&vk_slot_lock);
  int slot = -1;
  int free_empty = -1;
  int free_zero = -1;
  for (int i = 0; i < VK_PROPS_SLOTS; i++) {
    if (vk_props2_slots[i].target == target) { slot = i; break; }
    if (!vk_props2_slots[i].target && free_empty < 0) free_empty = i;
    if (vk_props2_slots[i].refs == 0 && free_zero < 0) free_zero = i;
  }
  if (slot < 0) slot = free_empty >= 0 ? free_empty : free_zero;
  if (slot < 0) { pthread_mutex_unlock(&vk_slot_lock); return real; }
  __atomic_store_n(&vk_props2_slots[slot].target, target, __ATOMIC_RELEASE);
  int added = record_instance_binding_locked(instance, VK_KIND_PROPS2, (uint16_t)slot);
  if (added > 0) vk_props2_slots[slot].refs++;
  pthread_mutex_unlock(&vk_slot_lock);
  return (PFN_vkVoidFunction)vk_props2_tramps[slot];
}

static PFN_vkVoidFunction wrap_vk_dev_exts_slot(VkInstance instance, PFN_vkVoidFunction real) {
  VkResult (*target)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *) =
      (VkResult (*)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *))real;
  pthread_mutex_lock(&vk_slot_lock);
  int slot = -1;
  int free_empty = -1;
  int free_zero = -1;
  for (int i = 0; i < VK_PROPS_SLOTS; i++) {
    if (vk_dev_exts_slots[i].target == target) { slot = i; break; }
    if (!vk_dev_exts_slots[i].target && free_empty < 0) free_empty = i;
    if (vk_dev_exts_slots[i].refs == 0 && free_zero < 0) free_zero = i;
  }
  if (slot < 0) slot = free_empty >= 0 ? free_empty : free_zero;
  if (slot < 0) { pthread_mutex_unlock(&vk_slot_lock); return real; }
  __atomic_store_n(&vk_dev_exts_slots[slot].target, target, __ATOMIC_RELEASE);
  int added = record_instance_binding_locked(instance, VK_KIND_DEV_EXTS, (uint16_t)slot);
  if (added > 0) vk_dev_exts_slots[slot].refs++;
  pthread_mutex_unlock(&vk_slot_lock);
  return (PFN_vkVoidFunction)vk_dev_exts_tramps[slot];
}

static PFN_vkVoidFunction wrap_vk_destroy_slot(VkInstance instance, PFN_vkVoidFunction real) {
  if (real == (PFN_vkVoidFunction)real_vk_destroy) return (PFN_vkVoidFunction)vkDestroyInstance;
  void (*target)(VkInstance, const VkAllocationCallbacks *) =
      (void (*)(VkInstance, const VkAllocationCallbacks *))real;
  pthread_mutex_lock(&vk_slot_lock);
  int slot = -1;
  int free_empty = -1;
  int free_zero = -1;
  for (int i = 0; i < VK_DESTROY_SLOTS; i++) {
    if (vk_destroy_slots[i].target == target) { slot = i; break; }
    if (!vk_destroy_slots[i].target && free_empty < 0) free_empty = i;
    if (vk_destroy_slots[i].refs == 0 && free_zero < 0) free_zero = i;
  }
  if (slot < 0) slot = free_empty >= 0 ? free_empty : free_zero;
  if (slot < 0) { pthread_mutex_unlock(&vk_slot_lock); return real; }
  __atomic_store_n(&vk_destroy_slots[slot].target, target, __ATOMIC_RELEASE);
  int added = record_instance_binding_locked(instance, VK_KIND_DESTROY, (uint16_t)slot);
  if (added > 0) vk_destroy_slots[slot].refs++;
  pthread_mutex_unlock(&vk_slot_lock);
  return (PFN_vkVoidFunction)vk_destroy_tramps[slot];
}

static PFN_vkVoidFunction wrap_vk_proc(VkInstance instance, const char *name, PFN_vkVoidFunction real) {
  if (!real) return NULL;
  if (!strcmp(name, "vkGetPhysicalDeviceProperties")) {
    if (real == (PFN_vkVoidFunction)real_vk_props)
      return (PFN_vkVoidFunction)vkGetPhysicalDeviceProperties;
    return wrap_vk_props_slot(instance, real);
  }
  if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) {
    if (real == (PFN_vkVoidFunction)real_vk_props2)
      return (PFN_vkVoidFunction)vkGetPhysicalDeviceProperties2;
    return wrap_vk_props2_slot(instance, real);
  }
  if (!strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) {
    return wrap_vk_props2_slot(instance, real);
  }
  if (!strcmp(name, "vkEnumerateDeviceExtensionProperties")) {
    if (real == (PFN_vkVoidFunction)real_vk_dev_exts)
      return (PFN_vkVoidFunction)vkEnumerateDeviceExtensionProperties;
    return wrap_vk_dev_exts_slot(instance, real);
  }
  if (!strcmp(name, "vkDestroyInstance")) {
    return wrap_vk_destroy_slot(instance, real);
  }
  if ((real == (PFN_vkVoidFunction)real_vk_instance_proc || real == real_vk_global_proc)
      && !strcmp(name, "vkGetInstanceProcAddr"))
    return (PFN_vkVoidFunction)vkGetInstanceProcAddr;
  return real;
}

PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char *name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!name || !real_vk_instance_proc) return NULL;
  PFN_vkVoidFunction real = real_vk_instance_proc(instance, name);
  return spoof_for_caller(caller) ? wrap_vk_proc(instance, name, real) : real;
}

__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!name || !spoof_for_caller(caller)) return real_egl_proc ? real_egl_proc(name) : NULL;
#define EGL_PROC(symbol) if (!strcmp(name, #symbol)) return (__eglMustCastToProperFunctionPointerType)symbol
  EGL_PROC(glGetString);
  EGL_PROC(glGetStringi);
  EGL_PROC(glGetIntegerv);
  EGL_PROC(glGetFloatv);
  EGL_PROC(glGetBooleanv);
  EGL_PROC(glGetInteger64v);
  EGL_PROC(eglQueryString);
  EGL_PROC(eglGetProcAddress);
#undef EGL_PROC
  return real_egl_proc ? real_egl_proc(name) : NULL;
}

static int is_graphics_symbol(const char *name) {
  if (!name) return 0;
  return !strcmp(name, "glGetString") || !strcmp(name, "glGetStringi")
      || !strcmp(name, "glGetIntegerv") || !strcmp(name, "glGetFloatv")
      || !strcmp(name, "glGetBooleanv") || !strcmp(name, "glGetInteger64v")
      || !strcmp(name, "eglQueryString") || !strcmp(name, "eglGetProcAddress")
      || !strcmp(name, "vkGetInstanceProcAddr")
      || !strcmp(name, "vkGetPhysicalDeviceProperties")
      || !strcmp(name, "vkGetPhysicalDeviceProperties2")
      || !strcmp(name, "vkEnumerateDeviceExtensionProperties")
      || !strcmp(name, "vkDestroyInstance");
}

void *XENOID_PUBLIC_DLSYM(void *handle, const char *name) {
#ifdef XENOID_GRAPHICS_TEST
  const void *caller = NULL;
  void *(*lookup)(void *, const char *) = dlsym;
#define XENOID_FORWARD_DLSYM(h, n) lookup((h), (n))
#else
  const void *caller = __builtin_return_address(0);
#define XENOID_FORWARD_DLSYM(h, n) __loader_dlsym((h), (n), caller)
#endif
  if (!name || !is_graphics_symbol(name) || !spoof_for_caller(caller))
    return XENOID_FORWARD_DLSYM(handle, name);
  prepare();
  int global_lookup = handle == RTLD_DEFAULT || handle == RTLD_NEXT;
  if (global_lookup) {
    if (!strcmp(name, "glGetString")) return (void *)glGetString;
    if (!strcmp(name, "glGetStringi")) return (void *)glGetStringi;
    if (!strcmp(name, "glGetIntegerv")) return (void *)glGetIntegerv;
    if (!strcmp(name, "glGetFloatv")) return (void *)glGetFloatv;
    if (!strcmp(name, "glGetBooleanv")) return (void *)glGetBooleanv;
    if (!strcmp(name, "glGetInteger64v")) return (void *)glGetInteger64v;
    if (!strcmp(name, "eglQueryString")) return (void *)eglQueryString;
    if (!strcmp(name, "eglGetProcAddress")) return (void *)eglGetProcAddress;
  }
  void *actual = XENOID_FORWARD_DLSYM(handle, name);
  if (!actual) return NULL;
  if (!strcmp(name, "glGetString") && actual == (void *)real_gl_string) return (void *)glGetString;
  if (!strcmp(name, "glGetStringi") && actual == (void *)real_gl_stringi) return (void *)glGetStringi;
  if (!strcmp(name, "glGetIntegerv") && actual == (void *)real_gl_int) return (void *)glGetIntegerv;
  if (!strcmp(name, "glGetFloatv") && actual == (void *)real_gl_float) return (void *)glGetFloatv;
  if (!strcmp(name, "glGetBooleanv") && actual == (void *)real_gl_bool) return (void *)glGetBooleanv;
  if (!strcmp(name, "glGetInteger64v") && actual == (void *)real_gl_int64) return (void *)glGetInteger64v;
  if (!strcmp(name, "eglQueryString") && actual == (void *)real_egl_string) return (void *)eglQueryString;
  if (!strcmp(name, "eglGetProcAddress") && actual == (void *)real_egl_proc) return (void *)eglGetProcAddress;
  return (void *)wrap_vk_proc(VK_NULL_HANDLE, name, (PFN_vkVoidFunction)actual);
#undef XENOID_FORWARD_DLSYM
}

__attribute__((visibility("default"))) void xenoid_graphics_contract(void) {
  prepare();
}
