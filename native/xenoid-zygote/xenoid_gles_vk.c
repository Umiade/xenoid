// Raven graphics identity for app-visible Android 13 GLES/Vulkan queries.
// Rendering, formats, queues and feature support remain with the real guest or
// DRM driver. System processes keep the unmodified loader/dispatch path.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define EGL_EGLEXT_PROTOTYPES
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan.h>

static const char kVendor[] = "ARM";
static const char kRenderer[] = "Mali-G78";
static const char kGlVersion[] = "OpenGL ES 3.2 v1.r32p1-01eac0.c6926092e54f8a1b7d3c2e10";
static const char kGlVersion31[] = "OpenGL ES 3.1 v1.r32p1-01eac0.c6926092e54f8a1b7d3c2e10";
static const char kGlslVersion[] = "OpenGL ES GLSL ES 3.20";
static const char kGlslVersion31[] = "OpenGL ES GLSL ES 3.10";
static const char kVkDriverName[] = "ARM Mali-G78";
static const char kVkDriverInfo[] = "Mali-G78 r32p1-01eac0 Android 13 Raven";

#ifdef XENOID_GRAPHICS_TEST
#define XENOID_PUBLIC_DLSYM xenoid_test_dlsym
#else
#define XENOID_PUBLIC_DLSYM dlsym
extern void *__loader_dlsym(void *, const char *, const void *);
#endif

static pthread_once_t graphics_once = PTHREAD_ONCE_INIT;
static const GLubyte *(*real_gl_string)(GLenum);
static const GLubyte *(*real_gl_stringi)(GLenum, GLuint);
static void (*real_gl_int)(GLenum, GLint *);
static void (*real_gl_float)(GLenum, GLfloat *);
static void (*real_gl_bool)(GLenum, GLboolean *);
static void (*real_gl_int64)(GLenum, GLint64 *);
static const char *(*real_egl_string)(EGLDisplay, EGLint);
static EGLContext (*real_egl_current)(void);
static __eglMustCastToProperFunctionPointerType (*real_egl_proc)(const char *);
static VkResult (*real_vk_create)(const VkInstanceCreateInfo *, const VkAllocationCallbacks *, VkInstance *);
static void (*real_vk_destroy)(VkInstance, const VkAllocationCallbacks *);
static void (*real_vk_props)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
static void (*real_vk_props2)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
static PFN_vkVoidFunction (*real_vk_instance_proc)(VkInstance, const char *);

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
      || !strcmp(p, "/system/lib/libhwui.so");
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
  real_vk_create = (VkResult (*)(const VkInstanceCreateInfo *, const VkAllocationCallbacks *, VkInstance *))next_symbol(RTLD_NEXT, "vkCreateInstance");
  real_vk_destroy = (void (*)(VkInstance, const VkAllocationCallbacks *))next_symbol(RTLD_NEXT, "vkDestroyInstance");
  real_vk_instance_proc = (PFN_vkVoidFunction (*)(VkInstance, const char *))next_symbol(RTLD_NEXT, "vkGetInstanceProcAddr");
  real_vk_props = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))next_symbol(RTLD_NEXT, "vkGetPhysicalDeviceProperties");
  real_vk_props2 = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))next_symbol(RTLD_NEXT, "vkGetPhysicalDeviceProperties2");
  if (!real_vk_instance_proc) {
    void *driver = dlopen("libvk_swiftshader.so", RTLD_NOW | RTLD_LOCAL);
    if (!driver) driver = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (driver) {
      real_vk_create = (VkResult (*)(const VkInstanceCreateInfo *, const VkAllocationCallbacks *, VkInstance *))next_symbol(driver, "vkCreateInstance");
      real_vk_instance_proc = (PFN_vkVoidFunction (*)(VkInstance, const char *))next_symbol(driver, "vkGetInstanceProcAddr");
    }
  }
  if (real_vk_instance_proc) {
    if (!real_vk_props) real_vk_props = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))real_vk_instance_proc(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties");
    if (!real_vk_props2) real_vk_props2 = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))real_vk_instance_proc(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties2");
  }
}

static void prepare(void) { pthread_once(&graphics_once, resolve_graphics); }
static void copy_text(char *target, size_t size, const char *source) {
  snprintf(target, size, "%s", source);
}
static int hidden_graphics_token(const char *token) {
  return token && (strcasestr(token, "SwiftShader") || strcasestr(token, "google")
      || strcasestr(token, "emulator") || strcasestr(token, "android_goldfish"));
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

static _Thread_local char gl_extensions[4][8192];
static _Thread_local unsigned gl_extension_slot;
const GLubyte *glGetString(GLenum name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  const GLubyte *actual = real_gl_string ? real_gl_string(name) : NULL;
  if (!spoof_for_caller(caller) || !actual) return actual;
  if (name == GL_VENDOR) return (const GLubyte *)kVendor;
  if (name == GL_RENDERER) return (const GLubyte *)kRenderer;
  if (name == GL_VERSION) {
    if (!strncmp((const char *)actual, "OpenGL ES 3.2", 13))
      return (const GLubyte *)kGlVersion;
    if (!strncmp((const char *)actual, "OpenGL ES 3.1", 13) && software_banner((const char *)actual))
      return (const GLubyte *)kGlVersion31;
  }
  if (name == GL_SHADING_LANGUAGE_VERSION) {
    if (!strncmp((const char *)actual, "OpenGL ES GLSL ES 3.20", 22))
      return (const GLubyte *)kGlslVersion;
    if (!strncmp((const char *)actual, "OpenGL ES GLSL ES 3.10", 22) && software_banner((const char *)actual))
      return (const GLubyte *)kGlslVersion31;
  }
  if (name == GL_EXTENSIONS)
    return (const GLubyte *)filtered_extensions((const char *)actual,
        gl_extensions[gl_extension_slot++ & 3], sizeof(gl_extensions[0]));
  return actual;
}

const GLubyte *glGetStringi(GLenum name, GLuint index) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!spoof_for_caller(caller) || name != GL_EXTENSIONS) return real_gl_stringi ? real_gl_stringi(name, index) : NULL;
  GLuint visible = 0;
  for (GLuint actual = 0; actual < 4096; actual++) {
    const GLubyte *extension = real_gl_stringi ? real_gl_stringi(name, actual) : NULL;
    if (!extension) return NULL;
    if (hidden_graphics_token((const char *)extension)) continue;
    if (visible++ == index) return extension;
  }
  return NULL;
}

void glGetIntegerv(GLenum name, GLint *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_int) return;
  real_gl_int(name, value);
  if (spoof_for_caller(caller) && name == GL_NUM_EXTENSIONS && value) {
    int filtered = filtered_count_if_available(*value);
    if (filtered >= 0) *value = filtered;
  }
}
void glGetFloatv(GLenum name, GLfloat *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_float) return;
  real_gl_float(name, value);
  if (spoof_for_caller(caller) && name == GL_NUM_EXTENSIONS && value) {
    int filtered = filtered_count_if_available((int)*value);
    if (filtered >= 0) *value = (GLfloat)filtered;
  }
}
void glGetBooleanv(GLenum name, GLboolean *value) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!real_gl_bool) return;
  real_gl_bool(name, value);
  if (spoof_for_caller(caller) && name == GL_NUM_EXTENSIONS && value && *value && real_gl_int) {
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
  if (spoof_for_caller(caller) && name == GL_NUM_EXTENSIONS && value) {
    int filtered = filtered_count_if_available((int)*value);
    if (filtered >= 0) *value = (GLint64)filtered;
  }
}

static _Thread_local char egl_extensions[4][4096];
static _Thread_local unsigned egl_extension_slot;
const char *eglQueryString(EGLDisplay display, EGLint name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  const char *actual = real_egl_string ? real_egl_string(display, name) : NULL;
  if (!spoof_for_caller(caller) || !actual) return actual;
  if (name == EGL_VENDOR) return kVendor;
  if (name == EGL_EXTENSIONS) return filtered_extensions(actual,
      egl_extensions[egl_extension_slot++ & 3], sizeof(egl_extensions[0]));
  return actual;
}

static void normalize_properties(VkPhysicalDeviceProperties *properties) {
  if (!app_reader()) return;
  properties->vendorID = 0x13B5;
  properties->deviceID = 0x90910010;
  properties->deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  copy_text(properties->deviceName, sizeof(properties->deviceName), kRenderer);
  properties->driverVersion = VK_MAKE_VERSION(32, 1, 0);
  if (properties->apiVersion > VK_API_VERSION_1_1) properties->apiVersion = VK_API_VERSION_1_1;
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
    driver->driverID = VK_DRIVER_ID_ARM_PROPRIETARY;
    copy_text(driver->driverName, sizeof(driver->driverName), kVkDriverName);
    copy_text(driver->driverInfo, sizeof(driver->driverInfo), kVkDriverInfo);
  }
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
void vkGetPhysicalDeviceProperties2KHR(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *properties) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (real_vk_props2 && properties) {
    real_vk_props2(device, properties);
    if (spoof_for_caller(caller)) normalize_properties2(properties);
  }
}
VkResult vkCreateInstance(const VkInstanceCreateInfo *info, const VkAllocationCallbacks *allocator, VkInstance *instance) {
  prepare();
  return real_vk_create ? real_vk_create(info, allocator, instance) : VK_ERROR_INITIALIZATION_FAILED;
}

#define INSTANCE_SLOTS 8
struct instance_slot {
  VkInstance instance;
  void (*props)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
  void (*props2)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
  void (*khr)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
};
static struct instance_slot slots[INSTANCE_SLOTS];
static pthread_mutex_t slot_lock = PTHREAD_MUTEX_INITIALIZER;

#define SLOT_FUNCTIONS(N) \
static void slot_props_##N(VkPhysicalDevice d, VkPhysicalDeviceProperties *p) { \
  const void *caller = __builtin_return_address(0); \
  if (slots[N].props && p) { slots[N].props(d, p); if (spoof_for_caller(caller)) normalize_properties(p); } \
} \
static void slot_props2_##N(VkPhysicalDevice d, VkPhysicalDeviceProperties2 *p) { \
  const void *caller = __builtin_return_address(0); \
  if (slots[N].props2 && p) { slots[N].props2(d, p); if (spoof_for_caller(caller)) normalize_properties2(p); } \
} \
static void slot_khr_##N(VkPhysicalDevice d, VkPhysicalDeviceProperties2 *p) { \
  const void *caller = __builtin_return_address(0); \
  if (slots[N].khr && p) { slots[N].khr(d, p); if (spoof_for_caller(caller)) normalize_properties2(p); } \
}
SLOT_FUNCTIONS(0) SLOT_FUNCTIONS(1) SLOT_FUNCTIONS(2) SLOT_FUNCTIONS(3)
SLOT_FUNCTIONS(4) SLOT_FUNCTIONS(5) SLOT_FUNCTIONS(6) SLOT_FUNCTIONS(7)
#undef SLOT_FUNCTIONS

static PFN_vkVoidFunction instance_dispatch(VkInstance instance, const char *name) {
  if (!real_vk_instance_proc) return NULL;
  PFN_vkVoidFunction real = real_vk_instance_proc(instance, name);
  if (!real) return NULL;
  pthread_mutex_lock(&slot_lock);
  int slot = -1;
  for (int index = 0; index < INSTANCE_SLOTS; index++) {
    if (slots[index].instance == instance) { slot = index; break; }
  }
  if (slot < 0) {
    for (int index = 0; index < INSTANCE_SLOTS; index++) {
      if (!slots[index].instance) { slot = index; slots[index].instance = instance; break; }
    }
  }
  if (slot < 0) { pthread_mutex_unlock(&slot_lock); return NULL; }
  PFN_vkVoidFunction result = NULL;
#define SELECT_SLOT(N) else if (slot == N) { \
  if (!strcmp(name, "vkGetPhysicalDeviceProperties")) { slots[N].props = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *))real; result = (PFN_vkVoidFunction)slot_props_##N; } \
  else if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) { slots[N].props2 = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))real; result = (PFN_vkVoidFunction)slot_props2_##N; } \
  else { slots[N].khr = (void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *))real; result = (PFN_vkVoidFunction)slot_khr_##N; } \
}
  if (slot < 0) { }
  SELECT_SLOT(0) SELECT_SLOT(1) SELECT_SLOT(2) SELECT_SLOT(3)
  SELECT_SLOT(4) SELECT_SLOT(5) SELECT_SLOT(6) SELECT_SLOT(7)
#undef SELECT_SLOT
  pthread_mutex_unlock(&slot_lock);
  return result;
}

void vkDestroyInstance(VkInstance instance, const VkAllocationCallbacks *allocator) {
  prepare();
  if (real_vk_destroy) real_vk_destroy(instance, allocator);
  else if (real_vk_instance_proc) {
    PFN_vkDestroyInstance destroy = (PFN_vkDestroyInstance)real_vk_instance_proc(instance, "vkDestroyInstance");
    if (destroy) destroy(instance, allocator);
  }
  pthread_mutex_lock(&slot_lock);
  for (int index = 0; index < INSTANCE_SLOTS; index++) {
    if (slots[index].instance == instance) {
      slots[index].instance = VK_NULL_HANDLE;
      slots[index].props = NULL;
      slots[index].props2 = NULL;
      slots[index].khr = NULL;
    }
  }
  pthread_mutex_unlock(&slot_lock);
}

PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char *name) {
  const void *caller = __builtin_return_address(0);
  prepare();
  if (!name || !real_vk_instance_proc) return NULL;
  if (!spoof_for_caller(caller)) return real_vk_instance_proc(instance, name);
  if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)vkGetInstanceProcAddr;
  if (!strcmp(name, "vkCreateInstance")) return (PFN_vkVoidFunction)vkCreateInstance;
  if (!strcmp(name, "vkDestroyInstance")) return (PFN_vkVoidFunction)vkDestroyInstance;
  if (instance && (!strcmp(name, "vkGetPhysicalDeviceProperties")
      || !strcmp(name, "vkGetPhysicalDeviceProperties2")
      || !strcmp(name, "vkGetPhysicalDeviceProperties2KHR")))
    return instance_dispatch(instance, name);
  return real_vk_instance_proc(instance, name);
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
      || !strcmp(name, "vkGetPhysicalDeviceProperties2KHR");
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
  if (!strcmp(name, "vkGetInstanceProcAddr")) return (void *)vkGetInstanceProcAddr;
  if (!strcmp(name, "vkGetPhysicalDeviceProperties")) return (void *)vkGetPhysicalDeviceProperties;
  if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) return (void *)vkGetPhysicalDeviceProperties2;
  if (global_lookup && !strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) return (void *)vkGetPhysicalDeviceProperties2KHR;
  return actual;
#undef XENOID_FORWARD_DLSYM
}

__attribute__((visibility("default"))) void xenoid_graphics_contract(void) {
  prepare();
}
