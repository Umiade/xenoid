#include <EGL/egl.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan_core.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uid_t uid;
static unsigned context;
static GLenum error;

void fake_graphics_set_uid(uid_t value) { uid = value; }
uid_t xenoid_graphics_test_uid(void) { return uid; }
void fake_graphics_set_context(unsigned value) { context = value; }
GLenum glGetError(void) {
    GLenum out = error;
    error = GL_NO_ERROR;
    return out;
}

static const char *const tokens[] = {
    "GL_Google_debug", "GL_EXT_alpha", "GL_SwiftShader_trace", "GL_OES_beta",
    "GL_ANDROID_goldfish_private", "GL_fake_Emulator_trace",
    "GL_ANGLE_framebuffer_blit", "GL_MESA_shader_integer_functions",
};
static GLint extension_count(void) { return context == 1 ? 8 : 1; }

static const GLubyte *driver_get_string(GLenum name) {
    if (!context) {
        error = GL_INVALID_OPERATION;
        return NULL;
    }
    const char *value = NULL;
    switch (name) {
        case GL_VENDOR: value = "Google"; break;
        case GL_RENDERER: value = "SwiftShader"; break;
        case GL_VERSION:
            value = context == 1 ? "OpenGL ES 3.2 Synthetic Driver" :
                    context == 3 ? "OpenGL ES 2.0" : "OpenGL ES 3.1 Synthetic Driver";
            break;
        case GL_SHADING_LANGUAGE_VERSION:
            value = context == 1 ? "OpenGL ES GLSL ES 3.20 Synthetic Driver" :
                    context == 3 ? "OpenGL ES GLSL ES 1.00" : "OpenGL ES GLSL ES 3.10";
            break;
        case GL_EXTENSIONS:
            value = context == 1 ? "GL_Google_debug  GL_EXT_alpha\tGL_SwiftShader_trace GL_OES_beta "
                                   "GL_ANDROID_goldfish_private GL_fake_Emulator_trace "
                                   "GL_ANGLE_framebuffer_blit GL_MESA_shader_integer_functions " :
                    context == 2 ? "GL_OVR_real" :
                    context == 3 ? "GL_Google_debug GL_EXT_es2" : "GL_Google_debug";
            break;
        default: error = GL_INVALID_ENUM; break;
    }
    return (const GLubyte *)value;
}

const GLubyte *glGetString(GLenum name) { return driver_get_string(name); }

static const GLubyte *driver_get_string_i(GLenum name, GLuint index) {
    if (!context) error = GL_INVALID_OPERATION;
    else if (name != GL_EXTENSIONS || context == 3) error = GL_INVALID_ENUM;
    else if (index >= (GLuint)extension_count()) error = GL_INVALID_VALUE;
    else return (const GLubyte *)(context == 2 ? "GL_OVR_real" : tokens[index]);
    return NULL;
}
const GLubyte *glGetStringi(GLenum name, GLuint index) { return driver_get_string_i(name, index); }

static GLint driver_get_integer(GLenum name) {
    if (!context) {
        error = GL_INVALID_OPERATION;
        return -1;
    }
    if (name == GL_NUM_EXTENSIONS && context != 3) return extension_count();
    if (name == GL_MAX_TEXTURE_SIZE) return 8192;
    if (name == GL_MAJOR_VERSION) return 3;
    if (name == GL_MINOR_VERSION) return context == 1 ? 2 : 1;
    error = GL_INVALID_ENUM;
    return -1;
}

#define GET_STATE(name, type) \
    static void driver_##name(GLenum key, type *value) { \
        GLint real = driver_get_integer(key); \
        if (real >= 0 && value) *value = (type)real; \
    } \
    void name(GLenum key, type *value) { driver_##name(key, value); }
GET_STATE(glGetIntegerv, GLint)
GET_STATE(glGetFloatv, GLfloat)
GET_STATE(glGetInteger64v, GLint64)
#undef GET_STATE
static void driver_get_bool(GLenum name, GLboolean *value) {
    GLint real = driver_get_integer(name);
    if (real >= 0 && value) *value = real != 0;
}
void glGetBooleanv(GLenum name, GLboolean *value) { driver_get_bool(name, value); }

EGLContext eglGetCurrentContext(void) { return (EGLContext)(uintptr_t)context; }

static const char *driver_query_string(EGLDisplay display, EGLint name) {
    if (!display) return NULL;
    switch (name) {
        case EGL_VENDOR: return "Google";
        case EGL_VERSION: return "1.4";
        case EGL_EXTENSIONS: return "EGL_KHR_image EGL_Google_debug EGL_ANGLE_surface_d3d_texture_2d_share_handle EGL_MESA_configless_context";
        case EGL_CLIENT_APIS: return "OpenGL_ES";
        default: return NULL;
    }
}
const char *eglQueryString(EGLDisplay display, EGLint name) { return driver_query_string(display, name); }

static void unmodified_proc(void) {}
static __eglMustCastToProperFunctionPointerType driver_egl_proc(const char *name) {
#define PROC(symbol, function) if (strcmp(name, #symbol) == 0) \
    return (__eglMustCastToProperFunctionPointerType)function
    PROC(glGetString, driver_get_string);
    PROC(glGetStringi, driver_get_string_i);
    PROC(glGetIntegerv, driver_glGetIntegerv);
    PROC(glGetFloatv, driver_glGetFloatv);
    PROC(glGetInteger64v, driver_glGetInteger64v);
    PROC(glGetBooleanv, driver_get_bool);
    PROC(eglQueryString, driver_query_string);
    PROC(eglGetProcAddress, driver_egl_proc);
    PROC(eglUnmodifiedEXT, unmodified_proc);
#undef PROC
    return NULL;
}
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *name) { return driver_egl_proc(name); }

static void vk_properties(VkPhysicalDevice device, VkPhysicalDeviceProperties *out) {
    if (device != (VkPhysicalDevice)(uintptr_t)42) abort();
    memset(out, 0, sizeof(*out));
    out->apiVersion = VK_API_VERSION_1_0;
    out->limits.maxImageDimension2D = 8192;
    out->limits.nonCoherentAtomSize = 128;
    out->sparseProperties.residencyStandard2DBlockShape = VK_TRUE;
    out->pipelineCacheUUID[VK_UUID_SIZE - 1] = 0xfa;
    out->driverVersion = 42;
    out->vendorID = 123;
    out->deviceID = 456;
    out->deviceType = VK_PHYSICAL_DEVICE_TYPE_CPU;
    strcpy(out->deviceName, "SwiftShader");
}

static void vk_properties2(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *out, uint32_t backend) {
    if (out->sType != VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2) abort();
    vk_properties(device, &out->properties);
    out->properties.limits.maxImageDimension2D = backend;
    if (out->pNext) {
        VkPhysicalDeviceIDProperties *ids = out->pNext;
        if (ids->sType != VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES) abort();
        ids->deviceUUID[VK_UUID_SIZE - 1] = 0xab;
        ids->driverUUID[VK_UUID_SIZE - 1] = (uint8_t)backend;
    }
}

void vkGetPhysicalDeviceProperties(VkPhysicalDevice device, VkPhysicalDeviceProperties *out) {
    vk_properties(device, out);
}
void vkGetPhysicalDeviceProperties2(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *out) {
    vk_properties2(device, out, 8192);
}

static VkResult driver_vk_dev_exts(VkPhysicalDevice device, const char *layer,
                                   uint32_t *count, VkExtensionProperties *props) {
    static const char *const kExts[] = {
        "VK_KHR_swapchain",
        "VK_GOOGLE_display_timing",
        "VK_EXT_debug_utils",
        "VK_MESA_fake_internal",
    };
    (void)layer;
    if (device != (VkPhysicalDevice)(uintptr_t)42 || !count) abort();
    const uint32_t total = (uint32_t)(sizeof(kExts) / sizeof(kExts[0]));
    if (!props) { *count = total; return VK_SUCCESS; }
    uint32_t cap = *count;
    uint32_t n = cap < total ? cap : total;
    for (uint32_t i = 0; i < n; i++) {
        memset(&props[i], 0, sizeof(props[i]));
        strcpy(props[i].extensionName, kExts[i]);
        props[i].specVersion = 1;
    }
    *count = n;
    return n < total ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult vkEnumerateDeviceExtensionProperties(VkPhysicalDevice device, const char *layer,
                                              uint32_t *count, VkExtensionProperties *props) {
    return driver_vk_dev_exts(device, layer, count, props);
}

// Exported Properties2 is deliberately not the same function as the instance
// lookups. KHR dispatch with Vulkan 1.0 must not go through the core symbol.
static void vk_layer_props(VkPhysicalDevice device, VkPhysicalDeviceProperties *out) {
    vk_properties(device, out);
    out->limits.maxImageDimension2D = 12288;
}
static void vk_layer_props2(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *out) {
    vk_properties2(device, out, 12288);
}
// Give every concurrently tested instance a distinct target. A shared target
// would not regress an implementation that caps its table by function address.
#define KHR_TARGET(N) \
    static void vk_khr_##N(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *out) { \
        vk_properties2(device, out, 256u + N); \
    }
#define KHR_TENS(M, T) \
    M(T##0) M(T##1) M(T##2) M(T##3) M(T##4) M(T##5) M(T##6) M(T##7) M(T##8) M(T##9)
#define KHR_TARGETS(M) \
    M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) \
    KHR_TENS(M, 1) KHR_TENS(M, 2) KHR_TENS(M, 3) KHR_TENS(M, 4) \
    KHR_TENS(M, 5) KHR_TENS(M, 6) KHR_TENS(M, 7)
KHR_TARGETS(KHR_TARGET)
#undef KHR_TARGET
#define KHR_TARGET(N) vk_khr_##N,
static const PFN_vkGetPhysicalDeviceProperties2KHR khr_targets[] = {KHR_TARGETS(KHR_TARGET)};
#undef KHR_TARGET
#undef KHR_TARGETS
#undef KHR_TENS

struct fixture_instance {
    uint32_t api_version;
    PFN_vkGetPhysicalDeviceProperties2KHR khr_props;
};

static VkResult driver_vk_create(const VkInstanceCreateInfo *info,
                                 const VkAllocationCallbacks *allocator, VkInstance *instance) {
    static unsigned next_target;
    if (allocator || !info || info->sType != VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
        || !info->pApplicationInfo || info->pApplicationInfo->sType != VK_STRUCTURE_TYPE_APPLICATION_INFO
        || !instance) return VK_ERROR_INITIALIZATION_FAILED;
    const uint32_t api_version = info->pApplicationInfo->apiVersion;
    if (api_version != VK_API_VERSION_1_0 && api_version != VK_API_VERSION_1_1)
        return VK_ERROR_INCOMPATIBLE_DRIVER;
    PFN_vkGetPhysicalDeviceProperties2KHR khr_props = NULL;
    for (uint32_t i = 0; i < info->enabledExtensionCount; i++) {
        if (strcmp(info->ppEnabledExtensionNames[i], VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME))
            return VK_ERROR_EXTENSION_NOT_PRESENT;
        if (next_target >= sizeof(khr_targets) / sizeof(khr_targets[0])) abort();
        khr_props = khr_targets[next_target++];
    }
    struct fixture_instance *created = malloc(sizeof(*created));
    if (!created) return VK_ERROR_OUT_OF_HOST_MEMORY;
    *created = (struct fixture_instance){api_version, khr_props};
    *instance = (VkInstance)created;
    return VK_SUCCESS;
}

static void driver_vk_destroy(VkInstance instance, const VkAllocationCallbacks *allocator) {
    if (allocator) abort();
    free(instance);
}

VkResult vkCreateInstance(const VkInstanceCreateInfo *info,
                          const VkAllocationCallbacks *allocator, VkInstance *instance) {
    return driver_vk_create(info, allocator, instance);
}

void vkDestroyInstance(VkInstance instance, const VkAllocationCallbacks *allocator) {
    driver_vk_destroy(instance, allocator);
}

static PFN_vkVoidFunction driver_vk_proc(VkInstance instance, const char *name) {
    if (strcmp(name, "vkGetInstanceProcAddr") == 0) return (PFN_vkVoidFunction)driver_vk_proc;
    if (!instance && strcmp(name, "vkCreateInstance") == 0) return (PFN_vkVoidFunction)driver_vk_create;
    if (!instance) return NULL;
    const struct fixture_instance *active = (const struct fixture_instance *)instance;
    if (strcmp(name, "vkDestroyInstance") == 0) return (PFN_vkVoidFunction)driver_vk_destroy;
    if (strcmp(name, "vkGetPhysicalDeviceProperties") == 0) return (PFN_vkVoidFunction)vk_layer_props;
    if (strcmp(name, "vkGetPhysicalDeviceProperties2") == 0)
        return active->api_version >= VK_API_VERSION_1_1 ? (PFN_vkVoidFunction)vk_layer_props2 : NULL;
    if (strcmp(name, "vkGetPhysicalDeviceProperties2KHR") == 0)
        return (PFN_vkVoidFunction)active->khr_props;
    if (strcmp(name, "vkEnumerateDeviceExtensionProperties") == 0)
        return (PFN_vkVoidFunction)driver_vk_dev_exts;
    if (strcmp(name, "vkUnmodifiedEXT") == 0) return (PFN_vkVoidFunction)unmodified_proc;
    return NULL;
}
PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char *name) {
    return driver_vk_proc(instance, name);
}
