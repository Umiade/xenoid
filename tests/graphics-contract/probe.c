#include <EGL/egl.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan_core.h>

#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef __typeof__(&eglGetProcAddress) PFNEGLGETPROCADDRESSPROC;
typedef __typeof__(&eglQueryString) PFNEGLQUERYSTRINGPROC;

extern void *xenoid_test_dlsym(void *, const char *);
extern void fake_graphics_set_uid(uid_t);
extern void fake_graphics_set_context(unsigned);

static void eq_at(const void *str, const char *expected, int line) {
    if (!str || strcmp(str, expected) != 0) {
        fprintf(stderr, "graphics mismatch at probe.c:%d: actual=%s expected=%s\n",
                line, str ? (const char *)str : "(null)", expected);
        assert(0);
    }
}
#define eq(str, expected) eq_at((str), (expected), __LINE__)

static void check_extensions(PFNGLGETSTRINGPROC list, PFNGLGETSTRINGIPROC at,
                             PFNGLGETINTEGERVPROC count) {
    eq(list(GL_EXTENSIONS), "GL_EXT_alpha GL_OES_beta");
    GLint n = -1;
    count(GL_NUM_EXTENSIONS, &n);
    if (n != 2) fprintf(stderr, "filtered extension count: actual=%d expected=2\n", n);
    assert(n == 2);
    eq(at(GL_EXTENSIONS, 0), "GL_EXT_alpha");
    eq(at(GL_EXTENSIONS, 1), "GL_OES_beta");
    assert(glGetError() == GL_NO_ERROR);
    assert(at(GL_EXTENSIONS, 2) == NULL && glGetError() == GL_INVALID_VALUE);
    assert(at(GL_EXTENSIONS, 100) == NULL && glGetError() == GL_INVALID_VALUE);
    assert(at(GL_VENDOR, 0) == NULL && glGetError() == GL_INVALID_ENUM);
}

static void check_gl(void *public_library, void *private_library) {
    const EGLDisplay display = (EGLDisplay)(uintptr_t)1;
    const PFNGLGETSTRINGPROC raw_string = (PFNGLGETSTRINGPROC)dlsym(public_library, "glGetString");
    const PFNEGLGETPROCADDRESSPROC raw_proc = (PFNEGLGETPROCADDRESSPROC)dlsym(public_library, "eglGetProcAddress");
    const PFNGLGETSTRINGPROC private_string = (PFNGLGETSTRINGPROC)dlsym(private_library, "glGetString");
    assert(raw_string && raw_proc && private_string);
    fake_graphics_set_context(1);
    for (uid_t uid = 0; uid <= 9999; uid += 3333) {
        fake_graphics_set_uid(uid);
        eq(glGetString(GL_VENDOR), "Google");
        eq(eglQueryString(display, EGL_VENDOR), "Google");
        assert(xenoid_test_dlsym(public_library, "glGetString") == (void *)raw_string);
        assert(eglGetProcAddress("glGetString") == raw_proc("glGetString"));
        GLint n = 0;
        glGetIntegerv(GL_NUM_EXTENSIONS, &n);
        assert(n == 8);
        eq(glGetStringi(GL_EXTENSIONS, 0), "GL_Google_debug");
    }

    fake_graphics_set_uid(10000);
    eq(glGetString(GL_VENDOR), "ARM");
    eq(glGetString(GL_RENDERER), "Mali-G78");
    eq(glGetString(GL_VERSION), "OpenGL ES 3.2 v1.r32p1-01eac0.c6926092e54f8a1b7d3c2e10");
    eq(glGetString(GL_SHADING_LANGUAGE_VERSION), "OpenGL ES GLSL ES 3.20");
    GLint value = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &value);
    assert(value == 3);
    glGetIntegerv(GL_MINOR_VERSION, &value);
    assert(value == 2);
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &value);
    assert(value == 8192);
    check_extensions(glGetString, glGetStringi, glGetIntegerv);

    PFNEGLGETPROCADDRESSPROC get = (PFNEGLGETPROCADDRESSPROC)xenoid_test_dlsym(public_library, "eglGetProcAddress");
    assert(get);
    PFNGLGETSTRINGPROC string = (PFNGLGETSTRINGPROC)get("glGetString");
    PFNGLGETSTRINGIPROC at = (PFNGLGETSTRINGIPROC)get("glGetStringi");
    PFNGLGETINTEGERVPROC count = (PFNGLGETINTEGERVPROC)get("glGetIntegerv");
    assert(string && at && count);
    eq(string(GL_RENDERER), "Mali-G78");
    check_extensions(string, at, count);
    check_extensions(
        (PFNGLGETSTRINGPROC)xenoid_test_dlsym(public_library, "glGetString"),
        (PFNGLGETSTRINGIPROC)xenoid_test_dlsym(public_library, "glGetStringi"),
        (PFNGLGETINTEGERVPROC)xenoid_test_dlsym(public_library, "glGetIntegerv"));
    assert(get("eglUnknownXYZ") == NULL);
    assert(get("eglUnmodifiedEXT") == raw_proc("eglUnmodifiedEXT"));
    assert(xenoid_test_dlsym(public_library, "bad_xyz") == NULL);
    assert(dlerror() != NULL);
    assert(xenoid_test_dlsym(private_library, "glGetString") == (void *)private_string);
    eq(private_string(GL_RENDERER), "Private driver");

    PFNEGLQUERYSTRINGPROC query = (PFNEGLQUERYSTRINGPROC)get("eglQueryString");
    assert(query);
    eq(query(display, EGL_VENDOR), "ARM");
    eq(query(display, EGL_EXTENSIONS), "EGL_KHR_image");
    eq(query(display, EGL_VERSION), "1.4");
    assert(query(EGL_NO_DISPLAY, EGL_VENDOR) == NULL);

    GLfloat f = -1;
    GLboolean b = GL_FALSE;
    GLint64 large = -1;
    PFNGLGETFLOATVPROC floats = (PFNGLGETFLOATVPROC)get("glGetFloatv");
    PFNGLGETBOOLEANVPROC boolean = (PFNGLGETBOOLEANVPROC)get("glGetBooleanv");
    PFNGLGETINTEGER64VPROC wide = (PFNGLGETINTEGER64VPROC)get("glGetInteger64v");
    assert(floats && boolean && wide);
    floats(GL_NUM_EXTENSIONS, &f);
    boolean(GL_NUM_EXTENSIONS, &b);
    wide(GL_NUM_EXTENSIONS, &large);
    assert(f == 2 && b == GL_TRUE && large == 2);

    const GLubyte *before = string(GL_EXTENSIONS);
    fake_graphics_set_context(2);
    eq(string(GL_EXTENSIONS), "GL_OVR_real");
    eq(string(GL_VERSION), "OpenGL ES 3.1 Synthetic Driver");
    eq(string(GL_SHADING_LANGUAGE_VERSION), "OpenGL ES GLSL ES 3.10");
    count(GL_NUM_EXTENSIONS, &value);
    assert(value == 1);
    eq(at(GL_EXTENSIONS, 0), "GL_OVR_real");
    eq(before, "GL_EXT_alpha GL_OES_beta");

    fake_graphics_set_context(4);
    eq(string(GL_EXTENSIONS), "");
    count(GL_NUM_EXTENSIONS, &value);
    floats(GL_NUM_EXTENSIONS, &f);
    boolean(GL_NUM_EXTENSIONS, &b);
    wide(GL_NUM_EXTENSIONS, &large);
    assert(value == 0 && f == 0 && b == GL_FALSE && large == 0);
    assert(at(GL_EXTENSIONS, 0) == NULL && glGetError() == GL_INVALID_VALUE);

    fake_graphics_set_context(3);
    value = 1;
    eq(string(GL_VERSION), "OpenGL ES 2.0");
    eq(string(GL_EXTENSIONS), "GL_EXT_es2");
    count(GL_NUM_EXTENSIONS, &value);
    assert(value == 1 && glGetError() == GL_INVALID_ENUM);
    assert(at(GL_EXTENSIONS, 0) == NULL && glGetError() == GL_INVALID_ENUM);

    fake_graphics_set_context(0);
    assert(string(GL_VENDOR) == NULL && glGetError() == GL_INVALID_OPERATION);
    count(GL_NUM_EXTENSIONS, &value);
    assert(value == 1 && glGetError() == GL_INVALID_OPERATION);

    fake_graphics_set_uid(99001);
    fake_graphics_set_context(1);
    eq(string(GL_RENDERER), "Mali-G78");
}

static void check_properties(const VkPhysicalDeviceProperties *props, int app,
                             uint32_t max_image_dimension) {
    assert(props->apiVersion == VK_API_VERSION_1_0);
    assert(props->limits.maxImageDimension2D == max_image_dimension);
    assert(props->limits.nonCoherentAtomSize == 128);
    assert(props->sparseProperties.residencyStandard2DBlockShape == VK_TRUE);
    if (!app) {
        assert(props->pipelineCacheUUID[VK_UUID_SIZE - 1] == 0xfa);
    } else {
        int any_nonzero = 0;
        for (size_t i = 0; i < VK_UUID_SIZE; i++) any_nonzero |= props->pipelineCacheUUID[i] != 0;
        assert(any_nonzero);
        assert((props->pipelineCacheUUID[6] & 0xf0u) == 0x40u);
    }
    eq(props->deviceName, app ? "Mali-G78" : "SwiftShader");
    assert(props->vendorID == (app ? 0x13b5u : 123u));
    assert(props->deviceID == (app ? 0x90910010u : 456u));
    assert(props->driverVersion == (app ? (32u << 22) | (1u << 12) : 42u));
    assert(props->deviceType == (app ? VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
                                     : VK_PHYSICAL_DEVICE_TYPE_CPU));
}

static void check_query(PFN_vkGetPhysicalDeviceProperties2 query, int app, uint32_t dimension) {
    struct {
        VkPhysicalDeviceProperties2 props;
        uint64_t canary;
    } out = {{.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2}, UINT64_C(0xbadc0ffee0ddf00d)};
    VkPhysicalDeviceIDProperties ids = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES};
    out.props.pNext = &ids;
    assert(query);
    query((VkPhysicalDevice)(uintptr_t)42, &out.props);
    assert(out.props.pNext == &ids && out.props.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2);
    if (!app) {
        assert(ids.deviceUUID[VK_UUID_SIZE - 1] == 0xab);
        assert(ids.driverUUID[VK_UUID_SIZE - 1] == (uint8_t)dimension);
    } else {
        assert((ids.deviceUUID[6] & 0xf0u) == 0x40u);
        assert((ids.driverUUID[6] & 0xf0u) == 0x40u);
        assert(memcmp(ids.deviceUUID, ids.driverUUID, VK_UUID_SIZE) != 0);
    }
    assert(out.canary == UINT64_C(0xbadc0ffee0ddf00d));
    check_properties(&out.props.properties, app, dimension);
}

static VkInstance create_instance(PFN_vkCreateInstance create, uint32_t version, int enable_khr) {
    const char *extension = VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME;
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = version};
    VkInstanceCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app,
        .enabledExtensionCount = enable_khr ? 1u : 0u,
        .ppEnabledExtensionNames = enable_khr ? &extension : NULL,
    };
    VkInstance instance = VK_NULL_HANDLE;
    assert(create(&info, NULL, &instance) == VK_SUCCESS && instance);
    return instance;
}

static PFN_vkGetPhysicalDeviceProperties2KHR check_khr(
    PFN_vkGetInstanceProcAddr get, PFN_vkGetInstanceProcAddr raw, VkInstance instance,
    uint32_t expected_dimension) {
    const char *name = "vkGetPhysicalDeviceProperties2KHR";
    PFN_vkVoidFunction actual = get(instance, name);
    PFN_vkGetPhysicalDeviceProperties2KHR query = (PFN_vkGetPhysicalDeviceProperties2KHR)actual;
    if (expected_dimension) {
        assert(actual && raw(instance, name));
        check_query(query, 1, expected_dimension);
    } else {
        assert(!actual && !raw(instance, name));
    }
    return query;
}

static void check_vk(void *library) {
    VkPhysicalDevice device = (VkPhysicalDevice)(uintptr_t)42;
    VkInstance first = create_instance(vkCreateInstance, VK_API_VERSION_1_0, 1);
    VkInstance second = create_instance(vkCreateInstance, VK_API_VERSION_1_1, 1);
    VkPhysicalDeviceProperties props;
    PFN_vkGetInstanceProcAddr raw = (PFN_vkGetInstanceProcAddr)dlsym(library, "vkGetInstanceProcAddr");
    assert(raw);
    fake_graphics_set_uid(1000);
    assert(vkGetInstanceProcAddr(first, "vkGetPhysicalDeviceProperties2KHR") == raw(first, "vkGetPhysicalDeviceProperties2KHR"));
    check_query(vkGetPhysicalDeviceProperties2, 0, 8192);
    vkGetPhysicalDeviceProperties(device, &props);
    check_properties(&props, 0, 8192);

    uint32_t priv_ext_count = 0;
    assert(vkEnumerateDeviceExtensionProperties(device, NULL, &priv_ext_count, NULL) == VK_SUCCESS);
    assert(priv_ext_count == 4);

    fake_graphics_set_uid(10000);
    uint32_t app_ext_count = 0;
    assert(vkEnumerateDeviceExtensionProperties(device, NULL, &app_ext_count, NULL) == VK_SUCCESS);
    assert(app_ext_count == 2);
    VkExtensionProperties one_ext[1];
    uint32_t one_cap = 1;
    assert(vkEnumerateDeviceExtensionProperties(device, NULL, &one_cap, one_ext) == VK_INCOMPLETE);
    assert(one_cap == 1 && strcmp(one_ext[0].extensionName, "VK_KHR_swapchain") == 0);
    VkExtensionProperties all_exts[4];
    uint32_t all_cap = 4;
    assert(vkEnumerateDeviceExtensionProperties(device, NULL, &all_cap, all_exts) == VK_SUCCESS);
    assert(all_cap == 2);
    eq(all_exts[0].extensionName, "VK_KHR_swapchain");
    eq(all_exts[1].extensionName, "VK_EXT_debug_utils");

    vkGetPhysicalDeviceProperties(device, &props);
    check_properties(&props, 1, 8192);
    check_query(vkGetPhysicalDeviceProperties2, 1, 8192);
    check_query((PFN_vkGetPhysicalDeviceProperties2)xenoid_test_dlsym(library, "vkGetPhysicalDeviceProperties2"), 1, 8192);
    PFN_vkGetInstanceProcAddr public = (PFN_vkGetInstanceProcAddr)xenoid_test_dlsym(library, "vkGetInstanceProcAddr");
    assert(public);
    PFN_vkGetInstanceProcAddr get = (PFN_vkGetInstanceProcAddr)public(VK_NULL_HANDLE, "vkGetInstanceProcAddr");
    assert(get);
    assert(get(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties") == NULL);
    assert(get(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties2KHR") == NULL);
    assert(get(first, "vkMissingEXT") == NULL);
    assert(get(first, "vkUnmodifiedEXT") == raw(first, "vkUnmodifiedEXT"));
    assert(xenoid_test_dlsym(library, "vkGetPhysicalDeviceProperties2KHR") == NULL);

    PFN_vkGetPhysicalDeviceProperties one = (PFN_vkGetPhysicalDeviceProperties)get(first, "vkGetPhysicalDeviceProperties");
    assert(one);
    one(device, &props);
    check_properties(&props, 1, 12288);
    assert(get(first, "vkGetPhysicalDeviceProperties2") == NULL);
    PFN_vkVoidFunction core = get(second, "vkGetPhysicalDeviceProperties2");
    assert(core);
    check_query((PFN_vkGetPhysicalDeviceProperties2)core, 1, 12288);
    PFN_vkGetPhysicalDeviceProperties2KHR a = check_khr(get, raw, first, 256);
    PFN_vkGetPhysicalDeviceProperties2KHR b = check_khr(get, raw, second, 257);
    assert(a != b);

    PFN_vkCreateInstance create = (PFN_vkCreateInstance)get(VK_NULL_HANDLE, "vkCreateInstance");
    assert(create && (PFN_vkVoidFunction)create == raw(VK_NULL_HANDLE, "vkCreateInstance"));
    enum { INSTANCE_COUNT = 72 };
    VkInstance live[INSTANCE_COUNT];
    uint32_t dimensions[INSTANCE_COUNT];
    for (unsigned i = 0; i < INSTANCE_COUNT; i++) {
        live[i] = create_instance(create, VK_API_VERSION_1_0, 1);
        dimensions[i] = 258 + i;
    }
    for (unsigned i = 0; i < INSTANCE_COUNT; i++) check_khr(get, raw, live[i], dimensions[i]);

    const unsigned replace[] = {67, 10, 4, 25, 1};
    for (size_t i = 0; i < sizeof(replace) / sizeof(replace[0]); i++) {
        VkInstance instance = live[replace[i]];
        PFN_vkVoidFunction destroy = get(instance, "vkDestroyInstance");
        assert(destroy);
        ((PFN_vkDestroyInstance)destroy)(instance, NULL);
    }
    for (size_t i = 0; i < sizeof(replace) / sizeof(replace[0]); i++) {
        unsigned index = replace[i];
        int enable_khr = i != 0;
        live[index] = create_instance(create, VK_API_VERSION_1_0, enable_khr);
        dimensions[index] = !enable_khr ? 0 : 329 + (uint32_t)i;
    }
    for (unsigned i = 0; i < INSTANCE_COUNT; i++) {
        assert(get(live[i], "vkGetPhysicalDeviceProperties2") == NULL);
        check_khr(get, raw, live[i], dimensions[i]);
        vkDestroyInstance(live[i], NULL);
    }
    check_query(b, 1, 257);
    check_query(a, 1, 256);
    fake_graphics_set_uid(9999);
    check_query(a, 0, 256);
    fake_graphics_set_uid(10000);
    vkDestroyInstance(second, NULL);
    vkDestroyInstance(first, NULL);
}

int main(int argc, char **argv) {
    assert(argc == 3);
    void *public_library = dlopen(argv[1], RTLD_LOCAL | RTLD_NOW);
    void *private_library = dlopen(argv[2], RTLD_LOCAL | RTLD_NOW);
    assert(public_library && private_library);
    check_gl(public_library, private_library);
    check_vk(public_library);
    puts("{\"ok\":true,\"graphicsIdentity\":true,\"extensionEnumeration\":true,\"instanceDispatch\":true}");
    return 0;
}
