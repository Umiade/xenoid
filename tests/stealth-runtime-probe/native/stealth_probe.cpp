#include <jni.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/system_properties.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

static std::string quote(const char *value) {
    std::string out = "\"";
    if (value != nullptr) {
        for (const unsigned char *p = reinterpret_cast<const unsigned char *>(value); *p; ++p) {
            unsigned char c = *p;
            if (c == '\\' || c == '"') {
                out.push_back('\\');
                out.push_back(static_cast<char>(c));
            } else if (c == '\n') {
                out += "\\n";
            } else if (c == '\r') {
                out += "\\r";
            } else if (c == '\t') {
                out += "\\t";
            } else if (c >= 0x20 && c <= 0x7e) {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    out.push_back('"');
    return out;
}

static std::string quote(const std::string &value) {
    return quote(value.c_str());
}

static std::string jsonStringArray(const std::vector<std::string> &items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out.push_back(',');
        out += quote(items[i]);
    }
    out.push_back(']');
    return out;
}

static bool containsCaseInsensitive(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) return false;
    size_t nlen = std::strlen(needle);
    for (const char *p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               std::tolower(static_cast<unsigned char>(p[i])) ==
                   std::tolower(static_cast<unsigned char>(needle[i]))) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static long directSyscall(long number, long arg0 = 0, long arg1 = 0,
                          long arg2 = 0, long arg3 = 0, long arg4 = 0) {
#if defined(__aarch64__)
    register long x0 asm("x0") = arg0;
    register long x1 asm("x1") = arg1;
    register long x2 asm("x2") = arg2;
    register long x3 asm("x3") = arg3;
    register long x4 asm("x4") = arg4;
    register long x8 asm("x8") = number;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                 : "memory", "cc");
    return x0;
#else
    return syscall(number, arg0, arg1, arg2, arg3, arg4);
#endif
}

static bool rawError(long result) {
    return result < 0 && result >= -4095;
}

static std::string rawReadFile(const char *path, int *outError = nullptr, size_t maxBytes = (1u << 20)) {
    std::string out;
    long fd = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(path),
                            O_RDONLY | O_CLOEXEC, 0);
    if (rawError(fd)) {
        if (outError) *outError = static_cast<int>(-fd);
        return out;
    }
    if (outError) *outError = 0;
    char buffer[4096];
    for (;;) {
        long count = directSyscall(__NR_read, fd, reinterpret_cast<long>(buffer),
                                   static_cast<long>(sizeof(buffer)));
        if (rawError(count)) {
            if (outError) *outError = static_cast<int>(-count);
            break;
        }
        if (count <= 0) break;
        out.append(buffer, static_cast<size_t>(count));
        if (out.size() >= maxBytes) break;
    }
    directSyscall(__NR_close, fd);
    return out;
}

static int64_t boottimeNs() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * INT64_C(1000000000) + static_cast<int64_t>(ts.tv_nsec);
}

// ---------------------------------------------------------------------------
// Property scanning (__system_property_foreach, find, get)
// ---------------------------------------------------------------------------
struct PropScanState {
    unsigned total = 0;
    std::vector<std::string> leaked;
};

static bool propContainsForbidden(const char *text) {
    static const char *const kMarkers[] = {
        "xenoid", "redroid", "qemu", "swiftshader", "goldfish", "ranchu",
    };
    for (const char *marker : kMarkers) {
        if (containsCaseInsensitive(text, marker)) return true;
    }
    return false;
}

static void propReadCallback(void *cookie, const char *name, const char *value, uint32_t) {
    auto *state = static_cast<PropScanState *>(cookie);
    state->total++;
    if (propContainsForbidden(name) || propContainsForbidden(value)) {
        if (state->leaked.size() < 32) {
            state->leaked.push_back(std::string(name ? name : "") + "=" + (value ? value : ""));
        }
    }
}

static void propForeachCallback(const prop_info *pi, void *cookie) {
    __system_property_read_callback(pi, propReadCallback, cookie);
}

static std::string propertySurfaceJson() {
    PropScanState scan;
    int rc = __system_property_foreach(propForeachCallback, &scan);

    static const char *const kHiddenKeys[] = {
        "persist.xenoid.drm.id",
        "ro.boot.redroid_gpu_mode",
        "ro.redroid.width",
        "persist.redroid.gpu_mode",
        "vendor.redroid.audio",
        "ro.kernel.redroid.width",
        "ro.boot.use_redroid_c2",
        "ro.boot.use_memfd",
        "ro.kernel.qemu",
        "ro.boot.qemu",
        "init.svc.redroid_net",
        "init.svc.xenoid-input",
        "ro.boottime.xenoid-input",
        "vendor.rild.libpath",
    };
    std::vector<std::string> hiddenVisible;
    for (const char *key : kHiddenKeys) {
        char value[PROP_VALUE_MAX] = {};
        const prop_info *pi = __system_property_find(key);
        int len = __system_property_get(key, value);
        if (pi != nullptr || len > 0 || value[0] != '\0') {
            hiddenVisible.push_back(std::string(key) + ":" + (pi ? "found" : "null") + "=" + value);
        }
    }

    static const char *const kIdentityKeys[] = {
        "ro.hardware",
        "ro.board.platform",
        "ro.hardware.egl",
        "ro.hardware.vulkan",
        "ro.hardware.gralloc",
        "ro.hardware.graphics",
        "ro.hardware.audio",
        "ro.hardware.hwcomposer",
        "ro.hardware.audio.primary",
        "ro.hardware.camera",
        "ro.hardware.sensors",
        "ro.hardware.gnss",
        "ro.hardware.biometrics.fingerprint",
        "ro.debuggable",
        "ro.build.type",
        "ro.build.tags",
        "ro.build.selinux",
        "ro.crypto.state",
        "ro.crypto.type",
        "ro.opengles.version",
    };
    std::string identity = "{";
    for (size_t i = 0; i < sizeof(kIdentityKeys) / sizeof(kIdentityKeys[0]); ++i) {
        char value[PROP_VALUE_MAX] = {};
        __system_property_get(kIdentityKeys[i], value);
        if (i) identity.push_back(',');
        identity += quote(kIdentityKeys[i]) + ":" + quote(value);
    }
    identity.push_back('}');

    return "{\"foreachReturn\":" + std::to_string(rc)
            + ",\"enumeratedCount\":" + std::to_string(scan.total)
            + ",\"leakedCount\":" + std::to_string(scan.leaked.size())
            + ",\"leaked\":" + jsonStringArray(scan.leaked)
            + ",\"hiddenVisible\":" + jsonStringArray(hiddenVisible)
            + ",\"identity\":" + identity + "}";
}

// ---------------------------------------------------------------------------
// Raw __NR_getdents64 + libc readdir directory enumeration
// ---------------------------------------------------------------------------
struct RawDirent {
    uint64_t inode;
    int64_t offset;
    unsigned short length;
    unsigned char type;
    char name[1];
};

static bool hiddenDirentName(const char *name) {
    if (!name) return false;
    if (!std::strcmp(name, "su") || !std::strcmp(name, "adbd")) return true;
    static const char *const kMarkers[] = {
        "magisk", "zygisk", "frida", "xposed", "lsposed", "riru",
        "xenoid", "redroid", "virtio", "vbox", ".fs64", ".inputd", "persist_staging",
    };
    for (const char *marker : kMarkers) {
        if (containsCaseInsensitive(name, marker)) return true;
    }
    return false;
}

static std::string directoryJson(const char *path) {
    long fd = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(path),
                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    int error = rawError(fd) ? static_cast<int>(-fd) : 0;
    unsigned entries = 0;
    unsigned hidden = 0;
    unsigned tailLeaks = 0;
    bool complete = false;
    std::vector<std::string> hiddenNames;

    if (!error) {
        alignas(8) unsigned char buffer[4096];
        for (unsigned page = 0; page < 1024; ++page) {
            std::memset(buffer, 0xa5, sizeof(buffer));
            long size = directSyscall(__NR_getdents64, fd,
                                      reinterpret_cast<long>(buffer),
                                      static_cast<long>(sizeof(buffer)));
            if (rawError(size)) {
                error = static_cast<int>(-size);
                break;
            }
            if (size == 0) {
                complete = true;
                break;
            }
            size_t offset = 0;
            while (offset < static_cast<size_t>(size)) {
                auto *entry = reinterpret_cast<RawDirent *>(buffer + offset);
                if (offset + offsetof(RawDirent, name) >= static_cast<size_t>(size) ||
                    entry->length <= offsetof(RawDirent, name) ||
                    offset + entry->length > static_cast<size_t>(size) ||
                    !std::memchr(entry->name, 0, entry->length - offsetof(RawDirent, name))) {
                    error = EIO;
                    break;
                }
                entries++;
                if (hiddenDirentName(entry->name)) {
                    hidden++;
                    if (hiddenNames.size() < 16) hiddenNames.emplace_back(entry->name);
                }
                offset += entry->length;
            }
            static const char *const kTailMarkers[] = {
                "xenoid", "frida", "magisk", "persist_staging", ".fs64", ".inputd", ".xenoid_audio_tap",
            };
            for (size_t i = static_cast<size_t>(size); i < sizeof(buffer); ++i) {
                for (const char *marker : kTailMarkers) {
                    size_t len = std::strlen(marker);
                    if (i + len <= sizeof(buffer) && std::memcmp(buffer + i, marker, len) == 0) {
                        tailLeaks++;
                    }
                }
            }
            if (error) break;
        }
        directSyscall(__NR_close, fd);
    }

    unsigned libcHidden = 0;
    errno = 0;
    DIR *dir = opendir(path);
    int libcError = dir ? 0 : errno;
    if (dir) {
        for (unsigned i = 0; i < 65536; ++i) {
            errno = 0;
            struct dirent *entry = readdir(dir);
            if (!entry) {
                libcError = errno;
                break;
            }
            if (hiddenDirentName(entry->d_name)) libcHidden++;
        }
        closedir(dir);
    }

    return "{\"path\":" + quote(path)
            + ",\"errno\":" + std::to_string(error)
            + ",\"complete\":" + (complete ? "true" : "false")
            + ",\"entries\":" + std::to_string(entries)
            + ",\"hidden\":" + std::to_string(hidden)
            + ",\"hiddenNames\":" + jsonStringArray(hiddenNames)
            + ",\"tailLeaks\":" + std::to_string(tailLeaks)
            + ",\"libcErrno\":" + std::to_string(libcError)
            + ",\"libcHidden\":" + std::to_string(libcHidden) + "}";
}

// ---------------------------------------------------------------------------
// Raw __NR_statx + libc statx + SELinux raw syscall probes
// ---------------------------------------------------------------------------
static std::string statxPairJson(const char *path) {
    struct statx rawBuf{};
    long rawRc = directSyscall(__NR_statx, AT_FDCWD, reinterpret_cast<long>(path),
                               AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS,
                               reinterpret_cast<long>(&rawBuf));
    int rawErr = rawError(rawRc) ? static_cast<int>(-rawRc) : 0;

    struct statx libcBuf{};
    errno = 0;
    int libcRc = statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &libcBuf);
    int libcErr = libcRc == 0 ? 0 : errno;

    return "{\"path\":" + quote(path)
            + ",\"rawReturn\":" + std::to_string(rawErr ? -1 : rawRc)
            + ",\"rawErrno\":" + std::to_string(rawErr)
            + ",\"libcReturn\":" + std::to_string(libcRc)
            + ",\"libcErrno\":" + std::to_string(libcErr) + "}";
}

static std::string statxSurfaceJson() {
    static const char *const kHiddenPaths[] = {
        "/xenoid",
        "/mnt/vendor/persist_staging",
        "/mnt/vendor/persist_staging/overlay.d",
        "/data/local/tmp/xenoid-profile",
        "/data/local/tmp/xenoid-hide-helper",
        "/data/local/tmp/.fs64",
        "/dev/socket/adbd",
        "/dev/socket/.inputd",
        "/dev/socket/.xenoid_audio_tap",
        "/data/system/.core/svc.bin",
        "/system/etc/init/xenoid.rc",
        "/vendor/lib64/libxenoid-ril.so",
        "/system/xbin/su",
    };
    std::string out = "[";
    for (size_t i = 0; i < sizeof(kHiddenPaths) / sizeof(kHiddenPaths[0]); ++i) {
        if (i) out.push_back(',');
        out += statxPairJson(kHiddenPaths[i]);
    }
    out.push_back(']');
    return out;
}

static std::string selinuxAndKernelSurfaceJson() {
    long openEnforce = directSyscall(__NR_openat, AT_FDCWD,
                                     reinterpret_cast<long>("/sys/fs/selinux/enforce"),
                                     O_RDONLY | O_CLOEXEC, 0);
    int openEnforceErr = rawError(openEnforce) ? static_cast<int>(-openEnforce) : 0;
    if (!rawError(openEnforce)) directSyscall(__NR_close, openEnforce);

    long openPolicyvers = directSyscall(__NR_openat, AT_FDCWD,
                                        reinterpret_cast<long>("/sys/fs/selinux/policyvers"),
                                        O_RDONLY | O_CLOEXEC, 0);
    int openPolicyversErr = rawError(openPolicyvers) ? static_cast<int>(-openPolicyvers) : 0;
    if (!rawError(openPolicyvers)) directSyscall(__NR_close, openPolicyvers);

    long accessEnforce = directSyscall(__NR_faccessat, AT_FDCWD,
                                       reinterpret_cast<long>("/sys/fs/selinux/enforce"),
                                       R_OK, 0);
    int accessEnforceErr = rawError(accessEnforce) ? static_cast<int>(-accessEnforce) : 0;

    int attrErr = 0;
    std::string attrCurrent = rawReadFile("/proc/self/attr/current", &attrErr, 256);
    while (!attrCurrent.empty() && (attrCurrent.back() == '\0' || attrCurrent.back() == '\n' || attrCurrent.back() == '\r')) {
        attrCurrent.pop_back();
    }

    long xattrSize = directSyscall(__NR_getxattr, reinterpret_cast<long>("/proc/self"),
                                   reinterpret_cast<long>("security.selinux"), 0, 0);
    int xattrErr = rawError(xattrSize) ? static_cast<int>(-xattrSize) : 0;
    char xattrBuf[128] = {};
    long xattrRead = -1;
    bool xattrNulTerminated = false;
    if (!xattrErr && xattrSize > 0 && static_cast<size_t>(xattrSize) <= sizeof(xattrBuf)) {
        xattrRead = directSyscall(__NR_getxattr, reinterpret_cast<long>("/proc/self"),
                                  reinterpret_cast<long>("security.selinux"),
                                  reinterpret_cast<long>(xattrBuf), xattrSize);
        if (rawError(xattrRead)) {
            xattrErr = static_cast<int>(-xattrRead);
            xattrRead = -1;
        } else if (xattrRead > 0) {
            xattrNulTerminated = (xattrBuf[xattrRead - 1] == '\0');
            xattrBuf[sizeof(xattrBuf) - 1] = '\0';
        }
    }

    int versionErr = 0;
    std::string procVersion = rawReadFile("/proc/version", &versionErr, 512);
    while (!procVersion.empty() && (procVersion.back() == '\n' || procVersion.back() == '\r')) {
        procVersion.pop_back();
    }

    struct utsname uts{};
    long unameRc = directSyscall(__NR_uname, reinterpret_cast<long>(&uts));
    int unameErr = rawError(unameRc) ? static_cast<int>(-unameRc) : 0;

    int iomemErr = 0;
    std::string iomem = rawReadFile("/proc/iomem", &iomemErr, 65536);

    return "{\"selinuxEnforceOpenErrno\":" + std::to_string(openEnforceErr)
            + ",\"selinuxPolicyversOpenErrno\":" + std::to_string(openPolicyversErr)
            + ",\"selinuxEnforceAccessRErrno\":" + std::to_string(accessEnforceErr)
            + ",\"selinuxEnforceStatx\":" + statxPairJson("/sys/fs/selinux/enforce")
            + ",\"attrCurrentErrno\":" + std::to_string(attrErr)
            + ",\"attrCurrent\":" + quote(attrCurrent)
            + ",\"selinuxXattrErrno\":" + std::to_string(xattrErr)
            + ",\"selinuxXattrSize\":" + std::to_string(xattrErr ? -1 : xattrSize)
            + ",\"selinuxXattrRead\":" + std::to_string(xattrRead)
            + ",\"selinuxXattrNulTerminated\":" + (xattrNulTerminated ? "true" : "false")
            + ",\"selinuxXattrValue\":" + quote(xattrRead > 0 ? xattrBuf : "")
            + ",\"procVersionStatx\":" + statxPairJson("/proc/version")
            + ",\"procVersionOpenErrno\":" + std::to_string(versionErr)
            + ",\"procVersion\":" + quote(procVersion)
            + ",\"unameErrno\":" + std::to_string(unameErr)
            + ",\"unameRelease\":" + quote(unameErr == 0 ? uts.release : "")
            + ",\"unameMachine\":" + quote(unameErr == 0 ? uts.machine : "")
            + ",\"iomemErrno\":" + std::to_string(iomemErr)
            + ",\"iomemHasMali\":" + (iomem.find("1c500000.mali") != std::string::npos ? "true" : "false")
            + ",\"iomemHasUfs\":" + (iomem.find("14700000.ufs") != std::string::npos ? "true" : "false")
            + ",\"iomemHasExynosUart\":" + (iomem.find("exynos4210-uart") != std::string::npos ? "true" : "false")
            + ",\"iomemHasQualcomm\":" + ((containsCaseInsensitive(iomem.c_str(), "msm_serial") ||
                                           containsCaseInsensitive(iomem.c_str(), "kgsl-3d0")) ? "true" : "false")
            + "}";
}

// ---------------------------------------------------------------------------
// Real EGL / OpenGL ES 3.2 + Vulkan Mali-G78 identity probe
// ---------------------------------------------------------------------------
static bool graphicsTokenForbidden(const char *text) {
    static const char *const kBad[] = {
        "swiftshader", "google", "emulator", "android_goldfish", "llvmpipe", "lavapipe",
    };
    for (const char *token : kBad) {
        if (containsCaseInsensitive(text, token)) return true;
    }
    return false;
}

static std::string probeEglGles() {
    EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (display == EGL_NO_DISPLAY) {
        return "{\"ok\":false,\"error\":\"egl_no_display\"}";
    }
    EGLint eglMajor = 0, eglMinor = 0;
    if (!eglInitialize(display, &eglMajor, &eglMinor)) {
        return "{\"ok\":false,\"error\":\"egl_initialize_failed\",\"eglError\":" + std::to_string(eglGetError()) + "}";
    }

    const char *eglVendor = eglQueryString(display, EGL_VENDOR);
    const char *eglVersion = eglQueryString(display, EGL_VERSION);
    const char *eglExtensions = eglQueryString(display, EGL_EXTENSIONS);

    const EGLint configAttribs[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8,
        EGL_GREEN_SIZE, 8,
        EGL_BLUE_SIZE, 8,
        EGL_ALPHA_SIZE, 8,
        EGL_NONE,
    };
    EGLConfig config = nullptr;
    EGLint numConfigs = 0;
    if (!eglChooseConfig(display, configAttribs, &config, 1, &numConfigs) || numConfigs < 1) {
        eglTerminate(display);
        return "{\"ok\":false,\"error\":\"egl_choose_config_es3_failed\",\"eglError\":" + std::to_string(eglGetError()) + "}";
    }

    const EGLint surfaceAttribs[] = {
        EGL_WIDTH, 16,
        EGL_HEIGHT, 16,
        EGL_NONE,
    };
    EGLSurface surface = eglCreatePbufferSurface(display, config, surfaceAttribs);
    if (surface == EGL_NO_SURFACE) {
        eglTerminate(display);
        return "{\"ok\":false,\"error\":\"egl_pbuffer_failed\",\"eglError\":" + std::to_string(eglGetError()) + "}";
    }

    bool es32ContextCreated = true;
    const EGLint ctxAttribs32[] = {
        EGL_CONTEXT_MAJOR_VERSION, 3,
        EGL_CONTEXT_MINOR_VERSION, 2,
        EGL_NONE,
    };
    EGLContext context = eglCreateContext(display, config, EGL_NO_CONTEXT, ctxAttribs32);
    if (context == EGL_NO_CONTEXT) {
        es32ContextCreated = false;
        const EGLint ctxAttribs30[] = {
            EGL_CONTEXT_MAJOR_VERSION, 3,
            EGL_CONTEXT_MINOR_VERSION, 0,
            EGL_NONE,
        };
        context = eglCreateContext(display, config, EGL_NO_CONTEXT, ctxAttribs30);
    }
    if (context == EGL_NO_CONTEXT) {
        EGLint err = eglGetError();
        eglDestroySurface(display, surface);
        eglTerminate(display);
        return "{\"ok\":false,\"error\":\"egl_create_context_failed\",\"eglError\":" + std::to_string(err) + "}";
    }

    if (!eglMakeCurrent(display, surface, surface, context)) {
        EGLint err = eglGetError();
        eglDestroyContext(display, context);
        eglDestroySurface(display, surface);
        eglTerminate(display);
        return "{\"ok\":false,\"error\":\"egl_make_current_failed\",\"eglError\":" + std::to_string(err) + "}";
    }

    const char *glVendor = reinterpret_cast<const char *>(glGetString(GL_VENDOR));
    const char *glRenderer = reinterpret_cast<const char *>(glGetString(GL_RENDERER));
    const char *glVersion = reinterpret_cast<const char *>(glGetString(GL_VERSION));
    const char *glShading = reinterpret_cast<const char *>(glGetString(GL_SHADING_LANGUAGE_VERSION));
    const char *glExtensions = reinterpret_cast<const char *>(glGetString(GL_EXTENSIONS));

    GLint glMajor = 0, glMinor = 0, numExt = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &glMajor);
    glGetIntegerv(GL_MINOR_VERSION, &glMinor);
    glGetIntegerv(GL_NUM_EXTENSIONS, &numExt);

    std::vector<std::string> badExtensions;
    if (glExtensions) {
        std::string allExt(glExtensions);
        size_t pos = 0;
        while (pos < allExt.size()) {
            while (pos < allExt.size() && std::isspace(static_cast<unsigned char>(allExt[pos]))) ++pos;
            size_t end = pos;
            while (end < allExt.size() && !std::isspace(static_cast<unsigned char>(allExt[end]))) ++end;
            if (end > pos) {
                std::string tok = allExt.substr(pos, end - pos);
                if (graphicsTokenForbidden(tok.c_str()) && badExtensions.size() < 16) {
                    badExtensions.push_back(tok);
                }
            }
            pos = end;
        }
    }
    int indexedCount = 0;
    for (GLint i = 0; i < numExt && i < 2048; ++i) {
        const char *ext = reinterpret_cast<const char *>(glGetStringi(GL_EXTENSIONS, static_cast<GLuint>(i)));
        if (!ext) break;
        indexedCount++;
        if (graphicsTokenForbidden(ext) && badExtensions.size() < 16) {
            badExtensions.push_back(std::string("idx:") + ext);
        }
    }

    using GlGetStringFn = const GLubyte *(*)(GLenum);
    auto procGetString = reinterpret_cast<GlGetStringFn>(eglGetProcAddress("glGetString"));
    const char *procVendor = procGetString ? reinterpret_cast<const char *>(procGetString(GL_VENDOR)) : nullptr;
    const char *procRenderer = procGetString ? reinterpret_cast<const char *>(procGetString(GL_RENDERER)) : nullptr;

    bool badEglExt = eglExtensions && graphicsTokenForbidden(eglExtensions);

    std::string out = "{\"ok\":true"
            ",\"eglMajor\":" + std::to_string(eglMajor)
            + ",\"eglMinor\":" + std::to_string(eglMinor)
            + ",\"eglVendor\":" + quote(eglVendor ? eglVendor : "")
            + ",\"eglVersion\":" + quote(eglVersion ? eglVersion : "")
            + ",\"eglExtensionsForbidden\":" + (badEglExt ? "true" : "false")
            + ",\"es32ContextCreated\":" + (es32ContextCreated ? "true" : "false")
            + ",\"glMajor\":" + std::to_string(glMajor)
            + ",\"glMinor\":" + std::to_string(glMinor)
            + ",\"glVendor\":" + quote(glVendor ? glVendor : "")
            + ",\"glRenderer\":" + quote(glRenderer ? glRenderer : "")
            + ",\"glVersion\":" + quote(glVersion ? glVersion : "")
            + ",\"glShadingLanguageVersion\":" + quote(glShading ? glShading : "")
            + ",\"procGlVendor\":" + quote(procVendor ? procVendor : "")
            + ",\"procGlRenderer\":" + quote(procRenderer ? procRenderer : "")
            + ",\"numExtensions\":" + std::to_string(numExt)
            + ",\"indexedExtensions\":" + std::to_string(indexedCount)
            + ",\"forbiddenExtensions\":" + jsonStringArray(badExtensions) + "}";

    eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    eglDestroyContext(display, context);
    eglDestroySurface(display, surface);
    eglTerminate(display);
    return out;
}

static std::string probeVulkan() {
    VkApplicationInfo appInfo{};
    appInfo.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    appInfo.pApplicationName = "StealthProbe";
    appInfo.applicationVersion = VK_MAKE_VERSION(1, 0, 0);
    appInfo.pEngineName = "StealthProbe";
    appInfo.engineVersion = VK_MAKE_VERSION(1, 0, 0);
    appInfo.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo createInfo{};
    createInfo.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    createInfo.pApplicationInfo = &appInfo;

    VkInstance instance = VK_NULL_HANDLE;
    VkResult res = vkCreateInstance(&createInfo, nullptr, &instance);
    if (res != VK_SUCCESS || instance == VK_NULL_HANDLE) {
        return "{\"ok\":false,\"error\":\"vk_create_instance_failed\",\"vkResult\":" + std::to_string(res) + "}";
    }

    uint32_t deviceCount = 0;
    res = vkEnumeratePhysicalDevices(instance, &deviceCount, nullptr);
    if (res != VK_SUCCESS || deviceCount == 0) {
        vkDestroyInstance(instance, nullptr);
        return "{\"ok\":false,\"error\":\"vk_no_physical_devices\",\"vkResult\":" + std::to_string(res)
                + ",\"deviceCount\":" + std::to_string(deviceCount) + "}";
    }

    std::vector<VkPhysicalDevice> devices(deviceCount);
    res = vkEnumeratePhysicalDevices(instance, &deviceCount, devices.data());
    if (res != VK_SUCCESS || deviceCount == 0) {
        vkDestroyInstance(instance, nullptr);
        return "{\"ok\":false,\"error\":\"vk_enumerate_devices_failed\",\"vkResult\":" + std::to_string(res) + "}";
    }

    VkPhysicalDeviceProperties props{};
    vkGetPhysicalDeviceProperties(devices[0], &props);

    auto procProps = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
            vkGetInstanceProcAddr(instance, "vkGetPhysicalDeviceProperties"));
    VkPhysicalDeviceProperties viaProc{};
    if (procProps) procProps(devices[0], &viaProc);

    auto procProps2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
            vkGetInstanceProcAddr(instance, "vkGetPhysicalDeviceProperties2"));
    VkPhysicalDeviceDriverProperties driverProps{};
    driverProps.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;
    VkPhysicalDeviceProperties2 props2{};
    props2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
    props2.pNext = &driverProps;
    if (procProps2) {
        procProps2(devices[0], &props2);
    } else {
        vkGetPhysicalDeviceProperties2(devices[0], &props2);
    }

    char vendorHex[24];
    char deviceHex[24];
    std::snprintf(vendorHex, sizeof(vendorHex), "0x%x", props.vendorID);
    std::snprintf(deviceHex, sizeof(deviceHex), "0x%x", props.deviceID);

    std::string out = "{\"ok\":true"
            ",\"deviceCount\":" + std::to_string(deviceCount)
            + ",\"vendorId\":" + std::to_string(props.vendorID)
            + ",\"vendorHex\":" + quote(vendorHex)
            + ",\"deviceId\":" + std::to_string(props.deviceID)
            + ",\"deviceHex\":" + quote(deviceHex)
            + ",\"deviceType\":" + std::to_string(static_cast<int>(props.deviceType))
            + ",\"driverVersion\":" + std::to_string(props.driverVersion)
            + ",\"apiVersion\":" + std::to_string(props.apiVersion)
            + ",\"deviceName\":" + quote(props.deviceName)
            + ",\"procDeviceName\":" + quote(procProps ? viaProc.deviceName : "")
            + ",\"procVendorId\":" + std::to_string(procProps ? viaProc.vendorID : 0u)
            + ",\"props2DeviceName\":" + quote(props2.properties.deviceName)
            + ",\"props2VendorId\":" + std::to_string(props2.properties.vendorID)
            + ",\"driverName\":" + quote(driverProps.driverName)
            + ",\"driverInfo\":" + quote(driverProps.driverInfo) + "}";

    vkDestroyInstance(instance, nullptr);
    return out;
}

// ---------------------------------------------------------------------------
// Point-in-time dynamic telemetry sample (sysinfo, /proc/meminfo, /proc/interrupts)
// ---------------------------------------------------------------------------
static std::string parseMeminfoJson(const std::string &text, int err) {
    unsigned long long memTotal = 0, memFree = 0, memAvailable = 0, cached = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        unsigned long long val = 0;
        if (std::sscanf(line.c_str(), "MemTotal: %llu kB", &val) == 1) memTotal = val;
        else if (std::sscanf(line.c_str(), "MemFree: %llu kB", &val) == 1) memFree = val;
        else if (std::sscanf(line.c_str(), "MemAvailable: %llu kB", &val) == 1) memAvailable = val;
        else if (std::sscanf(line.c_str(), "Cached: %llu kB", &val) == 1) cached = val;
        pos = end + 1;
    }
    return "{\"errno\":" + std::to_string(err)
            + ",\"memTotalKiB\":" + std::to_string(memTotal)
            + ",\"memFreeKiB\":" + std::to_string(memFree)
            + ",\"memAvailableKiB\":" + std::to_string(memAvailable)
            + ",\"cachedKiB\":" + std::to_string(cached) + "}";
}

static std::string parseInterruptsJson(const std::string &text, int err) {
    std::vector<std::string> cpus;
    std::string rowsJson = "[";
    bool firstRow = true;
    bool hasQualcomm = containsCaseInsensitive(text.c_str(), "msm_serial") ||
                       containsCaseInsensitive(text.c_str(), "kgsl-3d0");

    size_t pos = 0;
    bool headerParsed = false;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        pos = end + 1;

        size_t firstNonWs = 0;
        while (firstNonWs < line.size() && std::isspace(static_cast<unsigned char>(line[firstNonWs]))) {
            ++firstNonWs;
        }
        if (firstNonWs >= line.size()) continue;

        if (!headerParsed) {
            headerParsed = true;
            size_t i = firstNonWs;
            while (i < line.size()) {
                while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
                size_t j = i;
                while (j < line.size() && !std::isspace(static_cast<unsigned char>(line[j]))) ++j;
                if (j > i) cpus.push_back(line.substr(i, j - i));
                i = j;
            }
            continue;
        }

        size_t colon = line.find(':', firstNonWs);
        if (colon == std::string::npos) continue;
        std::string label = line.substr(firstNonWs, colon - firstNonWs);
        size_t cursor = colon + 1;
        std::vector<unsigned long long> counts;
        for (size_t c = 0; c < cpus.size(); ++c) {
            while (cursor < line.size() && std::isspace(static_cast<unsigned char>(line[cursor]))) ++cursor;
            if (cursor >= line.size() || !std::isdigit(static_cast<unsigned char>(line[cursor]))) break;
            char *nextPtr = nullptr;
            unsigned long long value = std::strtoull(line.c_str() + cursor, &nextPtr, 10);
            if (!nextPtr || nextPtr == line.c_str() + cursor) break;
            counts.push_back(value);
            cursor = static_cast<size_t>(nextPtr - line.c_str());
        }
        while (cursor < line.size() && std::isspace(static_cast<unsigned char>(line[cursor]))) ++cursor;
        std::string desc = cursor < line.size() ? line.substr(cursor) : "";
        while (!desc.empty() && std::isspace(static_cast<unsigned char>(desc.back()))) desc.pop_back();

        if (!firstRow) rowsJson.push_back(',');
        firstRow = false;
        rowsJson += "{\"label\":" + quote(label) + ",\"counts\":[";
        for (size_t c = 0; c < counts.size(); ++c) {
            if (c) rowsJson.push_back(',');
            rowsJson += std::to_string(counts[c]);
        }
        rowsJson += "],\"desc\":" + quote(desc) + "}";
    }
    rowsJson.push_back(']');

    return "{\"errno\":" + std::to_string(err)
            + ",\"cpus\":" + jsonStringArray(cpus)
            + ",\"hasQualcommMarkers\":" + (hasQualcomm ? "true" : "false")
            + ",\"rows\":" + rowsJson + "}";
}

static std::string sysinfoJson(bool raw) {
    struct sysinfo si{};
    int err = 0;
    if (raw) {
        long rc = directSyscall(__NR_sysinfo, reinterpret_cast<long>(&si));
        if (rawError(rc)) err = static_cast<int>(-rc);
    } else {
        errno = 0;
        if (sysinfo(&si) != 0) err = errno;
    }
    unsigned long long unit = si.mem_unit ? static_cast<unsigned long long>(si.mem_unit) : 1ULL;
    unsigned long long totalBytes = err == 0 ? static_cast<unsigned long long>(si.totalram) * unit : 0ULL;
    unsigned long long freeBytes = err == 0 ? static_cast<unsigned long long>(si.freeram) * unit : 0ULL;
    return "{\"errno\":" + std::to_string(err)
            + ",\"memUnit\":" + std::to_string(unit)
            + ",\"totalramBytes\":" + std::to_string(totalBytes)
            + ",\"freeramBytes\":" + std::to_string(freeBytes)
            + ",\"procs\":" + std::to_string(err == 0 ? static_cast<unsigned>(si.procs) : 0u) + "}";
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_stealthruntimeprobe_ProbeActivity_nativeStaticProbe(
        JNIEnv *env, jclass, jboolean includeGraphics) {
    std::string dirs = "{\"root\":" + directoryJson("/")
            + ",\"sockets\":" + directoryJson("/dev/socket")
            + ",\"staging\":" + directoryJson("/data/local/tmp")
            + ",\"mntVendor\":" + directoryJson("/mnt/vendor") + "}";

    std::string out = "{\"uid\":" + std::to_string(getuid())
            + ",\"pid\":" + std::to_string(getpid())
            + ",\"properties\":" + propertySurfaceJson()
            + ",\"directories\":" + dirs
            + ",\"statxHidden\":" + statxSurfaceJson()
            + ",\"kernelAndSelinux\":" + selinuxAndKernelSurfaceJson();
    if (includeGraphics == JNI_TRUE) {
        out += ",\"eglGles\":" + probeEglGles();
        out += ",\"vulkan\":" + probeVulkan();
    }
    out.push_back('}');
    return env->NewStringUTF(out.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_stealthruntimeprobe_ProbeActivity_nativeGraphicsProbe(
        JNIEnv *env, jclass) {
    std::string out = "{\"eglGles\":" + probeEglGles()
            + ",\"vulkan\":" + probeVulkan() + "}";
    return env->NewStringUTF(out.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_stealthruntimeprobe_ProbeActivity_nativeTelemetrySample(
        JNIEnv *env, jclass) {
    int memErr = 0;
    std::string memText = rawReadFile("/proc/meminfo", &memErr, 65536);
    int irqErr = 0;
    std::string irqText = rawReadFile("/proc/interrupts", &irqErr, 131072);

    std::string out = "{\"boottimeNs\":" + std::to_string(boottimeNs())
            + ",\"rawSysinfo\":" + sysinfoJson(true)
            + ",\"libcSysinfo\":" + sysinfoJson(false)
            + ",\"meminfo\":" + parseMeminfoJson(memText, memErr)
            + ",\"interrupts\":" + parseInterruptsJson(irqText, irqErr) + "}";
    return env->NewStringUTF(out.c_str());
}
