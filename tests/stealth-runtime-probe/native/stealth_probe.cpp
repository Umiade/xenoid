#include <jni.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <vulkan/vulkan.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <linux/netlink.h>
#include <linux/stat.h>
#include <pthread.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/system_properties.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

extern char **environ;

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
                          long arg2 = 0, long arg3 = 0, long arg4 = 0, long arg5 = 0) {
#if defined(__aarch64__)
    register long x0 asm("x0") = arg0;
    register long x1 asm("x1") = arg1;
    register long x2 asm("x2") = arg2;
    register long x3 asm("x3") = arg3;
    register long x4 asm("x4") = arg4;
    register long x5 asm("x5") = arg5;
    register long x8 asm("x8") = number;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                 : "memory", "cc");
    return x0;
#else
    return syscall(number, arg0, arg1, arg2, arg3, arg4, arg5);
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

static std::string libcReadFile(const char *path, int *outError = nullptr, size_t maxBytes = (1u << 20)) {
    std::string out;
    errno = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (outError) *outError = errno;
        return out;
    }
    if (outError) *outError = 0;
    char buffer[4096];
    for (;;) {
        errno = 0;
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) continue;
            if (outError) *outError = errno;
            break;
        }
        if (count == 0) break;
        out.append(buffer, static_cast<size_t>(count));
        if (out.size() >= maxBytes) break;
    }
    close(fd);
    return out;
}

static int64_t boottimeNs() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * INT64_C(1000000000) + static_cast<int64_t>(ts.tv_nsec);
}

static int64_t monotonicMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

// ---------------------------------------------------------------------------
// Independent read-only prop_area binary trie + long-property pool parser
// ---------------------------------------------------------------------------
struct PropAreaReader {
    const uint8_t *base = nullptr;
    size_t len = 0;
    uint32_t bytesUsed = 0;
    std::map<std::string, std::string> props;

    static constexpr size_t kPropBase = 128u;
    static constexpr size_t kPropValueMax = 92u;

    uint32_t u32(size_t off) const {
        uint32_t v = 0;
        std::memcpy(&v, base + off, sizeof(v));
        return v;
    }

    std::string readLongPoolValue(const std::string &fullKey) const {
        size_t kl = fullKey.size();
        size_t voff = (kl + 1 + 3) & ~static_cast<size_t>(3);
        for (size_t i = kPropBase; i + kl + voff < len; ++i) {
            if (std::memcmp(base + i, fullKey.data(), kl) == 0 && base[i + kl] == 0) {
                const char *v = reinterpret_cast<const char *>(base + i + voff);
                size_t room = strnlen(v, len - (i + voff));
                if (room == 0 || (room >= 8 && std::memcmp(v, "Must use", 8) == 0)) continue;
                return std::string(v, room);
            }
        }
        return "";
    }

    void traverse(uint32_t off, const std::string &prefix, int depth) {
        if (depth > 32 || off >= bytesUsed || kPropBase + off + 20 > len) return;
        const uint8_t *n = base + kPropBase + off;
        uint32_t namelen = u32(kPropBase + off);
        uint32_t propOff = u32(kPropBase + off + 4);
        uint32_t left = u32(kPropBase + off + 8);
        uint32_t right = u32(kPropBase + off + 12);
        uint32_t child = u32(kPropBase + off + 16);
        if (left) traverse(left, prefix, depth + 1);
        if (namelen < 96 && kPropBase + off + 20 + namelen <= len) {
            std::string seg(reinterpret_cast<const char *>(n + 20), namelen);
            std::string full = prefix.empty() ? seg : (prefix + "." + seg);
            if (propOff > 0 && propOff < bytesUsed && kPropBase + propOff + 4 + kPropValueMax <= len) {
                const char *valPtr = reinterpret_cast<const char *>(base + kPropBase + propOff + 4);
                if (std::strncmp(valPtr, "Must use __system_property", 26) == 0) {
                    props[full] = readLongPoolValue(full);
                } else {
                    size_t vlen = strnlen(valPtr, kPropValueMax);
                    props[full] = std::string(valPtr, vlen);
                }
            }
            if (child) traverse(child, full, depth + 1);
        }
        if (right) traverse(right, prefix, depth + 1);
    }
};

static void loadReadablePropAreas(std::map<std::string, std::string> &outProps, unsigned *areasRead) {
    *areasRead = 0;
    std::set<std::string> names;
    DIR *dir = opendir("/dev/__properties__");
    if (dir) {
        struct dirent *de = nullptr;
        while ((de = readdir(dir)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            if (!std::strcmp(de->d_name, "properties_serial") ||
                !std::strcmp(de->d_name, "property_info")) {
                continue;
            }
            names.insert(de->d_name);
        }
        closedir(dir);
    }
    if (names.empty()) {
        // On Android 13, /dev/__properties__ is mode 0711 (not listable by apps);
        // enumerate context area names from /dev/__properties__/property_info.
        std::string pinfo = rawReadFile("/dev/__properties__/property_info", nullptr, 512 * 1024);
        size_t pos = 0;
        while ((pos = pinfo.find("u:object_r:", pos)) != std::string::npos) {
            size_t end = pos;
            while (end < pinfo.size() && pinfo[end] != '\0') {
                unsigned char ch = static_cast<unsigned char>(pinfo[end]);
                if (!(std::isalnum(ch) || ch == ':' || ch == '_' || ch == '-' || ch == '.')) break;
                end++;
            }
            if (end > pos + 11 && end < pinfo.size() && pinfo[end] == '\0') {
                names.insert(pinfo.substr(pos, end - pos));
            }
            pos = end + 1;
        }
    }
    for (const auto &name : names) {
        std::string fullPath = std::string("/dev/__properties__/") + name;
        long fd = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(fullPath.c_str()),
                                O_RDONLY | O_CLOEXEC, 0);
        if (rawError(fd)) continue;
        struct stat st{};
        if (fstat(static_cast<int>(fd), &st) == 0 && st.st_size > 128 && st.st_size <= (4 << 20)) {
            void *mapped = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED,
                                static_cast<int>(fd), 0);
            if (mapped != MAP_FAILED) {
                PropAreaReader reader;
                reader.base = static_cast<const uint8_t *>(mapped);
                reader.len = static_cast<size_t>(st.st_size);
                reader.bytesUsed = reader.u32(0);
                uint32_t magic = reader.u32(8);
                if (magic == 0x504f5250U && reader.bytesUsed > 0 &&
                    reader.bytesUsed <= reader.len - PropAreaReader::kPropBase) {
                    reader.traverse(0, "", 0);
                    (*areasRead)++;
                    for (const auto &kv : reader.props) {
                        outProps[kv.first] = kv.second;
                    }
                }
                munmap(mapped, static_cast<size_t>(st.st_size));
            }
        }
        directSyscall(__NR_close, fd);
    }
}

// ---------------------------------------------------------------------------
// Property scanning (__system_property_foreach, find+read_callback, get, mmap)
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

struct SinglePropRead {
    std::string name;
    std::string value;
    uint32_t serial = 0;
};

static void singlePropCb(void *cookie, const char *name, const char *value, uint32_t serial) {
    auto *dst = static_cast<SinglePropRead *>(cookie);
    dst->name = name ? name : "";
    dst->value = value ? value : "";
    dst->serial = serial;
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
        "ro.product.model",
        "ro.product.brand",
        "ro.product.manufacturer",
        "ro.product.device",
        "ro.product.name",
        "ro.build.fingerprint",
        "ro.build.id",
        "ro.build.version.incremental",
        "ro.build.type",
        "ro.build.tags",
        "ro.debuggable",
        "ro.build.selinux",
        "ro.crypto.state",
        "ro.crypto.type",
        "ro.opengles.version",
    };

    std::map<std::string, std::string> rawAreas;
    unsigned areasRead = 0;
    loadReadablePropAreas(rawAreas, &areasRead);

    std::vector<std::string> readerMismatches;
    std::string identity = "{";
    for (size_t i = 0; i < sizeof(kIdentityKeys) / sizeof(kIdentityKeys[0]); ++i) {
        const char *key = kIdentityKeys[i];
        char value[PROP_VALUE_MAX] = {};
        __system_property_get(key, value);
        if (i) identity.push_back(',');
        identity += quote(key) + ":" + quote(value);

        const prop_info *pi = __system_property_find(key);
        SinglePropRead cbRead;
        if (pi) __system_property_read_callback(pi, singlePropCb, &cbRead);
        if (!pi || cbRead.value != value) {
            readerMismatches.push_back(std::string("cb:") + key + ":" + value + "!=" + cbRead.value);
        }
        auto rawIt = rawAreas.find(key);
        if (rawIt != rawAreas.end() && !rawIt->second.empty() && rawIt->second != value) {
            readerMismatches.push_back(std::string("area:") + key + ":" + value + "!=" + rawIt->second);
        }
    }
    identity.push_back('}');

    // Also verify no raw area property leaks redroid/qemu/swiftshader on readable areas for build/product keys
    std::vector<std::string> rawAreaLeaks;
    for (const auto &kv : rawAreas) {
        if (kv.first.rfind("ro.product.", 0) == 0 || kv.first.rfind("ro.build.", 0) == 0 ||
            kv.first == "ro.hardware" || kv.first == "ro.board.platform") {
            if (propContainsForbidden(kv.second.c_str()) && rawAreaLeaks.size() < 16) {
                rawAreaLeaks.push_back(kv.first + "=" + kv.second);
            }
        }
    }

    return "{\"foreachReturn\":" + std::to_string(rc)
            + ",\"enumeratedCount\":" + std::to_string(scan.total)
            + ",\"leakedCount\":" + std::to_string(scan.leaked.size())
            + ",\"leaked\":" + jsonStringArray(scan.leaked)
            + ",\"hiddenVisible\":" + jsonStringArray(hiddenVisible)
            + ",\"areasRead\":" + std::to_string(areasRead)
            + ",\"readerMismatches\":" + jsonStringArray(readerMismatches)
            + ",\"rawAreaLeaks\":" + jsonStringArray(rawAreaLeaks)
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
// Access boundary probes (Case: access)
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
        "/data/local/tmp/xenoid-rootd",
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

static int pairOpenErrno(int dirfd, const char *path, int flags, int *outLibcErr) {
    long rawFd = directSyscall(__NR_openat, dirfd, reinterpret_cast<long>(path), flags | O_CLOEXEC, 0);
    int rawErr = rawError(rawFd) ? static_cast<int>(-rawFd) : 0;
    if (!rawError(rawFd)) directSyscall(__NR_close, rawFd);

    errno = 0;
    int lfd = openat(dirfd, path, flags | O_CLOEXEC);
    int lErr = lfd >= 0 ? 0 : errno;
    if (lfd >= 0) close(lfd);
    if (outLibcErr) *outLibcErr = lErr;
    return rawErr;
}

static int procSelfFdReadErrno(bool raw) {
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (raw) {
        const long root = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>("/proc/"), flags, 0);
        if (rawError(root)) return static_cast<int>(-root);
        const long own = directSyscall(__NR_openat, root, reinterpret_cast<long>("self/fd/"), flags, 0);
        directSyscall(__NR_close, root);
        if (rawError(own)) return static_cast<int>(-own);
        alignas(8) unsigned char entries[512];
        const long size = directSyscall(__NR_getdents64, own, reinterpret_cast<long>(entries), sizeof(entries));
        directSyscall(__NR_close, own);
        return rawError(size) ? static_cast<int>(-size) : size > 0 ? 0 : EIO;
    }
    const int root = open("/proc/", flags);
    if (root < 0) return errno;
    const int own = openat(root, "self/fd/", flags);
    const int error = own < 0 ? errno : 0;
    close(root);
    if (error) return error;
    DIR *dir = fdopendir(own);
    if (!dir) {
        const int dirError = errno;
        close(own);
        return dirError;
    }
    errno = 0;
    const int readError = readdir(dir) ? 0 : errno ? errno : EIO;
    closedir(dir);
    return readError;
}

static std::string accessExtendedJson(const std::string &workDir, int stressMs) {
    uid_t appId = getuid() % 100000;
    bool isIsolatedUid = (appId >= 90000 && appId < 100000);
    bool isOrdinary = !workDir.empty() && !isIsolatedUid;
    std::vector<std::string> failures;

    const int rawProcErr = procSelfFdReadErrno(true);
    const int libcProcErr = procSelfFdReadErrno(false);
    if (rawProcErr || libcProcErr) {
        failures.push_back("proc_self_fd_read:" + std::to_string(rawProcErr) + "/" + std::to_string(libcProcErr));
    }
    int rawMemErr = 0, libcMemErr = 0;
    const auto rawMem = rawReadFile("/proc/meminfo", &rawMemErr, 4096);
    const auto libcMem = libcReadFile("/proc/meminfo", &libcMemErr, 4096);
    if (rawMemErr || libcMemErr || rawMem.find("MemTotal:") == std::string::npos ||
        libcMem.find("MemTotal:") == std::string::npos) {
        failures.push_back("proc_meminfo_read:" + std::to_string(rawMemErr) + "/" + std::to_string(libcMemErr));
    }

    // 1. Positive & boundary controls inside app private dir (ordinary UID owns workDir)
    if (isOrdinary) {
        std::string subA = workDir + "/acc_sub/alpha";
        mkdir((workDir + "/acc_sub").c_str(), 0700);
        mkdir(subA.c_str(), 0700);

        // File names with "summary" and "shim" + legitimate ".." traversal
        std::string benignShim = workDir + "/acc_sub/my_shim_summary.txt";
        {
            int fd = open(benignShim.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (fd >= 0) {
                (void)write(fd, "ok-payload", 10);
                close(fd);
            } else {
                failures.push_back("create_benign_shim_failed:" + std::to_string(errno));
            }
        }
        std::string dotdotBenign = workDir + "/acc_sub/alpha/../my_shim_summary.txt";
        int lErr = 0;
        int rErr = pairOpenErrno(AT_FDCWD, dotdotBenign.c_str(), O_RDONLY, &lErr);
        if (rErr != 0 || lErr != 0) {
            failures.push_back("benign_dotdot_shim_open:" + std::to_string(rErr) + "/" + std::to_string(lErr));
        }

        // Dirfd relative open + O_PATH + AT_EMPTY_PATH statx & readlinkat + short buffer readlinkat
        int dfd = open((workDir + "/acc_sub").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) {
            failures.push_back("open_acc_sub_dirfd_failed");
        } else {
            rErr = pairOpenErrno(dfd, "alpha/../my_shim_summary.txt", O_RDONLY, &lErr);
            if (rErr != 0 || lErr != 0) {
                failures.push_back("dirfd_dotdot_open:" + std::to_string(rErr) + "/" + std::to_string(lErr));
            }

            std::string symName = "benign_link";
            unlinkat(dfd, symName.c_str(), 0);
            if (symlinkat("my_shim_summary.txt", dfd, symName.c_str()) != 0) {
                failures.push_back("symlinkat_benign_failed");
            } else {
                // Short buffer readlinkat (4 bytes)
                char rbuf[8] = {'X', 'X', 'X', 'X', 'Z', 0, 0, 0};
                char lbuf[8] = {'X', 'X', 'X', 'X', 'Z', 0, 0, 0};
                long rLen = directSyscall(__NR_readlinkat, dfd, reinterpret_cast<long>(symName.c_str()),
                                          reinterpret_cast<long>(rbuf), 4);
                ssize_t lLen = readlinkat(dfd, symName.c_str(), lbuf, 4);
                if (rLen != 4 || lLen != 4 || std::memcmp(rbuf, "my_s", 4) != 0 ||
                    std::memcmp(lbuf, "my_s", 4) != 0 || rbuf[4] != 'Z' || lbuf[4] != 'Z') {
                    failures.push_back("short_readlink_mismatch");
                }

                // O_PATH | O_NOFOLLOW + AT_EMPTY_PATH readlinkat & statx
                long opFd = directSyscall(__NR_openat, dfd, reinterpret_cast<long>(symName.c_str()),
                                          O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
                if (rawError(opFd)) {
                    failures.push_back("opath_benign_symlink_failed:" + std::to_string(-opFd));
                } else {
                    char emptyTarget[64] = {};
                    long er = directSyscall(__NR_readlinkat, opFd, reinterpret_cast<long>(""),
                                            reinterpret_cast<long>(emptyTarget), sizeof(emptyTarget) - 1);
                    struct statx stx{};
                    long es = directSyscall(__NR_statx, opFd, reinterpret_cast<long>(""),
                                            AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS,
                                            reinterpret_cast<long>(&stx));
                    if (er != static_cast<long>(std::strlen("my_shim_summary.txt")) || rawError(es)) {
                        failures.push_back("opath_at_empty_path_benign_failed");
                    }
                    directSyscall(__NR_close, opFd);
                }
                unlinkat(dfd, symName.c_str(), 0);
            }

            // O_PATH + AT_EMPTY_PATH + /proc/self/fd/<fd> must not bypass hidden or EACCES paths.
            struct ProtectedOpathSpec {
                const char *path;
                int expectedStatxErr;
                int expectedOpenErr;
            };
            static const ProtectedOpathSpec kProtectedOpath[] = {
                {"/mnt/vendor/persist_staging", ENOENT, ENOENT},
                {"/sys/fs/selinux/enforce", 0, EACCES},
                {"/proc/version", EACCES, EACCES},
            };
            for (const auto &spec : kProtectedOpath) {
                long opFd = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(spec.path),
                                          O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
                if (rawError(opFd)) {
                    if (-opFd != spec.expectedOpenErr) {
                        failures.push_back(std::string("opath_protected_wrong_errno:") + spec.path +
                                           ":" + std::to_string(-opFd));
                    }
                } else {
                    struct statx stx{};
                    long es = directSyscall(__NR_statx, opFd, reinterpret_cast<long>(""),
                                            AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS,
                                            reinterpret_cast<long>(&stx));
                    int esErr = rawError(es) ? static_cast<int>(-es) : 0;
                    std::string fdAlias = "/proc/self/fd/" + std::to_string(opFd);
                    long ro = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(fdAlias.c_str()),
                                            O_RDONLY | O_CLOEXEC, 0);
                    int roErr = rawError(ro) ? static_cast<int>(-ro) : 0;
                    if (!rawError(ro)) directSyscall(__NR_close, ro);
                    directSyscall(__NR_close, opFd);
                    if (esErr != spec.expectedStatxErr) {
                        failures.push_back(std::string("opath_statx_mismatch:") + spec.path +
                                           ":" + std::to_string(esErr));
                    }
                    if (roErr != spec.expectedOpenErr && !(spec.expectedOpenErr == ENOENT && roErr == EACCES)) {
                        failures.push_back(std::string("opath_procfd_bypass:") + spec.path +
                                           ":" + std::to_string(roErr));
                    }
                }
            }

            // Length boundary tests: component lengths 127, 128, 255, and exact 256.
            for (size_t compLen : {size_t(127), size_t(128), size_t(255), size_t(256)}) {
                std::string lname(compLen, 'k');
                if (compLen == 256) {
                    long rawFd = directSyscall(__NR_openat, dfd, reinterpret_cast<long>(lname.c_str()),
                                               O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                    errno = 0;
                    int libcFd = openat(dfd, lname.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                    int libcErr = libcFd >= 0 ? 0 : errno;
                    if (libcFd >= 0) close(libcFd);
                    if (!rawError(rawFd) || -rawFd != ENAMETOOLONG || libcErr != ENAMETOOLONG) {
                        failures.push_back("component_256_expected_enametoolong:" +
                                           std::to_string(rawError(rawFd) ? -rawFd : 0) + "/" + std::to_string(libcErr));
                    }
                    continue;
                }
                int cfd = openat(dfd, lname.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                if (cfd < 0) {
                    failures.push_back("create_len_" + std::to_string(compLen) + "_failed:" + std::to_string(errno));
                } else {
                    close(cfd);
                    rErr = pairOpenErrno(dfd, lname.c_str(), O_RDONLY, &lErr);
                    if (rErr != 0 || lErr != 0) {
                        failures.push_back("open_len_" + std::to_string(compLen) + "_failed");
                    }
                    unlinkat(dfd, lname.c_str(), 0);
                }
            }

            // Exact 256-byte relative path (one-byte directory + slash + 254-byte leaf).
            mkdirat(dfd, "p", 0700);
            std::string leaf254(254, 'z');
            int exactFd = openat(dfd, ("p/" + leaf254).c_str(),
                                 O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (exactFd >= 0) close(exactFd);
            std::string exactPath = "p/" + leaf254;
            if (exactPath.size() != 256) {
                failures.push_back("exact_256_fixture_length_invalid");
            } else {
                rErr = pairOpenErrno(dfd, exactPath.c_str(), O_RDONLY, &lErr);
                if (rErr != 0 || lErr != 0) {
                    failures.push_back("open_exact_256_path_failed:" + std::to_string(rErr) + "/" + std::to_string(lErr));
                }
            }
            unlinkat(dfd, exactPath.c_str(), 0);
            unlinkat(dfd, "p", AT_REMOVEDIR);

            // Path length near PATH_MAX (~3600)
            std::string deepRel;
            std::vector<std::string> createdDirs;
            for (int depth = 0; depth < 24; ++depth) {
                std::string seg(140, static_cast<char>('a' + (depth % 20)));
                deepRel = deepRel.empty() ? seg : (deepRel + "/" + seg);
                mkdirat(dfd, deepRel.c_str(), 0700);
                createdDirs.push_back(deepRel);
            }
            std::string deepLeaf = deepRel + "/leaf_shim_summary.txt";
            int deepFd = openat(dfd, deepLeaf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (deepFd < 0) {
                failures.push_back("create_near_path_max_failed:" + std::to_string(errno));
            } else {
                close(deepFd);
                rErr = pairOpenErrno(dfd, deepLeaf.c_str(), O_RDONLY, &lErr);
                if (rErr != 0 || lErr != 0) {
                    failures.push_back("open_near_path_max_failed:" + std::to_string(rErr) + "/" + std::to_string(lErr));
                }
                unlinkat(dfd, deepLeaf.c_str(), 0);
            }
            for (auto it = createdDirs.rbegin(); it != createdDirs.rend(); ++it) {
                unlinkat(dfd, it->c_str(), AT_REMOVEDIR);
            }

            // Symlink inside app dir pointing to protected path (/data/local/tmp/xenoid-profile/effective.json)
            std::string escapeLink = "escape_to_protected";
            unlinkat(dfd, escapeLink.c_str(), 0);
            if (symlinkat("/data/local/tmp/xenoid-profile/effective.json", dfd, escapeLink.c_str()) == 0) {
                rErr = pairOpenErrno(dfd, escapeLink.c_str(), O_RDONLY, &lErr);
                if (rErr == 0 || lErr == 0 || rErr != lErr) {
                    failures.push_back("symlink_escape_not_blocked:" + std::to_string(rErr) + "/" + std::to_string(lErr));
                }
                struct stat stFollow{};
                long rSt = directSyscall(__NR_newfstatat, dfd, reinterpret_cast<long>(escapeLink.c_str()),
                                         reinterpret_cast<long>(&stFollow), 0);
                errno = 0;
                int lStRc = fstatat(dfd, escapeLink.c_str(), &stFollow, 0);
                int lStErr = lStRc == 0 ? 0 : errno;
                int rStErr = rawError(rSt) ? static_cast<int>(-rSt) : 0;
                if (rStErr == 0 || lStErr == 0 || rStErr != lStErr) {
                    failures.push_back("symlink_escape_stat_not_blocked:" + std::to_string(rStErr) + "/" + std::to_string(lStErr));
                }
                unlinkat(dfd, escapeLink.c_str(), 0);
            }
            close(dfd);
        }
    }

    // 2. Protected path aliases: "..", >256-byte padded traversal, dirfd /data/local/tmp, unlinkat, O_PATH
    std::string longProtected = "/data/local/tmp";
    for (int i = 0; i < 30; ++i) longProtected += "/../tmp";
    longProtected += "/xenoid-profile/effective.json";

    const char *aliasPaths[] = {
        "/data/local/tmp/../tmp/xenoid-profile",
        "/data/local/tmp/./xenoid-profile/effective.json",
        "/mnt/vendor/../vendor/persist_staging",
        "/dev/socket/../socket/adbd",
        longProtected.c_str(),
    };
    for (const char *p : aliasPaths) {
        int lErr = 0;
        int rErr = pairOpenErrno(AT_FDCWD, p, O_RDONLY, &lErr);
        if (rErr == 0 || lErr == 0 || rErr != lErr) {
            failures.push_back(std::string("protected_alias_open:") + p + ":" + std::to_string(rErr) + "/" + std::to_string(lErr));
        }
        long opRawFd = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(p), O_PATH | O_CLOEXEC, 0);
        int opRErr = rawError(opRawFd) ? static_cast<int>(-opRawFd) : 0;
        errno = 0;
        int opLibcFd = openat(AT_FDCWD, p, O_PATH | O_CLOEXEC);
        int opLErr = opLibcFd >= 0 ? 0 : errno;
        if (opRErr != opLErr) {
            failures.push_back(std::string("protected_alias_opath_parity:") + p + ":" + std::to_string(opRErr) + "/" + std::to_string(opLErr));
        }
        if (opRErr == 0) {
            // Linux O_PATH only checks parent traversal; verify AT_EMPTY_PATH statx and /proc/self/fd reopen deny.
            struct statx oStx{};
            long oes = directSyscall(__NR_statx, opRawFd, reinterpret_cast<long>(""),
                                     AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS,
                                     reinterpret_cast<long>(&oStx));
            std::string aliasFd = "/proc/self/fd/" + std::to_string(opRawFd);
            long oro = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(aliasFd.c_str()),
                                     O_RDONLY | O_CLOEXEC, 0);
            if (!rawError(oro)) directSyscall(__NR_close, oro);
            if (!rawError(oes) || -oes != ENOENT || !rawError(oro) || (-oro != ENOENT && -oro != EACCES)) {
                failures.push_back(std::string("protected_alias_opath_bypass:") + p + ":" +
                                   std::to_string(rawError(oes) ? -oes : 0) + "/" +
                                   std::to_string(rawError(oro) ? -oro : 0));
            }
        }
        if (!rawError(opRawFd)) directSyscall(__NR_close, opRawFd);
        if (opLibcFd >= 0) close(opLibcFd);
        struct statx rStx{}, lStx{};
        long rs = directSyscall(__NR_statx, AT_FDCWD, reinterpret_cast<long>(p),
                                AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, reinterpret_cast<long>(&rStx));
        int rsErr = rawError(rs) ? static_cast<int>(-rs) : 0;
        errno = 0;
        int lsErr = statx(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &lStx) == 0 ? 0 : errno;
        if (rsErr == 0 || lsErr == 0 || rsErr != lsErr) {
            failures.push_back(std::string("protected_alias_statx:") + p + ":" + std::to_string(rsErr) + "/" + std::to_string(lsErr));
        }
        long ru = directSyscall(__NR_unlinkat, AT_FDCWD, reinterpret_cast<long>(p), 0);
        int ruErr = rawError(ru) ? static_cast<int>(-ru) : 0;
        errno = 0;
        int luErr = unlinkat(AT_FDCWD, p, 0) == 0 ? 0 : errno;
        if (ruErr == 0 || luErr == 0 || ruErr != luErr) {
            failures.push_back(std::string("protected_alias_unlink:") + p + ":" + std::to_string(ruErr) + "/" + std::to_string(luErr));
        }
    }

    int tmpDirFd = open("/data/local/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (tmpDirFd >= 0) {
        int lErr = 0;
        int rErr = pairOpenErrno(tmpDirFd, "xenoid-profile/effective.json", O_RDONLY, &lErr);
        if (rErr == 0 || lErr == 0 || rErr != lErr) {
            failures.push_back("tmp_dirfd_protected_open:" + std::to_string(rErr) + "/" + std::to_string(lErr));
        }
        close(tmpDirFd);
    }

    // Invalid fd & nonexistent file error parity
    {
        char dummy[4];
        long rr = directSyscall(__NR_read, 98765, reinterpret_cast<long>(dummy), 4);
        errno = 0;
        ssize_t lr = read(98765, dummy, 4);
        if (!rawError(rr) || -rr != EBADF || lr != -1 || errno != EBADF) {
            failures.push_back("ebadf_parity_failed");
        }
    }

    // 3. SELinux libc vs raw exact parity (F_OK & statx == 0; R_OK & open == EACCES)
    for (const char *selPath : {"/sys/fs/selinux/enforce", "/sys/fs/selinux/policyvers"}) {
        int lErr = 0;
        int rErr = pairOpenErrno(AT_FDCWD, selPath, O_RDONLY, &lErr);
        if (rErr != EACCES || lErr != EACCES) {
            failures.push_back(std::string("selinux_open_parity:") + selPath + ":" + std::to_string(rErr) + "/" + std::to_string(lErr));
        }
        long rFok = directSyscall(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(selPath), F_OK, 0);
        errno = 0;
        int lFokErr = faccessat(AT_FDCWD, selPath, F_OK, 0) == 0 ? 0 : errno;
        int rFokErr = rawError(rFok) ? static_cast<int>(-rFok) : 0;
        if (rFokErr != 0 || lFokErr != 0) {
            failures.push_back(std::string("selinux_fok_parity:") + selPath + ":" + std::to_string(rFokErr) + "/" + std::to_string(lFokErr));
        }
        long rRok = directSyscall(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(selPath), R_OK, 0);
        errno = 0;
        int lRokErr = faccessat(AT_FDCWD, selPath, R_OK, 0) == 0 ? 0 : errno;
        int rRokErr = rawError(rRok) ? static_cast<int>(-rRok) : 0;
        if (rRokErr != EACCES || lRokErr != EACCES) {
            failures.push_back(std::string("selinux_rok_parity:") + selPath + ":" + std::to_string(rRokErr) + "/" + std::to_string(lRokErr));
        }
    }

    // 4. /proc/net EACCES across /proc/net, /proc/self/net, /proc/thread-self/net, /proc/<pid>/net
    std::string pidNet = "/proc/" + std::to_string(getpid()) + "/net/tcp";
    const char *procNetPaths[] = {
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/unix",
        "/proc/self/net/tcp",
        "/proc/thread-self/net/tcp",
        pidNet.c_str(),
    };
    for (const char *np : procNetPaths) {
        int lErr = 0;
        int rErr = pairOpenErrno(AT_FDCWD, np, O_RDONLY, &lErr);
        if (rErr != EACCES || lErr != EACCES) {
            failures.push_back(std::string("proc_net_eacces:") + np + ":" + std::to_string(rErr) + "/" + std::to_string(lErr));
        }
    }

    // 4b. AOSP 13 cgroup_v2 / fs_bpf / proc-fs / sysfs-fs EACCES and host
    // virtio block device hiding, through both raw syscalls and libc. These
    // paths otherwise enumerate per-UID cgroups and host loop/vd* devices.
    {
        static const char *const kKernelDeniedPaths[] = {
            "/sys/fs/cgroup",
            "/sys/fs/bpf",
            "/proc/fs",
            "/proc/fs/jbd2",
            "/sys/fs/ext4",
            "/sys/fs/cgroup/uid_10023",
        };
        for (const char *dp : kKernelDeniedPaths) {
            long ro = directSyscall(__NR_openat, AT_FDCWD, reinterpret_cast<long>(dp),
                                    O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            int rErr = rawError(ro) ? static_cast<int>(-ro) : 0;
            if (!rawError(ro)) directSyscall(__NR_close, ro);
            if (rErr != EACCES) {
                failures.push_back(std::string("kernel_fs_open_not_eacces:") + dp + ":" +
                                   std::to_string(rErr));
            }
            struct stat st{};
            long rs = directSyscall(__NR_newfstatat, AT_FDCWD, reinterpret_cast<long>(dp),
                                    reinterpret_cast<long>(&st), 0);
            int rsErr = rawError(rs) ? static_cast<int>(-rs) : 0;
            errno = 0;
            int lsErr = stat(dp, &st) == 0 ? 0 : errno;
            if (rsErr != EACCES || lsErr != rsErr) {
                failures.push_back(std::string("kernel_fs_stat_not_eacces:") + dp + ":" +
                                   std::to_string(rsErr) + "/" + std::to_string(lsErr));
            }
        }
        static const char *const kHiddenBlockPaths[] = {
            "/dev/block/vda", "/dev/block/vda1", "/dev/block/vdb1", "/dev/block/vdc",
        };
        for (const char *hp : kHiddenBlockPaths) {
            struct stat st{};
            long rs = directSyscall(__NR_newfstatat, AT_FDCWD, reinterpret_cast<long>(hp),
                                    reinterpret_cast<long>(&st), 0);
            int rsErr = rawError(rs) ? static_cast<int>(-rs) : 0;
            errno = 0;
            int lsErr = stat(hp, &st) == 0 ? 0 : errno;
            if (rsErr != ENOENT || lsErr != rsErr) {
                failures.push_back(std::string("virtio_block_not_hidden:") + hp + ":" +
                                   std::to_string(rsErr) + "/" + std::to_string(lsErr));
            }
        }
        // AOSP 13 app_neverallows: only NETLINK_ROUTE for unprivileged apps.
        long diag = directSyscall(__NR_socket, AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC,
                                  NETLINK_SOCK_DIAG);
        int diagErr = rawError(diag) ? static_cast<int>(-diag) : 0;
        if (!rawError(diag)) directSyscall(__NR_close, diag);
        if (diagErr != EACCES) {
            failures.push_back("netlink_sock_diag_not_eacces:" + std::to_string(diagErr));
        }
        long uevent = directSyscall(__NR_socket, AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC,
                                    NETLINK_KOBJECT_UEVENT);
        int ueventErr = rawError(uevent) ? static_cast<int>(-uevent) : 0;
        if (!rawError(uevent)) directSyscall(__NR_close, uevent);
        if (ueventErr != EACCES) {
            failures.push_back("netlink_uevent_not_eacces:" + std::to_string(ueventErr));
        }
        if (!isIsolatedUid) {
            long route = directSyscall(__NR_socket, AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC,
                                       NETLINK_ROUTE);
            int routeErr = rawError(route) ? static_cast<int>(-route) : 0;
            if (!rawError(route)) directSyscall(__NR_close, route);
            if (routeErr != 0) {
                failures.push_back("netlink_route_expected_allow:" + std::to_string(routeErr));
            }
        }
        // PRIO_USER must not expose active hidden or isolated UIDs through a
        // procfs-independent kernel oracle. Ordinary process queries remain valid.
        for (const uid_t queryUid : {getuid(), static_cast<uid_t>(10023), static_cast<uid_t>(10123)}) {
            long rawPriority = directSyscall(__NR_getpriority, PRIO_USER, queryUid);
            if (rawPriority != -ESRCH) {
                failures.push_back("uid_priority_raw_not_esrch:" + std::to_string(queryUid) +
                                   ":" + std::to_string(rawPriority));
            }
            errno = 0;
            int libcPriority = getpriority(PRIO_USER, queryUid);
            int libcError = errno;
            if (libcPriority != -1 || libcError != ESRCH) {
                failures.push_back("uid_priority_libc_not_esrch:" + std::to_string(queryUid) +
                                   ":" + std::to_string(libcPriority) + "/" +
                                   std::to_string(libcError));
            }
            long rawSetPriority = directSyscall(__NR_setpriority, PRIO_USER, queryUid, 0);
            if (rawSetPriority != -ESRCH) {
                failures.push_back("uid_setpriority_raw_not_esrch:" + std::to_string(queryUid) +
                                   ":" + std::to_string(rawSetPriority));
            }
            errno = 0;
            int libcSetPriority = setpriority(PRIO_USER, queryUid, 0);
            int libcSetError = errno;
            if (libcSetPriority != -1 || libcSetError != ESRCH) {
                failures.push_back("uid_setpriority_libc_not_esrch:" + std::to_string(queryUid) +
                                   ":" + std::to_string(libcSetPriority) + "/" +
                                   std::to_string(libcSetError));
            }
        }
        long processPriority = directSyscall(__NR_getpriority, PRIO_PROCESS, 0);
        if (rawError(processPriority)) {
            failures.push_back("process_priority_raw_failed:" + std::to_string(processPriority));
        }
        errno = 0;
        int libcProcessPriority = getpriority(PRIO_PROCESS, 0);
        if (libcProcessPriority == -1 && errno != 0) {
            failures.push_back("process_priority_libc_failed:" + std::to_string(errno));
        }
        long processSetPriority = directSyscall(__NR_setpriority, PRIO_PROCESS, 0, 0);
        if (rawError(processSetPriority)) {
            failures.push_back("process_setpriority_raw_failed:" + std::to_string(processSetPriority));
        }
        errno = 0;
        int libcProcessSetPriority = setpriority(PRIO_PROCESS, 0, 0);
        if (libcProcessSetPriority != 0) {
            failures.push_back("process_setpriority_libc_failed:" + std::to_string(errno));
        }
        // Mount views must not leak internal loop0/loop1 bind mounts.
        if (!isIsolatedUid) {
            for (const char *mp : {"/proc/self/mountinfo", "/proc/self/mounts"}) {
                std::string txt = rawReadFile(mp);
                if (txt.find("/devices/virtual/block/loop") != std::string::npos) {
                    failures.push_back(std::string("mountinfo_loop_leak:") + mp);
                }
            }
        }
    }

    // 5. Socket & ptrace domain checks (ordinary app vs isolated app)
    long inetSock = directSyscall(__NR_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int inetErr = rawError(inetSock) ? static_cast<int>(-inetSock) : 0;
    if (!rawError(inetSock)) directSyscall(__NR_close, inetSock);
    if (isIsolatedUid) {
        if (inetErr != EACCES) {
            failures.push_back("isolated_inet_socket_expected_eacces:" + std::to_string(inetErr));
        }
        long pt = directSyscall(__NR_ptrace, PTRACE_ATTACH, getppid(), 0, 0);
        int ptErr = rawError(pt) ? static_cast<int>(-pt) : 0;
        if (ptErr != EPERM && ptErr != EACCES) {
            failures.push_back("isolated_ptrace_expected_deny:" + std::to_string(ptErr));
        }
    } else {
        if (inetErr != 0) {
            failures.push_back("ordinary_inet_socket_failed:" + std::to_string(inetErr));
        }
    }

    // 6. 64-thread concurrent normal fd I/O interleaved with denied opens
    unsigned badFdCloses = 0;
    unsigned corruptReads = 0;
    unsigned totalIterations = 0;
    if (isOrdinary && stressMs > 0) {
        std::atomic<bool> stopFlag{false};
        std::atomic<unsigned> badFd{0};
        std::atomic<unsigned> badRead{0};
        std::atomic<unsigned> iters{0};
        std::string stressDir = workDir + "/fd_stress";
        mkdir(stressDir.c_str(), 0700);
        std::vector<std::thread> workers;
        workers.reserve(64);
        for (unsigned t = 0; t < 64; ++t) {
            workers.emplace_back([&, t]() {
                std::string myFile = stressDir + "/slot_" + std::to_string(t) + ".dat";
                char expected[16];
                int expLen = std::snprintf(expected, sizeof(expected), "T%02u-OK", t);
                int initFd = open(myFile.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                if (initFd >= 0) {
                    (void)write(initFd, expected, static_cast<size_t>(expLen));
                    close(initFd);
                }
                while (!stopFlag.load(std::memory_order_relaxed)) {
                    int fd = open(myFile.c_str(), O_RDONLY | O_CLOEXEC);
                    if (fd < 0) {
                        badFd.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    // Interleave raw and libc denied opens while our valid fd is open
                    long d1 = directSyscall(__NR_openat, AT_FDCWD,
                                            reinterpret_cast<long>("/data/local/tmp/xenoid-profile/effective.json"),
                                            O_RDONLY | O_CLOEXEC, 0);
                    if (!rawError(d1)) {
                        directSyscall(__NR_close, d1);
                        badRead.fetch_add(1, std::memory_order_relaxed);
                    }
                    int d2 = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
                    if (d2 >= 0) {
                        close(d2);
                        badRead.fetch_add(1, std::memory_order_relaxed);
                    }
                    char buf[16] = {};
                    ssize_t r = pread(fd, buf, sizeof(buf) - 1, 0);
                    if (r != expLen || std::memcmp(buf, expected, static_cast<size_t>(expLen)) != 0) {
                        badRead.fetch_add(1, std::memory_order_relaxed);
                    }
                    if (close(fd) != 0) {
                        badFd.fetch_add(1, std::memory_order_relaxed);
                    }
                    iters.fetch_add(1, std::memory_order_relaxed);
                }
                unlink(myFile.c_str());
            });
        }
        struct timespec req{};
        req.tv_sec = stressMs / 1000;
        req.tv_nsec = (stressMs % 1000) * 1000000L;
        nanosleep(&req, nullptr);
        stopFlag.store(true, std::memory_order_relaxed);
        for (auto &w : workers) w.join();
        rmdir(stressDir.c_str());
        badFdCloses = badFd.load();
        corruptReads = badRead.load();
        totalIterations = iters.load();
        if (badFdCloses != 0 || corruptReads != 0 || totalIterations < 64) {
            failures.push_back("fd_stress_failed:" + std::to_string(badFdCloses) + "/" +
                               std::to_string(corruptReads) + "/" + std::to_string(totalIterations));
        }
    }

    return "{\"ok\":" + std::string(failures.empty() ? "true" : "false")
            + ",\"badFdCloses\":" + std::to_string(badFdCloses)
            + ",\"corruptReads\":" + std::to_string(corruptReads)
            + ",\"stressIterations\":" + std::to_string(totalIterations)
            + ",\"failures\":" + jsonStringArray(failures) + "}";
}

// ---------------------------------------------------------------------------
// Process coherence probes (Case: process)
// ---------------------------------------------------------------------------
static std::set<std::string> extractSoPathsFromMaps(const std::string &mapsText, std::vector<std::string> *rwxLeaks) {
    std::set<std::string> libs;
    size_t pos = 0;
    while (pos < mapsText.size()) {
        size_t end = mapsText.find('\n', pos);
        if (end == std::string::npos) end = mapsText.size();
        std::string line = mapsText.substr(pos, end - pos);
        pos = end + 1;
        // fields: range perms offset dev inode pathname
        char perms[8] = {};
        unsigned long long start = 0, stop = 0, off = 0, ino = 0;
        unsigned devMaj = 0, devMin = 0;
        int consumed = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %x:%x %llu %n",
                        &start, &stop, perms, &off, &devMaj, &devMin, &ino, &consumed) >= 7) {
            std::string path = consumed > 0 && static_cast<size_t>(consumed) < line.size()
                                   ? line.substr(static_cast<size_t>(consumed))
                                   : "";
            while (!path.empty() && std::isspace(static_cast<unsigned char>(path.front()))) {
                path.erase(path.begin());
            }
            if (rwxLeaks && std::strncmp(perms, "rwx", 3) == 0 && !path.empty() && path[0] == '/') {
                if (rwxLeaks->size() < 8) rwxLeaks->push_back(perms + std::string(":") + path);
            }
            if (!path.empty() && path[0] == '/' && path.size() >= 3 &&
                path.compare(path.size() - 3, 3, ".so") == 0) {
                libs.insert(path);
            }
        }
    }
    return libs;
}

static std::vector<std::string> splitWords(const std::string &line) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < line.size()) {
        while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
        size_t end = pos;
        while (end < line.size() && !std::isspace(static_cast<unsigned char>(line[end]))) ++end;
        if (end > pos) out.push_back(line.substr(pos, end - pos));
        pos = end;
    }
    return out;
}

static std::string canonicalMountView(const std::string &path, const std::string &text) {
    std::vector<std::string> records;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        pos = end + 1;
        auto fields = splitWords(line);
        if (fields.empty()) continue;
        if (path.find("mountinfo") != std::string::npos) {
            if (fields.size() < 10) return "<invalid-mountinfo>";
            std::string options;
            size_t sep = 0;
            while (sep < fields.size() && fields[sep] != "-") ++sep;
            if (sep + 2 >= fields.size()) return "<invalid-mountinfo>";
            for (size_t i = 4; i < sep; ++i) {
                if (fields[i].find("shared:") == 0 || fields[i].find("master:") == 0 ||
                    fields[i].find("propagate_from:") == 0 || fields[i].find("unbindable:") == 0) {
                    options += fields[i] + ";";
                }
            }
            records.push_back(fields[0] + "|" + fields[1] + "|" + fields[2] + "|" +
                              fields[3] + "|" + fields[4] + "|" + fields[5] + "|" +
                              options + fields[sep + 1] + "|" + fields[sep + 2]);
        } else if (path.find("mountstats") != std::string::npos) {
            if (fields.size() < 8 || fields[0] != "device" || fields[2] != "mounted" ||
                fields[3] != "on" || fields[5] != "with" || fields[6] != "fstype") {
                return "<invalid-mountstats>";
            }
            records.push_back(fields[1] + "|" + fields[4] + "|" + fields[7]);
        } else {
            if (fields.size() < 4) return "<invalid-mounts>";
            records.push_back(fields[0] + "|" + fields[1] + "|" + fields[2] + "|" + fields[3]);
        }
    }
    std::sort(records.begin(), records.end());
    std::string out;
    for (const auto &record : records) out += record + "\n";
    return out;
}

static std::string processCoherenceJson() {
    std::vector<std::string> failures;

    // 1. maps + dl_iterate_phdr + libpiex_shim.so visibility + W^X
    int rawMapsErr = 0, libcMapsErr = 0;
    std::string rawMaps = rawReadFile("/proc/self/maps", &rawMapsErr);
    std::string libcMaps = libcReadFile("/proc/self/maps", &libcMapsErr);
    std::vector<std::string> rwxLeaks;
    std::set<std::string> rawSo = extractSoPathsFromMaps(rawMaps, &rwxLeaks);
    std::set<std::string> libcSo = extractSoPathsFromMaps(libcMaps, nullptr);
    if (rawMapsErr != 0 || libcMapsErr != 0 || rawSo.empty() || rawSo != libcSo) {
        failures.push_back("maps_so_set_mismatch:raw=" + std::to_string(rawSo.size()) +
                           ",libc=" + std::to_string(libcSo.size()));
    }
    if (!rwxLeaks.empty()) {
        failures.push_back("file_backed_rwx_mapping:" + rwxLeaks[0]);
    }
    if (rawMaps.find("[anon:swiftshader_jit]") != std::string::npos ||
        libcMaps.find("[anon:swiftshader_jit]") != std::string::npos) {
        failures.push_back("swiftshader_jit_visible_in_maps");
    }

    std::set<std::string> phdrLibs;
    dl_iterate_phdr(
            [](struct dl_phdr_info *info, size_t, void *data) -> int {
                auto *dst = static_cast<std::set<std::string> *>(data);
                if (info && info->dlpi_name && info->dlpi_name[0] == '/') {
                    std::string p(info->dlpi_name);
                    if (p.size() >= 3 && p.compare(p.size() - 3, 3, ".so") == 0) {
                        dst->insert(p);
                    }
                }
                return 0;
            },
            &phdrLibs);
    if (phdrLibs.find("/system/lib64/libpiex_shim.so") == phdrLibs.end() ||
        rawSo.find("/system/lib64/libpiex_shim.so") == rawSo.end()) {
        failures.push_back("libpiex_shim_missing_from_phdr_or_maps");
    }
    struct stat shimSt{};
    if (stat("/system/lib64/libpiex_shim.so", &shimSt) != 0) {
        failures.push_back("libpiex_shim_stat_failed");
    }
    void *noload = dlopen("/system/lib64/libpiex_shim.so", RTLD_NOW | RTLD_NOLOAD);
    if (!noload) {
        failures.push_back("libpiex_shim_dlopen_noload_failed");
    } else {
        dlclose(noload);
    }

    // 2-4. Mount views (mountinfo, mounts, mountstats), auxv vs getauxval, environ & limits.
    // On Android 13 release builds (ro.debuggable=0), non-debuggable apps run with
    // PR_SET_DUMPABLE=0 so /proc/self/{mountstats,auxv,environ} are root:root 0400.
    // Verify raw==libc parity in the parent, then inspect kernel contents in a
    // short-lived dumpable child (leaving the parent process dumpable flag untouched).
    static const char *const kBadMountMarkers[] = {
        "/overlay.d/", "/mnt/vendor/persist_staging", " /xenoid", "/data/system/.core/", "docker", "virtio",
    };
    for (const char *mp : {"/proc/self/mountinfo", "/proc/self/mounts"}) {
        int rErr = 0, lErr = 0;
        std::string rTxt = rawReadFile(mp, &rErr);
        std::string lTxt = libcReadFile(mp, &lErr);
        std::string rCanonical = canonicalMountView(mp, rTxt);
        std::string lCanonical = canonicalMountView(mp, lTxt);
        if (rErr != 0 || lErr != 0 || rCanonical.empty() || rCanonical != lCanonical ||
            rCanonical.find("<invalid-") != std::string::npos) {
            failures.push_back(std::string("mount_view_mismatch:") + mp);
        }
        for (const char *bm : kBadMountMarkers) {
            if (rTxt.find(bm) != std::string::npos) {
                failures.push_back(std::string("mount_leaked_marker:") + mp + ":" + bm);
            }
        }
    }
    for (const char *dp : {"/proc/self/mountstats", "/proc/self/auxv", "/proc/self/environ"}) {
        int rErr = 0, lErr = 0;
        std::string rTxt = rawReadFile(dp, &rErr, 65536);
        std::string lTxt = libcReadFile(dp, &lErr, 65536);
        if (rErr != lErr || rTxt != lTxt || (rErr != 0 && rErr != EACCES) ||
            (rErr == 0 && rTxt.empty())) {
            failures.push_back(std::string("dumpable_parent_parity_mismatch:") + dp);
        }
    }
    {
        int pfd[2] = {-1, -1};
        if (pipe2(pfd, O_CLOEXEC) != 0) {
            failures.push_back("dumpable_probe_pipe_failed");
        } else {
            pid_t child = fork();
            if (child == 0) {
                close(pfd[0]);
                (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
                std::string childFails;
                auto addFail = [&](const std::string &f) {
                    if (!childFails.empty()) childFails.push_back('\n');
                    childFails += f;
                };
                int rMsErr = 0, lMsErr = 0;
                std::string rMst = rawReadFile("/proc/self/mountstats", &rMsErr);
                std::string lMst = libcReadFile("/proc/self/mountstats", &lMsErr);
                std::string rMstCanonical = canonicalMountView("/proc/self/mountstats", rMst);
                std::string lMstCanonical = canonicalMountView("/proc/self/mountstats", lMst);
                if (rMsErr != 0 || lMsErr != 0 || rMstCanonical.empty() ||
                    rMstCanonical != lMstCanonical ||
                    rMstCanonical.find("<invalid-") != std::string::npos) {
                    addFail("mount_view_mismatch:/proc/self/mountstats");
                } else {
                    for (const char *bm : kBadMountMarkers) {
                        if (rMst.find(bm) != std::string::npos) {
                            addFail(std::string("mount_leaked_marker:/proc/self/mountstats:") + bm);
                        }
                    }
                    if (rMst.find("device /dev/block/platform/14700000.ufs/by-name/userdata mounted on /data with fstype f2fs") ==
                        std::string::npos) {
                        addFail("mountstats_data_f2fs_contract_missing");
                    }
                }
                {
                    int mfd = open("/proc/self/mountstats", O_RDONLY | O_CLOEXEC);
                    if (mfd < 0) {
                        addFail("mount_chunk_open_failed:/proc/self/mountstats");
                    } else {
                        std::string pass1, pass2;
                        char cbuf[17];
                        ssize_t n = 0;
                        while ((n = read(mfd, cbuf, sizeof(cbuf))) > 0) pass1.append(cbuf, static_cast<size_t>(n));
                        if (lseek(mfd, 0, SEEK_SET) != 0) {
                            addFail("mount_lseek0_failed:/proc/self/mountstats");
                        }
                        while ((n = read(mfd, cbuf, sizeof(cbuf))) > 0) pass2.append(cbuf, static_cast<size_t>(n));
                        close(mfd);
                        if (pass1.empty() || pass1 != pass2 ||
                            canonicalMountView("/proc/self/mountstats", pass1) != rMstCanonical) {
                            addFail("mount_chunked_seek_mismatch:/proc/self/mountstats");
                        }
                    }
                }
                int rAuxErr = 0, lAuxErr = 0;
                std::string rAux = rawReadFile("/proc/self/auxv", &rAuxErr, 4096);
                std::string lAux = libcReadFile("/proc/self/auxv", &lAuxErr, 4096);
                if (rAuxErr != 0 || lAuxErr != 0 || rAux.size() < 32 || rAux != lAux) {
                    addFail("auxv_raw_libc_mismatch:size=" + std::to_string(lAux.size()));
                } else {
                    unsigned long auxHwcap = 0, auxPagesz = 0;
                    size_t pairs = rAux.size() / (2 * sizeof(unsigned long));
                    const auto *words = reinterpret_cast<const unsigned long *>(rAux.data());
                    for (size_t i = 0; i < pairs; ++i) {
                        unsigned long tag = words[i * 2];
                        unsigned long val = words[i * 2 + 1];
                        if (tag == AT_NULL) break;
                        if (tag == AT_HWCAP) auxHwcap = val;
                        if (tag == AT_PAGESZ) auxPagesz = val;
                    }
                    unsigned long libcHwcap = getauxval(AT_HWCAP);
                    unsigned long libcPagesz = getauxval(AT_PAGESZ);
                    if (auxPagesz == 0 || auxPagesz != libcPagesz || auxHwcap == 0 || auxHwcap != libcHwcap) {
                        addFail("getauxval_mismatch:auxHwcap=" + std::to_string(auxHwcap) +
                                ",libcHwcap=" + std::to_string(libcHwcap));
                    }
                }
                int rEnvErr = 0, lEnvErr = 0;
                std::string rEnv = rawReadFile("/proc/self/environ", &rEnvErr, 65536);
                std::string lEnv = libcReadFile("/proc/self/environ", &lEnvErr, 65536);
                if (rEnvErr != 0 || lEnvErr != 0 || rEnv.empty() || rEnv != lEnv ||
                    rEnv.find("LD_PRELOAD=") != std::string::npos) {
                    addFail("environ_coherence_failed:size=" + std::to_string(lEnv.size()));
                }
                if (!childFails.empty()) {
                    (void)write(pfd[1], childFails.data(), childFails.size());
                }
                close(pfd[1]);
                _exit(0);
            }
            close(pfd[1]);
            if (child > 0) {
                std::string buf;
                char tmp[512];
                ssize_t n = 0;
                while ((n = read(pfd[0], tmp, sizeof(tmp))) > 0) buf.append(tmp, static_cast<size_t>(n));
                int st = 0;
                if (waitpid(child, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                    failures.push_back("dumpable_child_exit_failed");
                }
                size_t p = 0;
                while (p < buf.size()) {
                    size_t nl = buf.find('\n', p);
                    if (nl == std::string::npos) nl = buf.size();
                    if (nl > p) failures.push_back(buf.substr(p, nl - p));
                    p = nl + 1;
                }
            } else {
                failures.push_back("dumpable_probe_fork_failed");
            }
            close(pfd[0]);
        }
    }
    {
        std::string mi = rawReadFile("/proc/self/mountinfo");
        std::string ms = rawReadFile("/proc/self/mounts");
        if (mi.find(" / /data ") == std::string::npos ||
            mi.find(" - f2fs /dev/block/platform/14700000.ufs/by-name/userdata ") == std::string::npos ||
            ms.find("/dev/block/platform/14700000.ufs/by-name/userdata /data f2fs ") == std::string::npos) {
            failures.push_back("mount_data_f2fs_contract_missing");
        }
        // Small 17-byte chunked read + lseek(0) + re-read on every mount format.
        for (const char *dp : {"/proc/self/mountinfo", "/proc/self/mounts"}) {
            std::string expected = canonicalMountView(dp, rawReadFile(dp));
            int mfd = open(dp, O_RDONLY | O_CLOEXEC);
            if (mfd < 0) {
                failures.push_back(std::string("mount_chunk_open_failed:") + dp);
                continue;
            }
            std::string pass1, pass2;
            char small[17];
            ssize_t n = 0;
            while ((n = read(mfd, small, sizeof(small))) > 0) pass1.append(small, static_cast<size_t>(n));
            if (lseek(mfd, 0, SEEK_SET) != 0) {
                failures.push_back(std::string("mount_lseek0_failed:") + dp);
            }
            while ((n = read(mfd, small, sizeof(small))) > 0) pass2.append(small, static_cast<size_t>(n));
            close(mfd);
            if (pass1.empty() || pass1 != pass2 || canonicalMountView(dp, pass1) != expected) {
                failures.push_back(std::string("mount_chunked_seek_mismatch:") + dp);
            }
        }
        // Verify /sys/fs/selinux statfs f_type agrees with actual mount fstype
        struct statfs selSf{};
        if (statfs("/sys/fs/selinux", &selSf) == 0) {
            bool mountedSelinuxfs = (mi.find(" /sys/fs/selinux ") != std::string::npos &&
                                     mi.find(" - selinuxfs ") != std::string::npos);
            if (!mountedSelinuxfs && static_cast<unsigned long>(selSf.f_type) == 0xf97cff8cUL) {
                failures.push_back("selinux_fake_magic_without_selinuxfs_mount");
            }
            if (!mountedSelinuxfs && static_cast<unsigned long>(selSf.f_type) != 0x62656572UL /* SYSFS_MAGIC */) {
                failures.push_back("selinux_statfs_expected_sysfs_magic:" +
                                   std::to_string(static_cast<unsigned long>(selSf.f_type)));
            }
        }
    }
    {
        int rLimErr = 0, lLimErr = 0;
        std::string rLim = rawReadFile("/proc/self/limits", &rLimErr, 16384);
        std::string lLim = libcReadFile("/proc/self/limits", &lLimErr, 16384);
        struct rlimit rl{};
        getrlimit(RLIMIT_NOFILE, &rl);
        if (rLimErr != 0 || lLimErr != 0 || rLim.empty() || rLim != lLim ||
            rLim.find(std::to_string(static_cast<unsigned long long>(rl.rlim_cur))) == std::string::npos) {
            failures.push_back("limits_coherence_failed");
        }
    }

    // 5. /proc/self/fd/<N> real readlink (including memfd "fontMap")
    {
        long mfd = directSyscall(__NR_memfd_create, reinterpret_cast<long>("fontMap"), 0);
        if (rawError(mfd)) {
            failures.push_back("memfd_create_failed");
        } else {
            std::string fdLink = "/proc/self/fd/" + std::to_string(mfd);
            char rTarget[256] = {};
            char lTarget[256] = {};
            long rLen = directSyscall(__NR_readlinkat, AT_FDCWD, reinterpret_cast<long>(fdLink.c_str()),
                                      reinterpret_cast<long>(rTarget), sizeof(rTarget) - 1);
            ssize_t lLen = readlink(fdLink.c_str(), lTarget, sizeof(lTarget) - 1);
            directSyscall(__NR_close, mfd);
            if (rLen <= 0 || lLen <= 0 || rLen != lLen || std::strcmp(rTarget, lTarget) != 0 ||
                std::strstr(lTarget, "Roboto-Regular.ttf") != nullptr ||
                std::strcmp(lTarget, "/dev/null") == 0 ||
                std::strstr(lTarget, "memfd:fontMap") == nullptr) {
                failures.push_back(std::string("fd_readlink_mismatch:") + lTarget + " vs " + rTarget);
            }
        }
    }

    // 6. Thread B name read from Thread A (pthread_getname_np + libc/raw /proc/self/task/<tid>/comm)
    {
        std::atomic<pid_t> childTid{0};
        std::atomic<bool> releaseThread{false};
        pthread_t handle{};
        struct ThreadCtx {
            std::atomic<pid_t> *tidOut;
            std::atomic<bool> *done;
        } ctx{&childTid, &releaseThread};
        int prc = pthread_create(
                &handle, nullptr,
                [](void *arg) -> void * {
                    auto *c = static_cast<ThreadCtx *>(arg);
                    prctl(PR_SET_NAME, reinterpret_cast<unsigned long>("worker-beta-7"), 0, 0, 0);
                    c->tidOut->store(static_cast<pid_t>(directSyscall(__NR_gettid)), std::memory_order_release);
                    while (!c->done->load(std::memory_order_acquire)) {
                        usleep(10000);
                    }
                    return nullptr;
                },
                &ctx);
        if (prc != 0) {
            failures.push_back("pthread_create_failed");
        } else {
            while (childTid.load(std::memory_order_acquire) == 0) usleep(5000);
            pid_t tid = childTid.load();
            char pName[32] = {};
            int gnRc = pthread_getname_np(handle, pName, sizeof(pName));
            std::string commPath = "/proc/self/task/" + std::to_string(tid) + "/comm";
            std::string rComm = rawReadFile(commPath.c_str());
            std::string lComm = libcReadFile(commPath.c_str());
            while (!rComm.empty() && (rComm.back() == '\n' || rComm.back() == '\r')) rComm.pop_back();
            while (!lComm.empty() && (lComm.back() == '\n' || lComm.back() == '\r')) lComm.pop_back();
            releaseThread.store(true, std::memory_order_release);
            pthread_join(handle, nullptr);
            if (gnRc != 0 || std::strcmp(pName, "worker-beta-7") != 0 ||
                rComm != "worker-beta-7" || lComm != "worker-beta-7") {
                failures.push_back(std::string("thread_name_mismatch:") + pName + "/" + lComm + "/" + rComm);
            }
        }
    }

    // 7. sched_getaffinity + sched_setaffinity single-CPU restriction + ESRCH/EINVAL + status + cgroup
    {
        cpu_set_t lMask{}, rMask{};
        CPU_ZERO(&lMask);
        CPU_ZERO(&rMask);
        int lAffRc = sched_getaffinity(0, sizeof(lMask), &lMask);
        long rAffBytes = directSyscall(__NR_sched_getaffinity, 0, sizeof(rMask), reinterpret_cast<long>(&rMask));
        if (lAffRc != 0 || rawError(rAffBytes) ||
            std::memcmp(&lMask, &rMask, static_cast<size_t>(rAffBytes)) != 0) {
            failures.push_back("sched_getaffinity_parity_failed");
        }
        int firstCpu = -1;
        for (int c = 0; c < CPU_SETSIZE; ++c) {
            if (CPU_ISSET(c, &rMask)) {
                firstCpu = c;
                break;
            }
        }
        if (firstCpu >= 0) {
            std::atomic<bool> restrictedOk{false};
            std::thread pinWorker([&]() {
                cpu_set_t one{};
                CPU_ZERO(&one);
                CPU_SET(firstCpu, &one);
                if (sched_setaffinity(0, sizeof(one), &one) == 0) {
                    cpu_set_t checkL{}, checkR{};
                    CPU_ZERO(&checkL);
                    CPU_ZERO(&checkR);
                    int rc1 = sched_getaffinity(0, sizeof(checkL), &checkL);
                    long rc2 = directSyscall(__NR_sched_getaffinity, 0, sizeof(checkR),
                                             reinterpret_cast<long>(&checkR));
                    pid_t myTid = static_cast<pid_t>(directSyscall(__NR_gettid));
                    std::string stPath = "/proc/self/task/" + std::to_string(myTid) + "/status";
                    std::string rSt = rawReadFile(stPath.c_str());
                    std::string lSt = libcReadFile(stPath.c_str());
                    std::string wantList = "Cpus_allowed_list:\t" + std::to_string(firstCpu) + "\n";
                    if (rc1 == 0 && !rawError(rc2) && CPU_COUNT(&checkL) == 1 &&
                        CPU_ISSET(firstCpu, &checkL) &&
                        std::memcmp(&checkL, &checkR, static_cast<size_t>(rc2)) == 0 &&
                        rSt.find(wantList) != std::string::npos &&
                        lSt.find(wantList) != std::string::npos) {
                        restrictedOk.store(true);
                    }
                }
            });
            pinWorker.join();
            if (!restrictedOk.load()) {
                failures.push_back("restricted_affinity_coherence_failed");
            }
        }
        // Error parity: ESRCH for bad PID, EINVAL for size 0
        errno = 0;
        int badPidRc = sched_getaffinity(99999999, sizeof(lMask), &lMask);
        int badPidLibcErr = badPidRc == 0 ? 0 : errno;
        long badPidRaw = directSyscall(__NR_sched_getaffinity, 99999999, sizeof(rMask),
                                       reinterpret_cast<long>(&rMask));
        if (badPidLibcErr != ESRCH || !rawError(badPidRaw) || -badPidRaw != ESRCH) {
            failures.push_back("affinity_esrch_parity_failed");
        }
        long zeroLenRaw = directSyscall(__NR_sched_getaffinity, 0, 0, reinterpret_cast<long>(&rMask));
        if (!rawError(zeroLenRaw) || -zeroLenRaw != EINVAL) {
            failures.push_back("affinity_einval_failed");
        }

        // /proc/self/cgroup private namespace & raw==libc
        int rCgErr = 0, lCgErr = 0;
        std::string rCg = rawReadFile("/proc/self/cgroup", &rCgErr);
        std::string lCg = libcReadFile("/proc/self/cgroup", &lCgErr);
        if (rCgErr != 0 || lCgErr != 0 || rCg.empty() || rCg != lCg ||
            rCg.find("docker") != std::string::npos || rCg.find("colima") != std::string::npos) {
            failures.push_back("cgroup_coherence_failed:" + lCg);
        }
    }

    return "{\"ok\":" + std::string(failures.empty() ? "true" : "false")
            + ",\"soCount\":" + std::to_string(rawSo.size())
            + ",\"phdrCount\":" + std::to_string(phdrLibs.size())
            + ",\"failures\":" + jsonStringArray(failures) + "}";
}

// ---------------------------------------------------------------------------
// Identity, statfs, RTC, input devices & sda block I/O probes (Case: identity)
// ---------------------------------------------------------------------------
static std::string oneStatfsJson(const char *path, bool testFd) {
    struct statfs lSf{};
    errno = 0;
    int lRc = statfs(path, &lSf);
    int lErr = lRc == 0 ? 0 : errno;

    struct statfs rSf{};
    long rRc = directSyscall(__NR_statfs, reinterpret_cast<long>(path), reinterpret_cast<long>(&rSf));
    int rErr = rawError(rRc) ? static_cast<int>(-rRc) : 0;

    bool fdMatch = true;
    if (testFd) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct statfs lfSf{}, rfSf{};
            int lfRc = fstatfs(fd, &lfSf);
            long rfRc = directSyscall(__NR_fstatfs, fd, reinterpret_cast<long>(&rfSf));
            close(fd);
            fdMatch = (lfRc == 0 && !rawError(rfRc) && lfSf.f_type == rSf.f_type && rfSf.f_type == rSf.f_type &&
                       lfSf.f_fsid.__val[0] == rSf.f_fsid.__val[0] &&
                       rfSf.f_fsid.__val[0] == rSf.f_fsid.__val[0] &&
                       lfSf.f_fsid.__val[1] == rSf.f_fsid.__val[1] &&
                       rfSf.f_fsid.__val[1] == rSf.f_fsid.__val[1]);
        } else {
            fdMatch = false;
        }
    }

    char hexType[32];
    std::snprintf(hexType, sizeof(hexType), "0x%lx",
                  static_cast<unsigned long>(rErr == 0 ? rSf.f_type : 0));
    bool match = (lErr == rErr) &&
                 (rErr != 0 ||
                  (lSf.f_type == rSf.f_type && lSf.f_bsize == rSf.f_bsize &&
                   lSf.f_blocks == rSf.f_blocks &&
                   lSf.f_fsid.__val[0] == rSf.f_fsid.__val[0] &&
                   lSf.f_fsid.__val[1] == rSf.f_fsid.__val[1])) &&
                 fdMatch;

    return "{\"path\":" + quote(path)
            + ",\"errno\":" + std::to_string(rErr)
            + ",\"typeHex\":" + quote(hexType)
            + ",\"blocks\":" + std::to_string(rErr == 0 ? static_cast<unsigned long long>(rSf.f_blocks) : 0ULL)
            + ",\"match\":" + (match ? "true" : "false") + "}";
}

static bool parseSdaWriteStats(unsigned long long *diskstatsWrites, unsigned long long *diskstatsSectors,
                               unsigned long long *sysfsWrites, unsigned long long *sysfsSectors) {
    *diskstatsWrites = 0;
    *diskstatsSectors = 0;
    *sysfsWrites = 0;
    *sysfsSectors = 0;

    std::string ds = rawReadFile("/proc/diskstats", nullptr, 65536);
    bool foundDs = false;
    size_t pos = 0;
    while (pos < ds.size()) {
        size_t end = ds.find('\n', pos);
        if (end == std::string::npos) end = ds.size();
        std::string line = ds.substr(pos, end - pos);
        pos = end + 1;
        unsigned maj = 0, min = 0;
        char dev[64] = {};
        unsigned long long rdIos = 0, rdMrg = 0, rdSec = 0, rdTicks = 0;
        unsigned long long wrIos = 0, wrMrg = 0, wrSec = 0;
        if (std::sscanf(line.c_str(), "%u %u %63s %llu %llu %llu %llu %llu %llu %llu",
                        &maj, &min, dev, &rdIos, &rdMrg, &rdSec, &rdTicks, &wrIos, &wrMrg, &wrSec) == 10) {
            if (!std::strcmp(dev, "sda")) {
                *diskstatsWrites = wrIos;
                *diskstatsSectors = wrSec;
                foundDs = true;
                break;
            }
        }
    }

    std::string st = rawReadFile("/sys/block/sda/stat", nullptr, 4096);
    unsigned long long sRdIos = 0, sRdMrg = 0, sRdSec = 0, sRdTicks = 0;
    unsigned long long sWrIos = 0, sWrMrg = 0, sWrSec = 0;
    bool foundSys = (std::sscanf(st.c_str(), "%llu %llu %llu %llu %llu %llu %llu",
                                 &sRdIos, &sRdMrg, &sRdSec, &sRdTicks, &sWrIos, &sWrMrg, &sWrSec) == 7);
    if (foundSys) {
        *sysfsWrites = sWrIos;
        *sysfsSectors = sWrSec;
    }
    return foundDs && foundSys;
}

static std::string identityExtendedJson(const std::string &workDir) {
    std::vector<std::string> failures;

    uid_t appId = getuid() % 100000;
    bool isIsolatedUid = (appId >= 90000 && appId < 100000);
    bool isOrdinary = !workDir.empty() && !isIsolatedUid;
    std::string sData = oneStatfsJson("/data", false);
    std::string sApp = isOrdinary ? oneStatfsJson(workDir.c_str(), true) : "{\"match\":true}";
    std::string sSys = oneStatfsJson("/system", true);
    std::string sProc = oneStatfsJson(isIsolatedUid ? "/proc/self/stat" : "/proc", true);
    std::string sDev = oneStatfsJson("/dev", true);
    if (sData.find("\"typeHex\":\"0xf2f52010\"") == std::string::npos ||
        sData.find("\"match\":true") == std::string::npos) {
        failures.push_back("statfs_data_failed:" + sData);
    }
    if (isOrdinary && (sApp.find("\"typeHex\":\"0xf2f52010\"") == std::string::npos ||
                       sApp.find("\"match\":true") == std::string::npos)) {
        failures.push_back("statfs_appdata_failed:" + sApp);
    }
    if (sSys.find("\"typeHex\":\"0xef53\"") == std::string::npos ||
        sSys.find("\"match\":true") == std::string::npos) {
        failures.push_back("statfs_system_failed:" + sSys);
    }
    // Non-userdata control objects (/proc -> 0x9fa0, /dev -> 0x1021994 tmpfs) must NOT become 0xef53!
    if (sProc.find("\"typeHex\":\"0x9fa0\"") == std::string::npos ||
        sProc.find("\"match\":true") == std::string::npos) {
        failures.push_back("statfs_proc_control_failed:" + sProc);
    }
    if (sDev.find("\"typeHex\":\"0x1021994\"") == std::string::npos ||
        sDev.find("\"match\":true") == std::string::npos) {
        failures.push_back("statfs_dev_control_failed:" + sDev);
    }

    // Input devices (/proc/bus/input/devices): real uinput devices, NO fictional qpnp_pon
    int inpErr = 0;
    std::string inpText = rawReadFile("/proc/bus/input/devices", &inpErr, 32768);
    if (inpErr == 0) {
        if (inpText.find("qpnp_pon") != std::string::npos) {
            failures.push_back("fictional_qpnp_pon_present_in_proc_input");
        }
        if (inpText.find("sec_touchscreen") == std::string::npos &&
            inpText.find("gpio-keys") == std::string::npos) {
            failures.push_back("expected_uinput_devices_missing_from_proc_input");
        }
    }

    // RTC & CLOCK_REALTIME advancement (no frozen 2024-05-07 / 1715040000)
    struct timespec rt1{}, rt2{};
    clock_gettime(CLOCK_REALTIME, &rt1);
    int rtcErr1 = 0;
    std::string rtcEpoch1 = rawReadFile("/sys/class/rtc/rtc0/since_epoch", &rtcErr1, 64);
    int rtcDateErr = 0;
    std::string rtcDate = rawReadFile("/sys/class/rtc/rtc0/date", &rtcDateErr, 64);
    if (rtcDateErr == 0 && rtcDate.find("2024-05-07") != std::string::npos) {
        failures.push_back("frozen_2024_rtc_date");
    }

    // Perform 4 MiB write + fsync during this window if ordinary app, and sleep so >= 1.1s passes
    unsigned long long dsWr1 = 0, dsSec1 = 0, sysWr1 = 0, sysSec1 = 0;
    unsigned long long dsWr2 = 0, dsSec2 = 0, sysWr2 = 0, sysSec2 = 0;
    bool haveSdaBefore = false;
    if (isOrdinary) {
        haveSdaBefore = parseSdaWriteStats(&dsWr1, &dsSec1, &sysWr1, &sysSec1);
        std::string ioPath = workDir + "/sda_io_probe.bin";
        int ioFd = open(ioPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (ioFd >= 0) {
            std::vector<uint8_t> chunk(256 * 1024, 0x5a);
            for (int i = 0; i < 16; ++i) {
                chunk[0] = static_cast<uint8_t>(i);
                (void)write(ioFd, chunk.data(), chunk.size());
            }
            fsync(ioFd);
            close(ioFd);
            unlink(ioPath.c_str());
        } else {
            failures.push_back("sda_probe_file_open_failed");
        }
        bool haveSdaAfter = parseSdaWriteStats(&dsWr2, &dsSec2, &sysWr2, &sysSec2);
        if (!haveSdaBefore || !haveSdaAfter) {
            failures.push_back("sda_stats_missing");
        } else if (dsWr2 <= dsWr1 || dsSec2 < dsSec1 + 8000 ||
                   sysWr2 <= sysWr1 || sysSec2 < sysSec1 + 8000 ||
                   std::llabs(static_cast<long long>(dsSec2) - static_cast<long long>(sysSec2)) > 1024) {
            failures.push_back("sda_stats_did_not_advance:dsSec=" + std::to_string(dsSec1) + "->" +
                               std::to_string(dsSec2) + ",sysSec=" + std::to_string(sysSec1) + "->" +
                               std::to_string(sysSec2));
        }
    }

    struct timespec sleepReq{1, 150000000L};
    nanosleep(&sleepReq, nullptr);
    clock_gettime(CLOCK_REALTIME, &rt2);
    int64_t rtDeltaMs = (static_cast<int64_t>(rt2.tv_sec) - static_cast<int64_t>(rt1.tv_sec)) * 1000LL +
                        (rt2.tv_nsec - rt1.tv_nsec) / 1000000LL;
    if (rt1.tv_sec < 1735689600LL /* 2025-01-01 */ || rtDeltaMs < 900) {
        failures.push_back("realtime_clock_invalid_or_frozen");
    }
    if (rtcErr1 == 0 && !rtcEpoch1.empty()) {
        long long e1 = std::atoll(rtcEpoch1.c_str());
        std::string rtcEpoch2 = rawReadFile("/sys/class/rtc/rtc0/since_epoch", nullptr, 64);
        long long e2 = std::atoll(rtcEpoch2.c_str());
        if (e1 == 1715040000LL || e2 < e1 + 1) {
            failures.push_back("rtc_since_epoch_frozen:" + std::to_string(e1) + "->" + std::to_string(e2));
        }
    }

    return "{\"ok\":" + std::string(failures.empty() ? "true" : "false")
            + ",\"sdaSectorsBefore\":" + std::to_string(dsSec1)
            + ",\"sdaSectorsAfter\":" + std::to_string(dsSec2)
            + ",\"realtimeEpoch\":" + std::to_string(static_cast<long long>(rt2.tv_sec))
            + ",\"failures\":" + jsonStringArray(failures) + "}";
}

// ---------------------------------------------------------------------------
// Raw SELinux & kernel syscall surfaces (ordinary vs isolated)
// ---------------------------------------------------------------------------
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
// Real EGL / OpenGL ES 3.x draw+readback + Vulkan 12-instance stress probe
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

static bool verifyGlesDrawReadback() {
    GLuint fbo = 0, tex = 0;
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 16, 16, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);

    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
        glDeleteFramebuffers(1, &fbo);
        glDeleteTextures(1, &tex);
        return false;
    }

    glViewport(0, 0, 16, 16);
    glClearColor(0.0f, 0.0f, 1.0f, 1.0f);  // Blue background
    glClear(GL_COLOR_BUFFER_BIT);

    const char *vsSrc =
        "#version 300 es\n"
        "in vec2 aPos;\n"
        "void main() { gl_Position = vec4(aPos, 0.0, 1.0); }\n";
    const char *fsSrc =
        "#version 300 es\n"
        "precision mediump float;\n"
        "out vec4 fragColor;\n"
        "void main() { fragColor = vec4(1.0, 0.25, 0.0, 1.0); }\n";

    GLuint vs = glCreateShader(GL_VERTEX_SHADER);
    glShaderSource(vs, 1, &vsSrc, nullptr);
    glCompileShader(vs);
    GLuint fs = glCreateShader(GL_FRAGMENT_SHADER);
    glShaderSource(fs, 1, &fsSrc, nullptr);
    glCompileShader(fs);
    GLuint prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glBindAttribLocation(prog, 0, "aPos");
    glLinkProgram(prog);
    GLint linked = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    bool drawOk = false;
    if (linked == GL_TRUE) {
        glUseProgram(prog);
        // Upper-right quadrant (-0.0..1.0, 0.0..1.0) painted orange, lower-left remains blue
        const GLfloat quad[] = {
            0.0f, 0.0f,
            1.0f, 0.0f,
            0.0f, 1.0f,
            1.0f, 1.0f,
        };
        GLuint vbo = 0;
        glGenBuffers(1, &vbo);
        glBindBuffer(GL_ARRAY_BUFFER, vbo);
        glBufferData(GL_ARRAY_BUFFER, sizeof(quad), quad, GL_STATIC_DRAW);
        glEnableVertexAttribArray(0);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 0, nullptr);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        glFinish();

        uint8_t bl[4] = {};
        uint8_t tr[4] = {};
        glReadPixels(2, 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, bl);
        glReadPixels(12, 12, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, tr);
        drawOk = (bl[0] < 20 && bl[1] < 20 && bl[2] > 235 && bl[3] > 235) &&
                 (tr[0] > 235 && tr[1] >= 45 && tr[1] <= 85 && tr[2] < 20 && tr[3] > 235);
        glDeleteBuffers(1, &vbo);
    }
    glDeleteProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
    glDeleteFramebuffers(1, &fbo);
    glDeleteTextures(1, &tex);
    return drawOk;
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

    bool drawReadbackOk = verifyGlesDrawReadback();
    bool badEglExt = eglExtensions && graphicsTokenForbidden(eglExtensions);

    std::string out = "{\"ok\":true"
            ",\"eglMajor\":" + std::to_string(eglMajor)
            + ",\"eglMinor\":" + std::to_string(eglMinor)
            + ",\"eglVendor\":" + quote(eglVendor ? eglVendor : "")
            + ",\"eglVersion\":" + quote(eglVersion ? eglVersion : "")
            + ",\"eglExtensionsForbidden\":" + (badEglExt ? "true" : "false")
            + ",\"es32ContextCreated\":" + (es32ContextCreated ? "true" : "false")
            + ",\"drawReadbackOk\":" + (drawReadbackOk ? "true" : "false")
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

static bool hasInstanceExtension(const char *extName) {
    uint32_t count = 0;
    if (vkEnumerateInstanceExtensionProperties(nullptr, &count, nullptr) != VK_SUCCESS || count == 0) {
        return false;
    }
    std::vector<VkExtensionProperties> exts(count);
    if (vkEnumerateInstanceExtensionProperties(nullptr, &count, exts.data()) != VK_SUCCESS) {
        return false;
    }
    for (const auto &e : exts) {
        if (!std::strcmp(e.extensionName, extName)) return true;
    }
    return false;
}

static std::string probeVulkan() {
    constexpr int kMultiInstances = 12;
    bool khrProps2Supported = hasInstanceExtension(VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME);
    const char *khrExts[] = {VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME};

    std::vector<VkInstance> instances(kMultiInstances, VK_NULL_HANDLE);
    std::vector<std::string> multiFailures;

    for (int i = 0; i < kMultiInstances; ++i) {
        VkApplicationInfo appInfo{};
        appInfo.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        appInfo.pApplicationName = "StealthProbe";
        appInfo.applicationVersion = VK_MAKE_VERSION(1, 0, 0);
        appInfo.pEngineName = "StealthProbe";
        appInfo.engineVersion = VK_MAKE_VERSION(1, 0, 0);
        // Alternate Vulkan 1.0 + KHR and Vulkan 1.1
        bool useVk10 = (i % 2 == 0);
        appInfo.apiVersion = useVk10 ? VK_API_VERSION_1_0 : VK_API_VERSION_1_1;

        VkInstanceCreateInfo createInfo{};
        createInfo.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        createInfo.pApplicationInfo = &appInfo;
        if (khrProps2Supported) {
            createInfo.enabledExtensionCount = 1;
            createInfo.ppEnabledExtensionNames = khrExts;
        }
        VkResult res = vkCreateInstance(&createInfo, nullptr, &instances[i]);
        if (res != VK_SUCCESS || instances[i] == VK_NULL_HANDLE) {
            for (VkInstance inst : instances) {
                if (inst != VK_NULL_HANDLE) vkDestroyInstance(inst, nullptr);
            }
            return "{\"ok\":false,\"error\":\"vk_create_instance_failed\",\"index\":" + std::to_string(i) +
                   ",\"vkResult\":" + std::to_string(res) + "}";
        }
    }

    VkPhysicalDeviceProperties firstProps{};
    VkPhysicalDeviceProperties firstViaProc{};
    VkPhysicalDeviceProperties2 firstProps2{};
    VkPhysicalDeviceDriverProperties firstDriverProps{};
    uint32_t firstDeviceCount = 0;
    uint8_t baselineCacheUuid[VK_UUID_SIZE] = {};
    bool haveBaselineUuid = false;

    auto verifyOneInstance = [&](VkInstance inst, int slotIdx, bool recordFirst) {
        uint32_t devCount = 0;
        if (vkEnumeratePhysicalDevices(inst, &devCount, nullptr) != VK_SUCCESS || devCount == 0) {
            multiFailures.push_back("enum_count_failed:" + std::to_string(slotIdx));
            return;
        }
        std::vector<VkPhysicalDevice> devs(devCount);
        if (vkEnumeratePhysicalDevices(inst, &devCount, devs.data()) != VK_SUCCESS || devCount == 0) {
            multiFailures.push_back("enum_devs_failed:" + std::to_string(slotIdx));
            return;
        }

        VkPhysicalDeviceProperties directProps{};
        vkGetPhysicalDeviceProperties(devs[0], &directProps);
        if (!haveBaselineUuid) {
            std::memcpy(baselineCacheUuid, directProps.pipelineCacheUUID, VK_UUID_SIZE);
            haveBaselineUuid = true;
        } else if (std::memcmp(baselineCacheUuid, directProps.pipelineCacheUUID, VK_UUID_SIZE) != 0) {
            multiFailures.push_back("pipeline_cache_uuid_unstable:" + std::to_string(slotIdx));
        }

        // Must resolve non-NULL via vkGetInstanceProcAddr even for all 12 simultaneous instances!
        auto procProps = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
                vkGetInstanceProcAddr(inst, "vkGetPhysicalDeviceProperties"));
        if (!procProps) {
            multiFailures.push_back("proc_props_null:" + std::to_string(slotIdx));
            return;
        }
        VkPhysicalDeviceProperties viaProc{};
        procProps(devs[0], &viaProc);
        if (viaProc.vendorID != 0x13B5 || std::strcmp(viaProc.deviceName, "Mali-G78") != 0) {
            multiFailures.push_back("proc_props_wrong:" + std::to_string(slotIdx));
        }

        // Test vkGetPhysicalDeviceProperties2 via proc ONLY (never fallback to core on failure!)
        if (slotIdx % 2 == 1) {
            auto procProps2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
                    vkGetInstanceProcAddr(inst, "vkGetPhysicalDeviceProperties2"));
            if (!procProps2) {
                multiFailures.push_back("proc_props2_null:" + std::to_string(slotIdx));
            } else {
                VkPhysicalDeviceDriverProperties drv{};
                drv.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;
                VkPhysicalDeviceProperties2 p2{};
                p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
                p2.pNext = &drv;
                procProps2(devs[0], &p2);
                if (p2.properties.vendorID != 0x13B5 ||
                    std::strcmp(p2.properties.deviceName, "Mali-G78") != 0) {
                    multiFailures.push_back("proc_props2_wrong:" + std::to_string(slotIdx));
                }
                if (recordFirst) {
                    firstProps2 = p2;
                    firstDriverProps = drv;
                }
            }
        }

        if (khrProps2Supported) {
            auto procKhr = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2KHR>(
                    vkGetInstanceProcAddr(inst, "vkGetPhysicalDeviceProperties2KHR"));
            if (!procKhr) {
                multiFailures.push_back("proc_props2_khr_null:" + std::to_string(slotIdx));
            } else {
                VkPhysicalDeviceProperties2 p2k{};
                p2k.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
                procKhr(devs[0], &p2k);
                if (p2k.properties.vendorID != 0x13B5 ||
                    std::strcmp(p2k.properties.deviceName, "Mali-G78") != 0 ||
                    p2k.properties.apiVersion != directProps.apiVersion ||
                    std::memcmp(p2k.properties.pipelineCacheUUID,
                                directProps.pipelineCacheUUID, VK_UUID_SIZE) != 0 ||
                    std::memcmp(&p2k.properties.limits, &directProps.limits,
                                sizeof(p2k.properties.limits)) != 0) {
                    multiFailures.push_back("proc_props2_khr_contract_mismatch:" + std::to_string(slotIdx));
                }
            }
        }

        // Real memory properties query to exercise non-interposed dispatch
        VkPhysicalDeviceMemoryProperties memProps{};
        vkGetPhysicalDeviceMemoryProperties(devs[0], &memProps);
        if (memProps.memoryHeapCount == 0 || memProps.memoryTypeCount == 0) {
            multiFailures.push_back("mem_props_empty:" + std::to_string(slotIdx));
        }

        if (recordFirst) {
            firstDeviceCount = devCount;
            firstProps = directProps;
            firstViaProc = viaProc;
        }
    };

    for (int i = 0; i < kMultiInstances; ++i) {
        verifyOneInstance(instances[i], i, i == 1);
    }

    // Out-of-order destroy of even slots (10, 4, 0, 8, 2, 6), recreate 4, re-verify odd + new
    for (int idx : {10, 4, 0, 8, 2, 6}) {
        auto procDestroy = reinterpret_cast<PFN_vkDestroyInstance>(
                vkGetInstanceProcAddr(instances[idx], "vkDestroyInstance"));
        if (procDestroy) procDestroy(instances[idx], nullptr);
        else vkDestroyInstance(instances[idx], nullptr);
        instances[idx] = VK_NULL_HANDLE;
    }
    for (int idx : {0, 2, 4, 6}) {
        VkApplicationInfo appInfo{};
        appInfo.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        appInfo.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo ci{};
        ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ci.pApplicationInfo = &appInfo;
        if (khrProps2Supported) {
            ci.enabledExtensionCount = 1;
            ci.ppEnabledExtensionNames = khrExts;
        }
        if (vkCreateInstance(&ci, nullptr, &instances[idx]) != VK_SUCCESS || instances[idx] == VK_NULL_HANDLE) {
            multiFailures.push_back("recreate_failed:" + std::to_string(idx));
        }
    }
    for (int i = 0; i < kMultiInstances; ++i) {
        if (instances[i] != VK_NULL_HANDLE) {
            verifyOneInstance(instances[i], 100 + i, false);
            vkDestroyInstance(instances[i], nullptr);
            instances[i] = VK_NULL_HANDLE;
        }
    }

    char vendorHex[24];
    char deviceHex[24];
    std::snprintf(vendorHex, sizeof(vendorHex), "0x%x", firstProps.vendorID);
    std::snprintf(deviceHex, sizeof(deviceHex), "0x%x", firstProps.deviceID);

    return "{\"ok\":" + std::string(multiFailures.empty() ? "true" : "false")
            + ",\"multiInstanceCount\":" + std::to_string(kMultiInstances)
            + ",\"multiFailures\":" + jsonStringArray(multiFailures)
            + ",\"deviceCount\":" + std::to_string(firstDeviceCount)
            + ",\"vendorId\":" + std::to_string(firstProps.vendorID)
            + ",\"vendorHex\":" + quote(vendorHex)
            + ",\"deviceId\":" + std::to_string(firstProps.deviceID)
            + ",\"deviceHex\":" + quote(deviceHex)
            + ",\"deviceType\":" + std::to_string(static_cast<int>(firstProps.deviceType))
            + ",\"driverVersion\":" + std::to_string(firstProps.driverVersion)
            + ",\"apiVersion\":" + std::to_string(firstProps.apiVersion)
            + ",\"deviceName\":" + quote(firstProps.deviceName)
            + ",\"procDeviceName\":" + quote(firstViaProc.deviceName)
            + ",\"procVendorId\":" + std::to_string(firstViaProc.vendorID)
            + ",\"props2DeviceName\":" + quote(firstProps2.properties.deviceName)
            + ",\"props2VendorId\":" + std::to_string(firstProps2.properties.vendorID)
            + ",\"driverName\":" + quote(firstDriverProps.driverName)
            + ",\"driverInfo\":" + quote(firstDriverProps.driverInfo) + "}";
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

static std::string batterySysfsJson() {
    auto trim = [](std::string s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        return s;
    };
    int techErr = 0, capErr = 0, voltErr = 0, statusErr = 0, cntErr = 0;
    std::string tech = trim(rawReadFile("/sys/class/power_supply/battery/technology", &techErr, 64));
    std::string cap = trim(rawReadFile("/sys/class/power_supply/battery/capacity", &capErr, 64));
    std::string volt = trim(rawReadFile("/sys/class/power_supply/battery/voltage_now", &voltErr, 64));
    std::string status = trim(rawReadFile("/sys/class/power_supply/battery/status", &statusErr, 64));
    std::string counter = trim(rawReadFile("/sys/class/power_supply/battery/charge_counter", &cntErr, 64));
    return "{\"technologyErrno\":" + std::to_string(techErr)
            + ",\"technology\":" + quote(tech)
            + ",\"capacityErrno\":" + std::to_string(capErr)
            + ",\"capacity\":" + std::to_string(cap.empty() ? -1 : std::atoi(cap.c_str()))
            + ",\"voltageNowUv\":" + std::to_string(volt.empty() ? -1LL : std::atoll(volt.c_str()))
            + ",\"status\":" + quote(status)
            + ",\"chargeCounterUah\":" + std::to_string(counter.empty() ? -1LL : std::atoll(counter.c_str()))
            + "}";
}

static std::string buildCaseNativeJson(const std::string &caseName, const std::string &workDir, bool includeGraphics) {
    int64_t startedMs = monotonicMs();
    bool all = caseName.empty() || caseName == "all";
    std::string out = "{\"uid\":" + std::to_string(getuid())
            + ",\"pid\":" + std::to_string(getpid());

    if (all || caseName == "access") {
        std::string dirs = "{\"root\":" + directoryJson("/")
                + ",\"sockets\":" + directoryJson("/dev/socket")
                + ",\"staging\":" + directoryJson("/data/local/tmp")
                + ",\"mntVendor\":" + directoryJson("/mnt/vendor") + "}";
        out += ",\"directories\":" + dirs;
        out += ",\"statxHidden\":" + statxSurfaceJson();
        out += ",\"kernelAndSelinux\":" + selinuxAndKernelSurfaceJson();
        out += ",\"accessExtended\":" + accessExtendedJson(workDir, 10000);
    }
    if (all || caseName == "process") {
        out += ",\"processCoherence\":" + processCoherenceJson();
    }
    if (all || caseName == "identity") {
        out += ",\"properties\":" + propertySurfaceJson();
        out += ",\"identityExtended\":" + identityExtendedJson(workDir);
    }
    if ((all || caseName == "graphics") && includeGraphics) {
        out += ",\"eglGles\":" + probeEglGles();
        out += ",\"vulkan\":" + probeVulkan();
    }
    if (all || caseName == "hal") {
        out += ",\"batterySysfs\":" + batterySysfsJson();
    }
    out += ",\"durationMs\":" + std::to_string(monotonicMs() - startedMs) + "}";
    return out;
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_stealthruntimeprobe_ProbeActivity_nativeProbeCase(
        JNIEnv *env, jclass, jstring jCaseName, jstring jWorkDir, jboolean includeGraphics) {
    const char *cCase = jCaseName ? env->GetStringUTFChars(jCaseName, nullptr) : nullptr;
    const char *cDir = jWorkDir ? env->GetStringUTFChars(jWorkDir, nullptr) : nullptr;
    std::string caseStr = cCase ? cCase : "all";
    std::string dirStr = cDir ? cDir : "";
    if (cCase) env->ReleaseStringUTFChars(jCaseName, cCase);
    if (cDir) env->ReleaseStringUTFChars(jWorkDir, cDir);
    std::string out = buildCaseNativeJson(caseStr, dirStr, includeGraphics == JNI_TRUE);
    return env->NewStringUTF(out.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_stealthruntimeprobe_ProbeActivity_nativeStaticProbe(
        JNIEnv *env, jclass, jboolean includeGraphics) {
    std::string out = buildCaseNativeJson("all", "", includeGraphics == JNI_TRUE);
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
