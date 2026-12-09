#include <aidl/android/hardware/security/keymint/Algorithm.h>
#include <aidl/android/hardware/security/keymint/BeginResult.h>
#include <aidl/android/hardware/security/keymint/BlockMode.h>
#include <aidl/android/hardware/security/keymint/ErrorCode.h>
#include <aidl/android/hardware/security/keymint/HardwareAuthToken.h>
#include <aidl/android/hardware/security/keymint/HardwareAuthenticatorType.h>
#include <aidl/android/hardware/security/keymint/IKeyMintDevice.h>
#include <aidl/android/hardware/security/keymint/KeyCreationResult.h>
#include <aidl/android/hardware/security/keymint/KeyParameter.h>
#include <aidl/android/hardware/security/keymint/KeyParameterValue.h>
#include <aidl/android/hardware/security/keymint/KeyPurpose.h>
#include <aidl/android/hardware/security/keymint/PaddingMode.h>
#include <aidl/android/hardware/security/keymint/Tag.h>
#include <aidl/android/hardware/sensors/Event.h>
#include <aidl/android/hardware/sensors/ISensors.h>

#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <android/binder_status.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace {

namespace km = ::aidl::android::hardware::security::keymint;
namespace sc = ::aidl::android::hardware::security::secureclock;
namespace sensors = ::aidl::android::hardware::sensors;

constexpr const char kControlSocketPath[] = "/dev/socket/keymint-control";
constexpr uid_t kAidSystem = 1000;
constexpr uid_t kAidKeystore = 1017;
constexpr uid_t kAppUid = 10000;

static int64_t monotonicMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

static int64_t boottimeMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

static bool readFullWithTimeout(int fd, void *buf, size_t len, int timeoutMs) {
    int64_t deadline = monotonicMs() + timeoutMs;
    auto *dst = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < len) {
        int64_t rem = deadline - monotonicMs();
        if (rem <= 0) return false;
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int rc = poll(&pfd, 1, static_cast<int>(rem));
        if (rc <= 0) return false;
        ssize_t n = read(fd, dst + got, len - got);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

static bool writeFull(int fd, const void *buf, size_t len) {
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, src + sent, len - sent);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

static bool readFrameWithTimeout(int fd, std::string &out, int timeoutMs) {
    uint8_t hdr[4] = {};
    if (!readFullWithTimeout(fd, hdr, sizeof(hdr), timeoutMs)) return false;
    uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                   (static_cast<uint32_t>(hdr[1]) << 16) |
                   (static_cast<uint32_t>(hdr[2]) << 8) |
                   static_cast<uint32_t>(hdr[3]);
    if (len == 0 || len > 65536) return false;
    out.resize(len);
    return readFullWithTimeout(fd, out.data(), len, timeoutMs);
}

static bool writeFrame(int fd, const std::string &payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    uint8_t hdr[4] = {
        static_cast<uint8_t>((len >> 24) & 0xff),
        static_cast<uint8_t>((len >> 16) & 0xff),
        static_cast<uint8_t>((len >> 8) & 0xff),
        static_cast<uint8_t>(len & 0xff),
    };
    return writeFull(fd, hdr, sizeof(hdr)) && writeFull(fd, payload.data(), payload.size());
}

static int connectFilesystemSocket(const char *path, int *outErrno) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (outErrno) *outErrno = errno;
        return -1;
    }
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        if (outErrno) *outErrno = errno;
        close(fd);
        return -1;
    }
    if (outErrno) *outErrno = 0;
    return fd;
}

static int connectAbstractSocket(const char *name) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    size_t len = std::strlen(name);
    std::memcpy(addr.sun_path + 1, name, len);
    socklen_t slen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + len);
    int rc = connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), slen);
    int err = rc == 0 ? 0 : errno;
    close(fd);
    return rc == 0 ? 0 : -err;
}

static std::string probeKeymintControlSocket() {
    struct stat st{};
    bool statOk = (lstat(kControlSocketPath, &st) == 0);
    bool isSock = statOk && S_ISSOCK(st.st_mode);
    unsigned mode = statOk ? static_cast<unsigned>(st.st_mode & 0777) : 0u;
    unsigned uid = statOk ? static_cast<unsigned>(st.st_uid) : 99999u;
    unsigned gid = statOk ? static_cast<unsigned>(st.st_gid) : 99999u;

    int abstractRc = connectAbstractSocket("teesim");
    bool abstractAbsent = (abstractRc < 0);

    int unprivConnectErrno = 0;
    pid_t child = fork();
    if (child == 0) {
        if (setgroups(0, nullptr) != 0 ||
            setresgid(kAppUid, kAppUid, kAppUid) != 0 ||
            setresuid(kAppUid, kAppUid, kAppUid) != 0) {
            _exit(200);
        }
        int err = 0;
        int fd = connectFilesystemSocket(kControlSocketPath, &err);
        if (fd >= 0) {
            close(fd);
            _exit(0);
        }
        _exit(err > 0 && err < 200 ? err : 199);
    }
    if (child > 0) {
        int wstatus = 0;
        waitpid(child, &wstatus, 0);
        if (WIFEXITED(wstatus)) unprivConnectErrno = WEXITSTATUS(wstatus);
    }

    int rootErr = 0;
    int peerUid = -1;
    bool slowHelloOk = false;
    bool slowDisconnected = false;
    int64_t slowElapsedMs = -1;
    bool postSlowPingOk = false;

    int slowFd = connectFilesystemSocket(kControlSocketPath, &rootErr);
    if (slowFd >= 0) {
        struct ucred cred{};
        socklen_t clen = sizeof(cred);
        if (getsockopt(slowFd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0) {
            peerUid = static_cast<int>(cred.uid);
        }
        std::string hello;
        slowHelloOk = readFrameWithTimeout(slowFd, hello, 3000) &&
                      hello.find("\"type\":\"hello\"") != std::string::npos;
        if (slowHelloOk) {
            int64_t startMs = monotonicMs();
            const uint8_t partialHdr[2] = {0x00, 0x00};
            (void)writeFull(slowFd, partialHdr, sizeof(partialHdr));
            struct pollfd pfd{};
            pfd.fd = slowFd;
            pfd.events = POLLIN | POLLHUP | POLLERR;
            while (monotonicMs() - startMs < 19000) {
                int rc = poll(&pfd, 1, 250);
                if (rc > 0) {
                    uint8_t sink = 0;
                    ssize_t r = read(slowFd, &sink, 1);
                    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                        slowDisconnected = true;
                        slowElapsedMs = monotonicMs() - startMs;
                        break;
                    }
                }
            }
        }
        close(slowFd);

        int nextErr = 0;
        int nextFd = connectFilesystemSocket(kControlSocketPath, &nextErr);
        if (nextFd >= 0) {
            std::string hello2;
            std::string pong;
            if (readFrameWithTimeout(nextFd, hello2, 3000) &&
                hello2.find("\"type\":\"hello\"") != std::string::npos &&
                writeFrame(nextFd, "{\"type\":\"ping\",\"epoch\":77}") &&
                readFrameWithTimeout(nextFd, pong, 3000) &&
                pong.find("\"type\":\"pong\"") != std::string::npos) {
                postSlowPingOk = true;
            }
            close(nextFd);
        }
    }

    bool ok = isSock && mode == 0600 && uid == kAidKeystore && gid == kAidKeystore &&
              abstractAbsent && (unprivConnectErrno == EACCES || unprivConnectErrno == EPERM) &&
              peerUid == static_cast<int>(kAidKeystore) && slowHelloOk && slowDisconnected &&
              slowElapsedMs >= 13500 && slowElapsedMs <= 18500 && postSlowPingOk;

    char buf[512];
    std::snprintf(
            buf, sizeof(buf),
            "{\"ok\":%s,\"isSocket\":%s,\"modeOctal\":\"0%03o\",\"uid\":%u,\"gid\":%u,"
            "\"abstractAbsent\":%s,\"unprivConnectErrno\":%d,\"peerUid\":%d,"
            "\"slowHelloOk\":%s,\"slowDisconnected\":%s,\"slowElapsedMs\":%lld,"
            "\"postSlowPingOk\":%s}",
            ok ? "true" : "false",
            isSock ? "true" : "false",
            mode, uid, gid,
            abstractAbsent ? "true" : "false",
            unprivConnectErrno, peerUid,
            slowHelloOk ? "true" : "false",
            slowDisconnected ? "true" : "false",
            static_cast<long long>(slowElapsedMs),
            postSlowPingOk ? "true" : "false");
    return buf;
}

static int runKeymintHatNegativeChild() {
    if (setgroups(0, nullptr) != 0 ||
        setresgid(kAidKeystore, kAidKeystore, kAidKeystore) != 0 ||
        setresuid(kAidKeystore, kAidKeystore, kAidKeystore) != 0) {
        return 101;
    }
    ABinderProcess_startThreadPool();
    AIBinder *raw = AServiceManager_checkService(
            "android.hardware.security.keymint.IKeyMintDevice/default");
    if (!raw) return 102;
    std::shared_ptr<km::IKeyMintDevice> dev =
            km::IKeyMintDevice::fromBinder(ndk::SpAIBinder(raw));
    if (!dev) return 103;

    auto mkParam = [](km::Tag tag, km::KeyParameterValue val) {
        km::KeyParameter kp;
        kp.tag = tag;
        kp.value = std::move(val);
        return kp;
    };

    std::vector<km::KeyParameter> genParams;
    genParams.push_back(mkParam(
            km::Tag::ALGORITHM,
            km::KeyParameterValue::make<km::KeyParameterValue::algorithm>(km::Algorithm::AES)));
    genParams.push_back(mkParam(
            km::Tag::KEY_SIZE,
            km::KeyParameterValue::make<km::KeyParameterValue::integer>(128)));
    genParams.push_back(mkParam(
            km::Tag::PURPOSE,
            km::KeyParameterValue::make<km::KeyParameterValue::keyPurpose>(km::KeyPurpose::ENCRYPT)));
    genParams.push_back(mkParam(
            km::Tag::BLOCK_MODE,
            km::KeyParameterValue::make<km::KeyParameterValue::blockMode>(km::BlockMode::GCM)));
    genParams.push_back(mkParam(
            km::Tag::PADDING,
            km::KeyParameterValue::make<km::KeyParameterValue::paddingMode>(km::PaddingMode::NONE)));
    genParams.push_back(mkParam(
            km::Tag::MIN_MAC_LENGTH,
            km::KeyParameterValue::make<km::KeyParameterValue::integer>(128)));
    genParams.push_back(mkParam(
            km::Tag::USER_SECURE_ID,
            km::KeyParameterValue::make<km::KeyParameterValue::longInteger>(987654321LL)));
    genParams.push_back(mkParam(
            km::Tag::USER_AUTH_TYPE,
            km::KeyParameterValue::make<km::KeyParameterValue::hardwareAuthenticatorType>(
                    km::HardwareAuthenticatorType::PASSWORD)));
    genParams.push_back(mkParam(
            km::Tag::AUTH_TIMEOUT,
            km::KeyParameterValue::make<km::KeyParameterValue::integer>(300)));

    km::KeyCreationResult created;
    ndk::ScopedAStatus genSt = dev->generateKey(genParams, std::nullopt, &created);
    if (!genSt.isOk() || created.keyBlob.empty()) {
        return 104;
    }

    km::HardwareAuthToken forged;
    forged.challenge = 0;
    forged.userId = 987654321LL;
    forged.authenticatorId = 0;
    forged.authenticatorType = km::HardwareAuthenticatorType::PASSWORD;
    forged.timestamp.milliSeconds = boottimeMs();
    forged.mac.assign(32, 0xa5);

    std::vector<km::KeyParameter> beginParams;
    beginParams.push_back(mkParam(
            km::Tag::BLOCK_MODE,
            km::KeyParameterValue::make<km::KeyParameterValue::blockMode>(km::BlockMode::GCM)));
    beginParams.push_back(mkParam(
            km::Tag::PADDING,
            km::KeyParameterValue::make<km::KeyParameterValue::paddingMode>(km::PaddingMode::NONE)));
    beginParams.push_back(mkParam(
            km::Tag::MAC_LENGTH,
            km::KeyParameterValue::make<km::KeyParameterValue::integer>(128)));

    km::BeginResult beginRes;
    ndk::ScopedAStatus beginSt = dev->begin(
            km::KeyPurpose::ENCRYPT, created.keyBlob, beginParams, forged, &beginRes);
    if (beginRes.operation) {
        (void)beginRes.operation->abort();
    }
    (void)dev->deleteKey(created.keyBlob);

    if (beginSt.isOk()) {
        return 110;  // Forged MAC was wrongly accepted!
    }
    if (beginSt.getExceptionCode() == EX_SERVICE_SPECIFIC &&
        beginSt.getServiceSpecificError() ==
                static_cast<int32_t>(km::ErrorCode::KEY_USER_NOT_AUTHENTICATED)) {
        return 0;
    }
    return 111;
}

static std::string probeKeymintHatNegative() {
    pid_t child = fork();
    if (child == 0) {
        _exit(runKeymintHatNegativeChild());
    }
    int code = 199;
    if (child > 0) {
        int wstatus = 0;
        waitpid(child, &wstatus, 0);
        if (WIFEXITED(wstatus)) code = WEXITSTATUS(wstatus);
    }
    bool ok = (code == 0);
    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "{\"ok\":%s,\"forgedMacRejected\":%s,\"exitCode\":%d}",
                  ok ? "true" : "false", ok ? "true" : "false", code);
    return buf;
}

static int runSensorsSystemNegativeChild() {
    if (setgroups(0, nullptr) != 0 ||
        setresgid(kAidSystem, kAidSystem, kAidSystem) != 0 ||
        setresuid(kAidSystem, kAidSystem, kAidSystem) != 0) {
        return 101;
    }
    ABinderProcess_startThreadPool();
    AIBinder *raw = AServiceManager_checkService(
            "android.hardware.sensors.ISensors/default");
    if (!raw) return 102;
    std::shared_ptr<sensors::ISensors> hal =
            sensors::ISensors::fromBinder(ndk::SpAIBinder(raw));
    if (!hal) return 103;

    ndk::ScopedAStatus normalSt = hal->setOperationMode(sensors::ISensors::OperationMode::NORMAL);
    if (!normalSt.isOk()) return 104;

    ndk::ScopedAStatus injModeSt =
            hal->setOperationMode(sensors::ISensors::OperationMode::DATA_INJECTION);
    if (injModeSt.isOk()) return 105;

    sensors::Event fakeEvent{};
    fakeEvent.sensorHandle = 1;
    fakeEvent.sensorType = sensors::SensorType::ACCELEROMETER;
    ndk::ScopedAStatus injDataSt = hal->injectSensorData(fakeEvent);
    if (injDataSt.isOk()) return 106;

    return 0;
}

static int runSensorsUnprivCallerChild() {
    if (setgroups(0, nullptr) != 0 ||
        setresgid(kAppUid, kAppUid, kAppUid) != 0 ||
        setresuid(kAppUid, kAppUid, kAppUid) != 0) {
        return 101;
    }
    ABinderProcess_startThreadPool();
    AIBinder *raw = AServiceManager_checkService(
            "android.hardware.sensors.ISensors/default");
    if (!raw) {
        // ServiceManager itself hides vendor HAL from app UIDs; that is also a valid denial.
        return 0;
    }
    std::shared_ptr<sensors::ISensors> hal =
            sensors::ISensors::fromBinder(ndk::SpAIBinder(raw));
    if (!hal) return 0;
    ndk::ScopedAStatus actSt = hal->activate(1, true);
    if (actSt.isOk()) return 107;
    return 0;
}

static std::string probeSensorsHalBoundary() {
    int sysCode = 199;
    pid_t sysChild = fork();
    if (sysChild == 0) _exit(runSensorsSystemNegativeChild());
    if (sysChild > 0) {
        int ws = 0;
        waitpid(sysChild, &ws, 0);
        if (WIFEXITED(ws)) sysCode = WEXITSTATUS(ws);
    }

    int appCode = 199;
    pid_t appChild = fork();
    if (appChild == 0) _exit(runSensorsUnprivCallerChild());
    if (appChild > 0) {
        int ws = 0;
        waitpid(appChild, &ws, 0);
        if (WIFEXITED(ws)) appCode = WEXITSTATUS(ws);
    }

    bool ok = (sysCode == 0 && appCode == 0);
    char buf[200];
    std::snprintf(
            buf, sizeof(buf),
            "{\"ok\":%s,\"systemModeAndInjectRejected\":%s,\"sysExit\":%d,"
            "\"unprivCallerRejected\":%s,\"appExit\":%d}",
            ok ? "true" : "false",
            sysCode == 0 ? "true" : "false", sysCode,
            appCode == 0 ? "true" : "false", appCode);
    return buf;
}

}  // namespace

int main() {
    signal(SIGPIPE, SIG_IGN);
    alarm(20);
    if (geteuid() != 0) {
        std::printf("{\"ok\":false,\"error\":\"root_required\"}\n");
        return 1;
    }
    std::string controlJson = probeKeymintControlSocket();
    std::string hatJson = probeKeymintHatNegative();
    std::string sensorsJson = probeSensorsHalBoundary();
    bool ok = controlJson.find("\"ok\":true") != std::string::npos &&
              hatJson.find("\"ok\":true") != std::string::npos &&
              sensorsJson.find("\"ok\":true") != std::string::npos;
    std::printf(
            "{\"ok\":%s,\"schema\":\"dev.xenoid.hal-privileged-probe/v1\","
            "\"keymintControl\":%s,\"keymintHat\":%s,\"sensorsHal\":%s}\n",
            ok ? "true" : "false",
            controlJson.c_str(),
            hatJson.c_str(),
            sensorsJson.c_str());
    return ok ? 0 : 1;
}
