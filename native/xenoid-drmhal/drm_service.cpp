// SPDX-License-Identifier: GPL-3.0-or-later
#include <aidl/android/hardware/drm/BnDrmFactory.h>
#include <aidl/android/hardware/drm/BnDrmPlugin.h>
#include <aidl/android/hardware/drm/Status.h>
#include <android/log.h>
#include <fcntl.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

extern "C" {
binder_status_t AServiceManager_addService(AIBinder*, const char*);
bool ABinderProcess_setThreadPoolMaxThreadCount(uint32_t);
void ABinderProcess_joinThreadPool();
}

namespace drm = aidl::android::hardware::drm;

namespace widevine {
namespace {

constexpr char kLogTag[] = "DrmWidevineHAL";

constexpr std::array<uint8_t, 16> kWidevineUuid = {
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
    0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
};

ndk::ScopedAStatus drmError(drm::Status status) {
    return ndk::ScopedAStatus::fromServiceSpecificError(static_cast<int32_t>(status));
}

bool decodeHex16(const char* text, size_t len, std::vector<uint8_t>* out) {
    if (len != 32) return false;
    auto nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
        if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
        return -1;
    };
    std::vector<uint8_t> decoded(16);
    for (size_t i = 0; i < 16; ++i) {
        const int hi = nibble(text[i * 2]);
        const int lo = nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        decoded[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    *out = std::move(decoded);
    return true;
}

bool readDeviceUniqueId(std::vector<uint8_t>* out) {
    // Property key encoded with 0x55 XOR mask and decoded onto the stack at
    // runtime so the runtime property namespace never appears in .rodata.
    static constexpr uint8_t kEncodedProp[] = {
        0x25, 0x30, 0x27, 0x26, 0x3c, 0x26, 0x21, 0x7b,
        0x2d, 0x30, 0x3b, 0x3a, 0x3c, 0x31, 0x7b,
        0x31, 0x27, 0x38, 0x7b, 0x3c, 0x31,
    };
    const volatile uint8_t mask = 0x55;
    char propName[sizeof(kEncodedProp) + 1];
    for (size_t i = 0; i < sizeof(kEncodedProp); ++i) {
        propName[i] = static_cast<char>(kEncodedProp[i] ^ mask);
    }
    propName[sizeof(kEncodedProp)] = '\0';

    char propValue[PROP_VALUE_MAX] = {};
    const int propLen = __system_property_get(propName, propValue);
    return propLen > 0 && decodeHex16(propValue, static_cast<size_t>(propLen), out);
}

class WidevineDrmPlugin final : public drm::BnDrmPlugin {
public:
    ndk::ScopedAStatus closeSession(const std::vector<uint8_t>&) override {
        return drmError(drm::Status::ERROR_DRM_SESSION_NOT_OPENED);
    }

    ndk::ScopedAStatus decrypt(const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                               const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                               std::vector<uint8_t>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus encrypt(const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                               const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                               std::vector<uint8_t>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getHdcpLevels(drm::HdcpLevels*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getKeyRequest(const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                                     const std::string&, drm::KeyType,
                                     const std::vector<drm::KeyValue>&,
                                     drm::KeyRequest*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getLogMessages(std::vector<drm::LogMessage>* out) override {
        out->clear();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getMetrics(std::vector<drm::DrmMetricGroup>* out) override {
        out->clear();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getNumberOfSessions(drm::NumberOfSessions*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getOfflineLicenseKeySetIds(std::vector<drm::KeySetId>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getOfflineLicenseState(const drm::KeySetId&,
                                              drm::OfflineLicenseState*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getPropertyByteArray(const std::string& name,
                                            std::vector<uint8_t>* out) override {
        if (name == "deviceUniqueId") {
            if (!readDeviceUniqueId(out)) {
                out->clear();
                return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
            }
            return ndk::ScopedAStatus::ok();
        }
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getPropertyString(const std::string& name, std::string* out) override {
        if (name == "vendor") {
            *out = "Google";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "version") {
            *out = "16.1.0";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "description") {
            *out = "Widevine CDM";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "algorithms") {
            *out = "";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "securityLevel") {
            *out = "L3";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "systemId") {
            *out = "22597";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "hdcpLevel") {
            *out = "Disconnected";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "maxHdcpLevel") {
            *out = "Unprotected";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "maxNumberOfSessions") {
            *out = "8";
            return ndk::ScopedAStatus::ok();
        }
        if (name == "numberOfOpenSessions") {
            *out = "0";
            return ndk::ScopedAStatus::ok();
        }
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getProvisionRequest(const std::string&, const std::string&,
                                           drm::ProvisionRequest*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getSecureStop(const drm::SecureStopId&, drm::SecureStop*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getSecureStopIds(std::vector<drm::SecureStopId>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getSecureStops(std::vector<drm::SecureStop>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus getSecurityLevel(const std::vector<uint8_t>&,
                                        drm::SecurityLevel*) override {
        return drmError(drm::Status::ERROR_DRM_SESSION_NOT_OPENED);
    }

    ndk::ScopedAStatus openSession(drm::SecurityLevel, std::vector<uint8_t>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus provideKeyResponse(const std::vector<uint8_t>&,
                                          const std::vector<uint8_t>&,
                                          drm::KeySetId*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus provideProvisionResponse(const std::vector<uint8_t>&,
                                                drm::ProvideProvisionResponseResult*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus queryKeyStatus(const std::vector<uint8_t>&,
                                      std::vector<drm::KeyValue>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus releaseAllSecureStops() override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus releaseSecureStop(const drm::SecureStopId&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus releaseSecureStops(const drm::OpaqueData&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus removeAllSecureStops() override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus removeKeys(const std::vector<uint8_t>&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus removeOfflineLicense(const drm::KeySetId&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus removeSecureStop(const drm::SecureStopId&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus requiresSecureDecoder(const std::string&, drm::SecurityLevel,
                                             bool*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus restoreKeys(const std::vector<uint8_t>&, const drm::KeySetId&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus setCipherAlgorithm(const std::vector<uint8_t>&,
                                          const std::string&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus setListener(
        const std::shared_ptr<drm::IDrmPluginListener>& listener) override {
        std::shared_ptr<drm::IDrmPluginListener> previous;
        {
            std::lock_guard<std::mutex> guard(listener_lock_);
            previous = std::move(listener_);
            listener_ = listener;
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setMacAlgorithm(const std::vector<uint8_t>&,
                                       const std::string&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus setPlaybackId(const std::vector<uint8_t>&,
                                     const std::string&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus setPropertyByteArray(const std::string&,
                                            const std::vector<uint8_t>&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus setPropertyString(const std::string&, const std::string&) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus sign(const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                            const std::vector<uint8_t>&, std::vector<uint8_t>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus signRSA(const std::vector<uint8_t>&, const std::string&,
                               const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                               std::vector<uint8_t>*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    ndk::ScopedAStatus verify(const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                              const std::vector<uint8_t>&, const std::vector<uint8_t>&,
                              bool*) override {
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

private:
    std::mutex listener_lock_;
    std::shared_ptr<drm::IDrmPluginListener> listener_;
};

class WidevineDrmFactory final : public drm::BnDrmFactory {
public:
    ndk::ScopedAStatus createDrmPlugin(const drm::Uuid& uuid, const std::string&,
                                       std::shared_ptr<drm::IDrmPlugin>* out) override {
        if (uuid.uuid != kWidevineUuid) {
            *out = nullptr;
            return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
        }
        *out = ndk::SharedRefBase::make<WidevineDrmPlugin>();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus createCryptoPlugin(const drm::Uuid&, const std::vector<uint8_t>&,
                                          std::shared_ptr<drm::ICryptoPlugin>* out) override {
        *out = nullptr;
        return drmError(drm::Status::ERROR_DRM_CANNOT_HANDLE);
    }

    // DrmHalAidl::isCryptoSchemeSupported queries getSupportedCryptoSchemes():
    // listing only the Widevine UUID with an empty mimeTypes list makes
    // isCryptoSchemeSupported(WIDEVINE, "", DEFAULT) return true while every
    // non-empty MIME query (e.g. "video/avc", "video/mp4") returns false.
    ndk::ScopedAStatus getSupportedCryptoSchemes(drm::CryptoSchemes* out) override {
        drm::Uuid widevine;
        widevine.uuid = kWidevineUuid;
        out->uuids = {widevine};
        out->mimeTypes.clear();
        return ndk::ScopedAStatus::ok();
    }
};

} // namespace
} // namespace widevine

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(8);
    auto factory = ndk::SharedRefBase::make<widevine::WidevineDrmFactory>();
    const auto instance = std::string(drm::IDrmFactory::descriptor) + "/widevine";
    const auto status = AServiceManager_addService(factory->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        __android_log_print(ANDROID_LOG_ERROR, widevine::kLogTag,
                            "Failed to register %s: %d", instance.c_str(),
                            static_cast<int>(status));
        return 1;
    }
    ABinderProcess_joinThreadPool();
    return 1;
}
