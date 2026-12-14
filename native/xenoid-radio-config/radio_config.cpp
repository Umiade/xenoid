#include "radio_aidl_hal.hpp"

#include <aidl/android/hardware/radio/RadioError.h>
#include <aidl/android/hardware/radio/config/BnRadioConfig.h>
#include <aidl/android/hardware/radio/config/IRadioConfigIndication.h>
#include <aidl/android/hardware/radio/config/IRadioConfigResponse.h>
#include <aidl/android/hardware/radio/config/PhoneCapability.h>
#include <aidl/android/hardware/radio/config/SimPortInfo.h>
#include <aidl/android/hardware/radio/config/SimSlotStatus.h>
#include <aidl/android/hardware/radio/config/SlotPortMapping.h>
#include <android/log.h>

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <sys/system_properties.h>
#include <vector>

extern "C" {
binder_status_t AServiceManager_addService(AIBinder*, const char*);
void ABinderProcess_setThreadPoolMaxThreadCount(uint32_t);
void ABinderProcess_startThreadPool(void);
void ABinderProcess_joinThreadPool(void);
}

namespace radio = aidl::android::hardware::radio;
namespace config = aidl::android::hardware::radio::config;
using xenoid::radio_hal::kLogTag;
using xenoid::radio_hal::logProfileFallbackOnce;
using xenoid::radio_hal::notReady;
using xenoid::radio_hal::ProfileStore;
using xenoid::radio_hal::RadioAidlServices;
using xenoid::radio_hal::RadioProfile;
using xenoid::radio_hal::registerRadioAidlServices;
using xenoid::radio_hal::responseInfo;

namespace {

int readSdkVersion() {
    char value[PROP_VALUE_MAX] = {};
    if (__system_property_get("ro.build.version.sdk", value) <= 0) {
        return 0;
    }
    return std::atoi(value);
}

class RadioConfigService final : public config::BnRadioConfig {
public:
    explicit RadioConfigService(bool fallbackToBootstrapIccid)
            : fallbackToBootstrapIccid_(fallbackToBootstrapIccid) {}

    ::ndk::ScopedAStatus getHalDeviceCapabilities(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getHalDeviceCapabilitiesResponse(responseInfo(serial), false);
    }

    ::ndk::ScopedAStatus getNumOfLiveModems(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getNumOfLiveModemsResponse(responseInfo(serial), 1);
    }

    ::ndk::ScopedAStatus getPhoneCapability(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        config::PhoneCapability capability;
        capability.maxActiveData = 1;
        capability.maxActiveInternetData = 1;
        capability.isInternetLingeringSupported = false;
        capability.logicalModemIds = {0};
        return response->getPhoneCapabilityResponse(responseInfo(serial), capability);
    }

    ::ndk::ScopedAStatus getSimSlotsStatus(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        config::SimPortInfo port;
        // The legacy RIL encodes this same staged ICCID into EF 0x2fe2; decoding
        // that EF's swapped-nibble BCD yields this byte-identical ASCII value.
        if (!ProfileStore::loadStagedIccid(&port.iccId)) {
            logProfileFallbackOnce();
            if (fallbackToBootstrapIccid_) {
                RadioProfile fallback{};
                ProfileStore::bootstrapProfile(&fallback);
                port.iccId = fallback.iccid;
            }
        }
        port.logicalSlotId = 0;
        port.portActive = true;
        config::SimSlotStatus slot;
        slot.cardState = 1;
        slot.atr = "3B9F96801FC7A0231200000000000000";
        slot.eid = "";
        slot.portInfo = {port};
        return response->getSimSlotsStatusResponse(responseInfo(serial), {slot});
    }

    ::ndk::ScopedAStatus setNumOfLiveModems(int32_t serial, int8_t number) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        radio::RadioError error = number == 1 ? radio::RadioError::NONE : radio::RadioError::INVALID_ARGUMENTS;
        return response->setNumOfLiveModemsResponse(responseInfo(serial, error));
    }

    ::ndk::ScopedAStatus setPreferredDataModem(int32_t serial, int8_t modemId) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        radio::RadioError error = modemId == 0 ? radio::RadioError::NONE : radio::RadioError::INVALID_ARGUMENTS;
        return response->setPreferredDataModemResponse(responseInfo(serial, error));
    }

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<config::IRadioConfigResponse>& response,
            const std::shared_ptr<config::IRadioConfigIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = response;
        indication_ = indication;
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus setSimSlotsMapping(
            int32_t serial, const std::vector<config::SlotPortMapping>& mapping) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        bool valid = mapping.size() == 1 && mapping[0].physicalSlotId == 0 && mapping[0].portId == 0;
        radio::RadioError error = valid ? radio::RadioError::NONE : radio::RadioError::INVALID_ARGUMENTS;
        return response->setSimSlotsMappingResponse(responseInfo(serial, error));
    }

private:
    std::shared_ptr<config::IRadioConfigResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    bool fallbackToBootstrapIccid_ = false;
    std::mutex mutex_;
    std::shared_ptr<config::IRadioConfigResponse> response_;
    std::shared_ptr<config::IRadioConfigIndication> indication_;
};
}  // namespace

int main() {
    int sdk = readSdkVersion();
    bool enableAidlRadio = sdk >= 34;

    ABinderProcess_setThreadPoolMaxThreadCount(enableAidlRadio ? 4 : 1);
    if (enableAidlRadio) {
        ABinderProcess_startThreadPool();
    }

    auto service = ndk::SharedRefBase::make<RadioConfigService>(enableAidlRadio);
    std::string instance = std::string(config::IRadioConfig::descriptor) + "/default";
    binder_status_t status = AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "registration failed: %d", status);
        return 1;
    }
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "registered %s", instance.c_str());

    RadioAidlServices aidlServices;
    if (enableAidlRadio) {
        if (!registerRadioAidlServices(&aidlServices)) {
            return 1;
        }
    }

    ABinderProcess_joinThreadPool();
    return 1;
}
