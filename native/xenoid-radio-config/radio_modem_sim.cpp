#include "radio_aidl_hal.hpp"

#include <aidl/android/hardware/radio/RadioAccessFamily.h>
#include <aidl/android/hardware/radio/RadioIndicationType.h>
#include <aidl/android/hardware/radio/RadioTechnology.h>
#include <aidl/android/hardware/radio/modem/ActivityStatsInfo.h>
#include <aidl/android/hardware/radio/modem/HardwareConfig.h>
#include <aidl/android/hardware/radio/modem/HardwareConfigModem.h>
#include <aidl/android/hardware/radio/modem/HardwareConfigSim.h>
#include <aidl/android/hardware/radio/modem/RadioCapability.h>
#include <aidl/android/hardware/radio/modem/RadioState.h>
#include <aidl/android/hardware/radio/sim/AppStatus.h>
#include <aidl/android/hardware/radio/sim/CardStatus.h>
#include <aidl/android/hardware/radio/sim/CarrierRestrictions.h>
#include <aidl/android/hardware/radio/sim/CdmaSubscriptionSource.h>
#include <aidl/android/hardware/radio/sim/IccIoResult.h>
#include <aidl/android/hardware/radio/sim/PersoSubstate.h>
#include <aidl/android/hardware/radio/sim/PhonebookCapacity.h>
#include <aidl/android/hardware/radio/sim/PinState.h>
#include <aidl/android/hardware/radio/sim/SimLockMultiSimPolicy.h>

#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <sys/system_properties.h>
#include <thread>
#include <utility>
#include <vector>

namespace xenoid::radio_hal {

namespace radio = aidl::android::hardware::radio;
namespace modem = aidl::android::hardware::radio::modem;
namespace sim = aidl::android::hardware::radio::sim;

namespace {

std::string getSystemProperty(const char* name, const char* fallback) {
    char value[PROP_VALUE_MAX] = {};
    if (__system_property_get(name, value) > 0 && value[0] != '\0') {
        return std::string(value);
    }
    return std::string(fallback);
}

std::string bytesToHex(const uint8_t* input, size_t length) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string output;
    output.resize(length * 2);
    for (size_t i = 0; i < length; ++i) {
        output[i * 2] = kDigits[input[i] >> 4];
        output[i * 2 + 1] = kDigits[input[i] & 0x0f];
    }
    return output;
}

uint8_t bcdPair(char low, char high) {
    uint8_t left = static_cast<uint8_t>(low - '0');
    uint8_t right = high ? static_cast<uint8_t>(high - '0') : 0x0f;
    return static_cast<uint8_t>(left | (right << 4));
}

bool simFileIsLinearFixed(int fileId) {
    return fileId == 0x6f40;
}

size_t simFileData(const RadioProfile& profile, int fileId, uint8_t* raw, size_t capacity) {
    if (capacity < 64) return 0;
    size_t length = 0;
    std::memset(raw, 0xff, capacity);
    if (fileId == 0x2fe2) {
        length = std::strlen(profile.iccid) / 2;
        for (size_t i = 0; i < length; ++i) {
            raw[i] = bcdPair(profile.iccid[i * 2], profile.iccid[i * 2 + 1]);
        }
    } else if (fileId == 0x6f07) {
        raw[0] = 8;
        raw[1] = static_cast<uint8_t>(((profile.imsi[0] - '0') << 4) | 1);
        length = 9;
        for (size_t i = 1; i < 8; ++i) {
            size_t digit = 1 + (i - 1) * 2;
            raw[i + 1] = bcdPair(profile.imsi[digit], profile.imsi[digit + 1]);
        }
    } else if (fileId == 0x6fad) {
        raw[0] = 0;
        raw[1] = 0;
        raw[2] = 0;
        raw[3] = static_cast<uint8_t>(std::strlen(profile.mnc));
        length = 4;
    } else if (fileId == 0x6f46) {
        raw[0] = 0;
        length = 17;
        size_t name = std::strlen(profile.carrier);
        if (name > 16) name = 16;
        std::memcpy(raw + 1, profile.carrier, name);
    } else if (fileId == 0x6f40) {
        length = 32;
        const char* digits = profile.msisdn + 1;
        size_t count = std::strlen(digits);
        size_t bytes = (count + 1) / 2;
        raw[18] = static_cast<uint8_t>(bytes + 1);
        raw[19] = 0x91;
        for (size_t i = 0; i < bytes && 20 + i < 30; ++i) {
            raw[20 + i] = bcdPair(digits[i * 2], i * 2 + 1 < count ? digits[i * 2 + 1] : 0);
        }
    }
    return length;
}

size_t simFileMetadata(const RadioProfile& profile, int fileId, uint8_t* raw, size_t capacity) {
    uint8_t contents[64];
    size_t length = simFileData(profile, fileId, contents, sizeof(contents));
    if (!length || capacity < 15) return 0;
    std::memset(raw, 0, 15);
    raw[2] = static_cast<uint8_t>(length >> 8);
    raw[3] = static_cast<uint8_t>(length);
    raw[6] = 4;
    raw[13] = simFileIsLinearFixed(fileId) ? 1 : 0;
    raw[14] = simFileIsLinearFixed(fileId) ? static_cast<uint8_t>(length) : 0;
    return 15;
}

class RadioModemService final : public modem::BnRadioModem {
public:
    explicit RadioModemService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<modem::IRadioModemResponse>& response,
            const std::shared_ptr<modem::IRadioModemIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response_ = response;
        }
        hub_->setModemIndication(indication);

        auto hub = hub_;
        std::thread([hub, indication]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            indication->rilConnected(radio::RadioIndicationType::UNSOLICITED);
            indication->radioStateChanged(
                    radio::RadioIndicationType::UNSOLICITED,
                    hub->state().radioOn() ? modem::RadioState::ON : modem::RadioState::OFF);
        }).detach();
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus enableModem(int32_t serial, bool on) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->setEnabled(RadioSwitch::Modem, on);
        return response->enableModemResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getBasebandVersion(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        std::string version =
                getSystemProperty("gsm.version.baseband", "g5300g-230605-230621-B-10346107");
        return response->getBasebandVersionResponse(responseInfo(serial), version);
    }

    ::ndk::ScopedAStatus getDeviceIdentity(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        std::string imei = getSystemProperty("persist.xenoid.radio.imei", "356938035643809");
        std::string imeisv = getSystemProperty("persist.xenoid.radio.imeisv", "01");
        return response->getDeviceIdentityResponse(responseInfo(serial), imei, imeisv, "", "");
    }

    ::ndk::ScopedAStatus getHardwareConfig(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();

        modem::HardwareConfigModem modemInfo{};
        modemInfo.rilModel = 0;
        modemInfo.rat = radio::RadioTechnology::LTE;
        modemInfo.maxVoiceCalls = 1;
        modemInfo.maxDataCalls = 1;
        modemInfo.maxStandby = 1;

        modem::HardwareConfig modemConfig{};
        modemConfig.type = modem::HardwareConfig::TYPE_MODEM;
        modemConfig.uuid = "xenoid.lm0";
        modemConfig.state = hub_->state().modemEnabled
                ? modem::HardwareConfig::STATE_ENABLED : modem::HardwareConfig::STATE_DISABLED;
        modemConfig.modem = {modemInfo};

        modem::HardwareConfigSim simInfo{};
        simInfo.modemUuid = "xenoid.lm0";

        modem::HardwareConfig simConfig{};
        simConfig.type = modem::HardwareConfig::TYPE_SIM;
        simConfig.uuid = "xenoid.sim0";
        simConfig.state = modem::HardwareConfig::STATE_ENABLED;
        simConfig.sim = {simInfo};

        return response->getHardwareConfigResponse(
                responseInfo(serial), {modemConfig, simConfig});
    }

    ::ndk::ScopedAStatus getModemActivityInfo(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        modem::ActivityStatsInfo info{};
        return response->getModemActivityInfoResponse(responseInfo(serial), info);
    }

    ::ndk::ScopedAStatus getModemStackStatus(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getModemStackStatusResponse(
                responseInfo(serial), hub_->state().modemEnabled);
    }

    ::ndk::ScopedAStatus getRadioCapability(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        modem::RadioCapability rc{};
        rc.session = 0;
        rc.phase = modem::RadioCapability::PHASE_CONFIGURED;
        rc.raf = static_cast<int32_t>(radio::RadioAccessFamily::LTE);
        rc.logicalModemUuid = "xenoid.lm0";
        rc.status = modem::RadioCapability::STATUS_SUCCESS;
        return response->getRadioCapabilityResponse(responseInfo(serial), rc);
    }

    ::ndk::ScopedAStatus setRadioCapability(
            int32_t serial, const modem::RadioCapability& inRc) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        modem::RadioCapability rc = inRc;
        rc.status = modem::RadioCapability::STATUS_FAIL;
        return response->setRadioCapabilityResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), rc);
    }

    ::ndk::ScopedAStatus setRadioPower(
            int32_t serial, bool powerOn, bool /*forEmergencyCall*/,
            bool /*preferredForEmergencyCall*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->setEnabled(RadioSwitch::Power, powerOn);
        return response->setRadioPowerResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus sendDeviceState(
            int32_t serial, modem::DeviceStateType /*deviceStateType*/, bool /*state*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendDeviceStateResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus requestShutdown(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->setEnabled(RadioSwitch::Power, false);
        return response->requestShutdownResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus nvResetConfig(
            int32_t serial, modem::ResetNvType /*resetType*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->nvResetConfigResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus nvReadItem(int32_t serial, modem::NvItem /*itemId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->nvReadItemResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), "");
    }

    ::ndk::ScopedAStatus nvWriteCdmaPrl(
            int32_t serial, const std::vector<uint8_t>& /*prl*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->nvWriteCdmaPrlResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus nvWriteItem(
            int32_t serial, const modem::NvWriteItem& /*item*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->nvWriteItemResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

private:
    std::shared_ptr<modem::IRadioModemResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<modem::IRadioModemResponse> response_;
};

class RadioSimService final : public sim::BnRadioSim {
public:
    explicit RadioSimService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<sim::IRadioSimResponse>& response,
            const std::shared_ptr<sim::IRadioSimIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response_ = response;
        }
        hub_->setSimIndication(indication);

        std::thread([indication]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(120));
            indication->simStatusChanged(radio::RadioIndicationType::UNSOLICITED);
        }).detach();
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getIccCardStatus(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();

        sim::AppStatus app{};
        app.appType = sim::AppStatus::APP_TYPE_USIM;
        app.appState = sim::AppStatus::APP_STATE_READY;
        app.persoSubstate = sim::PersoSubstate::READY;
        app.aidPtr = "A0000000871002FF86FFFF89FFFFFFFF";
        app.appLabelPtr = profile.carrier;
        app.pin1Replaced = false;
        app.pin1 = sim::PinState::DISABLED;
        app.pin2 = sim::PinState::DISABLED;

        sim::CardStatus status{};
        status.cardState = sim::CardStatus::STATE_PRESENT;
        status.universalPinState = sim::PinState::DISABLED;
        status.gsmUmtsSubscriptionAppIndex = 0;
        status.cdmaSubscriptionAppIndex = -1;
        status.imsSubscriptionAppIndex = -1;
        status.applications = {std::move(app)};
        status.atr = "3B9F96801FC7A0231200000000000000";
        status.iccid = profile.iccid;
        status.eid = "";
        status.slotMap.physicalSlotId = 0;
        status.slotMap.portId = 0;
        return response->getIccCardStatusResponse(responseInfo(serial), status);
    }

    ::ndk::ScopedAStatus getImsiForApp(int32_t serial, const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();
        return response->getImsiForAppResponse(responseInfo(serial), profile.imsi);
    }

    ::ndk::ScopedAStatus iccIoForApp(int32_t serial, const sim::IccIo& iccIo) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();

        uint8_t raw[64];
        size_t rawLength = 0;
        if (iccIo.command == 0xc0) {
            rawLength = simFileMetadata(profile, iccIo.fileId, raw, sizeof(raw));
        } else if (iccIo.command == 0xb0 && !simFileIsLinearFixed(iccIo.fileId)) {
            rawLength = simFileData(profile, iccIo.fileId, raw, sizeof(raw));
            size_t offset = (static_cast<size_t>(iccIo.p1 & 0xff) << 8)
                    | static_cast<size_t>(iccIo.p2 & 0xff);
            if (offset > rawLength) {
                rawLength = 0;
            } else {
                rawLength -= offset;
                std::memmove(raw, raw + offset, rawLength);
            }
            if (iccIo.p3 > 0 && static_cast<size_t>(iccIo.p3) < rawLength) {
                rawLength = static_cast<size_t>(iccIo.p3);
            }
        } else if (iccIo.command == 0xb2 && simFileIsLinearFixed(iccIo.fileId)
                && iccIo.p1 == 1 && iccIo.p2 == 4) {
            rawLength = simFileData(profile, iccIo.fileId, raw, sizeof(raw));
            if (iccIo.p3 > 0 && static_cast<size_t>(iccIo.p3) < rawLength) {
                rawLength = static_cast<size_t>(iccIo.p3);
            }
        }

        if (!rawLength) {
            sim::IccIoResult empty{};
            return response->iccIoForAppResponse(
                    responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), empty);
        }

        sim::IccIoResult result{};
        result.sw1 = 0x90;
        result.sw2 = 0x00;
        result.simResponse = bytesToHex(raw, rawLength);
        return response->iccIoForAppResponse(responseInfo(serial), result);
    }

    ::ndk::ScopedAStatus getFacilityLockForApp(
            int32_t serial, const std::string& /*facility*/, const std::string& /*password*/,
            int32_t /*serviceClass*/, const std::string& /*appId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getFacilityLockForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus supplyIccPinForApp(
            int32_t serial, const std::string& /*pin*/, const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplyIccPinForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), -1);
    }

    ::ndk::ScopedAStatus supplyIccPukForApp(
            int32_t serial, const std::string& /*puk*/, const std::string& /*pin*/,
            const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplyIccPukForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), -1);
    }

    ::ndk::ScopedAStatus setFacilityLockForApp(
            int32_t serial, const std::string& /*facility*/, bool /*lockState*/,
            const std::string& /*password*/, int32_t /*serviceClass*/,
            const std::string& /*appId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setFacilityLockForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), -1);
    }

    ::ndk::ScopedAStatus getAllowedCarriers(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        sim::CarrierRestrictions restrictions{};
        restrictions.allowedCarriersPrioritized = true;
        return response->getAllowedCarriersResponse(
                responseInfo(serial), restrictions,
                sim::SimLockMultiSimPolicy::NO_MULTISIM_POLICY);
    }

    ::ndk::ScopedAStatus areUiccApplicationsEnabled(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->areUiccApplicationsEnabledResponse(
                responseInfo(serial), hub_->state().uiccAppsEnabled);
    }

    ::ndk::ScopedAStatus enableUiccApplications(int32_t serial, bool enable) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->setEnabled(RadioSwitch::UiccApplications, enable);
        return response->enableUiccApplicationsResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setSimCardPower(
            int32_t serial, sim::CardPowerState /*powerUp*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setSimCardPowerResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus reportStkServiceIsRunning(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->reportStkServiceIsRunningResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus changeIccPin2ForApp(
            int32_t serial, const std::string& /*oldPin2*/, const std::string& /*newPin2*/,
            const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->changeIccPin2ForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus changeIccPinForApp(
            int32_t serial, const std::string& /*oldPin*/, const std::string& /*newPin*/,
            const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->changeIccPinForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus getCdmaSubscription(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCdmaSubscriptionResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                "", "", "", "", "");
    }

    ::ndk::ScopedAStatus getCdmaSubscriptionSource(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCdmaSubscriptionSourceResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::CdmaSubscriptionSource::RUIM_SIM);
    }

    ::ndk::ScopedAStatus getSimPhonebookCapacity(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getSimPhonebookCapacityResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::PhonebookCapacity{});
    }

    ::ndk::ScopedAStatus getSimPhonebookRecords(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getSimPhonebookRecordsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus iccCloseLogicalChannel(int32_t serial, int32_t /*channelId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->iccCloseLogicalChannelResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus iccOpenLogicalChannel(
            int32_t serial, const std::string& /*aid*/, int32_t /*p2*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->iccOpenLogicalChannelResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), -1, {});
    }

    ::ndk::ScopedAStatus iccTransmitApduBasicChannel(
            int32_t serial, const sim::SimApdu& /*message*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->iccTransmitApduBasicChannelResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::IccIoResult{});
    }

    ::ndk::ScopedAStatus iccTransmitApduLogicalChannel(
            int32_t serial, const sim::SimApdu& /*message*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->iccTransmitApduLogicalChannelResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::IccIoResult{});
    }

    ::ndk::ScopedAStatus requestIccSimAuthentication(
            int32_t serial, int32_t /*authContext*/, const std::string& /*authData*/,
            const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->requestIccSimAuthenticationResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::IccIoResult{});
    }

    ::ndk::ScopedAStatus sendEnvelope(
            int32_t serial, const std::string& /*contents*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendEnvelopeResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), "");
    }

    ::ndk::ScopedAStatus sendEnvelopeWithStatus(
            int32_t serial, const std::string& /*contents*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendEnvelopeWithStatusResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                sim::IccIoResult{});
    }

    ::ndk::ScopedAStatus sendTerminalResponseToSim(
            int32_t serial, const std::string& /*contents*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendTerminalResponseToSimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setAllowedCarriers(
            int32_t serial, const sim::CarrierRestrictions& /*carriers*/,
            sim::SimLockMultiSimPolicy /*multiSimPolicy*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setAllowedCarriersResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCarrierInfoForImsiEncryption(
            int32_t serial, const sim::ImsiEncryptionInfo& /*imsiEncryptionInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCarrierInfoForImsiEncryptionResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCdmaSubscriptionSource(
            int32_t serial, sim::CdmaSubscriptionSource /*cdmaSub*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCdmaSubscriptionSourceResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setUiccSubscription(
            int32_t serial, const sim::SelectUiccSub& /*uiccSub*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setUiccSubscriptionResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus supplyIccPin2ForApp(
            int32_t serial, const std::string& /*pin2*/, const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplyIccPin2ForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus supplyIccPuk2ForApp(
            int32_t serial, const std::string& /*puk2*/, const std::string& /*pin2*/,
            const std::string& /*aid*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplyIccPuk2ForAppResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus supplySimDepersonalization(
            int32_t serial, sim::PersoSubstate persoType,
            const std::string& /*controlKey*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplySimDepersonalizationResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), persoType, 0);
    }

    ::ndk::ScopedAStatus updateSimPhonebookRecords(
            int32_t serial, const sim::PhonebookRecordInfo& /*recordInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->updateSimPhonebookRecordsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

private:
    std::shared_ptr<sim::IRadioSimResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<sim::IRadioSimResponse> response_;
};

}  // namespace

std::shared_ptr<modem::BnRadioModem> makeRadioModemService(std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioModemService>(std::move(hub));
}

std::shared_ptr<sim::BnRadioSim> makeRadioSimService(std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioSimService>(std::move(hub));
}

}  // namespace xenoid::radio_hal
