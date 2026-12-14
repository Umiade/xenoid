#pragma once

#include <aidl/android/hardware/radio/RadioError.h>
#include <aidl/android/hardware/radio/RadioResponseInfo.h>
#include <aidl/android/hardware/radio/data/BnRadioData.h>
#include <aidl/android/hardware/radio/data/IRadioDataIndication.h>
#include <aidl/android/hardware/radio/messaging/BnRadioMessaging.h>
#include <aidl/android/hardware/radio/modem/BnRadioModem.h>
#include <aidl/android/hardware/radio/modem/IRadioModemIndication.h>
#include <aidl/android/hardware/radio/network/BnRadioNetwork.h>
#include <aidl/android/hardware/radio/network/CellIdentityLte.h>
#include <aidl/android/hardware/radio/network/CellInfo.h>
#include <aidl/android/hardware/radio/network/IRadioNetworkIndication.h>
#include <aidl/android/hardware/radio/network/LteSignalStrength.h>
#include <aidl/android/hardware/radio/network/SignalStrength.h>
#include <aidl/android/hardware/radio/sim/BnRadioSim.h>
#include <aidl/android/hardware/radio/sim/IRadioSimIndication.h>
#include <aidl/android/hardware/radio/voice/BnRadioVoice.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <vector>

namespace xenoid::radio_hal {

constexpr const char* kLogTag = "xenoid-radio-config";

struct RadioProfile {
    char mcc[4], mnc[4], imsi[16], iccid[21], msisdn[17];
    char carrier[129], apn[129], locales[129], timezone[129], digest[65];
    uint32_t tac, eci, pci, earfcn, band, cqi, timingAdvance, bandwidthKhz;
    int32_t rsrp, rsrq, rssnr;
};

class ProfileStore {
public:
    ProfileStore();

    // Returns the active cellular profile, dynamically reloading profile.v1 when
    // its stat metadata changes and falling back to the bootstrap profile if
    // unavailable or invalid. A caller supplying changed consumes the pending
    // digest/ICCID notification; ordinary reads never consume it.
    RadioProfile current(bool* changed = nullptr);

    static bool loadStagedIccid(std::string* iccId);
    static void bootstrapProfile(RadioProfile* output);

private:
    std::mutex mutex_;
    RadioProfile cached_{};
    bool initialized_ = false;
    bool hasStaged_ = false;
    dev_t lastDev_ = 0;
    ino_t lastIno_ = 0;
    off_t lastSize_ = 0;
    time_t lastMtimeSec_ = 0;
    long lastMtimeNsec_ = 0;
    std::string lastSignature_;
    bool changePending_ = false;
};

void logProfileFallbackOnce();

aidl::android::hardware::radio::RadioResponseInfo responseInfo(
        int32_t serial,
        aidl::android::hardware::radio::RadioError error =
                aidl::android::hardware::radio::RadioError::NONE);

::ndk::ScopedAStatus notReady();

aidl::android::hardware::radio::network::CellIdentityLte buildCellIdentityLte(
        const RadioProfile& profile);
aidl::android::hardware::radio::network::LteSignalStrength buildLteSignalStrength(
        const RadioProfile& profile);
aidl::android::hardware::radio::network::SignalStrength buildSignalStrength(
        const RadioProfile& profile);
std::vector<aidl::android::hardware::radio::network::CellInfo> buildCellInfoList(
        const RadioProfile& profile);

struct RadioServiceState {
    bool radioPowerOn = true;
    bool modemEnabled = true;
    bool uiccAppsEnabled = true;
    bool dataAllowed = true;
    bool dataCallActive = true;
    int32_t pduSessionId = 0;

    bool radioOn() const { return radioPowerOn && modemEnabled; }
    bool registered() const { return radioOn() && uiccAppsEnabled; }
    bool dataPermitted() const { return registered() && dataAllowed; }
    bool dataActive() const { return dataPermitted() && dataCallActive; }
};

enum class RadioSwitch { Power, Modem, UiccApplications, Data };

class RadioAidlHub {
public:
    ProfileStore profileStore;
    RadioServiceState state();
    void setEnabled(RadioSwitch which, bool enabled);
    bool activateDataCall(int32_t pduSessionId);
    void deactivateDataCall();

    void setModemIndication(
            std::shared_ptr<aidl::android::hardware::radio::modem::IRadioModemIndication> ind);
    void setSimIndication(
            std::shared_ptr<aidl::android::hardware::radio::sim::IRadioSimIndication> ind);
    void setNetworkIndication(
            std::shared_ptr<aidl::android::hardware::radio::network::IRadioNetworkIndication> ind);
    void setDataIndication(
            std::shared_ptr<aidl::android::hardware::radio::data::IRadioDataIndication> ind);

    std::shared_ptr<aidl::android::hardware::radio::modem::IRadioModemIndication>
    modemIndication();
    std::shared_ptr<aidl::android::hardware::radio::sim::IRadioSimIndication> simIndication();
    std::shared_ptr<aidl::android::hardware::radio::network::IRadioNetworkIndication>
    networkIndication();
    std::shared_ptr<aidl::android::hardware::radio::data::IRadioDataIndication> dataIndication();

    void emitCellInfoList(const RadioProfile& profile);
    void emitNetworkUpdated(const RadioProfile& profile);
    void emitProfileUpdated(const RadioProfile& profile);

private:
    std::mutex mutex_;
    RadioServiceState state_;
    std::shared_ptr<aidl::android::hardware::radio::modem::IRadioModemIndication> modemInd_;
    std::shared_ptr<aidl::android::hardware::radio::sim::IRadioSimIndication> simInd_;
    std::shared_ptr<aidl::android::hardware::radio::network::IRadioNetworkIndication> networkInd_;
    std::shared_ptr<aidl::android::hardware::radio::data::IRadioDataIndication> dataInd_;
};

std::shared_ptr<aidl::android::hardware::radio::modem::BnRadioModem> makeRadioModemService(
        std::shared_ptr<RadioAidlHub> hub);
std::shared_ptr<aidl::android::hardware::radio::sim::BnRadioSim> makeRadioSimService(
        std::shared_ptr<RadioAidlHub> hub);
std::shared_ptr<aidl::android::hardware::radio::network::BnRadioNetwork> makeRadioNetworkService(
        std::shared_ptr<RadioAidlHub> hub);
std::shared_ptr<aidl::android::hardware::radio::data::BnRadioData> makeRadioDataService(
        std::shared_ptr<RadioAidlHub> hub);
std::shared_ptr<aidl::android::hardware::radio::voice::BnRadioVoice> makeRadioVoiceService(
        std::shared_ptr<RadioAidlHub> hub);
std::shared_ptr<aidl::android::hardware::radio::messaging::BnRadioMessaging>
makeRadioMessagingService(std::shared_ptr<RadioAidlHub> hub);

struct RadioAidlServices {
    std::shared_ptr<RadioAidlHub> hub;
    std::shared_ptr<aidl::android::hardware::radio::modem::BnRadioModem> modem;
    std::shared_ptr<aidl::android::hardware::radio::sim::BnRadioSim> sim;
    std::shared_ptr<aidl::android::hardware::radio::network::BnRadioNetwork> network;
    std::shared_ptr<aidl::android::hardware::radio::data::BnRadioData> data;
    std::shared_ptr<aidl::android::hardware::radio::voice::BnRadioVoice> voice;
    std::shared_ptr<aidl::android::hardware::radio::messaging::BnRadioMessaging> messaging;
};

bool registerRadioAidlServices(RadioAidlServices* out);

}  // namespace xenoid::radio_hal
