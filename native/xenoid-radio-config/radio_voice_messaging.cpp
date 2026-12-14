#include "radio_aidl_hal.hpp"

#include <aidl/android/hardware/radio/messaging/SendSmsResult.h>
#include <aidl/android/hardware/radio/voice/ClipStatus.h>
#include <aidl/android/hardware/radio/voice/LastCallFailCause.h>
#include <aidl/android/hardware/radio/voice/LastCallFailCauseInfo.h>
#include <aidl/android/hardware/radio/voice/TtyMode.h>

#include <atomic>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace xenoid::radio_hal {

namespace radio = aidl::android::hardware::radio;
namespace messaging = aidl::android::hardware::radio::messaging;
namespace voice = aidl::android::hardware::radio::voice;

namespace {

class RadioVoiceService final : public voice::BnRadioVoice {
public:
    explicit RadioVoiceService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<voice::IRadioVoiceResponse>& response,
            const std::shared_ptr<voice::IRadioVoiceIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = response;
        indication_ = indication;
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getCurrentCalls(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCurrentCallsResponse(responseInfo(serial), {});
    }

    ::ndk::ScopedAStatus getMute(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getMuteResponse(responseInfo(serial), muted_.load());
    }

    ::ndk::ScopedAStatus setMute(int32_t serial, bool enable) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        muted_.store(enable);
        return response->setMuteResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getClip(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getClipResponse(responseInfo(serial), voice::ClipStatus::UNKNOWN);
    }

    ::ndk::ScopedAStatus getClir(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getClirResponse(responseInfo(serial), 0, 0);
    }

    ::ndk::ScopedAStatus getCallWaiting(int32_t serial, int32_t /*serviceClass*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCallWaitingResponse(responseInfo(serial), false, 0);
    }

    ::ndk::ScopedAStatus getCallForwardStatus(
            int32_t serial, const voice::CallForwardInfo& /*callInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCallForwardStatusResponse(responseInfo(serial), {});
    }

    ::ndk::ScopedAStatus getLastCallFailCause(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        voice::LastCallFailCauseInfo info{};
        info.causeCode = voice::LastCallFailCause::NORMAL_UNSPECIFIED;
        info.vendorCause = "";
        return response->getLastCallFailCauseResponse(responseInfo(serial), info);
    }

    ::ndk::ScopedAStatus getTtyMode(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getTtyModeResponse(responseInfo(serial), ttyMode_.load());
    }

    ::ndk::ScopedAStatus setTtyMode(int32_t serial, voice::TtyMode mode) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        ttyMode_.store(mode);
        return response->setTtyModeResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setPreferredVoicePrivacy(int32_t serial, bool /*enable*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setPreferredVoicePrivacyResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus isVoNrEnabled(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->isVoNrEnabledResponse(responseInfo(serial), false);
    }

    ::ndk::ScopedAStatus setVoNrEnabled(int32_t serial, bool /*enable*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setVoNrEnabledResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus acceptCall(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->acceptCallResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus cancelPendingUssd(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->cancelPendingUssdResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus conference(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->conferenceResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus dial(int32_t serial, const voice::Dial& /*dialInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->dialResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus emergencyDial(
            int32_t serial, const voice::Dial& /*dialInfo*/, int32_t /*categories*/,
            const std::vector<std::string>& /*urns*/, voice::EmergencyCallRouting /*routing*/,
            bool /*hasKnownUserIntentEmergency*/, bool /*isTesting*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->emergencyDialResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus exitEmergencyCallbackMode(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->exitEmergencyCallbackModeResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus explicitCallTransfer(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->explicitCallTransferResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus getPreferredVoicePrivacy(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getPreferredVoicePrivacyResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), false);
    }

    ::ndk::ScopedAStatus handleStkCallSetupRequestFromSim(
            int32_t serial, bool /*accept*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->handleStkCallSetupRequestFromSimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus hangup(int32_t serial, int32_t /*gsmIndex*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->hangupConnectionResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus hangupForegroundResumeBackground(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->hangupForegroundResumeBackgroundResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus hangupWaitingOrBackground(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->hangupWaitingOrBackgroundResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus rejectCall(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->rejectCallResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus sendBurstDtmf(
            int32_t serial, const std::string& /*dtmf*/, int32_t /*on*/,
            int32_t /*off*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendBurstDtmfResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus sendCdmaFeatureCode(
            int32_t serial, const std::string& /*featureCode*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendCdmaFeatureCodeResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus sendDtmf(int32_t serial, const std::string& /*s*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendDtmfResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus sendUssd(int32_t serial, const std::string& /*ussd*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendUssdResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus separateConnection(int32_t serial, int32_t /*gsmIndex*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->separateConnectionResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCallForward(
            int32_t serial, const voice::CallForwardInfo& /*callInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCallForwardResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCallWaiting(
            int32_t serial, bool /*enable*/, int32_t /*serviceClass*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCallWaitingResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setClir(int32_t serial, int32_t /*status*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setClirResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus startDtmf(int32_t serial, const std::string& /*s*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->startDtmfResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus stopDtmf(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->stopDtmfResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus switchWaitingOrHoldingAndActive(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->switchWaitingOrHoldingAndActiveResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

private:
    std::shared_ptr<voice::IRadioVoiceResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<voice::IRadioVoiceResponse> response_;
    std::shared_ptr<voice::IRadioVoiceIndication> indication_;
    std::atomic<bool> muted_{false};
    std::atomic<voice::TtyMode> ttyMode_{voice::TtyMode::OFF};
};

class RadioMessagingService final : public messaging::BnRadioMessaging {
public:
    explicit RadioMessagingService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<messaging::IRadioMessagingResponse>& response,
            const std::shared_ptr<messaging::IRadioMessagingIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = response;
        indication_ = indication;
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getSmscAddress(int32_t serial) override {
        std::shared_ptr<messaging::IRadioMessagingResponse> response;
        std::string smsc;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response = response_;
            smsc = smscAddress_;
        }
        if (!response) return notReady();
        return response->getSmscAddressResponse(responseInfo(serial), smsc);
    }

    ::ndk::ScopedAStatus setSmscAddress(int32_t serial, const std::string& smsc) override {
        std::shared_ptr<messaging::IRadioMessagingResponse> response;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response = response_;
            smscAddress_ = smsc;
        }
        if (!response) return notReady();
        return response->setSmscAddressResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus acknowledgeLastIncomingGsmSms(
            int32_t serial, bool /*success*/,
            messaging::SmsAcknowledgeFailCause /*cause*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->acknowledgeLastIncomingGsmSmsResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus reportSmsMemoryStatus(int32_t serial, bool /*available*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->reportSmsMemoryStatusResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus acknowledgeIncomingGsmSmsWithPdu(
            int32_t serial, bool /*success*/, const std::string& /*ackPdu*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->acknowledgeIncomingGsmSmsWithPduResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus acknowledgeLastIncomingCdmaSms(
            int32_t serial, const messaging::CdmaSmsAck& /*smsAck*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->acknowledgeLastIncomingCdmaSmsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus deleteSmsOnRuim(int32_t serial, int32_t /*index*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->deleteSmsOnRuimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus deleteSmsOnSim(int32_t serial, int32_t /*index*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->deleteSmsOnSimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus getCdmaBroadcastConfig(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCdmaBroadcastConfigResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), {});
    }

    ::ndk::ScopedAStatus getGsmBroadcastConfig(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getGsmBroadcastConfigResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), {});
    }

    ::ndk::ScopedAStatus sendCdmaSms(
            int32_t serial, const messaging::CdmaSmsMessage& /*sms*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendCdmaSmsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                messaging::SendSmsResult{});
    }

    ::ndk::ScopedAStatus sendCdmaSmsExpectMore(
            int32_t serial, const messaging::CdmaSmsMessage& /*sms*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendCdmaSmsExpectMoreResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                messaging::SendSmsResult{});
    }

    ::ndk::ScopedAStatus sendImsSms(
            int32_t serial, const messaging::ImsSmsMessage& /*message*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendImsSmsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                messaging::SendSmsResult{});
    }

    ::ndk::ScopedAStatus sendSms(
            int32_t serial, const messaging::GsmSmsMessage& /*message*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendSmsResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                messaging::SendSmsResult{});
    }

    ::ndk::ScopedAStatus sendSmsExpectMore(
            int32_t serial, const messaging::GsmSmsMessage& /*message*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->sendSmsExpectMoreResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                messaging::SendSmsResult{});
    }

    ::ndk::ScopedAStatus setCdmaBroadcastActivation(int32_t serial, bool /*activate*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCdmaBroadcastActivationResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCdmaBroadcastConfig(
            int32_t serial,
            const std::vector<messaging::CdmaBroadcastSmsConfigInfo>& /*configInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCdmaBroadcastConfigResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setGsmBroadcastActivation(int32_t serial, bool /*activate*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setGsmBroadcastActivationResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setGsmBroadcastConfig(
            int32_t serial,
            const std::vector<messaging::GsmBroadcastSmsConfigInfo>& /*configInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setGsmBroadcastConfigResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus writeSmsToRuim(
            int32_t serial, const messaging::CdmaSmsWriteArgs& /*cdmaSms*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->writeSmsToRuimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

    ::ndk::ScopedAStatus writeSmsToSim(
            int32_t serial, const messaging::SmsWriteArgs& /*smsWriteArgs*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->writeSmsToSimResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

private:
    std::shared_ptr<messaging::IRadioMessagingResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<messaging::IRadioMessagingResponse> response_;
    std::shared_ptr<messaging::IRadioMessagingIndication> indication_;
    std::string smscAddress_;
};

}  // namespace

std::shared_ptr<voice::BnRadioVoice> makeRadioVoiceService(std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioVoiceService>(std::move(hub));
}

std::shared_ptr<messaging::BnRadioMessaging> makeRadioMessagingService(
        std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioMessagingService>(std::move(hub));
}

}  // namespace xenoid::radio_hal
