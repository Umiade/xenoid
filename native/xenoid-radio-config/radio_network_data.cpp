#include "radio_aidl_hal.hpp"

#include <aidl/android/hardware/radio/RadioAccessFamily.h>
#include <aidl/android/hardware/radio/RadioIndicationType.h>
#include <aidl/android/hardware/radio/RadioTechnology.h>
#include <aidl/android/hardware/radio/RadioTechnologyFamily.h>
#include <aidl/android/hardware/radio/data/DataCallFailCause.h>
#include <aidl/android/hardware/radio/data/KeepaliveStatus.h>
#include <aidl/android/hardware/radio/data/LinkAddress.h>
#include <aidl/android/hardware/radio/data/PdpProtocolType.h>
#include <aidl/android/hardware/radio/data/SetupDataCallResult.h>
#include <aidl/android/hardware/radio/data/SlicingConfig.h>
#include <aidl/android/hardware/radio/network/AccessTechnologySpecificInfo.h>
#include <aidl/android/hardware/radio/network/CdmaRoamingType.h>
#include <aidl/android/hardware/radio/network/CellIdentity.h>
#include <aidl/android/hardware/radio/network/EutranRegistrationInfo.h>
#include <aidl/android/hardware/radio/network/RegState.h>
#include <aidl/android/hardware/radio/network/RegStateResult.h>
#include <aidl/android/hardware/radio/network/RegistrationFailCause.h>
#include <aidl/android/hardware/radio/network/UsageSetting.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ifaddrs.h>
#include <mutex>
#include <net/if.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/system_properties.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

namespace xenoid::radio_hal {

namespace radio = aidl::android::hardware::radio;
namespace data = aidl::android::hardware::radio::data;
namespace network = aidl::android::hardware::radio::network;

namespace {

constexpr const char* kDataIface = "rmnet_data0";

struct LiveLink {
    std::vector<std::string> addresses;
    std::vector<std::string> dnses;
    std::vector<std::string> gateways;
    data::PdpProtocolType protocol = data::PdpProtocolType::IPV4V6;
    int32_t mtu = 0;

    bool operator==(const LiveLink& rhs) const {
        return std::tie(addresses, dnses, gateways, protocol, mtu)
                == std::tie(rhs.addresses, rhs.dnses, rhs.gateways, rhs.protocol, rhs.mtu);
    }
    bool operator!=(const LiveLink& rhs) const { return !(*this == rhs); }
};

int prefixLength(const struct sockaddr* mask) {
    if (!mask) return 0;
    const uint8_t* value = nullptr;
    size_t length = 0;
    if (mask->sa_family == AF_INET) {
        value = reinterpret_cast<const uint8_t*>(
                &reinterpret_cast<const struct sockaddr_in*>(mask)->sin_addr);
        length = 4;
    } else if (mask->sa_family == AF_INET6) {
        value = reinterpret_cast<const uint8_t*>(
                &reinterpret_cast<const struct sockaddr_in6*>(mask)->sin6_addr);
        length = 16;
    } else {
        return 0;
    }
    int bits = 0;
    for (size_t i = 0; i < length; ++i) {
        uint8_t byte = value[i];
        while (byte & 0x80) {
            ++bits;
            byte <<= 1;
        }
    }
    return bits;
}

void readDns(std::vector<std::string>* output) {
    output->clear();
    char property[PROP_VALUE_MAX] = {};
    for (const char* name : {"net.dns1", "net.dns2"}) {
        if (__system_property_get(name, property) > 0 && property[0] != '\0') {
            output->emplace_back(property);
        }
    }
    if (!output->empty()) return;

    FILE* stream = std::fopen("/etc/resolv.conf", "re");
    if (stream) {
        char line[256];
        char address[128];
        while (std::fgets(line, sizeof(line), stream)) {
            if (std::sscanf(line, "nameserver %127s", address) == 1) {
                output->emplace_back(address);
            }
        }
        std::fclose(stream);
    }
    if (output->empty()) {
        output->emplace_back("1.1.1.1");
        output->emplace_back("8.8.8.8");
    }
}

void appendDerivedGateway(
        std::vector<std::string>* output, const struct sockaddr* address,
        const struct sockaddr* mask) {
    char text[INET6_ADDRSTRLEN];
    if (address->sa_family == AF_INET && mask && mask->sa_family == AF_INET) {
        struct in_addr gateway = reinterpret_cast<const struct sockaddr_in*>(address)->sin_addr;
        uint32_t net = ntohl(gateway.s_addr)
                & ntohl(reinterpret_cast<const struct sockaddr_in*>(mask)->sin_addr.s_addr);
        gateway.s_addr = htonl(net + 1);
        if (inet_ntop(AF_INET, &gateway, text, sizeof(text))) {
            output->emplace_back(text);
        }
    } else if (address->sa_family == AF_INET6 && mask && mask->sa_family == AF_INET6) {
        const struct in6_addr* source =
                &reinterpret_cast<const struct sockaddr_in6*>(address)->sin6_addr;
        if (IN6_IS_ADDR_LINKLOCAL(source)) return;
        struct in6_addr gateway = *source;
        const struct in6_addr* netmask =
                &reinterpret_cast<const struct sockaddr_in6*>(mask)->sin6_addr;
        for (size_t i = 0; i < sizeof(gateway.s6_addr); ++i) {
            gateway.s6_addr[i] &= netmask->s6_addr[i];
        }
        gateway.s6_addr[15] |= 1;
        if (inet_ntop(AF_INET6, &gateway, text, sizeof(text))) {
            output->emplace_back(text);
        }
    }
}

bool queryLiveLink(LiveLink* link) {
    *link = LiveLink{};
    int descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) return false;

    struct ifreq request{};
    std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", kDataIface);
    if (ioctl(descriptor, SIOCGIFFLAGS, &request) != 0 || !(request.ifr_flags & IFF_UP)) {
        close(descriptor);
        return false;
    }

    std::memset(&request, 0, sizeof(request));
    std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", kDataIface);
    if (ioctl(descriptor, SIOCGIFMTU, &request) != 0) {
        close(descriptor);
        return false;
    }
    link->mtu = request.ifr_mtu;
    close(descriptor);

    struct ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0) return false;

    bool have4 = false;
    bool have6 = false;
    for (struct ifaddrs* item = addresses; item; item = item->ifa_next) {
        if (!item->ifa_addr || std::strcmp(item->ifa_name, kDataIface) != 0) continue;
        int family = item->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) continue;
        char address[INET6_ADDRSTRLEN];
        const void* source = family == AF_INET
                ? static_cast<const void*>(
                          &reinterpret_cast<struct sockaddr_in*>(item->ifa_addr)->sin_addr)
                : static_cast<const void*>(
                          &reinterpret_cast<struct sockaddr_in6*>(item->ifa_addr)->sin6_addr);
        if (!inet_ntop(family, source, address, sizeof(address))) continue;
        char text[INET6_ADDRSTRLEN + 8];
        std::snprintf(text, sizeof(text), "%s/%d", address, prefixLength(item->ifa_netmask));
        link->addresses.emplace_back(text);
        if (family == AF_INET) {
            have4 = true;
        } else {
            have6 = true;
        }
        appendDerivedGateway(&link->gateways, item->ifa_addr, item->ifa_netmask);
    }
    freeifaddrs(addresses);

    if (!have4 && !have6) return false;
    link->protocol = (have4 && have6) ? data::PdpProtocolType::IPV4V6
            : have4                   ? data::PdpProtocolType::IP
                                      : data::PdpProtocolType::IPV6;
    readDns(&link->dnses);
    return true;
}

data::SetupDataCallResult buildDataCallResult(
        const LiveLink& link, bool connected, int32_t pduSessionId) {
    data::SetupDataCallResult result{};
    result.cause = connected ? data::DataCallFailCause::NONE
                             : data::DataCallFailCause::ERROR_UNSPECIFIED;
    result.suggestedRetryTime = connected ? -1 : 5000;
    result.cid = 1;
    result.active = connected ? data::SetupDataCallResult::DATA_CONNECTION_STATUS_ACTIVE
                              : data::SetupDataCallResult::DATA_CONNECTION_STATUS_INACTIVE;
    result.type = connected ? link.protocol : data::PdpProtocolType::IPV4V6;
    result.ifname = connected ? kDataIface : "";
    if (connected) {
        result.addresses.reserve(link.addresses.size());
        for (const std::string& addr : link.addresses) {
            data::LinkAddress la{};
            la.address = addr;
            la.addressProperties = data::LinkAddress::ADDRESS_PROPERTY_NONE;
            la.deprecationTime = -1;
            la.expirationTime = -1;
            result.addresses.push_back(std::move(la));
        }
        result.dnses = link.dnses;
        result.gateways = link.gateways;
        result.mtuV4 = link.mtu;
        result.mtuV6 = link.mtu;
    }
    result.handoverFailureMode = data::SetupDataCallResult::HANDOVER_FAILURE_MODE_LEGACY;
    result.pduSessionId = pduSessionId;
    return result;
}

class RadioNetworkService final : public network::BnRadioNetwork {
public:
    explicit RadioNetworkService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<network::IRadioNetworkResponse>& response,
            const std::shared_ptr<network::IRadioNetworkIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response_ = response;
        }
        hub_->setNetworkIndication(indication);

        auto hub = hub_;
        std::thread([hub, indication]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            RadioProfile profile = hub->profileStore.current();
            indication->voiceRadioTechChanged(radio::RadioIndicationType::UNSOLICITED,
                    hub->state().registered() ? radio::RadioTechnology::LTE
                                              : radio::RadioTechnology::UNKNOWN);
            hub->emitNetworkUpdated(profile);
        }).detach();
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getVoiceRegistrationState(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();
        network::RegStateResult result{};
        bool registered = hub_->state().registered();
        result.regState = registered ? network::RegState::REG_HOME
                : network::RegState::NOT_REG_MT_NOT_SEARCHING_OP;
        result.rat = registered ? radio::RadioTechnology::LTE : radio::RadioTechnology::UNKNOWN;
        result.reasonForDenial = network::RegistrationFailCause::NONE;
        if (registered) {
            result.cellIdentity =
                    network::CellIdentity::make<network::CellIdentity::lte>(
                            buildCellIdentityLte(profile));
            result.registeredPlmn = std::string(profile.mcc) + profile.mnc;
        }
        return response->getVoiceRegistrationStateResponse(responseInfo(serial), result);
    }

    ::ndk::ScopedAStatus getDataRegistrationState(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();
        network::RegStateResult result{};
        bool registered = hub_->state().registered();
        result.regState = registered ? network::RegState::REG_HOME
                : network::RegState::NOT_REG_MT_NOT_SEARCHING_OP;
        result.rat = registered ? radio::RadioTechnology::LTE : radio::RadioTechnology::UNKNOWN;
        result.reasonForDenial = network::RegistrationFailCause::NONE;
        if (registered) {
            result.cellIdentity =
                    network::CellIdentity::make<network::CellIdentity::lte>(
                            buildCellIdentityLte(profile));
            result.registeredPlmn = std::string(profile.mcc) + profile.mnc;
        }
        network::EutranRegistrationInfo eutran{};
        result.accessTechnologySpecificInfo =
                network::AccessTechnologySpecificInfo::make<
                        network::AccessTechnologySpecificInfo::eutranInfo>(eutran);
        return response->getDataRegistrationStateResponse(responseInfo(serial), result);
    }

    ::ndk::ScopedAStatus getOperator(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        if (!hub_->state().registered()) {
            return response->getOperatorResponse(responseInfo(serial), "", "", "");
        }
        RadioProfile profile = hub_->profileStore.current();
        std::string numeric = std::string(profile.mcc) + profile.mnc;
        return response->getOperatorResponse(
                responseInfo(serial), profile.carrier, profile.carrier, numeric);
    }

    ::ndk::ScopedAStatus getSignalStrength(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();
        return response->getSignalStrengthResponse(
                responseInfo(serial, hub_->state().registered() ? radio::RadioError::NONE
                        : radio::RadioError::RADIO_NOT_AVAILABLE), buildSignalStrength(profile));
    }

    ::ndk::ScopedAStatus getCellInfoList(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioProfile profile = hub_->profileStore.current();
        return response->getCellInfoListResponse(responseInfo(serial),
                hub_->state().registered() ? buildCellInfoList(profile)
                                           : std::vector<network::CellInfo>{});
    }

    ::ndk::ScopedAStatus getVoiceRadioTechnology(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getVoiceRadioTechnologyResponse(responseInfo(serial),
                hub_->state().registered() ? radio::RadioTechnology::LTE : radio::RadioTechnology::UNKNOWN);
    }

    ::ndk::ScopedAStatus getNetworkSelectionMode(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getNetworkSelectionModeResponse(responseInfo(serial), false);
    }

    ::ndk::ScopedAStatus setNetworkSelectionModeAutomatic(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setNetworkSelectionModeAutomaticResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getAllowedNetworkTypesBitmap(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getAllowedNetworkTypesBitmapResponse(
                responseInfo(serial), allowedNetworkTypes_.load());
    }

    ::ndk::ScopedAStatus setAllowedNetworkTypesBitmap(
            int32_t serial, int32_t networkTypeBitmap) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        allowedNetworkTypes_.store(networkTypeBitmap);
        return response->setAllowedNetworkTypesBitmapResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getImsRegistrationState(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getImsRegistrationStateResponse(
                responseInfo(serial), false, radio::RadioTechnologyFamily::THREE_GPP);
    }

    ::ndk::ScopedAStatus setLocationUpdates(int32_t serial, bool /*enable*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setLocationUpdatesResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setIndicationFilter(
            int32_t serial, int32_t /*indicationFilter*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setIndicationFilterResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setCellInfoListRate(int32_t serial, int32_t rate) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        cellInfoRate_.store(rate);
        return response->setCellInfoListRateResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setSignalStrengthReportingCriteria(
            int32_t serial,
            const std::vector<network::SignalThresholdInfo>& /*signalThresholdInfos*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setSignalStrengthReportingCriteriaResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setLinkCapacityReportingCriteria(
            int32_t serial, int32_t /*hysteresisMs*/, int32_t /*hysteresisDlKbps*/,
            int32_t /*hysteresisUlKbps*/,
            const std::vector<int32_t>& /*thresholdsDownlinkKbps*/,
            const std::vector<int32_t>& /*thresholdsUplinkKbps*/,
            radio::AccessNetwork /*accessNetwork*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setLinkCapacityReportingCriteriaResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setSystemSelectionChannels(
            int32_t serial, bool /*specifyChannels*/,
            const std::vector<network::RadioAccessSpecifier>& /*specifiers*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setSystemSelectionChannelsResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getSystemSelectionChannels(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getSystemSelectionChannelsResponse(responseInfo(serial), {});
    }

    ::ndk::ScopedAStatus setNrDualConnectivityState(
            int32_t serial, network::NrDualConnectivityState /*nrDualConnectivityState*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setNrDualConnectivityStateResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setUsageSetting(
            int32_t serial, network::UsageSetting usageSetting) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        usageSetting_.store(usageSetting);
        return response->setUsageSettingResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getUsageSetting(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getUsageSettingResponse(responseInfo(serial), usageSetting_.load());
    }

    ::ndk::ScopedAStatus setSuppServiceNotifications(int32_t serial, bool /*enable*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setSuppServiceNotificationsResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getAvailableBandModes(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getAvailableBandModesResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), {});
    }

    ::ndk::ScopedAStatus getAvailableNetworks(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getAvailableNetworksResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), {});
    }

    ::ndk::ScopedAStatus getBarringInfo(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getBarringInfoResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                network::CellIdentity{}, {});
    }

    ::ndk::ScopedAStatus getCdmaRoamingPreference(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getCdmaRoamingPreferenceResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                network::CdmaRoamingType::HOME_NETWORK);
    }

    ::ndk::ScopedAStatus isNrDualConnectivityEnabled(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->isNrDualConnectivityEnabledResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), false);
    }

    ::ndk::ScopedAStatus setBandMode(int32_t serial, network::RadioBandMode /*mode*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setBandModeResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setBarringPassword(
            int32_t serial, const std::string& /*facility*/, const std::string& /*oldPassword*/,
            const std::string& /*newPassword*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setBarringPasswordResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setCdmaRoamingPreference(
            int32_t serial, network::CdmaRoamingType /*type*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setCdmaRoamingPreferenceResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus setNetworkSelectionModeManual(
            int32_t serial, const std::string& /*operatorNumeric*/,
            radio::AccessNetwork /*ran*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setNetworkSelectionModeManualResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus startNetworkScan(
            int32_t serial, const network::NetworkScanRequest& /*request*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->startNetworkScanResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus stopNetworkScan(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->stopNetworkScanResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus supplyNetworkDepersonalization(
            int32_t serial, const std::string& /*netPin*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->supplyNetworkDepersonalizationResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED), 0);
    }

private:
    std::shared_ptr<network::IRadioNetworkResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<network::IRadioNetworkResponse> response_;
    std::atomic<int32_t> allowedNetworkTypes_{
        static_cast<int32_t>(radio::RadioAccessFamily::LTE)
        | static_cast<int32_t>(radio::RadioAccessFamily::GSM)
        | static_cast<int32_t>(radio::RadioAccessFamily::UMTS)
    };
    std::atomic<int32_t> cellInfoRate_{0};
    std::atomic<network::UsageSetting> usageSetting_{network::UsageSetting::VOICE_CENTRIC};
};

class RadioDataService final : public data::BnRadioData {
public:
    explicit RadioDataService(std::shared_ptr<RadioAidlHub> hub) : hub_(std::move(hub)) {}

    ::ndk::ScopedAStatus setResponseFunctions(
            const std::shared_ptr<data::IRadioDataResponse>& response,
            const std::shared_ptr<data::IRadioDataIndication>& indication) override {
        if (!response || !indication) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            response_ = response;
        }
        hub_->setDataIndication(indication);
        ensurePollLoopStarted();
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus setupDataCall(
            int32_t serial, radio::AccessNetwork /*accessNetwork*/,
            const data::DataProfileInfo& /*dataProfileInfo*/, bool /*roamingAllowed*/,
            data::DataRequestReason /*reason*/,
            const std::vector<data::LinkAddress>& /*addresses*/,
            const std::vector<std::string>& /*dnses*/, int32_t pduSessionId,
            const std::optional<data::SliceInfo>& /*sliceInfo*/,
            bool /*matchAllRuleAllowed*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioServiceState state = hub_->state();
        LiveLink link;
        bool connected = state.dataPermitted() && queryLiveLink(&link)
                && hub_->activateDataCall(pduSessionId);
        auto result = buildDataCallResult(link, connected, pduSessionId);
        state = hub_->state();
        radio::RadioError error = connected ? radio::RadioError::NONE
                : !state.radioOn() ? radio::RadioError::RADIO_NOT_AVAILABLE
                : !state.dataPermitted() ? radio::RadioError::OPERATION_NOT_ALLOWED
                : radio::RadioError::GENERIC_FAILURE;
        return response->setupDataCallResponse(responseInfo(serial, error), result);
    }

    ::ndk::ScopedAStatus deactivateDataCall(
            int32_t serial, int32_t /*cid*/, data::DataRequestReason /*reason*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->deactivateDataCall();
        return response->deactivateDataCallResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus getDataCallList(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        RadioServiceState state = hub_->state();
        LiveLink link;
        bool connected = state.dataActive() && queryLiveLink(&link);
        std::vector<data::SetupDataCallResult> calls;
        if (connected) {
            calls.push_back(buildDataCallResult(link, true, state.pduSessionId));
        }
        return response->getDataCallListResponse(responseInfo(serial), calls);
    }

    ::ndk::ScopedAStatus setDataAllowed(int32_t serial, bool allow) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        hub_->setEnabled(RadioSwitch::Data, allow);
        return response->setDataAllowedResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setInitialAttachApn(
            int32_t serial,
            const std::optional<data::DataProfileInfo>& /*dataProfileInfo*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setInitialAttachApnResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setDataProfile(
            int32_t serial, const std::vector<data::DataProfileInfo>& /*profiles*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setDataProfileResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus setDataThrottling(
            int32_t serial, data::DataThrottlingAction /*dataThrottlingAction*/,
            int64_t /*completionDurationMillis*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->setDataThrottlingResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus allocatePduSessionId(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->allocatePduSessionIdResponse(responseInfo(serial), 1);
    }

    ::ndk::ScopedAStatus releasePduSessionId(int32_t serial, int32_t /*id*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->releasePduSessionIdResponse(responseInfo(serial));
    }

    ::ndk::ScopedAStatus responseAcknowledgement() override {
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus cancelHandover(int32_t serial, int32_t /*callId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->cancelHandoverResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus getSlicingConfig(int32_t serial) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->getSlicingConfigResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                data::SlicingConfig{});
    }

    ::ndk::ScopedAStatus startHandover(int32_t serial, int32_t /*callId*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->startHandoverResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

    ::ndk::ScopedAStatus startKeepalive(
            int32_t serial, const data::KeepaliveRequest& /*keepalive*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->startKeepaliveResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED),
                data::KeepaliveStatus{});
    }

    ::ndk::ScopedAStatus stopKeepalive(int32_t serial, int32_t /*sessionHandle*/) override {
        auto response = responseSnapshot();
        if (!response) return notReady();
        return response->stopKeepaliveResponse(
                responseInfo(serial, radio::RadioError::REQUEST_NOT_SUPPORTED));
    }

private:
    void ensurePollLoopStarted() {
        if (pollStarted_.exchange(true)) return;
        auto hub = hub_;
        std::thread([hub]() {
            LiveLink prior;
            bool initialized = false;
            for (;;) {
                std::this_thread::sleep_for(std::chrono::seconds(2));

                bool profileChanged = false;
                RadioProfile profile = hub->profileStore.current(&profileChanged);
                if (profileChanged) {
                    hub->emitProfileUpdated(profile);
                }

                RadioServiceState state = hub->state();
                LiveLink current;
                bool connected = state.dataActive() && queryLiveLink(&current);
                if (connected && (!initialized || current != prior)) {
                    if (auto ind = hub->dataIndication()) {
                        ind->dataCallListChanged(
                                radio::RadioIndicationType::UNSOLICITED,
                                {buildDataCallResult(
                                        current, true, state.pduSessionId)});
                    }
                    hub->emitCellInfoList(profile);
                    prior = std::move(current);
                    initialized = true;
                } else if (!connected) {
                    if (initialized) {
                        if (auto ind = hub->dataIndication()) {
                            ind->dataCallListChanged(radio::RadioIndicationType::UNSOLICITED, {});
                        }
                    }
                    initialized = false;
                }
            }
        }).detach();
    }

    std::shared_ptr<data::IRadioDataResponse> responseSnapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<RadioAidlHub> hub_;
    std::mutex mutex_;
    std::shared_ptr<data::IRadioDataResponse> response_;
    std::atomic<bool> pollStarted_{false};
};

}  // namespace

std::shared_ptr<network::BnRadioNetwork> makeRadioNetworkService(
        std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioNetworkService>(std::move(hub));
}

std::shared_ptr<data::BnRadioData> makeRadioDataService(std::shared_ptr<RadioAidlHub> hub) {
    return ndk::SharedRefBase::make<RadioDataService>(std::move(hub));
}

}  // namespace xenoid::radio_hal
