// SPDX-License-Identifier: GPL-3.0-or-later
#include "fingerprint_session.h"

#include <aidl/android/hardware/biometrics/common/BnCancellationSignal.h>
#include <aidl/android/hardware/biometrics/fingerprint/BnFingerprint.h>
#include <aidl/android/hardware/biometrics/fingerprint/BnSession.h>
#include <aidl/android/hardware/biometrics/fingerprint/ISessionCallback.h>
#include <android/log.h>
#include <sys/random.h>
#include <sys/system_properties.h>

#include <condition_variable>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

extern "C" {
binder_status_t AServiceManager_addService(AIBinder*, const char*);
bool ABinderProcess_setThreadPoolMaxThreadCount(uint32_t);
void ABinderProcess_joinThreadPool();
}

namespace fp = aidl::android::hardware::biometrics::fingerprint;
namespace common = aidl::android::hardware::biometrics::common;
namespace keymaster = aidl::android::hardware::keymaster;

namespace fingerprint {
namespace {
constexpr char kLogTag[] = "FingerprintHAL";

Caller caller() {
    return {AIBinder_getCallingUid(), AIBinder_getCallingPid()};
}

bool randomChallenge(int64_t* value) {
    return getentropy(value, sizeof(*value)) == 0;
}

ndk::ScopedAStatus binderStatus(Status status) {
    switch (status) {
        case Status::Ok:
            return ndk::ScopedAStatus::ok();
        case Status::Denied:
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        case Status::InvalidArgument:
            return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        case Status::InvalidState:
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(
                    EX_ILLEGAL_STATE, "session closed or busy");
        case Status::Unsupported:
            return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
        case Status::ChallengeUnavailable:
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(
                    EX_ILLEGAL_STATE, "cannot issue a new challenge");
    }
    return ndk::ScopedAStatus::fromStatus(STATUS_INVALID_OPERATION);
}

ndk::ScopedAStatus deliver(fp::ISessionCallback& callback, const SessionProtocol::Reply& reply) {
    switch (reply.response) {
        case Response::ChallengeGenerated:
            return callback.onChallengeGenerated(reply.value);
        case Response::ChallengeRevoked:
            return callback.onChallengeRevoked(reply.value);
        case Response::Enumerated:
            return callback.onEnrollmentsEnumerated({});
        case Response::Removed:
            return callback.onEnrollmentsRemoved({});
        case Response::AuthenticatorId:
            return callback.onAuthenticatorIdRetrieved(reply.value);
        case Response::AuthenticatorIdInvalidated:
            return callback.onAuthenticatorIdInvalidated(reply.value);
        case Response::UnableToProcess:
            return callback.onError(fp::Error::UNABLE_TO_PROCESS, 0);
        case Response::Canceled:
            return callback.onError(fp::Error::CANCELED, 0);
        case Response::Closed:
            return callback.onSessionClosed();
    }
    return ndk::ScopedAStatus::fromStatus(STATUS_INVALID_OPERATION);
}

class FingerprintService;

class CancellationSignal final : public common::BnCancellationSignal {
public:
    CancellationSignal(FingerprintService& service, uint64_t id) : service_(service), id_(id) {}
    ndk::ScopedAStatus cancel() override;

private:
    FingerprintService& service_;
    const uint64_t id_;
};

class Session final : public fp::BnSession {
public:
    Session(FingerprintService& service, uint64_t id) : service_(service), id_(id) {}

    ndk::ScopedAStatus generateChallenge() override { return submit(Request::GenerateChallenge); }
    ndk::ScopedAStatus revokeChallenge(int64_t challenge) override {
        return submit(Request::RevokeChallenge, challenge);
    }
    ndk::ScopedAStatus enroll(const keymaster::HardwareAuthToken&,
                             std::shared_ptr<common::ICancellationSignal>* out) override {
        return submit(Request::Enroll, 0, out);
    }
    ndk::ScopedAStatus authenticate(int64_t, std::shared_ptr<common::ICancellationSignal>* out) override {
        return submit(Request::Authenticate, 0, out);
    }
    ndk::ScopedAStatus detectInteraction(std::shared_ptr<common::ICancellationSignal>* out) override {
        return submit(Request::DetectInteraction, 0, out);
    }
    ndk::ScopedAStatus enumerateEnrollments() override { return submit(Request::Enumerate); }
    ndk::ScopedAStatus removeEnrollments(const std::vector<int32_t>&) override {
        return submit(Request::Remove);
    }
    ndk::ScopedAStatus getAuthenticatorId() override { return submit(Request::GetAuthenticatorId); }
    ndk::ScopedAStatus invalidateAuthenticatorId() override {
        return submit(Request::InvalidateAuthenticatorId);
    }
    ndk::ScopedAStatus resetLockout(const keymaster::HardwareAuthToken&) override {
        return submit(Request::ResetLockout);
    }
    ndk::ScopedAStatus close() override { return submit(Request::Close); }
    ndk::ScopedAStatus onPointerDown(int32_t, int32_t, int32_t, float, float) override {
        return submit(Request::ExternalEvent);
    }
    ndk::ScopedAStatus onPointerUp(int32_t) override { return submit(Request::ExternalEvent); }
    ndk::ScopedAStatus onUiReady() override { return submit(Request::ExternalEvent); }
    ndk::ScopedAStatus authenticateWithContext(
            int64_t operationId, const common::OperationContext&,
            std::shared_ptr<common::ICancellationSignal>* out) override {
        return authenticate(operationId, out);
    }
    ndk::ScopedAStatus enrollWithContext(
            const keymaster::HardwareAuthToken& hat, const common::OperationContext&,
            std::shared_ptr<common::ICancellationSignal>* out) override {
        return enroll(hat, out);
    }
    ndk::ScopedAStatus detectInteractionWithContext(
            const common::OperationContext&,
            std::shared_ptr<common::ICancellationSignal>* out) override {
        return detectInteraction(out);
    }
    ndk::ScopedAStatus onPointerDownWithContext(const fp::PointerContext&) override {
        return submit(Request::ExternalEvent);
    }
    ndk::ScopedAStatus onPointerUpWithContext(const fp::PointerContext&) override {
        return submit(Request::ExternalEvent);
    }
    ndk::ScopedAStatus onContextChanged(const common::OperationContext&) override {
        return submit(Request::ExternalEvent);
    }

private:
    ndk::ScopedAStatus submit(Request request, int64_t value = 0,
                              std::shared_ptr<common::ICancellationSignal>* out = nullptr);

    FingerprintService& service_;
    const uint64_t id_;
};

class FingerprintService final : public fp::BnFingerprint {
public:
    FingerprintService()
        : deathRecipient_(AIBinder_DeathRecipient_new(onClientDeath)),
          worker_([this] { callbackLoop(); }) {
        AIBinder_DeathRecipient_setOnUnlinked(deathRecipient_.get(), onUnlinked);
    }

    ~FingerprintService() override {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
            dropSessionLocked();
        }
        changed_.notify_one();
        worker_.join();
    }

    ndk::ScopedAStatus getSensorProps(std::vector<fp::SensorProps>* out) override {
        if (!caller().isSystem()) return binderStatus(Status::Denied);
        out->clear();
        auto& props = out->emplace_back();
        props.commonProps.sensorId = kSensorId;
        // Pixel profile strength is STRONG; no enrollments are seeded by default.
        props.commonProps.sensorStrength = common::SensorStrength::STRONG;
        props.commonProps.maxEnrollmentsPerUser = 4;
        auto& component = props.commonProps.componentInfo.emplace_back();
        component.componentId = "fingerprintSensor";
        component.softwareVersion = "2";
        props.sensorType = fp::FingerprintSensorType::UNDER_DISPLAY_OPTICAL;
        char wbuf[PROP_VALUE_MAX] = {};
        char hbuf[PROP_VALUE_MAX] = {};
        long dw = (__system_property_get("ro.boot.redroid_width", wbuf) > 0)
                      ? std::strtol(wbuf, nullptr, 10)
                      : 0;
        long dh = (__system_property_get("ro.boot.redroid_height", hbuf) > 0)
                      ? std::strtol(hbuf, nullptr, 10)
                      : 0;
        if (dw >= 320 && dw <= 2880 && dh >= 480 && dh <= 6240 && (dw != 1440 || dh != 3120)) {
            props.sensorLocations.push_back({
                0,
                static_cast<int32_t>(dw / 2),
                static_cast<int32_t>((dh * 2436L) / 3120L),
                static_cast<int32_t>((dw * 105L) / 1440L),
                "",
            });
        } else {
            props.sensorLocations.push_back({0, 720, 2436, 105, ""});
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus createSession(int32_t sensorId, int32_t userId,
                                    const std::shared_ptr<fp::ISessionCallback>& callback,
                                    std::shared_ptr<fp::ISession>* out) override {
        const auto client = caller();
        if (!client.isSystem()) return binderStatus(Status::Denied);
        if (!callback) return binderStatus(Status::InvalidArgument);
        auto binder = callback->asBinder();
        if (!AIBinder_isRemote(binder.get())) return binderStatus(Status::InvalidArgument);
        std::lock_guard lock(mutex_);
        uint64_t session;
        auto status = protocol_.open(client, sensorId, userId, &session);
        if (status != Status::Ok) return binderStatus(status);
        auto* cookie = new DeathLink{ref<FingerprintService>(), session};
        // onUnlinked owns the cookie even if linkToDeath fails.
        const auto linked = AIBinder_linkToDeath(binder.get(), deathRecipient_.get(), cookie);
        if (linked != STATUS_OK) {
            protocol_.disconnect(session);
            return ndk::ScopedAStatus::fromStatus(linked);
        }
        connection_ = {callback, std::move(binder), cookie, session};
        *out = ndk::SharedRefBase::make<Session>(*this, session);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus submit(uint64_t session, Request request, int64_t value,
                              std::shared_ptr<common::ICancellationSignal>* out) {
        const auto client = caller();
        std::lock_guard lock(mutex_);
        const auto admission = protocol_.submit(client, session, request, SessionProtocol::Clock::now(), value);
        if (admission.status == Status::Ok) {
            if (admission.cancellationId != 0) {
                *out = ndk::SharedRefBase::make<CancellationSignal>(*this, admission.cancellationId);
            }
            changed_.notify_one();
        }
        return binderStatus(admission.status);
    }

    ndk::ScopedAStatus cancel(uint64_t id) {
        const auto uid = AIBinder_getCallingUid();
        std::lock_guard lock(mutex_);
        const auto status = protocol_.cancel(uid, id, SessionProtocol::Clock::now());
        if (status == Status::Ok) changed_.notify_one();
        return binderStatus(status);
    }

private:
    struct DeathLink {
        std::weak_ptr<FingerprintService> service;
        uint64_t session;
    };
    struct Connection {
        std::shared_ptr<fp::ISessionCallback> callback;
        ndk::SpAIBinder binder;
        DeathLink* cookie = nullptr;
        uint64_t id = 0;
    };

    static void onClientDeath(void* context) {
        const auto& link = *static_cast<DeathLink*>(context);
        if (auto service = link.service.lock()) {
            std::lock_guard lock(service->mutex_);
            if (service->connection_.id == link.session) {
                service->protocol_.disconnect(link.session);
                service->connection_ = {};
                service->changed_.notify_one();
            }
        }
    }

    static void onUnlinked(void* context) { delete static_cast<DeathLink*>(context); }

    void dropSessionLocked() {
        if (!connection_.callback) return;
        protocol_.disconnect(connection_.id);
        AIBinder_unlinkToDeath(connection_.binder.get(), deathRecipient_.get(), connection_.cookie);
        connection_ = {};
    }

    void callbackLoop() {
        std::unique_lock lock(mutex_);
        while (!stopping_) {
            const auto& next = protocol_.pending();
            if (!next) {
                changed_.wait(lock);
                continue;
            }
            const auto now = SessionProtocol::Clock::now();
            if (now < next->due) {
                // wait_until releases the lock; copy the deadline before waiting.
                const auto due = next->due;
                changed_.wait_until(lock, due);
                continue;
            }
            const auto reply = *protocol_.takeReply(now);
            const auto id = connection_.id;
            auto callback = connection_.callback;
            if (reply.response == Response::Closed) dropSessionLocked();
            // The callback can reenter Binder. Never hold the state lock across
            // IPC. A single worker preserves delivery order across session changes.
            lock.unlock();
            const bool delivered = deliver(*callback, reply).isOk();
            lock.lock();
            if (!delivered && connection_.id == id) dropSessionLocked();
        }
    }

    std::mutex mutex_;
    std::condition_variable changed_;
    SessionProtocol protocol_{randomChallenge};
    Connection connection_;
    ndk::ScopedAIBinder_DeathRecipient deathRecipient_;
    bool stopping_ = false;
    std::thread worker_;
};

ndk::ScopedAStatus Session::submit(Request request, int64_t value,
                                  std::shared_ptr<common::ICancellationSignal>* out) {
    return service_.submit(id_, request, value, out);
}

ndk::ScopedAStatus CancellationSignal::cancel() { return service_.cancel(id_); }
} // namespace
} // namespace fingerprint

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(1);
    auto service = ndk::SharedRefBase::make<fingerprint::FingerprintService>();
    const auto instance = std::string(fp::IFingerprint::descriptor) + "/default";
    const auto status = AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        __android_log_print(ANDROID_LOG_ERROR, fingerprint::kLogTag, "registration failed: %d", status);
        return 1;
    }
    ABinderProcess_joinThreadPool();
    return 1;
}
