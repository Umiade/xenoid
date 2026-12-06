// SPDX-License-Identifier: Apache-2.0
#include "gnss_model.h"
#include <aidl/android/hardware/gnss/BnGnss.h>
#include <aidl/android/hardware/gnss/BnGnssConfiguration.h>
#include <aidl/android/hardware/gnss/BnGnssDebug.h>
#include <android/binder_ibinder.h>
#include <android/log.h>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include <ctime>
#include <cmath>
#include <sys/random.h>
#include <cerrno>
#include <sys/stat.h>

extern "C" {
binder_status_t AServiceManager_addService(AIBinder*, const char*);
void ABinderProcess_setThreadPoolMaxThreadCount(uint32_t);
void ABinderProcess_startThreadPool();
void ABinderProcess_joinThreadPool();
}
namespace hal = aidl::android::hardware::gnss;
namespace model = raven::gnss;
using ndk::ScopedAStatus;
namespace {
constexpr const char* kPath = "/data/vendor/location/xenoid/gnss.json";
int64_t clockNs(clockid_t clock) { timespec ts{}; clock_gettime(clock, &ts); return int64_t(ts.tv_sec) * 1000000000 + ts.tv_nsec; }
ScopedAStatus unsupported() { return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION); }
ScopedAStatus invalid() { return ScopedAStatus::fromServiceSpecificError(hal::IGnss::ERROR_INVALID_ARGUMENT); }

class Configuration final : public hal::BnGnssConfiguration {
public:
    ScopedAStatus setSuplVersion(int32_t) override { return unsupported(); }
    ScopedAStatus setSuplMode(int32_t) override { return unsupported(); }
    ScopedAStatus setLppProfile(int32_t) override { return unsupported(); }
    ScopedAStatus setGlonassPositioningProtocol(int32_t) override { return unsupported(); }
    ScopedAStatus setEmergencySuplPdn(bool) override { return unsupported(); }
    ScopedAStatus setEsExtensionSec(int32_t) override { return unsupported(); }
    ScopedAStatus setBlocklist(const std::vector<hal::BlocklistedSource>& list) override {
        if (list.size() > 256) return invalid();
        for (const auto& source : list) {
            int constellation = int(source.constellation);
            if (constellation < 1 || constellation > 7 || source.svid < 0 || source.svid > 200) return invalid();
        }
        std::lock_guard<std::mutex> lock(mu_); blocklist_ = list;
        return ScopedAStatus::ok();
    }
    void apply(std::vector<hal::IGnssCallback::GnssSvInfo>* satellites) {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& satellite : *satellites) {
            for (const auto& source : blocklist_) {
                if (source.constellation == satellite.constellation && (source.svid == 0 || source.svid == satellite.svid)) {
                    satellite.svFlag &= ~int(hal::IGnssCallback::GnssSvFlags::USED_IN_FIX); break;
                }
            }
        }
    }
private:
    std::mutex mu_;
    std::vector<hal::BlocklistedSource> blocklist_;
};
struct Runtime {
    std::mutex mu;
    // A stop/close/death waits for any in-flight callback. No state mutex is
    // held across Binder; recursive dispatch permits synchronous re-entry.
    std::recursive_mutex dispatch;
    std::condition_variable cv;
    model::Model model;
    std::shared_ptr<hal::IGnssCallback> callback;
    uint64_t generation = 0, revision = 0;
    bool shutdown = false, hasInjection = false, hasFix = false;
    model::Coordinates injection;
    model::Fix lastFix;
};
struct DeathCookie { std::weak_ptr<Runtime> runtime; uint64_t generation; };
void died(void* raw) {
    auto* cookie = static_cast<DeathCookie*>(raw);
    if (auto state = cookie->runtime.lock()) {
        std::lock_guard<std::recursive_mutex> dispatch(state->dispatch);
        std::lock_guard<std::mutex> lock(state->mu);
        if (state->generation != cookie->generation) return;
        state->model.callbackDied(); state->callback.reset(); ++state->generation; ++state->revision; state->cv.notify_all();
    }
}
void unlinked(void* raw) { delete static_cast<DeathCookie*>(raw); }
hal::GnssLocation toLocation(const model::Fix& fix) {
    hal::GnssLocation out;
    out.gnssLocationFlags = hal::GnssLocation::HAS_LAT_LONG | hal::GnssLocation::HAS_ALTITUDE
        | hal::GnssLocation::HAS_HORIZONTAL_ACCURACY | hal::GnssLocation::HAS_VERTICAL_ACCURACY
        | hal::GnssLocation::HAS_SPEED | hal::GnssLocation::HAS_SPEED_ACCURACY;
    if (fix.speedMps > 0) out.gnssLocationFlags |= hal::GnssLocation::HAS_BEARING | hal::GnssLocation::HAS_BEARING_ACCURACY;
    out.latitudeDegrees = fix.latitude; out.longitudeDegrees = fix.longitude; out.altitudeMeters = fix.altitudeM;
    out.horizontalAccuracyMeters = fix.accuracyM; out.verticalAccuracyMeters = fix.accuracyM * 1.5;
    out.speedMetersPerSec = fix.speedMps; out.speedAccuracyMetersPerSecond = 0.1;
    out.bearingDegrees = fix.bearingDeg; out.bearingAccuracyDegrees = 5;
    out.timestampMillis = fix.utcMs;
    out.elapsedRealtime.flags = hal::ElapsedRealtime::HAS_TIMESTAMP_NS | hal::ElapsedRealtime::HAS_TIME_UNCERTAINTY_NS;
    out.elapsedRealtime.timestampNs = fix.bootNs; out.elapsedRealtime.timeUncertaintyNs = fix.timeUncertaintyNs;
    return out;
}
class Debug final : public hal::BnGnssDebug {
public:
    explicit Debug(std::shared_ptr<Runtime> runtime) : runtime_(std::move(runtime)) {}
    ScopedAStatus getDebugData(hal::IGnssDebug::DebugData* out) override {
        std::lock_guard<std::mutex> lock(runtime_->mu);
        *out = {};
        if (runtime_->hasFix) {
            const auto& f = runtime_->lastFix;
            out->position.valid = true;
            out->position.latitudeDegrees = f.latitude; out->position.longitudeDegrees = f.longitude;
            out->position.altitudeMeters = float(f.altitudeM); out->position.speedMetersPerSec = float(f.speedMps);
            out->position.bearingDegrees = float(f.bearingDeg); out->position.horizontalAccuracyMeters = f.accuracyM;
            out->position.verticalAccuracyMeters = f.accuracyM * 1.5; out->position.speedAccuracyMetersPerSecond = 0.1;
            out->position.bearingAccuracyDegrees = 5;
            out->position.ageSeconds = float(double(clockNs(CLOCK_BOOTTIME) - f.bootNs) / 1e9);
            out->time.timeEstimateMs = f.utcMs + int64_t(out->position.ageSeconds * 1000);
            out->time.timeUncertaintyNs = float(f.timeUncertaintyNs);
        }
        // No ephemeris/antenna/RF data is synthesized as a debug measurement.
        return ScopedAStatus::ok();
    }
private:
    std::shared_ptr<Runtime> runtime_;
};
class Gnss final : public hal::BnGnss {
public:
    Gnss() : state_(std::make_shared<Runtime>()), configuration_(ndk::SharedRefBase::make<Configuration>()),
             debug_(ndk::SharedRefBase::make<Debug>(state_)) {
        uint64_t seed = 1;
        if (getrandom(&seed, sizeof(seed), 0) != sizeof(seed)) seed = uint64_t(clockNs(CLOCK_BOOTTIME));
        state_->model = model::Model(seed);
        recipient_ = AIBinder_DeathRecipient_new(died);
        AIBinder_DeathRecipient_setOnUnlinked(recipient_, unlinked);
        worker_ = std::thread([this] { work(); });
    }
    ~Gnss() override {
        close();
        { std::lock_guard<std::mutex> lock(state_->mu); state_->shutdown = true; state_->cv.notify_all(); }
        worker_.join(); AIBinder_DeathRecipient_delete(recipient_);
    }
    ScopedAStatus setCallback(const std::shared_ptr<hal::IGnssCallback>& callback) override {
        if (!callback) return invalid();
        std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
        close();
        uint64_t generation, revision;
        { std::lock_guard<std::mutex> lock(state_->mu); generation = ++state_->generation; revision = state_->revision; state_->callback = callback; }
        if (AIBinder_isRemote(callback->asBinder().get())) {
            auto* cookie = new DeathCookie{state_, generation};
            // onUnlinked owns cookie even when linkToDeath fails.
            binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(), recipient_, cookie);
            if (status != STATUS_OK) { failCallback(generation); return ScopedAStatus::fromStatus(status); }
            linkedBinder_ = callback->asBinder(); linkedCookie_ = cookie;
        }
        hal::IGnssCallback::GnssSystemInfo info;
        info.yearOfHw = 2021; info.name = "Raven GNSS";
        int capabilities = hal::IGnssCallback::CAPABILITY_SCHEDULING | hal::IGnssCallback::CAPABILITY_SINGLE_SHOT
            | hal::IGnssCallback::CAPABILITY_SATELLITE_BLOCKLIST;
        auto status = callback->gnssSetCapabilitiesCb(capabilities);
        if (status.isOk() && current(generation, revision)) status = callback->gnssSetSystemInfoCb(info);
        if (!status.isOk()) failCallback(generation);
        return status;
    }
    ScopedAStatus close() override {
        std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
        stop();
        { std::lock_guard<std::mutex> lock(state_->mu); state_->model.close(); state_->callback.reset(); ++state_->generation; ++state_->revision; }
        if (linkedBinder_.get()) {
            AIBinder_unlinkToDeath(linkedBinder_.get(), recipient_, linkedCookie_);
            linkedBinder_ = {}; linkedCookie_ = nullptr;
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus start() override {
        std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
        std::shared_ptr<hal::IGnssCallback> callback;
        uint64_t generation, revision;
        {
            std::lock_guard<std::mutex> lock(state_->mu);
            if (!state_->callback) return ScopedAStatus::fromServiceSpecificError(hal::IGnss::ERROR_GENERIC);
            if (state_->model.active()) return ScopedAStatus::fromServiceSpecificError(hal::IGnss::ERROR_ALREADY_INIT);
            model::Coordinates coordinates;
            if (!readAnchor(&coordinates)) return ScopedAStatus::fromServiceSpecificError(hal::IGnss::ERROR_GENERIC);
            state_->model.setCoordinates(coordinates);
            callback = state_->callback; generation = state_->generation; revision = state_->revision;
        }
        auto status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::ENGINE_ON);
        if (status.isOk() && current(generation, revision)) status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::SESSION_BEGIN);
        if (!status.isOk()) { failCallback(generation); return status; }
        { std::lock_guard<std::mutex> lock(state_->mu);
          if (generation == state_->generation && revision == state_->revision && state_->callback) state_->model.start(clockNs(CLOCK_BOOTTIME));
          state_->cv.notify_all(); }
        return ScopedAStatus::ok();
    }
    ScopedAStatus stop() override {
        std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
        std::shared_ptr<hal::IGnssCallback> callback; uint64_t generation, revision;
        { std::lock_guard<std::mutex> lock(state_->mu);
          bool active = state_->model.active(); state_->model.stop(); ++state_->revision; state_->cv.notify_all();
          callback = active ? state_->callback : nullptr; generation = state_->generation; revision = state_->revision; }
        if (callback) {
            auto status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::SESSION_END);
            if (status.isOk() && current(generation, revision)) status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::ENGINE_OFF);
            if (!status.isOk()) { failCallback(generation); return status; }
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus startSvStatus() override { return subscription(true, true); }
    ScopedAStatus stopSvStatus() override { return subscription(true, false); }
    ScopedAStatus startNmea() override { return subscription(false, true); }
    ScopedAStatus stopNmea() override { return subscription(false, false); }
    ScopedAStatus injectTime(int64_t timeMs, int64_t referenceMs, int32_t uncertaintyMs) override {
        std::lock_guard<std::mutex> lock(state_->mu);
        return state_->model.injectTime(timeMs, referenceMs, uncertaintyMs, clockNs(CLOCK_BOOTTIME)) ? ScopedAStatus::ok() : invalid();
    }
    ScopedAStatus injectLocation(const hal::GnssLocation& location) override { return inject(location); }
    ScopedAStatus injectBestLocation(const hal::GnssLocation& location) override { return inject(location); }
    ScopedAStatus deleteAidingData(hal::IGnss::GnssAidingData data) override {
        int flags = int(data);
        if (flags < 0 || (flags & ~65535)) return invalid();
        if (flags != 65535 && (flags & ~(4 | 8 | 32))) return unsupported();
        std::lock_guard<std::mutex> lock(state_->mu);
        if (flags & int(hal::IGnss::GnssAidingData::POSITION)) state_->hasInjection = false;
        if (flags & (int(hal::IGnss::GnssAidingData::TIME) | int(hal::IGnss::GnssAidingData::UTC))) state_->model.clearTime();
        // Host-owned coordinates are configuration, never disposable aiding data.
        return ScopedAStatus::ok();
    }
    ScopedAStatus setPositionMode(const hal::IGnss::PositionModeOptions& options) override {
        if (int(options.mode) < 0 || int(options.mode) > 2) return invalid();
        if (options.mode != hal::IGnss::GnssPositionMode::STANDALONE) return unsupported();
        if ((options.recurrence != hal::IGnss::GnssPositionRecurrence::RECURRENCE_PERIODIC
            && options.recurrence != hal::IGnss::GnssPositionRecurrence::RECURRENCE_SINGLE)
            || options.minIntervalMs < 0 || options.preferredAccuracyMeters < 0 || options.preferredTimeMs < 0) return invalid();
        if (options.lowPowerMode) return unsupported();
        std::lock_guard<std::mutex> lock(state_->mu);
        state_->model.setMode(options.minIntervalMs, options.recurrence == hal::IGnss::GnssPositionRecurrence::RECURRENCE_SINGLE);
        state_->cv.notify_all();
        return ScopedAStatus::ok();
    }
    ScopedAStatus getExtensionGnssConfiguration(std::shared_ptr<hal::IGnssConfiguration>* out) override { *out = configuration_; return ScopedAStatus::ok(); }
    ScopedAStatus getExtensionGnssDebug(std::shared_ptr<hal::IGnssDebug>* out) override { *out = debug_; return ScopedAStatus::ok(); }
#define UNSUPPORTED_EXTENSION(method, type) ScopedAStatus method(std::shared_ptr<type>* out) override { out->reset(); return unsupported(); }
    UNSUPPORTED_EXTENSION(getExtensionPsds, hal::IGnssPsds)
    UNSUPPORTED_EXTENSION(getExtensionGnssMeasurement, hal::IGnssMeasurementInterface)
    UNSUPPORTED_EXTENSION(getExtensionGnssPowerIndication, hal::IGnssPowerIndication)
    UNSUPPORTED_EXTENSION(getExtensionGnssBatching, hal::IGnssBatching)
    UNSUPPORTED_EXTENSION(getExtensionGnssGeofence, hal::IGnssGeofence)
    UNSUPPORTED_EXTENSION(getExtensionGnssNavigationMessage, hal::IGnssNavigationMessageInterface)
    UNSUPPORTED_EXTENSION(getExtensionAGnss, hal::IAGnss)
    UNSUPPORTED_EXTENSION(getExtensionAGnssRil, hal::IAGnssRil)
    UNSUPPORTED_EXTENSION(getExtensionGnssVisibilityControl, hal::visibility_control::IGnssVisibilityControl)
    UNSUPPORTED_EXTENSION(getExtensionGnssAntennaInfo, hal::IGnssAntennaInfo)
    UNSUPPORTED_EXTENSION(getExtensionMeasurementCorrections, hal::measurement_corrections::IMeasurementCorrectionsInterface)
#undef UNSUPPORTED_EXTENSION
private:
    bool readAnchor(model::Coordinates* out) {
        if (model::readCoordinates(kPath, out)) return true;
        struct stat metadata{};
        if (lstat(kPath, &metadata) < 0 && errno == ENOENT && state_->hasInjection) {
            *out = state_->injection; return true;
        }
        return false;
    }
    ScopedAStatus subscription(bool sv, bool enabled) {
        std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
        std::lock_guard<std::mutex> lock(state_->mu);
        if (enabled && !state_->callback) return ScopedAStatus::fromServiceSpecificError(hal::IGnss::ERROR_GENERIC);
        if (sv) state_->model.setSv(enabled); else state_->model.setNmea(enabled);
        return ScopedAStatus::ok();
    }
    ScopedAStatus inject(const hal::GnssLocation& l) {
        int flags = l.gnssLocationFlags;
        if ((flags & (hal::GnssLocation::HAS_LAT_LONG | hal::GnssLocation::HAS_HORIZONTAL_ACCURACY))
            != (hal::GnssLocation::HAS_LAT_LONG | hal::GnssLocation::HAS_HORIZONTAL_ACCURACY) || (flags & ~255)) return invalid();
        model::Coordinates c{l.latitudeDegrees, l.longitudeDegrees,
            flags & hal::GnssLocation::HAS_ALTITUDE ? l.altitudeMeters : 0,
            l.horizontalAccuracyMeters,
            flags & hal::GnssLocation::HAS_SPEED ? l.speedMetersPerSec : 0,
            flags & hal::GnssLocation::HAS_BEARING ? l.bearingDegrees : 0};
        if (!model::valid(c)) return invalid();
        if ((flags & hal::GnssLocation::HAS_VERTICAL_ACCURACY) && (!std::isfinite(l.verticalAccuracyMeters) || l.verticalAccuracyMeters < 0)) return invalid();
        if ((flags & hal::GnssLocation::HAS_SPEED_ACCURACY) && (!std::isfinite(l.speedAccuracyMetersPerSecond) || l.speedAccuracyMetersPerSecond < 0)) return invalid();
        if ((flags & hal::GnssLocation::HAS_BEARING_ACCURACY) && (!std::isfinite(l.bearingAccuracyDegrees) || l.bearingAccuracyDegrees < 0)) return invalid();
        if (l.timestampMillis < 0 || (l.elapsedRealtime.flags & ~3)) return invalid();
        if ((l.elapsedRealtime.flags & hal::ElapsedRealtime::HAS_TIMESTAMP_NS)
            && (l.elapsedRealtime.timestampNs < 0 || l.elapsedRealtime.timestampNs > clockNs(CLOCK_BOOTTIME))) return invalid();
        if ((l.elapsedRealtime.flags & hal::ElapsedRealtime::HAS_TIME_UNCERTAINTY_NS)
            && (!std::isfinite(l.elapsedRealtime.timeUncertaintyNs) || l.elapsedRealtime.timeUncertaintyNs < 0)) return invalid();
        std::lock_guard<std::mutex> lock(state_->mu); state_->injection = c; state_->hasInjection = true;
        return ScopedAStatus::ok();
    }
    void failCallback(uint64_t generation) {
        std::lock_guard<std::mutex> lock(state_->mu);
        if (state_->generation == generation) { state_->model.callbackDied(); state_->callback.reset(); ++state_->generation; ++state_->revision; state_->cv.notify_all(); }
    }
    bool current(uint64_t generation, uint64_t revision) {
        std::lock_guard<std::mutex> lock(state_->mu);
        return state_->callback && state_->generation == generation && state_->revision == revision;
    }
    void work() {
        std::vector<hal::IGnssCallback::GnssSvInfo> satellites;
        satellites.reserve(18);
        for (;;) {
            { std::unique_lock<std::mutex> lock(state_->mu);
              state_->cv.wait(lock, [this] { return state_->shutdown || state_->model.active(); });
              if (state_->shutdown) return; }
            {
                std::lock_guard<std::recursive_mutex> dispatch(state_->dispatch);
                model::Fix fix; std::shared_ptr<hal::IGnssCallback> callback;
                uint64_t generation = 0, revision = 0;
                bool sv = false, nmea = false, singleDone = false;
                {
                    std::lock_guard<std::mutex> lock(state_->mu);
                    model::Coordinates anchor;
                    if (state_->model.active() && readAnchor(&anchor)) {
                        state_->model.setCoordinates(anchor);
                        if (state_->model.tick(clockNs(CLOCK_BOOTTIME), clockNs(CLOCK_REALTIME) / 1000000, &fix)) {
                            callback = state_->callback; generation = state_->generation; revision = state_->revision;
                            sv = state_->model.svEnabled(); nmea = state_->model.nmeaEnabled(); singleDone = !state_->model.active();
                        }
                    }
                }
                if (callback) {
                    satellites.clear();
                    for (const auto& s : model::satellites(fix.bootNs)) {
                        hal::IGnssCallback::GnssSvInfo out;
                        out.svid = s.svid; out.constellation = static_cast<hal::GnssConstellationType>(s.constellation);
                        out.cN0Dbhz = s.cn0; out.basebandCN0DbHz = s.basebandCn0; out.elevationDegrees = s.elevation;
                        out.azimuthDegrees = s.azimuth; out.carrierFrequencyHz = s.frequency;
                        out.svFlag = int(hal::IGnssCallback::GnssSvFlags::HAS_CARRIER_FREQUENCY)
                            | (s.used ? int(hal::IGnssCallback::GnssSvFlags::USED_IN_FIX) : 0);
                        satellites.push_back(out);
                    }
                    configuration_->apply(&satellites);
                    int used = 0; for (const auto& s : satellites) if (s.svFlag & int(hal::IGnssCallback::GnssSvFlags::USED_IN_FIX)) ++used;
                    auto status = sv ? callback->gnssSvStatusCb(satellites) : ScopedAStatus::ok();
                    if (status.isOk() && current(generation, revision) && used >= 4) {
                        status = callback->gnssLocationCb(toLocation(fix));
                        if (status.isOk() && current(generation, revision)) {
                            std::lock_guard<std::mutex> lock(state_->mu); state_->lastFix = fix; state_->hasFix = true;
                        }
                    }
                    if (status.isOk() && nmea) {
                        for (const auto& text : model::nmea(fix, used)) {
                            if (!current(generation, revision)) break;
                            { std::lock_guard<std::mutex> lock(state_->mu); if (!state_->model.nmeaEnabled()) break; }
                            status = callback->gnssNmeaCb(fix.utcMs, text); if (!status.isOk()) break;
                        }
                    }
                    if (status.isOk() && current(generation, revision) && singleDone) {
                        status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::SESSION_END);
                        if (status.isOk() && current(generation, revision)) status = callback->gnssStatusCb(hal::IGnssCallback::GnssStatusValue::ENGINE_OFF);
                    }
                    if (!status.isOk()) failCallback(generation);
                }
            }
            std::unique_lock<std::mutex> lock(state_->mu);
            const int64_t dueNs = state_->model.nextDueNs();
            int64_t remainingNs = dueNs - clockNs(CLOCK_BOOTTIME);
            // Unconfigured/removed input must not become a hot retry loop.
            if (remainingNs <= 0) remainingNs = 1000000000;
            state_->cv.wait_for(lock, std::chrono::nanoseconds(remainingNs), [this, dueNs] {
                return state_->shutdown || !state_->model.active() || state_->model.nextDueNs() != dueNs;
            });
            if (state_->shutdown) return;
        }
    }
    std::shared_ptr<Runtime> state_;
    std::shared_ptr<Configuration> configuration_;
    std::shared_ptr<Debug> debug_;
    AIBinder_DeathRecipient* recipient_;
    ndk::SpAIBinder linkedBinder_;
    DeathCookie* linkedCookie_ = nullptr;
    std::thread worker_;
};
}
int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(2);
    auto service = ndk::SharedRefBase::make<Gnss>();
    const std::string instance = std::string(hal::IGnss::descriptor) + "/default";
    auto status = AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) { __android_log_print(ANDROID_LOG_ERROR, "GnssHal", "registration failed: %d", status); return 1; }
    ABinderProcess_startThreadPool(); ABinderProcess_joinThreadPool();
    return 1;
}
