// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace raven::gnss {
struct Coordinates {
    double latitude = 0, longitude = 0, altitudeM = 0, accuracyM = 5;
    double speedMps = 0, bearingDeg = 0;
};
bool valid(const Coordinates& value);
bool parseCoordinates(std::string_view json, Coordinates* out);
bool readCoordinates(const char* path, Coordinates* out);
bool same(const Coordinates& a, const Coordinates& b);
struct Fix : Coordinates {
    int64_t utcMs = 0, bootNs = 0;
    double timeUncertaintyNs = 1000000;
};
struct Satellite {
    int svid, constellation;
    float cn0, basebandCn0, elevation, azimuth;
    int64_t frequency;
    bool used;
};
std::array<Satellite, 18> satellites(int64_t bootNs);
std::array<std::string, 2> nmea(const Fix& fix, int usedCount);
class Model {
public:
    explicit Model(uint64_t seed = 1) : random_(seed ? seed : 1) {}
    void setCoordinates(const Coordinates& coordinates);
    bool injectTime(int64_t utcMs, int64_t referenceMs, int uncertaintyMs, int64_t nowBootNs);
    void clearTime();
    void start(int64_t bootNs) { active_ = true; nextNs_ = bootNs; }
    void stop() { active_ = false; }
    void close() { stop(); sv_ = nmea_ = false; }
    void callbackDied() { close(); }
    bool active() const { return active_; }
    void setSv(bool enabled) { sv_ = enabled; }
    void setNmea(bool enabled) { nmea_ = enabled; }
    bool svEnabled() const { return sv_; }
    bool nmeaEnabled() const { return nmea_; }
    void setMode(int intervalMs, bool single) {
        intervalNs_ = int64_t(intervalMs < 1000 ? 1000 : intervalMs) * 1000000;
        single_ = single;
        if (active_) nextNs_ = 0;
    }
    int64_t nextDueNs() const { return nextNs_; }
    bool tick(int64_t bootNs, int64_t realtimeMs, Fix* fix);
private:
    double uniform();
    double normal();
    Coordinates anchor_;
    bool configured_ = false, active_ = false, sv_ = false, nmea_ = false, single_ = false;
    bool injectedTime_ = false;
    uint64_t random_;
    double east_ = 0, north_ = 0;
    int64_t lastNs_ = 0, nextNs_ = 0, intervalNs_ = 1000000000;
    int64_t timeMs_ = 0, referenceMs_ = 0;
    int uncertaintyMs_ = 1;
};
}  // namespace raven::gnss
