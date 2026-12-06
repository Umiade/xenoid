// SPDX-License-Identifier: Apache-2.0
#include "gnss_model.h"
#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace raven::gnss {
namespace {
constexpr double kPi = 3.14159265358979323846;
constexpr const char* kFields[] = {"latitude", "longitude", "altitudeM", "accuracyM", "speedMps", "bearingDeg"};
bool bounded(double n, double low, double high) { return std::isfinite(n) && n >= low && n <= high; }
void whitespace(std::string_view text, size_t* i) {
    while (*i < text.size() && (text[*i] == ' ' || text[*i] == '\n' || text[*i] == '\r' || text[*i] == '\t')) ++*i;
}
bool take(std::string_view text, size_t* i, char ch) {
    whitespace(text, i);
    if (*i == text.size() || text[*i] != ch) return false;
    ++*i;
    return true;
}
bool digit(char c) { return c >= '0' && c <= '9'; }
bool number(std::string_view text, size_t* i, double* out) {
    whitespace(text, i);
    size_t start = *i;
    if (*i < text.size() && text[*i] == '-') ++*i;
    if (*i == text.size() || !digit(text[*i])) return false;
    if (text[*i] == '0') ++*i;
    else while (*i < text.size() && digit(text[*i])) ++*i;
    if (*i < text.size() && text[*i] == '.') {
        size_t first = ++*i;
        while (*i < text.size() && digit(text[*i])) ++*i;
        if (*i == first) return false;
    }
    if (*i < text.size() && (text[*i] == 'e' || text[*i] == 'E')) {
        ++*i;
        if (*i < text.size() && (text[*i] == '+' || text[*i] == '-')) ++*i;
        size_t first = *i;
        while (*i < text.size() && digit(text[*i])) ++*i;
        if (*i == first) return false;
    }
    size_t length = *i - start;
    if (length == 0 || length > 64) return false;
    char buffer[65];
    std::memcpy(buffer, text.data() + start, length); buffer[length] = 0;
    char* end = nullptr;
    *out = std::strtod(buffer, &end);
    return end == buffer + length && std::isfinite(*out);
}
std::string sentence(const char* body) {
    unsigned checksum = 0;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(body); *p; ++p) checksum ^= *p;
    char suffix[8]; std::snprintf(suffix, sizeof(suffix), "*%02X\r\n", checksum);
    return std::string("$") + body + suffix;
}
void coordinate(double value, int degreeWidth, char* out, size_t size) {
    // Round total minutes first, so 59.999999 minutes carries into degrees.
    int64_t units = std::llround(std::abs(value) * 60.0 * 100000.0);
    int degrees = int(units / 6000000);
    double minutes = double(units % 6000000) / 100000.0;
    std::snprintf(out, size, "%0*d%08.5f", degreeWidth, degrees, minutes);
}
}
bool valid(const Coordinates& c) {
    return bounded(c.latitude, -90, 90) && bounded(c.longitude, -180, 180)
        && bounded(c.altitudeM, -10000, 100000) && bounded(c.accuracyM, 1, 500)
        && bounded(c.speedMps, 0, 1000) && bounded(c.bearingDeg, 0, 360) && c.bearingDeg < 360;
}
bool same(const Coordinates& a, const Coordinates& b) {
    return a.latitude == b.latitude && a.longitude == b.longitude && a.altitudeM == b.altitudeM
        && a.accuracyM == b.accuracyM && a.speedMps == b.speedMps && a.bearingDeg == b.bearingDeg;
}
bool parseCoordinates(std::string_view text, Coordinates* out) {
    if (text.size() > 4096) return false;
    double values[6]{};
    unsigned seen = 0;
    size_t i = 0;
    if (!take(text, &i, '{')) return false;
    for (int count = 0; count < 6; ++count) {
        if (count && !take(text, &i, ',')) return false;
        if (!take(text, &i, '"')) return false;
        size_t start = i;
        while (i < text.size() && text[i] != '"') ++i;
        if (i == text.size()) return false;
        auto key = text.substr(start, i++ - start);
        int field = 0;
        while (field < 6 && key != kFields[field]) ++field;
        if (field == 6 || (seen & (1u << field)) || !take(text, &i, ':') || !number(text, &i, &values[field])) return false;
        seen |= 1u << field;
    }
    if (!take(text, &i, '}')) return false;
    whitespace(text, &i);
    Coordinates parsed{values[0], values[1], values[2], values[3], values[4], values[5]};
    if (i != text.size() || seen != 63 || !valid(parsed)) return false;
    *out = parsed;
    return true;
}
bool readCoordinates(const char* path, Coordinates* out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 1000
        && st.st_gid == 1000 && (st.st_mode & 07777) == 0644 && st.st_nlink == 1
        && st.st_size > 0 && st.st_size <= 4096;
    char buffer[4097]; size_t count = 0;
    while (ok && count < size_t(st.st_size)) {
        ssize_t got = read(fd, buffer + count, size_t(st.st_size) - count);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { ok = false; break; }
        count += size_t(got);
    }
    char extra;
    if (ok && read(fd, &extra, 1) != 0) ok = false;
    close(fd);
    return ok && parseCoordinates(std::string_view(buffer, count), out);
}
std::array<Satellite, 18> satellites(int64_t bootNs) {
    std::array<Satellite, 18> result{};
    constexpr int ids[] = {3, 7, 11, 19, 22, 28, 2, 8, 17, 24, 1, 5, 12, 19, 6, 13, 23, 30};
    double seconds = double(bootNs) / 1e9;
    for (int i = 0; i < 18; ++i) {
        int constellation = i < 6 ? 1 : i < 10 ? 6 : i < 14 ? 3 : 5;
        float cn0 = float(34.25 + 8.25 * std::sin(seconds / 173.0 + i * 1.71));
        result[i] = {ids[i], constellation, cn0, cn0 - 1.5f,
                     float(15 + (i * 13) % 65), float(std::fmod(i * 137.508 + seconds / 120, 360)),
                     constellation == 3 ? 1602000000LL + ((i - 10) - 3) * 562500LL
                         : constellation == 5 ? 1561098000LL : 1575420000LL,
                     i < 4 || (i >= 6 && i < 8) || (i >= 10 && i < 12) || (i >= 14 && i < 16)};
    }
    return result;
}
std::array<std::string, 2> nmea(const Fix& fix, int used) {
    time_t seconds = time_t(fix.utcMs / 1000);
    struct tm utc{}; gmtime_r(&seconds, &utc);
    char time[24], date[16], lat[24], lon[24], body[256];
    std::snprintf(time, sizeof(time), "%02d%02d%02d.%03d", utc.tm_hour, utc.tm_min, utc.tm_sec, int(fix.utcMs % 1000));
    std::snprintf(date, sizeof(date), "%02d%02d%02d", utc.tm_mday, utc.tm_mon + 1, (utc.tm_year + 1900) % 100);
    coordinate(fix.latitude, 2, lat, sizeof(lat)); coordinate(fix.longitude, 3, lon, sizeof(lon));
    char ns = std::signbit(fix.latitude) ? 'S' : 'N', ew = std::signbit(fix.longitude) ? 'W' : 'E';
    std::snprintf(body, sizeof(body), "GPGGA,%s,%s,%c,%s,%c,%d,%02d,%.1f,%.2f,M,0.0,M,,",
                  time, lat, ns, lon, ew, used >= 4 ? 1 : 0, used, fix.accuracyM / 5.0, fix.altitudeM);
    std::string gga = sentence(body);
    std::snprintf(body, sizeof(body), "GPRMC,%s,%c,%s,%c,%s,%c,%.3f,%.2f,%s,,,%c",
                  time, used >= 4 ? 'A' : 'V', lat, ns, lon, ew, fix.speedMps * 1.9438444924406, fix.bearingDeg, date, used >= 4 ? 'A' : 'N');
    return {gga, sentence(body)};
}
double Model::uniform() {
    random_ ^= random_ >> 12; random_ ^= random_ << 25; random_ ^= random_ >> 27;
    uint64_t value = random_ * 2685821657736338717ULL;
    return (double(value >> 11) + 0.5) / 9007199254740992.0;
}
double Model::normal() { return std::sqrt(-2 * std::log(uniform())) * std::cos(2 * kPi * uniform()); }
void Model::setCoordinates(const Coordinates& c) {
    if (!valid(c)) return;
    if (!configured_ || !same(anchor_, c)) { east_ = north_ = 0; lastNs_ = 0; }
    anchor_ = c; configured_ = true;
}
bool Model::injectTime(int64_t utcMs, int64_t referenceMs, int uncertaintyMs, int64_t bootNs) {
    if (utcMs <= 0 || utcMs > 253402300799999LL || referenceMs < 0
        || referenceMs > bootNs / 1000000 || uncertaintyMs < 0
        || bootNs / 1000000 - referenceMs > 86400000) return false;
    timeMs_ = utcMs; referenceMs_ = referenceMs; uncertaintyMs_ = uncertaintyMs; injectedTime_ = true;
    return true;
}
void Model::clearTime() { injectedTime_ = false; }
bool Model::tick(int64_t bootNs, int64_t realtimeMs, Fix* out) {
    if (!active_ || !configured_ || bootNs < nextNs_) return false;
    nextNs_ = bootNs + intervalNs_;
    double dt = lastNs_ ? std::max(0.0, double(bootNs - lastNs_) / 1e9) : 1.0;
    lastNs_ = bootNs;
    double decay = std::exp(-dt / 8.0), noise = 0.8 * std::sqrt(1 - decay * decay);
    east_ = decay * east_ + noise * normal(); north_ = decay * north_ + noise * normal();
    double radius = std::hypot(east_, north_), bound = std::min(3.2, anchor_.accuracyM);
    if (radius > bound) { east_ *= bound / radius; north_ *= bound / radius; }
    Fix fix; static_cast<Coordinates&>(fix) = anchor_;
    double lat = anchor_.latitude * kPi / 180.0;
    double sine = std::sin(lat), denominator = std::sqrt(1 - 0.00669437999014 * sine * sine);
    double northRadius = 6378137 * (1 - 0.00669437999014) / (denominator * denominator * denominator);
    double eastRadius = 6378137 / denominator;
    fix.latitude = std::clamp(anchor_.latitude + north_ / northRadius * 180 / kPi, -90.0, 90.0);
    // Longitude is undefined at the poles; avoid a huge east displacement there.
    fix.longitude = anchor_.longitude + (std::abs(std::cos(lat)) > 1e-6 ? east_ / (eastRadius * std::cos(lat)) * 180 / kPi : 0);
    if (fix.longitude > 180) fix.longitude -= 360;
    if (fix.longitude < -180) fix.longitude += 360;
    fix.bootNs = bootNs;
    fix.utcMs = injectedTime_ ? timeMs_ + bootNs / 1000000 - referenceMs_ : realtimeMs;
    fix.timeUncertaintyNs = injectedTime_ ? double(uncertaintyMs_) * 1000000 : 1000000;
    if (fix.utcMs <= 0 || fix.utcMs > 253402300799999LL) return false;
    *out = fix;
    if (single_) stop();
    return true;
}
}  // namespace raven::gnss
