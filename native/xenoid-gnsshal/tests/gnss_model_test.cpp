// SPDX-License-Identifier: Apache-2.0
#include "gnss_model.h"
#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <set>
#include <sstream>
#include <vector>
using namespace raven::gnss;
std::vector<std::string> fields(const std::string& sentence) {
    assert(sentence.front() == '$' && sentence.substr(sentence.size() - 2) == "\r\n");
    auto star = sentence.find('*'); unsigned checksum = 0;
    for (size_t i = 1; i < star; ++i) checksum ^= static_cast<unsigned char>(sentence[i]);
    assert(checksum == std::stoul(sentence.substr(star + 1, 2), nullptr, 16));
    std::vector<std::string> out; std::string part; std::istringstream input(sentence.substr(1, star - 1));
    while (std::getline(input, part, ',')) out.push_back(part);
    return out;
}
double decode(const std::string& text, const std::string& hemisphere) {
    double dm = std::stod(text), degrees = std::floor(dm / 100), minutes = dm - degrees * 100;
    assert(minutes >= 0 && minutes < 60);
    return (degrees + minutes / 60) * ((hemisphere == "S" || hemisphere == "W") ? -1 : 1);
}
int main() {
    const std::string good = "{\"latitude\":1.283333,\"longitude\":103.85,\"altitudeM\":0,\"accuracyM\":5,\"speedMps\":0,\"bearingDeg\":0}";
    Coordinates anchor; assert(parseCoordinates(good, &anchor));
    for (const char* bad : {"{}", "{\"latitude\":true}", "{\"latitude\":NaN}", "{\"latitude\":1e999}", "{\"latitude\":01}", "{\"latitude\":1,\"latitude\":2}"}) {
        Coordinates result; assert(!parseCoordinates(bad, &result));
    }
    for (const char* token : {"true", "null", "\"1\"", "1e999", "90.01", "-90.01", "01", "+1", "NaN", "1."}) {
        std::string bad = good; auto start = bad.find("1.283333"); bad.replace(start, 8, token);
        Coordinates result; assert(!parseCoordinates(bad, &result));
    }
    Coordinates c = anchor;
    c.latitude = 90; c.longitude = -180; c.accuracyM = 1; assert(valid(c));
    c.accuracyM = 500; assert(valid(c)); c.accuracyM = 500.1; assert(!valid(c));
    c = anchor; c.longitude = std::numeric_limits<double>::infinity(); assert(!valid(c));
    c = anchor; c.bearingDeg = 360; assert(!valid(c));
    Model sampler(917), duplicate(917); sampler.setCoordinates(anchor); duplicate.setCoordinates(anchor);
    Fix fix, mirror; const int64_t utc = 1709251199500LL;
    assert(!sampler.tick(0, utc, &fix));
    sampler.start(1000000000); duplicate.start(1000000000);
    double sumNorth = 0, sumNorthSq = 0, maxRadius = 0;
    for (int i = 1; i <= 5000; ++i) {
        int64_t now = int64_t(i) * 1000000000;
        assert(sampler.tick(now, utc + i * 1000, &fix));
        assert(duplicate.tick(now, utc + i * 1000, &mirror));
        assert(fix.latitude == mirror.latitude && fix.longitude == mirror.longitude);
        double north = (fix.latitude - anchor.latitude) * 110574;
        double east = (fix.longitude - anchor.longitude) * 111319.5 * std::cos(anchor.latitude * 3.141592653589793 / 180);
        maxRadius = std::max(maxRadius, std::hypot(north, east));
        sumNorth += north; sumNorthSq += north * north;
        assert(fix.utcMs == utc + i * 1000 && fix.bootNs == now);
        assert(valid(fix));
        assert(!sampler.tick(now + 999999999, utc, &mirror));
    }
    double deviation = std::sqrt(sumNorthSq / 5000 - std::pow(sumNorth / 5000, 2));
    assert(deviation > 0.65 && deviation < 0.95 && maxRadius <= 3.21);
    sampler.stop(); assert(!sampler.tick(6000000000000LL, utc, &fix));
    sampler.start(6000000000000LL); sampler.callbackDied();
    assert(!sampler.tick(6000000000000LL, utc, &fix));
    sampler.start(6000000000000LL); sampler.close(); assert(!sampler.tick(6000000000000LL, utc, &fix));
    Model single; single.setCoordinates(anchor); single.setMode(1000, true); single.start(1000000000);
    assert(single.tick(1000000000, utc, &fix)); assert(!single.tick(2000000000, utc + 1000, &fix));
    Model clock; clock.setCoordinates(anchor); clock.start(5000000000);
    assert(clock.injectTime(utc, 4000, 25, 5000000000));
    assert(!clock.injectTime(utc, 6000, 25, 5000000000));
    assert(!clock.injectTime(utc, 4000, -1, 5000000000));
    assert(clock.tick(5000000000, 1, &fix)); assert(fix.utcMs == utc + 1000 && fix.timeUncertaintyNs == 25000000);
    auto sentences = nmea(fix, 10); auto gga = fields(sentences[0]), rmc = fields(sentences[1]);
    assert(gga[0] == "GPGGA" && rmc[0] == "GPRMC" && gga[1] == rmc[1]);
    assert(gga[1] == "000000.500" && rmc[9] == "010324");
    assert(gga[6] == "1" && gga[7] == "10" && rmc[2] == "A");
    assert(std::abs(decode(gga[2], gga[3]) - fix.latitude) < 2e-7);
    assert(std::abs(decode(gga[4], gga[5]) - fix.longitude) < 2e-7);
    assert(gga[2] == rmc[3] && gga[4] == rmc[5]);
    Fix rollover = fix; rollover.latitude = -12.99999999999; rollover.longitude = -179.99999999999;
    auto rounded = fields(nmea(rollover, 10)[0]); assert(rounded[2] == "1300.00000" && rounded[4] == "18000.00000");
    assert(rounded[3] == "S" && rounded[5] == "W");
    assert(fields(nmea(fix, 3)[1])[2] == "V");
    Fix moving = fix; moving.speedMps = 10; moving.bearingDeg = 273.25;
    auto motion = fields(nmea(moving, 10)[1]);
    assert(std::abs(std::stod(motion[7]) - 19.438444924406) < 0.001 && motion[8] == "273.25");
    Model scheduled; scheduled.setCoordinates(anchor); scheduled.setMode(1200, false); scheduled.start(0);
    assert(scheduled.tick(0, utc, &fix));
    assert(scheduled.nextDueNs() == 1200000000);
    assert(!scheduled.tick(1199999999, utc, &fix));
    assert(scheduled.tick(1200000000, utc, &fix));
    assert(scheduled.nextDueNs() == 2400000000);
    std::set<int> constellations, usedConstellations; int used = 0;
    for (const auto& satellite : satellites(1000000000)) {
        assert(satellite.cn0 >= 26 && satellite.cn0 <= 42.5);
        assert(satellite.elevation >= 0 && satellite.elevation <= 90);
        assert(satellite.azimuth >= 0 && satellite.azimuth < 360 && satellite.frequency > 0);
        constellations.insert(satellite.constellation);
        if (satellite.used) { ++used; usedConstellations.insert(satellite.constellation); }
    }
    assert(used == 10 && constellations == std::set<int>({1, 3, 5, 6}) && usedConstellations == constellations);
    for (double latitude : {-90.0, 90.0}) {
        Model pole; Coordinates polar = anchor; polar.latitude = latitude; polar.longitude = 180; pole.setCoordinates(polar); pole.start(0);
        for (int i = 0; i < 100; ++i) { assert(pole.tick(int64_t(i) * 1000000000, utc, &fix)); assert(valid(fix)); }
    }
    Model edge; Coordinates antimeridian = anchor; antimeridian.latitude = 0; antimeridian.longitude = 180;
    edge.setCoordinates(antimeridian); edge.start(0);
    for (int i = 0; i < 100; ++i) {
        assert(edge.tick(int64_t(i) * 1000000000, utc, &fix)); assert(valid(fix));
        assert(std::abs(std::remainder(fix.longitude - 180, 360)) * 111319.5 <= 3.21);
    }
    std::cout << "GNSS position, OU sigma, cadence, lifecycle, UTC, NMEA, and SV contracts passed\n";
}
