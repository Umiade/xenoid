#include "sensor_catalog.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr XenoidSensorSpec kCatalog[] = {
    {1, 1, "android.sensor.accelerometer", "LSM6DSR Accelerometer",
     "STMicroelectronics", 1, 78.4532f, 0.00239563f, 0.24f, 5000, 200000, 0},
    {2, 4, "android.sensor.gyroscope", "LSM6DSR Gyroscope",
     "STMicroelectronics", 1, 34.9066f, 0.00122173f, 0.55f, 5000, 200000, 0},
    {3, 2, "android.sensor.magnetic_field", "MMC56X3X Magnetometer",
     "MEMSIC", 1, 3000.0f, 0.1f, 0.2f, 10000, 200000, 0},
    {4, 8, "android.sensor.proximity", "TMD3719 Proximity",
     "ams AG", 1, 5.0f, 1.0f, 0.13f, 0, 0, 2},
    {5, 5, "android.sensor.light", "TMD3719 Light",
     "ams AG", 1, 12000.0f, 1.0f, 0.13f, 0, 0, 2},
    {6, 6, "android.sensor.pressure", "ICP10101 Pressure",
     "TDK InvenSense", 1, 1100.0f, 0.0002f, 0.02f, 50000, 1000000, 0},
    {7, 35, "android.sensor.accelerometer_uncalibrated",
     "LSM6DSR Accelerometer Uncalibrated", "STMicroelectronics", 1,
     78.4532f, 0.00239563f, 0.24f, 5000, 200000, 0},
    {8, 16, "android.sensor.gyroscope_uncalibrated",
     "LSM6DSR Gyroscope Uncalibrated", "STMicroelectronics", 1,
     34.9066f, 0.00122173f, 0.55f, 5000, 200000, 0},
    {9, 14, "android.sensor.magnetic_field_uncalibrated",
     "MMC56X3X Magnetometer Uncalibrated", "MEMSIC", 1,
     3000.0f, 0.1f, 0.2f, 10000, 200000, 0},
    {10, 19, "android.sensor.step_counter", "CHRE Step Counter",
     "Google LLC", 1, 1.0f, 1.0f, 0.0f, 0, 0, 2},
    {11, 18, "android.sensor.step_detector", "CHRE Step Detector",
     "Google LLC", 1, 1.0f, 1.0f, 0.0f, 0, 0, 6},
    {13, 15, "android.sensor.game_rotation_vector",
     "CHRE Game Rotation Vector", "Google LLC", 1,
     1.0f, 1.0f, 0.0f, 5000, 200000, 0},
    {14, 20, "android.sensor.geomagnetic_rotation_vector",
     "CHRE Geomagnetic Rotation Vector", "Google LLC", 1,
     1.0f, 1.0f, 0.0f, 10000, 200000, 0},
    {15, 9, "android.sensor.gravity", "CHRE Gravity",
     "Google LLC", 1, 9.80665f, 0.001f, 0.0f, 10000, 200000, 0},
    {16, 10, "android.sensor.linear_acceleration",
     "CHRE Linear Acceleration", "Google LLC", 1,
     78.4532f, 0.00239563f, 0.0f, 5000, 200000, 0},
    {17, 11, "android.sensor.rotation_vector", "CHRE Rotation Vector",
     "Google LLC", 1, 1.0f, 1.0f, 0.0f, 5000, 200000, 0},
    {18, 3, "android.sensor.orientation", "CHRE Orientation",
     "Google LLC", 1, 360.0f, 0.01f, 0.0f, 10000, 200000, 0},
    {19, 65545, "com.google.sensor.rear_light", "VD6282 Rear Light Sensor",
     "STMicroelectronics", 1, 65535.0f, 1.0f, 0.13f, 0, 0, 2},
};

struct DynamicSensorStorage {
  std::vector<std::string> strings;
  std::vector<XenoidSensorSpec> specs;
};

static DynamicSensorStorage g_dynamic_catalog;
static std::once_flag g_catalog_once;
static std::once_flag g_seed_once;
static uint32_t g_boot_seed = 0x5a17e391u;

static void init_boot_seed() {
  FILE *f = std::fopen("/data/local/tmp/xenoid-profile/boot_id", "re");
  if (!f) return;
  char buf[96];
  if (std::fgets(buf, sizeof(buf), f)) {
    uint32_t h = 2166136261u;
    for (const char *p = buf; *p && *p != '\r' && *p != '\n'; ++p) {
      h = (h ^ static_cast<unsigned char>(*p)) * 16777619u;
    }
    if (h != 0u) g_boot_seed = h;
  }
  std::fclose(f);
}

static uint32_t boot_seed() {
  std::call_once(g_seed_once, init_boot_seed);
  return g_boot_seed;
}

static double hash_unit_noise(uint32_t seed, uint32_t channel, int64_t bucket) {
  uint64_t x = (static_cast<uint64_t>(seed) << 32) ^
               (static_cast<uint64_t>(channel) * 0x9e3779b97f4a7c15ULL) ^
               (static_cast<uint64_t>(bucket) * 0xbf58476d1ce4e5b9ULL);
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  x ^= (x >> 31);
  // Map top 24 bits to [-1.0, +1.0].
  return (static_cast<double>(x >> 40) / static_cast<double>(1u << 23)) - 1.0;
}

static float smooth_physical_signal(uint32_t channel, double seconds) {
  const uint32_t seed = boot_seed();
  const double phase1 = static_cast<double>((seed ^ (channel * 2654435761u)) & 0xffffu) * 0.0000958738;
  const double phase2 = static_cast<double>(((seed >> 16) ^ (channel * 2246822519u)) & 0xffffu) * 0.0000958738;
  const double drift =
      0.55 * std::sin(seconds * 0.173 + phase1) +
      0.27 * std::sin(seconds * 0.619 + phase2) +
      0.18 * std::cos(seconds * 1.317 + phase1 * 0.7);
  const double scaled = seconds * 5.0;
  const int64_t b0 = static_cast<int64_t>(std::floor(scaled));
  const double frac = scaled - static_cast<double>(b0);
  const double n0 = hash_unit_noise(seed, channel, b0);
  const double n1 = hash_unit_noise(seed, channel, b0 + 1);
  const double jitter = n0 + (n1 - n0) * frac;
  return static_cast<float>(0.78 * drift + 0.22 * jitter);
}

static void init_dynamic_catalog() {
  FILE *f = std::fopen("/data/local/tmp/xenoid-profile/sensors_catalog.tsv", "re");
  if (!f) return;
  std::vector<std::string> strings;
  std::vector<XenoidSensorSpec> specs;
  strings.reserve(96);
  specs.reserve(32);
  char line[512];
  while (std::fgets(line, sizeof(line), f) && specs.size() < 32) {
    size_t len = std::strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
    if (len == 0 || line[0] == '#') continue;
    char *cols[12];
    int ncols = 0;
    char *p = line;
    while (ncols < 12) {
      cols[ncols++] = p;
      char *tab = std::strchr(p, '\t');
      if (!tab) break;
      *tab = '\0';
      p = tab + 1;
    }
    if (ncols != 12) continue;
    XenoidSensorSpec s{};
    s.handle = static_cast<int32_t>(std::strtol(cols[0], nullptr, 10));
    s.type = static_cast<int32_t>(std::strtol(cols[1], nullptr, 10));
    strings.emplace_back(cols[2]);
    strings.emplace_back(cols[3]);
    strings.emplace_back(cols[4]);
    s.version = static_cast<int32_t>(std::strtol(cols[5], nullptr, 10));
    s.maximum_range = std::strtof(cols[6], nullptr);
    s.resolution = std::strtof(cols[7], nullptr);
    s.power_ma = std::strtof(cols[8], nullptr);
    s.minimum_delay_us = static_cast<int32_t>(std::strtol(cols[9], nullptr, 10));
    s.maximum_delay_us = static_cast<int32_t>(std::strtol(cols[10], nullptr, 10));
    s.flags = static_cast<int32_t>(std::strtol(cols[11], nullptr, 10));
    if (s.handle <= 0 || s.type <= 0 || !std::isfinite(s.maximum_range) || s.maximum_range <= 0.0f) {
      strings.resize(strings.size() - 3);
      continue;
    }
    specs.push_back(s);
  }
  std::fclose(f);
  if (!specs.empty()) {
    g_dynamic_catalog.strings = std::move(strings);
    g_dynamic_catalog.specs = std::move(specs);
    for (size_t i = 0; i < g_dynamic_catalog.specs.size(); ++i) {
      g_dynamic_catalog.specs[i].type_string = g_dynamic_catalog.strings[i * 3 + 0].c_str();
      g_dynamic_catalog.specs[i].name = g_dynamic_catalog.strings[i * 3 + 1].c_str();
      g_dynamic_catalog.specs[i].vendor = g_dynamic_catalog.strings[i * 3 + 2].c_str();
    }
  }
}

}  // namespace

extern "C" const XenoidSensorSpec *xenoid_sensor_catalog(size_t *count) {
  std::call_once(g_catalog_once, init_dynamic_catalog);
  if (!g_dynamic_catalog.specs.empty()) {
    if (count != nullptr) *count = g_dynamic_catalog.specs.size();
    return g_dynamic_catalog.specs.data();
  }
  if (count != nullptr) *count = sizeof(kCatalog) / sizeof(kCatalog[0]);
  return kCatalog;
}

extern "C" int xenoid_sensor_scalar_sample(
    int32_t type, double seconds, float *value) {
  if (value == nullptr || !std::isfinite(seconds)) return -1;
  switch (type) {
    case 5: {
      const float base = 72.0f + static_cast<float>(boot_seed() % 11u);
      *value = base + 3.5f * smooth_physical_signal(5u, seconds);
      return 0;
    }
    case 6: {
      const float base = 1007.0f + static_cast<float>((boot_seed() >> 8) % 9u) * 0.4f;
      *value = base + 0.045f * smooth_physical_signal(6u, seconds);
      return 0;
    }
    case 8:
      *value = 5.0f;
      return 0;
    case 18:
      *value = 1.0f;
      return 0;
    case 65545: {
      const float base = 44.0f + static_cast<float>((boot_seed() >> 16) % 13u);
      *value = base + 4.5f * smooth_physical_signal(65545u, seconds);
      return 0;
    }
    default:
      return -1;
  }
}

extern "C" int xenoid_sensor_period_valid(
    int32_t minimum_delay_us,
    int32_t maximum_delay_us,
    int64_t sampling_period_ns,
    int64_t max_report_latency_ns) {
  if (minimum_delay_us < 0 || maximum_delay_us < 0
      || (maximum_delay_us > 0 && maximum_delay_us < minimum_delay_us)
      || sampling_period_ns <= 0 || max_report_latency_ns < 0) {
    return 0;
  }
  const int64_t minimum_ns =
      static_cast<int64_t>(minimum_delay_us) * 1000LL;
  const int64_t maximum_ns =
      static_cast<int64_t>(maximum_delay_us) * 1000LL;
  if ((minimum_ns > 0 && sampling_period_ns < minimum_ns)
      || (maximum_ns > 0 && sampling_period_ns > maximum_ns)) {
    return 0;
  }
  return 1;
}
