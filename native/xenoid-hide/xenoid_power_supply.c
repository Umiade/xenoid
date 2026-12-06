#include "xenoid_power_supply.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static const char *status_text(long status) {
  switch (status) {
    case 1: return "Unknown";
    case 2: return "Charging";
    case 3: return "Discharging";
    case 4: return "Not charging";
    case 5: return "Full";
    default: return NULL;
  }
}

static const char *health_text(long health) {
  switch (health) {
    case 1: return "Unknown";
    case 2: return "Good";
    case 3: return "Overheat";
    case 4: return "Dead";
    case 5: return "Over voltage";
    case 6: return "Unspecified failure";
    case 7: return "Cold";
    default: return NULL;
  }
}

static const char *capacity_level_text(long level) {
  if (level <= 5) return "Critical";
  if (level <= 15) return "Low";
  if (level >= 100) return "Full";
  if (level >= 90) return "High";
  return "Normal";
}

static long bounded(long v, long low, long high) {
  if (v < low) return low;
  return v > high ? high : v;
}

/* A deterministic triangle wave changes gradually between 30-second samples.
 * Distinct periods and phases avoid moving every metric in lockstep. */
static long drift(unsigned long long seconds, unsigned int seed,
                  unsigned int half_period, long extent) {
  unsigned int phase = (seconds % (2 * half_period) + seed % (2 * half_period))
                       % (2 * half_period);
  unsigned int rise = phase <= half_period ? phase : 2 * half_period - phase;
  return 2 * extent * rise / half_period - extent;
}

static int battery_values(const struct xenoid_battery_profile *profile,
                          struct xenoid_battery_sample *sample) {
  const char *technology = profile->technology;
  size_t length = technology ? strlen(technology) : 0;
  if (profile->scale != 100 || length == 0 || length > 32 ||
      strchr(technology, '\n') || strchr(technology, '\r') ||
      profile->minimum_capacity_mah <= 0 ||
      profile->minimum_capacity_mah > profile->capacity_mah ||
      profile->capacity_mah > 100000 ||
      profile->charge_full_design_uah != profile->capacity_mah * 1000) return -1;

#define COPY(field) do { \
    if (profile->field < INT_MIN || profile->field > INT_MAX) return -1; \
    sample->field = (int)profile->field; \
  } while (0)
  COPY(level); COPY(voltage_mv); COPY(temperature_deci_c);
  COPY(status); COPY(plugged); COPY(health); COPY(present);
  COPY(charge_full_design_uah); COPY(charge_full_uah);
  COPY(charge_counter_uah); COPY(current_ua);
#undef COPY
  return xenoid_battery_sample_valid(sample) ? 0 : -1;
}

int xenoid_sample_battery(struct xenoid_battery_profile *profile,
                          unsigned long long elapsed_seconds, unsigned int seed,
                          struct xenoid_battery_sample *sample) {
  if (battery_values(profile, sample)) {
    errno = EINVAL;
    return -1;
  }

  if (profile->present && (profile->status == 2 || profile->status == 3)) {
    const unsigned int floor = 24, ceiling = 92, drain = 1080, fill = 240;
    const unsigned int down_seconds = (ceiling - floor) * drain;
    const unsigned int up_seconds = (ceiling - floor) * fill;
    const unsigned long long elapsed = elapsed_seconds;
    const long charger = profile->plugged ? profile->plugged : 2;
    if (profile->level >= floor && profile->level <= ceiling) {
      unsigned int start = profile->status == 3
          ? (ceiling - profile->level) * drain
          : down_seconds + (profile->level - floor) * fill;
      unsigned int phase = (start + elapsed % (down_seconds + up_seconds))
                           % (down_seconds + up_seconds);
      if (phase < down_seconds) {
        profile->level = ceiling - phase / drain;
        profile->status = 3;
        profile->plugged = 0;
      } else {
        profile->level = floor + (phase - down_seconds) / fill;
        profile->status = 2;
        profile->plugged = charger;
      }
    }
    /* The standard seed uses the voltage model; a nonstandard profile
     * voltage remains a calibration offset about its supplied level. */
    long voltage_offset = sample->voltage_mv == 4100 ? 0
        : sample->voltage_mv - (3680 + 6L * sample->level);
    profile->voltage_mv = bounded(3680 + profile->level * 6 + voltage_offset +
                                  drift(elapsed, seed, 83, 12), 1000, 6000);
    profile->current_ua = profile->status == 2
        ? 1850000 + drift(elapsed, seed >> 4, 121, 120000)
        : -420000 + drift(elapsed, seed >> 4, 121, 95000);
    profile->charge_counter_uah = (long long)profile->charge_full_uah * profile->level / 100;
    long temperature = profile->temperature_deci_c;
    long low = temperature < 302 ? temperature - 8 : 302;
    long high = temperature > 328 ? temperature + 8 : 328;
    profile->temperature_deci_c = bounded(temperature + drift(elapsed, seed >> 8, 173, 8)
        + (profile->status == 2 ? 5 : 0), bounded(low, -500, 1000), bounded(high, -500, 1000));
  }
  return battery_values(profile, sample);
}

long xenoid_sample_thermal(long baseline_mc, int zone, long battery_deci_c,
                           unsigned long long elapsed_seconds, unsigned int seed) {
  if (zone == 1 && baseline_mc == 31000) return battery_deci_c * 100;
  if (zone < 0 || zone >= 5) return baseline_mc;
  long low = baseline_mc >= 31200 ? 31200 : baseline_mc;
  long high = baseline_mc <= 37400 ? 37400 : baseline_mc;
  return bounded(baseline_mc + drift(elapsed_seconds, seed + (unsigned int)zone * 137U,
                                     137 + (unsigned int)zone * 37, 350), low, high);
}

static int set_file(
    struct xenoid_battery_file *file,
    const char *name,
    const char *format,
    long value) {
  file->name = name;
  int written = snprintf(file->value, sizeof(file->value), format, value);
  return written < 0 || (size_t)written >= sizeof(file->value) ? -1 : 0;
}

static int set_text(
    struct xenoid_battery_file *file,
    const char *name,
    const char *value) {
  file->name = name;
  int written = snprintf(file->value, sizeof(file->value), "%s\n", value);
  return written < 0 || (size_t)written >= sizeof(file->value) ? -1 : 0;
}

int xenoid_render_battery_files(
    const struct xenoid_battery_profile *profile,
    struct xenoid_battery_file *files,
    size_t count) {
  if (profile == NULL || files == NULL || count < XENOID_BATTERY_FILE_COUNT) {
    errno = EINVAL;
    return -1;
  }
  struct xenoid_battery_sample sample;
  if (battery_values(profile, &sample)) {
    errno = EINVAL;
    return -1;
  }
  const char *status = status_text(profile->status);
  const char *health = health_text(profile->health);
  const char *technology = profile->technology;

  size_t index = 0;
  if (set_file(&files[index++], "capacity", "%ld\n", profile->level)
      || set_text(&files[index++], "status", status)
      || set_text(&files[index++], "health", health)
      || set_file(&files[index++], "present", "%ld\n", profile->present)
      || set_file(&files[index++], "temp", "%ld\n", profile->temperature_deci_c)
      || set_file(&files[index++], "voltage_now", "%ld\n", profile->voltage_mv * 1000)
      || set_file(&files[index++], "current_now", "%ld\n", profile->current_ua)
      || set_text(&files[index++], "technology", technology)
      || set_text(&files[index++], "capacity_level", capacity_level_text(profile->level))
      || set_file(&files[index++], "charge_full_design", "%ld\n", profile->charge_full_design_uah)
      || set_file(&files[index++], "charge_full", "%ld\n", profile->charge_full_uah)
      || set_file(&files[index++], "charge_counter", "%ld\n", profile->charge_counter_uah)
      || set_text(&files[index++], "type", "Battery")
      || set_file(&files[index++], "online", "%ld\n", profile->present)) {
    errno = EOVERFLOW;
    return -1;
  }

  struct xenoid_battery_file *uevent = &files[index++];
  uevent->name = "uevent";
  int written = snprintf(
      uevent->value,
      sizeof(uevent->value),
      "POWER_SUPPLY_NAME=battery\n"
      "POWER_SUPPLY_TYPE=Battery\n"
      "POWER_SUPPLY_STATUS=%s\n"
      "POWER_SUPPLY_HEALTH=%s\n"
      "POWER_SUPPLY_PRESENT=%ld\n"
      "POWER_SUPPLY_TECHNOLOGY=%s\n"
      "POWER_SUPPLY_CAPACITY=%ld\n"
      "POWER_SUPPLY_CAPACITY_LEVEL=%s\n"
      "POWER_SUPPLY_VOLTAGE_NOW=%ld\n"
      "POWER_SUPPLY_CURRENT_NOW=%ld\n"
      "POWER_SUPPLY_CHARGE_FULL_DESIGN=%ld\n"
      "POWER_SUPPLY_CHARGE_FULL=%ld\n"
      "POWER_SUPPLY_CHARGE_COUNTER=%ld\n"
      "POWER_SUPPLY_TEMP=%ld\n",
      status,
      health,
      profile->present,
      technology,
      profile->level,
      capacity_level_text(profile->level),
      profile->voltage_mv * 1000,
      profile->current_ua,
      profile->charge_full_design_uah,
      profile->charge_full_uah,
      profile->charge_counter_uah,
      profile->temperature_deci_c);
  if (written < 0 || (size_t)written >= sizeof(uevent->value)
      || index != XENOID_BATTERY_FILE_COUNT) {
    errno = EOVERFLOW;
    return -1;
  }
  return 0;
}
