#ifndef RAVEN_DISPLAY_PROFILE_H
#define RAVEN_DISPLAY_PROFILE_H

#include <limits.h>
#include <stdio.h>
#include <string.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#else
#define PROP_VALUE_MAX 92
#endif

static inline int raven_profile_int(const char *name, int fallback,
                                    int minimum, int maximum) {
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", "/data/local/tmp/xenoid-profile", name);
    FILE *file = fopen(path, "re");
    if (file == NULL) return fallback;
    long value = 0;
    int parsed = fscanf(file, "%ld", &value);
    fclose(file);
    return parsed == 1 && value >= minimum && value <= maximum ? (int)value : fallback;
}

static inline int raven_initial_refresh_hz(void) {
#ifdef __ANDROID__
    char fps[PROP_VALUE_MAX];
    if (__system_property_get("ro.boot.redroid_fps", fps) > 0) {
        if (strcmp(fps, "60") == 0) return 60;
        if (strcmp(fps, "90") == 0) return 90;
        if (strcmp(fps, "120") == 0) return 120;
    }
#endif
    int hz = raven_profile_int("display_defaultRefreshRateHz", 120, 60, 120);
    if (hz == 60) return 60;
    if (hz == 90) return 90;
    return 120;
}

static inline int raven_display_period_us(void) {
    static int period_us;
    if (period_us == 0) {
        int hz = raven_initial_refresh_hz();
        period_us = hz == 120 ? 8333 : (hz == 90 ? 11111 : 16666);
    }
    return period_us;
}

#endif
