/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XENOID_TELEMETRY_H
#define XENOID_TELEMETRY_H

#define XENOID_TELEMETRY_PROFILE_PARAM "/sys/module/xenoid_kmod/parameters/telemetry_profile"
#ifndef XENOID_TELEMETRY_BATTERY_PARAM
#define XENOID_TELEMETRY_BATTERY_PARAM "/sys/module/xenoid_kmod/parameters/telemetry_battery"
#endif
#define XENOID_RAVEN_CPUS 8
#define XENOID_GIB (1024ULL * 1024 * 1024)
#define XENOID_MEMORY_TOTAL_BYTES (12 * XENOID_GIB)
#define XENOID_MEMORY_PAGE_BYTES 4096ULL
#define XENOID_MEMORY_MAX_BYTES (1ULL << 50)
#define XENOID_DEFAULT_BOOT_ID "b9b36666-6eb6-4613-9ad6-edc7bb5630f9"

enum xenoid_soc_family {
    XENOID_SOC_GOOGLE_GS = 0,
    XENOID_SOC_QCOM_SM = 1,
};

#define XENOID_DATA_MOUNT_SOURCE_MAX 96

#if defined(__GNUC__) || defined(__clang__)
#define XENOID_MAYBE_UNUSED __attribute__((unused))
#else
#define XENOID_MAYBE_UNUSED
#endif

static inline int xenoid_data_mount_source_valid(const char *s, unsigned long len)
{
    static const char prefix[] = "/dev/block/platform/";
    static const char suffix[] = "/by-name/userdata";
    const unsigned long prefix_len = sizeof(prefix) - 1;
    const unsigned long suffix_len = sizeof(suffix) - 1;
    unsigned long i;

    if (!s || len >= XENOID_DATA_MOUNT_SOURCE_MAX ||
        len <= prefix_len + suffix_len)
        return 0;
    for (i = 0; i < prefix_len; i++) {
        if (s[i] != prefix[i])
            return 0;
    }
    for (i = 0; i < suffix_len; i++) {
        if (s[len - suffix_len + i] != suffix[i])
            return 0;
    }
    if (s[prefix_len] == '/' || s[prefix_len] == '.' ||
        s[len - suffix_len - 1] == '/')
        return 0;
    for (i = prefix_len; i < len - suffix_len; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                 c == '-' || c == ':' || c == '@' || c == '/';
        if (!ok)
            return 0;
        if (c == '.' && i + 1 < len - suffix_len && s[i + 1] == '.')
            return 0;
        if (c == '/' && i + 1 < len - suffix_len &&
            (s[i + 1] == '/' || s[i + 1] == '.'))
            return 0;
    }
    return 1;
}

#define XENOID_GS101_IOMEM \
    "00000000-00000000 : exynos4210-uart\n" \
    "00000000-00000000 : 14700000.ufs\n" \
    "00000000-00000000 : 1c500000.mali\n" \
    "00000000-00000000 : System RAM\n" \
    "  00000000-00000000 : Kernel code\n" \
    "  00000000-00000000 : reserved\n" \
    "  00000000-00000000 : Kernel data\n"

#define XENOID_QCOM_SM_IOMEM \
    "00000000-00000000 : msm_serial_hs\n" \
    "00000000-00000000 : 1d84000.ufshc\n" \
    "00000000-00000000 : 3d00000.qcom,kgsl-3d0\n" \
    "00000000-00000000 : System RAM\n" \
    "  00000000-00000000 : Kernel code\n" \
    "  00000000-00000000 : reserved\n" \
    "  00000000-00000000 : Kernel data\n"

struct xenoid_battery_sample {
    int level;
    int voltage_mv;
    int temperature_deci_c;
    int status;
    int plugged;
    int health;
    int present;
    int charge_full_design_uah;
    int charge_full_uah;
    int charge_counter_uah;
    int current_ua;
};

static inline int xenoid_battery_sample_valid(const struct xenoid_battery_sample *s)
{
    return s->level >= 0 && s->level <= 100 &&
           s->voltage_mv >= 1000 && s->voltage_mv <= 6000 &&
           s->temperature_deci_c >= -500 && s->temperature_deci_c <= 1000 &&
           s->status >= 1 && s->status <= 5 &&
           (s->plugged == 0 || s->plugged == 1 || s->plugged == 2 || s->plugged == 4) &&
           (s->status != 2 || s->plugged) && (s->status != 3 || !s->plugged) &&
           s->health >= 1 && s->health <= 7 && (s->present == 0 || s->present == 1) &&
           s->charge_full_design_uah <= 100000000 && s->charge_full_uah > 0 &&
           s->charge_full_uah <= s->charge_full_design_uah &&
           s->charge_counter_uah == (long long)s->charge_full_uah * s->level / 100 &&
           s->current_ua >= -515000 && s->current_ua <= 1970000 &&
           (s->current_ua == 0 || (s->present &&
             ((s->status == 2 && s->current_ua > 0) || (s->status == 3 && s->current_ua < 0))));
}

static inline int xenoid_memory_profile_valid(unsigned long long total, unsigned long long swap)
{
    return total >= XENOID_MEMORY_PAGE_BYTES && total <= XENOID_MEMORY_MAX_BYTES &&
           total % XENOID_MEMORY_PAGE_BYTES == 0 && swap <= XENOID_MEMORY_MAX_BYTES &&
           swap % 1024 == 0;
}

static inline unsigned int xenoid_boot_seed(const char *boot_id)
{
    unsigned int hash = 2166136261U;

    for (; *boot_id && *boot_id != '\r' && *boot_id != '\n'; boot_id++)
        hash = (hash ^ (unsigned char)*boot_id) * 16777619U;
    return hash;
}

struct xenoid_irq_row {
    const char *label;
    const char *description;
    unsigned int base;
    unsigned int per_second;
};

static const struct xenoid_irq_row xenoid_gs101_irqs[] = {
    {" 17", "GICv3  30 Level  arch_timer", 1024, 270},
    {" 45", "GICv3  98 Level  exynos4210-uart", 128, 9},
    {" 71", "GICv3 152 Level  14700000.ufs", 512, 72},
    {" 88", "GICv3 204 Level  1c500000.mali", 4096, 61},
    {" 96", "GICv3 212 Edge   sec_ts", 256, 12},
    {"IPI0", "Rescheduling interrupts", 350, 86},
    {"IPI1", "Function call interrupts", 220, 49},
    {"IPI2", "CPU stop interrupts", 0, 0},
    {"IPI3", "CPU stop (for crash dump) interrupts", 0, 0},
    {"IPI4", "Timer broadcast interrupts", 96, 16},
    {"IPI5", "IRQ work interrupts", 110, 33},
};

static const struct xenoid_irq_row xenoid_qcom_sm_irqs[] XENOID_MAYBE_UNUSED = {
    {" 11", "GICv3  30 Level  arch_timer", 1024, 270},
    {" 42", "GICv3 114 Level  msm_serial_hs", 128, 8},
    {" 68", "GICv3 297 Level  1d84000.ufshc", 512, 74},
    {" 79", "GICv3 332 Level  kgsl-3d0", 4096, 63},
    {" 91", "GICv3 546 Edge   glink-native-cdsp", 384, 19},
    {"104", "GICv3 686 Edge   ipa", 768, 41},
    {"118", "GICv3 165 Level  dwc3", 256, 11},
    {"129", "GICv3 386 Level  qup_se", 320, 15},
    {"IPI0", "Rescheduling interrupts", 350, 86},
    {"IPI1", "Function call interrupts", 220, 49},
    {"IPI2", "CPU stop interrupts", 0, 0},
    {"IPI3", "CPU stop (for crash dump) interrupts", 0, 0},
    {"IPI4", "Timer broadcast interrupts", 96, 16},
    {"IPI5", "IRQ work interrupts", 110, 33},
};

static const struct xenoid_irq_row xenoid_gs101_softirqs[] = {
    {"HI", 0, 0, 0},
    {"TIMER", 0, 10000, 136},
    {"NET_TX", 0, 120, 12},
    {"NET_RX", 0, 1200, 67},
    {"BLOCK", 0, 500, 35},
    {"IRQ_POLL", 0, 0, 0},
    {"TASKLET", 0, 300, 21},
    {"SCHED", 0, 5000, 82},
    {"HRTIMER", 0, 0, 0},
    {"RCU", 0, 9000, 112},
};

static inline unsigned long long xenoid_irq_count(
    const struct xenoid_irq_row *row, unsigned int seed, unsigned int cpu,
    unsigned long long boottime_ms)
{
    unsigned int weight;

    if (!row->per_second)
        return 0;
    seed ^= (cpu + 1) * 0x9e3779b9U;
    seed ^= seed >> 16;
    seed *= 0x7feb352dU;
    seed ^= seed >> 15;
    weight = 76 + seed % 49;
    return (row->base * weight) / 100 +
           (boottime_ms * row->per_second * weight) / 100000;
}

struct xenoid_memory_sample {
    unsigned long long total_pages;
    unsigned long long free_pages;
    unsigned long long available_pages;
    unsigned long long cached_pages;
    unsigned long long swap_bytes;
    unsigned short procs;
};

struct xenoid_memory_history {
    unsigned long long tick;
    unsigned long long base_anon_pages;
    struct xenoid_memory_sample sample;
};

#define XENOID_MEMINFO_PAGES(X) \
    X("MemTotal:", total_pages) \
    X("MemFree:", free_pages) \
    X("MemAvailable:", available_pages) \
    X("Buffers:", buffers_pages) \
    X("Cached:", cached_pages) \
    X("SwapCached:", 0) \
    X("Active:", active_pages) \
    X("Inactive:", inactive_pages) \
    X("Active(anon):", active_anon_pages) \
    X("Inactive(anon):", inactive_anon_pages) \
    X("Active(file):", active_file_pages) \
    X("Inactive(file):", inactive_file_pages) \
    X("Unevictable:", 0) \
    X("Mlocked:", 0) \
    X("Dirty:", dirty_pages) \
    X("Writeback:", 0) \
    X("AnonPages:", anon_pages) \
    X("Mapped:", mapped_pages) \
    X("Shmem:", shared_pages) \
    X("Slab:", slab_pages) \
    X("SReclaimable:", shared_pages) \
    X("SUnreclaim:", buffers_pages) \
    X("KernelStack:", stack_pages) \
    X("PageTables:", table_pages) \
    X("Committed_AS:", committed_pages)

/* The emitter receives kB values; the sample and all divisions below use
 * 4-KiB profile pages, independent of the engine kernel's native page size. */
static inline void xenoid_emit_meminfo(const struct xenoid_memory_sample *sample,
                                        void (*emit)(void *, const char *, unsigned long long),
                                        void *context)
{
    const unsigned long long total_pages = sample->total_pages;
    const unsigned long long free_pages = sample->free_pages;
    const unsigned long long available_pages = sample->available_pages;
    const unsigned long long cached_pages = sample->cached_pages;
    const unsigned long long buffers_pages = total_pages / 96;
    const unsigned long long shared_pages = total_pages / 48;
    const unsigned long long active_anon_pages = total_pages / 8;
    const unsigned long long inactive_anon_pages = total_pages / 24;
    const unsigned long long active_file_pages = cached_pages / 2;
    const unsigned long long inactive_file_pages = cached_pages - active_file_pages;
    const unsigned long long active_pages = active_anon_pages + active_file_pages;
    const unsigned long long inactive_pages = inactive_anon_pages + inactive_file_pages;
    const unsigned long long anon_pages = active_anon_pages + inactive_anon_pages;
    const unsigned long long mapped_pages = total_pages / 24;
    const unsigned long long slab_pages = buffers_pages + shared_pages;
    const unsigned long long stack_pages = total_pages / 768;
    const unsigned long long table_pages = total_pages / 384;
    const unsigned long long dirty_pages = buffers_pages < 32 ? buffers_pages : 32;
    const unsigned long long committed_pages = total_pages * 5 / 12;
    const unsigned long long swap_kib = sample->swap_bytes / 1024;
#define XENOID_EMIT(name, pages) emit(context, name, (pages) * 4ULL);
    XENOID_MEMINFO_PAGES(XENOID_EMIT)
#undef XENOID_EMIT
    emit(context, "SwapTotal:", swap_kib);
    emit(context, "SwapFree:", swap_kib);
    emit(context, "CommitLimit:", total_pages * 2 + swap_kib);
}
#undef XENOID_MEMINFO_PAGES

static inline unsigned long long xenoid_min_ull(unsigned long long a,
                                                unsigned long long b)
{
    return a < b ? a : b;
}

static inline void xenoid_update_memory_sample(
    struct xenoid_memory_history *history, unsigned long long tick,
    unsigned long long anon_pages, unsigned long long total_pages,
    unsigned long long swap_bytes)
{
    struct xenoid_memory_sample *sample = &history->sample;
    unsigned long long model_pages = total_pages;
    unsigned long long low = (model_pages * 29 + 119) / 120;
    unsigned long long high = model_pages * 44 / 120;
    unsigned long long available_low = (model_pages * 58 + 119) / 120;
    unsigned long long available_high = model_pages * 76 / 120;
    unsigned long long now_free, target, midpoint, drift, span;
    unsigned long long phase = tick % 32;
    int first = sample->total_pages != total_pages;

    if (!first && tick == history->tick && swap_bytes == sample->swap_bytes)
        return;
    if (high < low)
        high = low;
    if (available_high < available_low)
        available_high = available_low;
    span = high - low;
    midpoint = low + span / 2;
    drift = xenoid_min_ull(8, span / 4);
    if (first)
        history->base_anon_pages = anon_pages;
    if (anon_pages >= history->base_anon_pages)
        target = midpoint - xenoid_min_ull((anon_pages - history->base_anon_pages) / 8,
                                            midpoint - low - drift);
    else
        target = midpoint + xenoid_min_ull((history->base_anon_pages - anon_pages) / 8,
                                            high - midpoint - drift);
    target = target - drift + (phase <= 16 ? phase : 32 - phase) * drift / 8;

    /* Related reads share a quarter-second sample. Across a boundary the
     * estimate can move only one 4-KiB page, even under abrupt host pressure. */
    now_free = sample->free_pages;
    if (first)
        now_free = target;
    else if (target >= now_free)
        now_free += xenoid_min_ull(target - now_free, tick - history->tick);
    else
        now_free -= xenoid_min_ull(now_free - target, tick - history->tick);
    sample->total_pages = total_pages;
    sample->free_pages = now_free;
    sample->available_pages = now_free + (model_pages * 30 / 120);
    if (sample->available_pages < available_low)
        sample->available_pages = available_low;
    if (sample->available_pages > available_high)
        sample->available_pages = available_high;
    sample->cached_pages = sample->available_pages - now_free;
    sample->swap_bytes = swap_bytes;
    sample->procs = 430 + (span ? (high - now_free) * 96 / span : 48)
                    + (tick / 16 % 15);
    history->tick = tick;
}

#endif
