/*
 * Copyright 2026
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#define _GNU_SOURCE
#include "audio_compat.h"
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef RAVEN_AUDIO_TAP_PATH
#define RAVEN_AUDIO_TAP_PATH "/dev/socket/.xenoid_audio_tap"
#endif
#ifndef RAVEN_AUDIO_MIC_PATH
#define RAVEN_AUDIO_MIC_PATH "/data/misc/audio/source/mic.pcm"
#endif
#ifndef RAVEN_AUDIO_UID
#define RAVEN_AUDIO_UID 1041 /* AID_AUDIOSERVER */
#endif
#ifndef RAVEN_AUDIO_GID
#define RAVEN_AUDIO_GID 1000 /* AID_SYSTEM */
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#define RAVEN_RATE 48000u
#define RAVEN_PERIOD_MS 5u
#define RAVEN_CLIENTS 4
#define RAVEN_INPUTS 4u
#define RAVEN_IO_CHUNK 4096u
#define RAVEN_NS_PER_SECOND INT64_C(1000000000)

/* Test substitutions live in the including C harness, never in runtime env. */
#ifndef RAVEN_NOW
static int64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * RAVEN_NS_PER_SECOND + ts.tv_nsec;
}
#define RAVEN_NOW monotonic_ns
#endif
#ifndef RAVEN_SLEEP
static int sleep_until_ns(int64_t deadline) {
#ifdef __ANDROID__
    struct timespec ts = {deadline / RAVEN_NS_PER_SECOND, deadline % RAVEN_NS_PER_SECOND};
    int error;
    do { error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL); }
    while (error == EINTR);
    return error ? -error : 0;
#else
    for (;;) {
        int64_t now = RAVEN_NOW();
        if (now < 0) return -errno;
        if (now >= deadline) return 0;
        int64_t delta = deadline - now;
        struct timespec ts = {delta / RAVEN_NS_PER_SECOND, delta % RAVEN_NS_PER_SECOND};
        if (nanosleep(&ts, NULL) != 0 && errno != EINTR) return -errno;
    }
#endif
}
#define RAVEN_SLEEP sleep_until_ns
#endif
#ifndef RAVEN_SEND
#define RAVEN_SEND send
#endif
#ifndef RAVEN_PREAD
#define RAVEN_PREAD pread
#endif
#ifndef RAVEN_READ
#define RAVEN_READ read
#endif

struct raven_clock {
    bool active;
    int64_t origin_ns;
    int64_t last_ns;
    uint64_t epoch_frames;
    uint64_t session_frames;
    uint64_t total_frames;
    uint64_t lost_frames;
};
struct raven_device;
struct raven_stream {
    /* Both legacy stream interfaces begin with audio_stream_t. */
    union { audio_stream_out_t out; audio_stream_in_t in; } api;
    pthread_mutex_t lock;
    struct raven_device *device;
    bool input;
    uint32_t rate;
    audio_channel_mask_t channels;
    audio_devices_t routing;
    audio_source_t source;
    struct raven_clock clock;
    int clients[RAVEN_CLIENTS];
    int source_fd;
    bool source_fifo;
    off_t source_size;
    off_t source_position;
    uint64_t next_source_probe_frame;
    unsigned char carry[4];
    size_t carry_bytes;
    uint64_t random_state;
    float gaussian_spare;
    bool have_gaussian_spare;
};
struct raven_device {
    audio_hw_device_t api;
    pthread_mutex_t lock;
    int listener;
    struct raven_stream *output;
    unsigned int inputs;
    bool mic_mute;
    audio_mode_t mode;
};

static size_t channels_count(const struct raven_stream *s) {
    return s->channels == AUDIO_CHANNEL_IN_MONO ? 1u : 2u;
}
static size_t frame_size(const struct raven_stream *s) { return channels_count(s) * 2u; }
static uint64_t frames_ns(uint64_t frames, uint32_t rate) {
    /* Split before multiplying: no accumulated per-buffer rounding drift. */
    return (frames / rate) * (uint64_t)RAVEN_NS_PER_SECOND +
           ((frames % rate) * (uint64_t)RAVEN_NS_PER_SECOND) / rate;
}
static int pace(struct raven_stream *s, uint64_t frames) {
    int64_t now = RAVEN_NOW();
    if (now < 0) return -errno;
    struct raven_clock *c = &s->clock;
    int64_t period = RAVEN_PERIOD_MS * INT64_C(1000000);
    if (!c->active) {
        c->active = true;
        c->origin_ns = now;
        c->epoch_frames = 0;
    } else {
        int64_t deadline = c->origin_ns + (int64_t)frames_ns(c->epoch_frames, s->rate);
        /* A genuine underrun starts a new timing epoch; don't burst through
         * stale deadlines after a pause. Presentation counts survive standby. */
        if (now - deadline > period) {
            if (s->input) {
                uint64_t lost = ((uint64_t)(now - deadline - period) * s->rate) /
                                (uint64_t)RAVEN_NS_PER_SECOND;
                c->lost_frames += lost;
                c->total_frames += lost;
            }
            c->origin_ns = now;
            c->epoch_frames = 0;
        }
    }
    uint64_t elapsed = frames_ns(c->epoch_frames + frames, s->rate);
    if (elapsed > (uint64_t)(INT64_MAX - c->origin_ns)) return -EINVAL;
    int64_t deadline = c->origin_ns + (int64_t)elapsed;
    int error = RAVEN_SLEEP(deadline);
    if (error) return error;
    c->epoch_frames += frames;
    c->session_frames += frames;
    c->total_frames += frames;
    c->last_ns = deadline;
    return 0;
}
static int io_valid(const struct raven_stream *s, const void *buffer, size_t bytes) {
    return (buffer || !bytes) && bytes <= (size_t)SSIZE_MAX && bytes % frame_size(s) == 0 &&
           bytes / frame_size(s) / s->rate < (uint64_t)INT64_MAX / RAVEN_NS_PER_SECOND;
}
static int normalize_config(audio_config_t *config, bool input) {
    bool invalid = false;
    if (!config->sample_rate) config->sample_rate = RAVEN_RATE;
    if (!config->channel_mask) config->channel_mask = input ? AUDIO_CHANNEL_IN_MONO : AUDIO_CHANNEL_OUT_STEREO;
    if (!config->format) config->format = AUDIO_FORMAT_PCM_16_BIT;
    if (config->sample_rate != RAVEN_RATE && (!input || config->sample_rate != 16000)) {
        config->sample_rate = RAVEN_RATE;
        invalid = true;
    }
    if ((!input && config->channel_mask != AUDIO_CHANNEL_OUT_STEREO) ||
        (input && config->channel_mask != AUDIO_CHANNEL_IN_MONO && config->channel_mask != AUDIO_CHANNEL_IN_STEREO)) {
        config->channel_mask = input ? AUDIO_CHANNEL_IN_MONO : AUDIO_CHANNEL_OUT_STEREO;
        invalid = true;
    }
    if (config->format != AUDIO_FORMAT_PCM_16_BIT) {
        config->format = AUDIO_FORMAT_PCM_16_BIT;
        invalid = true;
    }
    config->frame_count = config->sample_rate * RAVEN_PERIOD_MS / 1000;
    return invalid ? -EINVAL : 0;
}

static int nonblocking_fd(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return -errno;
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) return -errno;
#endif
    return 0;
}
static int adopt_listener(void) {
    /* init owns binding/chown and the path's lifecycle. Never unlink somebody
     * else's socket or grant audioserver CAP_DAC_OVERRIDE/CAP_CHOWN. */
    /* Android init passes ANDROID_SOCKET_<name> verbatim; accept both verbatim
     * and underscore-normalized forms so host contract tests stay compatible. */
    const char *value = getenv("ANDROID_SOCKET_.xenoid_audio_tap");
    if (!value || !*value) value = getenv("ANDROID_SOCKET__xenoid_audio_tap");
    if (!value || !*value) return -ENODEV;
    char *end;
    errno = 0;
    long original = strtol(value, &end, 10);
    if (errno || *end || original < 0 || original > INT_MAX) return -EINVAL;
    struct stat node;
    struct stat info;
    struct sockaddr_un address;
    socklen_t length = sizeof(address);
    int type;
    socklen_t type_length = sizeof(type);
    memset(&address, 0, sizeof(address));
    if (fstat((int)original, &info) != 0 || !S_ISSOCK(info.st_mode) ||
        getsockopt((int)original, SOL_SOCKET, SO_TYPE, &type, &type_length) != 0 ||
        type != SOCK_STREAM || getsockname((int)original, (struct sockaddr *)&address, &length) != 0 ||
        address.sun_family != AF_UNIX ||
        length <= offsetof(struct sockaddr_un, sun_path) ||
        strnlen(address.sun_path, sizeof(address.sun_path)) == sizeof(address.sun_path) ||
        strcmp(address.sun_path, RAVEN_AUDIO_TAP_PATH) != 0 ||
        lstat(RAVEN_AUDIO_TAP_PATH, &node) != 0 || !S_ISSOCK(node.st_mode) ||
        node.st_uid != RAVEN_AUDIO_UID || node.st_gid != RAVEN_AUDIO_GID ||
        (node.st_mode & 0777) != 0660) return -ENODEV;
    int fd = fcntl((int)original, F_DUPFD_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int error = nonblocking_fd(fd);
    if (error) { close(fd); return error; }
    return fd;
}
static void close_clients(struct raven_stream *s) {
    for (int i = 0; i < RAVEN_CLIENTS; ++i) {
        if (s->clients[i] >= 0) close(s->clients[i]);
        s->clients[i] = -1;
    }
}
static void accept_clients(struct raven_stream *s) {
    /* Bounded even if a client floods connect/disconnect requests. */
    for (int attempt = 0; attempt < RAVEN_CLIENTS * 2; ++attempt) {
        int fd = accept(s->device->listener, NULL, NULL);
        if (fd < 0) break;
        int slot;
        for (slot = 0; slot < RAVEN_CLIENTS && s->clients[slot] >= 0; ++slot) {}
        int size = 16384;
        if (slot == RAVEN_CLIENTS || nonblocking_fd(fd) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) != 0) {
            close(fd);
        } else {
            s->clients[slot] = fd;
        }
    }
}
static void publish_pcm(struct raven_stream *s, const void *buffer, size_t bytes) {
    for (int i = 0; i < RAVEN_CLIENTS; ++i) {
        if (s->clients[i] < 0) continue;
        ssize_t written = RAVEN_SEND(s->clients[i], buffer, bytes, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR)
            written = RAVEN_SEND(s->clients[i], buffer, bytes, MSG_DONTWAIT | MSG_NOSIGNAL);
        /* No queue or per-client copy. A short write would desynchronize the
         * raw PCM stream: disconnect that client, never skip bytes in-place.
         * Readers accumulate full 48kHz stereo PCM16 frames until EOF. */
        if (written < 0 || (size_t)written != bytes) {
            close(s->clients[i]);
            s->clients[i] = -1;
        }
    }
}

static void close_source(struct raven_stream *s) {
    if (s->source_fd >= 0) close(s->source_fd);
    s->source_fd = -1;
    s->source_size = s->source_position = 0;
    s->carry_bytes = 0;
}
static int open_source(struct raven_stream *s) {
    int fd = open(RAVEN_AUDIO_MIC_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? 0 : -errno;
    struct stat info;
    if (fstat(fd, &info) != 0) { int error = -errno; close(fd); return error; }
    if ((!S_ISREG(info.st_mode) && !S_ISFIFO(info.st_mode)) ||
        (S_ISREG(info.st_mode) && (info.st_size <= 0 || info.st_size % (off_t)frame_size(s)))) {
        close(fd);
        return -EINVAL;
    }
    s->source_fd = fd;
    s->source_fifo = S_ISFIFO(info.st_mode);
    s->source_size = info.st_size;
    return 0;
}
static int pread_all(int fd, unsigned char *buffer, size_t bytes, off_t offset) {
    while (bytes) {
        ssize_t n = RAVEN_PREAD(fd, buffer, bytes, offset);
        if (n < 0 && errno == EINTR) n = RAVEN_PREAD(fd, buffer, bytes, offset);
        if (n <= 0) return n ? -errno : -EIO;
        buffer += n;
        bytes -= (size_t)n;
        offset += n;
    }
    return 0;
}
static int read_regular(struct raven_stream *s, unsigned char *buffer, size_t bytes) {
    size_t first = bytes;
    if ((off_t)first > s->source_size - s->source_position)
        first = (size_t)(s->source_size - s->source_position);
    int error = pread_all(s->source_fd, buffer, first, s->source_position);
    if (error) return error;
    s->source_position += (off_t)first;
    if (s->source_position == s->source_size) s->source_position = 0;
    size_t remaining = bytes - first;
    if (!remaining) return 0;
    size_t cycle = remaining;
    if ((off_t)cycle > s->source_size) cycle = (size_t)s->source_size;
    error = pread_all(s->source_fd, buffer + first, cycle, 0);
    if (error) return error;
    /* Tiny looping files cost at most one complete-cycle read, not thousands
     * of syscalls. Doubling copies only the repetitions actually requested. */
    size_t filled = cycle;
    while (filled < remaining) {
        size_t n = remaining - filled;
        if (n > filled) n = filled;
        memcpy(buffer + first + filled, buffer + first, n);
        filled += n;
    }
    s->source_position = (off_t)(remaining % (size_t)s->source_size);
    return 0;
}
static ssize_t read_fifo(struct raven_stream *s, unsigned char *buffer, size_t bytes) {
    size_t filled = s->carry_bytes;
    memcpy(buffer, s->carry, filled);
    s->carry_bytes = 0;
    /* A stalled/absent FIFO writer must not stall AudioFlinger. Complete
     * samples survive short reads; incomplete frames carry to the next read. */
    for (int attempt = 0; filled < bytes && attempt < 8; ++attempt) {
        ssize_t n = RAVEN_READ(s->source_fd, buffer + filled, bytes - filled);
        if (n > 0) filled += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return -errno;
        else break;
    }
    size_t complete = filled - filled % frame_size(s);
    s->carry_bytes = filled - complete;
    memcpy(s->carry, buffer + complete, s->carry_bytes);
    return complete;
}
static float uniform_open(struct raven_stream *s) {
    uint64_t x = s->random_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    s->random_state = x;
    uint32_t value = (uint32_t)((x * UINT64_C(2685821657736338717)) >> 40);
    return ((float)value + 1.0f) / 16777217.0f;
}
static int16_t noise_sample(struct raven_stream *s) {
    float value;
    if (s->have_gaussian_spare) {
        value = s->gaussian_spare;
        s->have_gaussian_spare = false;
    } else {
        float radius = sqrtf(-2.0f * logf(uniform_open(s)));
        float phase = 6.28318530718f * uniform_open(s);
        value = radius * cosf(phase);
        s->gaussian_spare = radius * sinf(phase);
        s->have_gaussian_spare = true;
    }
    /* 32768 * 10^(-62/20) = 26.028 LSB RMS, not a +/-26 clipping limit. */
    return (int16_t)lroundf(value * 26.028f);
}
static void fill_noise(struct raven_stream *s, unsigned char *buffer, size_t bytes) {
    for (size_t i = 0; i < bytes; i += 2) {
        int16_t sample = noise_sample(s);
        memcpy(buffer + i, &sample, sizeof(sample));
    }
}

static struct raven_stream *from_common(const audio_stream_t *api) {
    return (struct raven_stream *)(void *)api;
}
static uint32_t stream_rate(const audio_stream_t *api) {
    const struct raven_stream *s = from_common(api);
    return __atomic_load_n(&s->rate, __ATOMIC_RELAXED);
}
static audio_channel_mask_t stream_channels(const audio_stream_t *api) {
    const struct raven_stream *s = from_common(api);
    return __atomic_load_n(&s->channels, __ATOMIC_RELAXED);
}
static audio_format_t stream_format(const audio_stream_t *api) {
    (void)api;
    return AUDIO_FORMAT_PCM_16_BIT;
}
static size_t stream_buffer_size(const audio_stream_t *api) {
    size_t channels = stream_channels(api) == AUDIO_CHANNEL_IN_MONO ? 1u : 2u;
    return stream_rate(api) * RAVEN_PERIOD_MS / 1000u * channels * 2u;
}
static int stream_set_rate(audio_stream_t *api, uint32_t rate) {
    struct raven_stream *s = from_common(api);
    if (rate != RAVEN_RATE && (!s->input || rate != 16000)) return -EINVAL;
    pthread_mutex_lock(&s->lock);
    int error = 0;
    if (rate != s->rate) {
        if (s->clock.active) error = -ENOSYS;
        else __atomic_store_n(&s->rate, rate, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&s->lock);
    return error;
}
static int stream_set_format(audio_stream_t *api, audio_format_t format) {
    (void)api;
    return format == AUDIO_FORMAT_PCM_16_BIT ? 0 : -EINVAL;
}
static int stream_standby(audio_stream_t *api) {
    struct raven_stream *s = from_common(api);
    pthread_mutex_lock(&s->lock);
    s->clock.active = false;
    s->clock.session_frames = 0;
    s->clock.epoch_frames = 0;
    if (s->input) close_source(s);
    else close_clients(s);
    pthread_mutex_unlock(&s->lock);
    return 0;
}
static int stream_dump(const audio_stream_t *api, int fd) {
    struct raven_stream *s = from_common(api);
    pthread_mutex_lock(&s->lock);
    int result = dprintf(fd, "primary %s: rate=%u channels=%u standby=%d frames=%llu\n",
                        s->input ? "input" : "output", s->rate, s->channels,
                        !s->clock.active, (unsigned long long)s->clock.total_frames);
    pthread_mutex_unlock(&s->lock);
    return result < 0 ? -errno : 0;
}
static audio_devices_t stream_device(const audio_stream_t *api) {
    const struct raven_stream *s = from_common(api);
    return __atomic_load_n(&s->routing, __ATOMIC_RELAXED);
}
static bool routing_valid(const struct raven_stream *s, audio_devices_t routing) {
    return routing == AUDIO_DEVICE_NONE ||
           routing == (s->input ? AUDIO_DEVICE_IN_BUILTIN_MIC : AUDIO_DEVICE_OUT_SPEAKER);
}
static int stream_set_device(audio_stream_t *api, audio_devices_t routing) {
    struct raven_stream *s = from_common(api);
    if (!routing_valid(s, routing)) return -EINVAL;
    __atomic_store_n(&s->routing, routing, __ATOMIC_RELAXED);
    return 0;
}
static int parse_number(const char *value, uint32_t *number) {
    char *end;
    errno = 0;
    long long parsed = strtoll(value, &end, 0);
    if (errno || end == value || *end || parsed < INT32_MIN || parsed > UINT32_MAX) return -EINVAL;
    *number = (uint32_t)parsed;
    return 0;
}
static int stream_parse_parameters(struct raven_stream *s, const char *pairs) {
    const audio_stream_t *api = &s->api.out.common;
    if (!pairs || strlen(pairs) >= 512) return -EINVAL;
    char copy[512];
    strcpy(copy, pairs);
    uint32_t rate = s->rate, channels = s->channels, routing = stream_device(api), source = (uint32_t)s->source;
    for (char *item = copy; *item;) {
        char *next = strchr(item, ';');
        if (next) *next++ = '\0';
        char *value = strchr(item, '=');
        if (s->input && !strcmp(item, "bottom")) {
            if (!next) break;
            item = next;
            continue;
        }
        if (!value) return -EINVAL;
        *value++ = '\0';
        if (s->input && !strcmp(item, "bottom") && !*value) {
            if (!next) break;
            item = next;
            continue;
        }
        uint32_t parsed;
        if (parse_number(value, &parsed)) return -EINVAL;
        if (!strcmp(item, "sampling_rate")) rate = parsed;
        else if (!strcmp(item, "channels")) channels = parsed;
        else if (!strcmp(item, "routing")) routing = parsed;
        else if (!strcmp(item, "input_source") && s->input) source = parsed;
        else if (!strcmp(item, "format")) {
            if (parsed != AUDIO_FORMAT_PCM_16_BIT) return -EINVAL;
        } else return -ENOSYS;
        if (!next) break;
        item = next;
    }
    audio_config_t config = {.sample_rate = rate, .channel_mask = channels, .format = AUDIO_FORMAT_PCM_16_BIT};
    if (normalize_config(&config, s->input) || !routing_valid(s, routing) || source > INT32_MAX) return -EINVAL;
    int error = 0;
    if (s->clock.active && (rate != s->rate || channels != s->channels)) error = -ENOSYS;
    else {
        __atomic_store_n(&s->rate, rate, __ATOMIC_RELAXED);
        __atomic_store_n(&s->channels, channels, __ATOMIC_RELAXED);
        __atomic_store_n(&s->routing, routing, __ATOMIC_RELAXED);
        s->source = (audio_source_t)source;
    }
    return error;
}
static int stream_set_parameters(audio_stream_t *api, const char *pairs) {
    struct raven_stream *s = from_common(api);
    pthread_mutex_lock(&s->lock);
    int error = stream_parse_parameters(s, pairs);
    pthread_mutex_unlock(&s->lock);
    return error;
}
static char *stream_get_parameters(const audio_stream_t *api, const char *keys) {
    struct raven_stream *s = from_common(api);
    if (!keys || strlen(keys) >= 512) return strdup("");
    char copy[512], response[512] = "";
    strcpy(copy, keys);
    size_t used = 0;
    for (char *item = copy; *item;) {
        char *next = strchr(item, ';');
        if (next) *next++ = '\0';
        char *context = strchr(item, '=');
        if (context) *context = '\0';
        const char *value = NULL;
        char numeric[32];
        if (!strcmp(item, "sup_formats")) value = "AUDIO_FORMAT_PCM_16_BIT";
        else if (!strcmp(item, "sup_sampling_rates")) value = s->input ? "16000|48000" : "48000";
        else if (!strcmp(item, "sup_channels")) value = s->input ? "AUDIO_CHANNEL_IN_MONO|AUDIO_CHANNEL_IN_STEREO" : "AUDIO_CHANNEL_OUT_STEREO";
        else if (!strcmp(item, "sampling_rate")) { snprintf(numeric, sizeof(numeric), "%u", stream_rate(api)); value = numeric; }
        else if (!strcmp(item, "frame_count")) { snprintf(numeric, sizeof(numeric), "%u", stream_rate(api) * RAVEN_PERIOD_MS / 1000u); value = numeric; }
        else if (!strcmp(item, "channels")) { snprintf(numeric, sizeof(numeric), "%u", stream_channels(api)); value = numeric; }
        else if (!strcmp(item, "format")) value = "1";
        else if (!strcmp(item, "routing")) { snprintf(numeric, sizeof(numeric), "%d", (int32_t)stream_device(api)); value = numeric; }
        else if (!strcmp(item, "input_source") && s->input) {
            pthread_mutex_lock(&s->lock);
            snprintf(numeric, sizeof(numeric), "%d", s->source);
            pthread_mutex_unlock(&s->lock);
            value = numeric;
        }
        if (value) {
            int n = snprintf(response + used, sizeof(response) - used, "%s%s=%s", used ? ";" : "", item, value);
            if (n < 0 || (size_t)n >= sizeof(response) - used) return strdup("");
            used += (size_t)n;
        }
        if (!next) break;
        item = next;
    }
    return strdup(response);
}
static int stream_effect(const audio_stream_t *api, effect_handle_t effect) {
    (void)api; (void)effect;
    return -ENOSYS; /* Framework effects remain software-owned. */
}
static const audio_stream_t stream_methods = {
    .get_sample_rate = stream_rate, .set_sample_rate = stream_set_rate,
    .get_buffer_size = stream_buffer_size, .get_channels = stream_channels,
    .get_format = stream_format, .set_format = stream_set_format,
    .standby = stream_standby, .dump = stream_dump,
    .get_device = stream_device, .set_device = stream_set_device,
    .set_parameters = stream_set_parameters, .get_parameters = stream_get_parameters,
    .add_audio_effect = stream_effect, .remove_audio_effect = stream_effect,
};

static uint32_t out_latency(const audio_stream_out_t *api) { (void)api; return RAVEN_PERIOD_MS; }
static int out_volume(audio_stream_out_t *api, float left, float right) {
    (void)api; (void)left; (void)right;
    return -ENOSYS; /* AudioFlinger must apply track/master volume, not twice. */
}
static ssize_t out_write(audio_stream_out_t *api, const void *buffer, size_t bytes) {
    struct raven_stream *s = (struct raven_stream *)api;
    pthread_mutex_lock(&s->lock);
    if (!io_valid(s, buffer, bytes)) { pthread_mutex_unlock(&s->lock); return -EINVAL; }
    if (!bytes) { pthread_mutex_unlock(&s->lock); return 0; }
    accept_clients(s);
    const unsigned char *cursor = buffer;
    size_t remaining = bytes;
    while (remaining) {
        size_t n = remaining > RAVEN_IO_CHUNK ? RAVEN_IO_CHUNK : remaining;
        publish_pcm(s, cursor, n);
        cursor += n;
        remaining -= n;
    }
    int error = pace(s, bytes / frame_size(s));
    pthread_mutex_unlock(&s->lock);
    return error ? error : (ssize_t)bytes;
}
static int out_render_position(const audio_stream_out_t *api, uint32_t *frames) {
    if (!frames) return -EINVAL;
    struct raven_stream *s = (struct raven_stream *)(void *)api;
    pthread_mutex_lock(&s->lock);
    *frames = (uint32_t)s->clock.session_frames;
    pthread_mutex_unlock(&s->lock);
    return 0;
}
static int out_next_timestamp(const audio_stream_out_t *api, int64_t *timestamp) {
    if (!timestamp) return -EINVAL;
    struct raven_stream *s = (struct raven_stream *)(void *)api;
    pthread_mutex_lock(&s->lock);
    int64_t now = RAVEN_NOW();
    *timestamp = (now > s->clock.last_ns ? now : s->clock.last_ns) / 1000;
    pthread_mutex_unlock(&s->lock);
    return now < 0 ? -errno : 0;
}
static int out_presentation(const audio_stream_out_t *api, uint64_t *frames, struct timespec *timestamp) {
    if (!frames || !timestamp) return -EINVAL;
    struct raven_stream *s = (struct raven_stream *)(void *)api;
    pthread_mutex_lock(&s->lock);
    *frames = s->clock.total_frames;
    int64_t time = s->clock.last_ns;
    timestamp->tv_sec = time / RAVEN_NS_PER_SECOND;
    timestamp->tv_nsec = time % RAVEN_NS_PER_SECOND;
    pthread_mutex_unlock(&s->lock);
    return time ? 0 : -ENOSYS;
}
static int in_gain(audio_stream_in_t *api, float gain) { (void)api; (void)gain; return -ENOSYS; }
static ssize_t in_read(audio_stream_in_t *api, void *buffer, size_t bytes) {
    struct raven_stream *s = (struct raven_stream *)api;
    pthread_mutex_lock(&s->lock);
    if (!io_valid(s, buffer, bytes)) { pthread_mutex_unlock(&s->lock); return -EINVAL; }
    if (!bytes) { pthread_mutex_unlock(&s->lock); return 0; }
    int error = 0;
    if (!s->clock.active ||
        (s->source_fd < 0 && s->clock.total_frames >= s->next_source_probe_frame)) {
        error = open_source(s);
        /* Pick up publication during capture without a pathname syscall on
         * every 5ms read. An open source keeps its session inode until standby. */
        s->next_source_probe_frame = s->clock.total_frames + s->rate;
    }
    unsigned char *cursor = buffer;
    size_t remaining = bytes;
    while (!error && remaining) {
        size_t n = remaining > RAVEN_IO_CHUNK ? RAVEN_IO_CHUNK : remaining;
        size_t sourced = 0;
        if (s->source_fd >= 0) {
            if (s->source_fifo) {
                ssize_t read_bytes = read_fifo(s, cursor, n);
                if (read_bytes < 0) error = (int)read_bytes;
                else sourced = (size_t)read_bytes;
            }
            else { error = read_regular(s, cursor, n); sourced = n; }
        }
        if (sourced < n) fill_noise(s, cursor + sourced, n - sourced);
        cursor += n;
        remaining -= n;
    }
    if (!error) {
        if (__atomic_load_n(&s->device->mic_mute, __ATOMIC_RELAXED)) memset(buffer, 0, bytes);
        error = pace(s, bytes / frame_size(s));
    }
    if (error) {
        close_source(s);
        s->clock.active = false;
        s->clock.session_frames = 0;
    }
    pthread_mutex_unlock(&s->lock);
    return error ? error : (ssize_t)bytes;
}
static uint32_t in_frames_lost(audio_stream_in_t *api) {
    struct raven_stream *s = (struct raven_stream *)api;
    pthread_mutex_lock(&s->lock);
    uint64_t lost = s->clock.lost_frames;
    s->clock.lost_frames = 0;
    pthread_mutex_unlock(&s->lock);
    return lost > UINT32_MAX ? UINT32_MAX : (uint32_t)lost;
}
static int in_capture_position(const audio_stream_in_t *api, int64_t *frames, int64_t *time) {
    if (!frames || !time) return -EINVAL;
    struct raven_stream *s = (struct raven_stream *)(void *)api;
    pthread_mutex_lock(&s->lock);
    *frames = (int64_t)s->clock.total_frames;
    *time = s->clock.last_ns;
    pthread_mutex_unlock(&s->lock);
    return *time ? 0 : -ENOSYS;
}
static int microphone_info(struct audio_microphone_characteristic_t *mic, size_t *count, size_t channels) {
    if (!count || (*count && !mic)) return -EINVAL;
    if (*count) {
        memset(mic, 0, sizeof(*mic));
        strcpy(mic->device_id, "builtin_mic");
        mic->id = 1;
        mic->device = AUDIO_DEVICE_IN_BUILTIN_MIC;
        mic->location = 1; /* AUDIO_MICROPHONE_LOCATION_MAINBODY */
        for (size_t i = 0; i < channels; ++i) mic->channel_mapping[i] = 1; /* DIRECT */
        mic->sensitivity = mic->max_spl = mic->min_spl = -FLT_MAX;
        mic->geometric_location = (struct audio_microphone_coordinate){-FLT_MAX, -FLT_MAX, -FLT_MAX};
        mic->orientation = mic->geometric_location;
    }
    *count = 1;
    return 0;
}
static int in_microphones(const audio_stream_in_t *api, struct audio_microphone_characteristic_t *mic, size_t *count) {
    return microphone_info(mic, count, stream_channels(&api->common) == AUDIO_CHANNEL_IN_MONO ? 1u : 2u);
}
static struct raven_stream *new_stream(struct raven_device *device, const audio_config_t *config, bool input) {
    struct raven_stream *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    if (pthread_mutex_init(&s->lock, NULL)) { free(s); return NULL; }
    s->device = device;
    s->input = input;
    s->rate = config->sample_rate;
    s->channels = config->channel_mask;
    s->routing = input ? AUDIO_DEVICE_IN_BUILTIN_MIC : AUDIO_DEVICE_OUT_SPEAKER;
    s->source_fd = -1;
    for (int i = 0; i < RAVEN_CLIENTS; ++i) s->clients[i] = -1;
    s->random_state = (uint64_t)RAVEN_NOW() ^ (uint64_t)(uintptr_t)s ^ UINT64_C(0x9e3779b97f4a7c15);
    if (!s->random_state) s->random_state = 1;
    s->api.out.common = stream_methods;
    return s;
}
static int device_open_output(audio_hw_device_t *api, audio_io_handle_t handle, audio_devices_t devices,
                              audio_output_flags_t flags, audio_config_t *config, audio_stream_out_t **out,
                              const char *address) {
    (void)handle;
    if (!out || !config) return -EINVAL;
    *out = NULL;
    int error = normalize_config(config, false);
    if (error) return error;
    if (devices != AUDIO_DEVICE_NONE && devices != AUDIO_DEVICE_OUT_SPEAKER) return -EINVAL;
    if (flags & ~(AUDIO_OUTPUT_FLAG_PRIMARY | AUDIO_OUTPUT_FLAG_FAST)) return -ENOSYS;
    if (address && *address) return -EINVAL;
    struct raven_device *device = (struct raven_device *)api;
    pthread_mutex_lock(&device->lock);
    if (device->output) error = -EBUSY;
    else if (listen(device->listener, RAVEN_CLIENTS * 2) != 0) error = -errno;
    else {
        struct raven_stream *s = new_stream(device, config, false);
        if (!s) error = -ENOMEM;
        else {
            s->api.out.get_latency = out_latency;
            s->api.out.set_volume = out_volume;
            s->api.out.write = out_write;
            s->api.out.get_render_position = out_render_position;
            s->api.out.get_next_write_timestamp = out_next_timestamp;
            s->api.out.get_presentation_position = out_presentation;
            device->output = s;
            *out = &s->api.out;
        }
    }
    pthread_mutex_unlock(&device->lock);
    return error;
}
static void device_close_output(audio_hw_device_t *api, audio_stream_out_t *out) {
    struct raven_device *device = (struct raven_device *)api;
    struct raven_stream *s = (struct raven_stream *)out;
    stream_standby(&out->common);
    pthread_mutex_lock(&device->lock);
    device->output = NULL;
    pthread_mutex_unlock(&device->lock);
    pthread_mutex_destroy(&s->lock);
    free(s);
}
static int device_open_input(audio_hw_device_t *api, audio_io_handle_t handle, audio_devices_t devices,
                             audio_config_t *config, audio_stream_in_t **in, audio_input_flags_t flags,
                             const char *address, audio_source_t source) {
    (void)handle;
    if (!in || !config) return -EINVAL;
    *in = NULL;
    int error = normalize_config(config, true);
    if (error) return error;
    if (devices != AUDIO_DEVICE_NONE && devices != AUDIO_DEVICE_IN_BUILTIN_MIC) return -EINVAL;
    if (flags & ~AUDIO_INPUT_FLAG_FAST) return -ENOSYS;
    if (source < 0 || (address && *address && strcmp(address, "bottom") != 0)) return -EINVAL;
    struct raven_device *device = (struct raven_device *)api;
    pthread_mutex_lock(&device->lock);
    if (device->inputs >= RAVEN_INPUTS) error = -EBUSY;
    else {
        struct raven_stream *s = new_stream(device, config, true);
        if (!s) error = -ENOMEM;
        else {
            s->source = source;
            s->api.in.set_gain = in_gain;
            s->api.in.read = in_read;
            s->api.in.get_input_frames_lost = in_frames_lost;
            s->api.in.get_capture_position = in_capture_position;
            s->api.in.get_active_microphones = in_microphones;
            ++device->inputs;
            *in = &s->api.in;
        }
    }
    pthread_mutex_unlock(&device->lock);
    return error;
}
static void device_close_input(audio_hw_device_t *api, audio_stream_in_t *in) {
    struct raven_device *device = (struct raven_device *)api;
    struct raven_stream *s = (struct raven_stream *)in;
    stream_standby(&in->common);
    pthread_mutex_lock(&device->lock);
    --device->inputs;
    pthread_mutex_unlock(&device->lock);
    pthread_mutex_destroy(&s->lock);
    free(s);
}
static int device_init_check(const audio_hw_device_t *api) {
    const struct raven_device *device = (const struct raven_device *)api;
    return device->listener >= 0 ? 0 : -ENODEV;
}
static int device_volume(audio_hw_device_t *api, float volume) { (void)api; (void)volume; return -ENOSYS; }
static int device_get_volume(audio_hw_device_t *api, float *volume) {
    (void)api;
    if (!volume) return -EINVAL;
    *volume = 1.0f;
    return -ENOSYS;
}
static int device_mode(audio_hw_device_t *api, audio_mode_t mode) {
    if (mode < AUDIO_MODE_NORMAL || mode > AUDIO_MODE_COMMUNICATION_REDIRECT) return -EINVAL;
    struct raven_device *device = (struct raven_device *)api;
    pthread_mutex_lock(&device->lock);
    device->mode = mode;
    pthread_mutex_unlock(&device->lock);
    return 0;
}
static int device_mic_mute(audio_hw_device_t *api, bool state) {
    struct raven_device *device = (struct raven_device *)api;
    __atomic_store_n(&device->mic_mute, state, __ATOMIC_RELAXED);
    return 0;
}
static int device_get_mic_mute(const audio_hw_device_t *api, bool *state) {
    if (!state) return -EINVAL;
    const struct raven_device *device = (const struct raven_device *)api;
    *state = __atomic_load_n(&device->mic_mute, __ATOMIC_RELAXED);
    return 0;
}
static int device_parameters(audio_hw_device_t *api, const char *pairs) {
    (void)api;
    return pairs && !*pairs ? 0 : -ENOSYS;
}
static char *device_get_parameters(const audio_hw_device_t *api, const char *keys) {
    (void)api; (void)keys;
    return strdup(""); /* No hardware AV sync or BT/telephony parameter claims. */
}
static size_t device_input_buffer(const audio_hw_device_t *api, const audio_config_t *config) {
    (void)api;
    if (!config) return 0;
    audio_config_t normalized = *config;
    if (normalize_config(&normalized, true)) return 0;
    size_t channels = normalized.channel_mask == AUDIO_CHANNEL_IN_MONO ? 1u : 2u;
    return normalized.frame_count * channels * 2u;
}
static int device_microphones(const audio_hw_device_t *api, struct audio_microphone_characteristic_t *mic, size_t *count) {
    (void)api;
    return microphone_info(mic, count, 0);
}
static int device_dump(const audio_hw_device_t *api, int fd) {
    struct raven_device *device = (struct raven_device *)(void *)api;
    pthread_mutex_lock(&device->lock);
    int result = dprintf(fd, "primary audio: output=%d inputs=%u micMute=%d mode=%d\n",
                         device->output != NULL, device->inputs,
                         __atomic_load_n(&device->mic_mute, __ATOMIC_RELAXED), device->mode);
    pthread_mutex_unlock(&device->lock);
    return result < 0 ? -errno : 0;
}
static int device_master_mute(audio_hw_device_t *api, bool mute) { (void)api; (void)mute; return -ENOSYS; }
static int device_get_master_mute(audio_hw_device_t *api, bool *mute) {
    (void)api;
    if (!mute) return -EINVAL;
    *mute = false;
    return -ENOSYS;
}
static int device_close(hw_device_t *api) {
    struct raven_device *device = (struct raven_device *)api;
    pthread_mutex_lock(&device->lock);
    if (device->output || device->inputs) { pthread_mutex_unlock(&device->lock); return -EBUSY; }
    close(device->listener);
    pthread_mutex_unlock(&device->lock);
    pthread_mutex_destroy(&device->lock);
    free(device);
    return 0;
}
static int module_open(const hw_module_t *module, const char *name, hw_device_t **result) {
    if (!result) return -EINVAL;
    *result = NULL;
    if (!name || strcmp(name, AUDIO_HARDWARE_INTERFACE)) return -EINVAL;
    int listener = adopt_listener();
    if (listener < 0) return listener;
    struct raven_device *device = calloc(1, sizeof(*device));
    if (!device) { close(listener); return -ENOMEM; }
    int error = pthread_mutex_init(&device->lock, NULL);
    if (error) { close(listener); free(device); return -error; }
    device->listener = listener;
    device->api = (audio_hw_device_t){
        .common = {.tag = HARDWARE_DEVICE_TAG, .version = AUDIO_DEVICE_API_VERSION_2_0,
                   .module = (hw_module_t *)(void *)module, .close = device_close},
        .init_check = device_init_check, .set_voice_volume = device_volume,
        .set_master_volume = device_volume, .get_master_volume = device_get_volume,
        .set_mode = device_mode, .set_mic_mute = device_mic_mute, .get_mic_mute = device_get_mic_mute,
        .set_parameters = device_parameters, .get_parameters = device_get_parameters,
        .get_input_buffer_size = device_input_buffer,
        .open_output_stream = device_open_output, .close_output_stream = device_close_output,
        .open_input_stream = device_open_input, .close_input_stream = device_close_input,
        .get_microphones = device_microphones, .dump = device_dump,
        .set_master_mute = device_master_mute, .get_master_mute = device_get_master_mute,
    };
    *result = &device->api.common;
    return 0;
}
static hw_module_methods_t module_methods = {.open = module_open};
__attribute__((visibility("default"))) hw_module_t HAL_MODULE_INFO_SYM = {
    .tag = HARDWARE_MODULE_TAG, .module_api_version = AUDIO_MODULE_API_VERSION_0_1,
    .hal_api_version = HARDWARE_HAL_API_VERSION, .id = AUDIO_HARDWARE_MODULE_ID,
    .name = "GS101 Primary Audio", .author = "The Android Open Source Project",
    .methods = &module_methods,
};
