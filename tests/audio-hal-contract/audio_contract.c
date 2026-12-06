/* Apache-2.0: deterministic consumer contracts for the actual legacy HAL. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int64_t fake_ns = INT64_C(1000000000);
static int64_t jitter_ns;
static int real_clock;
static int fail_send_fd = -1;
static int fail_send_mode;
static int read_fault;
static size_t pread_limit;
static size_t read_limit;
static int64_t actual_ns(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (int64_t)ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
}
static int64_t test_now(void) { return real_clock ? actual_ns() : fake_ns; }
static int test_sleep(int64_t deadline) {
    if (!real_clock) { fake_ns = deadline + jitter_ns; return 0; }
    for (;;) {
        int64_t remaining = deadline - actual_ns();
        if (remaining <= 0) return 0;
        struct timespec ts = {remaining / INT64_C(1000000000), remaining % INT64_C(1000000000)};
        assert(nanosleep(&ts, NULL) == 0 || errno == EINTR);
    }
}
static ssize_t test_send(int fd, const void *buffer, size_t bytes, int flags) {
    if (fd == fail_send_fd && fail_send_mode) {
        if (fail_send_mode == 1) return send(fd, buffer, bytes / 2, flags);
        if (fail_send_mode == 2) { fail_send_mode = 0; errno = EINTR; return -1; }
        errno = EPIPE;
        return -1;
    }
    return send(fd, buffer, bytes, flags);
}
static ssize_t test_pread(int fd, void *buffer, size_t bytes, off_t offset) {
    if (pread_limit && bytes > pread_limit) bytes = pread_limit;
    return pread(fd, buffer, bytes, offset);
}
static ssize_t test_read(int fd, void *buffer, size_t bytes) {
    if (read_fault) { errno = EIO; return -1; }
    if (read_limit && bytes > read_limit) bytes = read_limit;
    return read(fd, buffer, bytes);
}
#define RAVEN_NOW test_now
#define RAVEN_SLEEP test_sleep
#define RAVEN_SEND test_send
#define RAVEN_PREAD test_pread
#define RAVEN_READ test_read
#include "../../native/xenoid-audiohal/audio_hw.c"

static int fd_count(void) {
    int count = 0;
    for (int fd = 0; fd < 256; ++fd) if (fcntl(fd, F_GETFD) >= 0) ++count;
    return count;
}
static int connect_tap(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, RAVEN_AUDIO_TAP_PATH);
    assert(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    assert(nonblocking_fd(fd) == 0);
    return fd;
}
static size_t receive_available(int fd, void *buffer, size_t capacity) {
    size_t used = 0;
    while (used < capacity) {
        ssize_t n = recv(fd, (char *)buffer + used, capacity - used, 0);
        if (n > 0) used += (size_t)n;
        else { assert(n == 0 || errno == EAGAIN || errno == EWOULDBLOCK); break; }
    }
    return used;
}
static audio_stream_out_t *open_output(audio_hw_device_t *device) {
    audio_config_t config = {0};
    audio_stream_out_t *out;
    assert(device->open_output_stream(device, 7, AUDIO_DEVICE_OUT_SPEAKER,
           AUDIO_OUTPUT_FLAG_PRIMARY | AUDIO_OUTPUT_FLAG_FAST, &config, &out, "") == 0);
    assert(config.sample_rate == 48000 && config.channel_mask == 3 && config.format == 1);
    assert(config.frame_count == 240 && out->common.get_buffer_size(&out->common) == 960);
    char *frames = out->common.get_parameters(&out->common, "frame_count");
    assert(!strcmp(frames, "frame_count=240"));
    free(frames);
    return out;
}
static audio_stream_in_t *open_input(audio_hw_device_t *device, uint32_t rate, uint32_t channels) {
    audio_config_t config = {.sample_rate = rate, .channel_mask = channels, .format = 1};
    audio_stream_in_t *in;
    assert(device->open_input_stream(device, 9, AUDIO_DEVICE_IN_BUILTIN_MIC, &config, &in, 0, "", 1) == 0);
    char *frames = in->common.get_parameters(&in->common, "frame_count");
    unsigned int count;
    assert(sscanf(frames, "frame_count=%u", &count) == 1 && count == rate / 200);
    free(frames);
    return in;
}
static void noise_bounds(const int16_t *pcm, size_t samples) {
    double sum = 0, square = 0;
    for (size_t i = 0; i < samples; ++i) { sum += pcm[i]; square += (double)pcm[i] * pcm[i]; }
    double rms = sqrt(square / samples);
    assert(rms > 24 && rms < 28);
    assert(fabs(sum / samples) < 1.1);
}
static void pacing(audio_hw_device_t *device) {
    audio_stream_out_t *out = open_output(device);
    int16_t pcm[2] = {12, -12};
    int64_t origin = fake_ns;
    for (unsigned int i = 0; i < 10000; ++i) assert(out->write(out, pcm, sizeof(pcm)) == 4);
    assert(fake_ns - origin == (int64_t)(UINT64_C(10000) * 1000000000 / 48000));
    uint64_t total;
    struct timespec timestamp;
    assert(out->get_presentation_position(out, &total, &timestamp) == 0 && total == 10000);
    assert(timestamp.tv_sec * INT64_C(1000000000) + timestamp.tv_nsec == fake_ns);
    assert(out->common.standby(&out->common) == 0);
    uint32_t rendered = 99;
    assert(out->get_render_position(out, &rendered) == 0 && rendered == 0);
    fake_ns += INT64_C(5000000000);
    origin = fake_ns;
    jitter_ns = 250000;
    for (unsigned int i = 0; i < 1000; ++i) assert(out->write(out, pcm, 4) == 4);
    assert(fake_ns - origin == (int64_t)(UINT64_C(1000) * 1000000000 / 48000) + jitter_ns);
    assert(out->get_render_position(out, &rendered) == 0 && rendered == 1000);
    assert(out->get_presentation_position(out, &total, &timestamp) == 0 && total == 11000);
    jitter_ns = 0;
    assert(out->write(out, pcm, 3) == -EINVAL);
    assert(out->write(out, NULL, 4) == -EINVAL);
    assert(out->write(out, NULL, 0) == 0);
    assert(out->common.set_sample_rate(&out->common, 44100) == -EINVAL);
    assert(out->common.set_parameters(&out->common, "sampling_rate=16000") == -EINVAL);
    assert(out->common.set_parameters(&out->common, "routing=0;sampling_rate=48000;format=1") == 0);
    assert(out->common.set_parameters(&out->common, "routing=4") == -EINVAL);
    assert(out->common.set_parameters(&out->common, "format=5") == -EINVAL);
    assert(out->set_volume(out, 0.5f, 0.5f) == -ENOSYS);
    char *params = out->common.get_parameters(&out->common, "sup_formats;sup_sampling_rates;sup_channels");
    assert(strstr(params, "sup_sampling_rates=48000") && strstr(params, "AUDIO_CHANNEL_OUT_STEREO"));
    free(params);
    device->close_output_stream(device, out);
}
static void tap_clients(audio_hw_device_t *device) {
    audio_stream_out_t *out = open_output(device);
    struct raven_stream *s = (struct raven_stream *)out;
    unsigned char pcm[8192], received[8192];
    for (size_t i = 0; i < sizeof(pcm); ++i) pcm[i] = (unsigned char)(i * 13);
    int first = connect_tap(), second = connect_tap();
    assert(out->write(out, pcm, 960) == 960);
    assert(receive_available(first, received, sizeof(received)) == 960 && !memcmp(pcm, received, 960));
    assert(receive_available(second, received, sizeof(received)) == 960 && !memcmp(pcm, received, 960));
    fail_send_fd = s->clients[0]; fail_send_mode = 2;
    assert(out->write(out, pcm, 960) == 960);
    assert(receive_available(first, received, sizeof(received)) == 960);
    assert(receive_available(second, received, sizeof(received)) == 960);
    fail_send_mode = 1;
    assert(out->write(out, pcm, sizeof(pcm)) == (ssize_t)sizeof(pcm));
    assert(s->clients[0] == -1);
    assert(receive_available(first, received, sizeof(received)) == 2048);
    assert(recv(first, received, sizeof(received), 0) == 0);
    assert(receive_available(second, received, sizeof(received)) == sizeof(pcm));
    assert(!memcmp(pcm, received, sizeof(pcm)));
    fail_send_fd = -1;
    close(first);
    int slow = connect_tap();
    int dropped = 0;
    for (unsigned int i = 0; i < 256; ++i) {
        assert(out->write(out, pcm, 960) == 960);
        assert(receive_available(second, received, sizeof(received)) == 960);
        if (s->clients[0] == -1) { dropped = 1; break; }
    }
    assert(dropped);
    close(slow);
    close(second);
    assert(out->write(out, pcm, 960) == 960);
    for (int i = 0; i < RAVEN_CLIENTS; ++i) assert(s->clients[i] == -1);
    int peers[RAVEN_CLIENTS + 1];
    for (int i = 0; i <= RAVEN_CLIENTS; ++i) peers[i] = connect_tap();
    assert(out->write(out, pcm, 960) == 960);
    for (int i = 0; i < RAVEN_CLIENTS; ++i) assert(receive_available(peers[i], received, sizeof(received)) == 960);
    assert(recv(peers[RAVEN_CLIENTS], received, sizeof(received), 0) == 0);
    assert(out->common.standby(&out->common) == 0);
    for (int i = 0; i < RAVEN_CLIENTS; ++i) {
        assert(s->clients[i] == -1);
        assert(recv(peers[i], received, sizeof(received), 0) == 0);
    }
    for (int i = 0; i <= RAVEN_CLIENTS; ++i) close(peers[i]);
    device->close_output_stream(device, out);
}
static void mic_sources(audio_hw_device_t *device) {
    int16_t pcm[40000];
    for (uint32_t rate = 16000; rate <= 48000; rate += 32000) {
        for (unsigned int stereo = 0; stereo < 2; ++stereo) {
            audio_stream_in_t *in = open_input(device, rate, stereo ? AUDIO_CHANNEL_IN_STEREO : AUDIO_CHANNEL_IN_MONO);
            ((struct raven_stream *)in)->random_state = UINT64_C(0xf00dbabecafe1234);
            assert(in->read(in, pcm, sizeof(pcm)) == (ssize_t)sizeof(pcm));
            noise_bounds(pcm, sizeof(pcm) / 2);
            assert(in->read(in, pcm, 1) == -EINVAL && in->read(in, NULL, 0) == 0);
            struct audio_microphone_characteristic_t mic;
            size_t count = 1;
            assert(in->get_active_microphones(in, &mic, &count) == 0 && count == 1);
            assert(mic.channel_mapping[0] == 1 && mic.channel_mapping[1] == (stereo ? 1 : 0));
            assert(device->set_mic_mute(device, true) == 0);
            assert(in->read(in, pcm, 640) == 640);
            for (size_t i = 0; i < 320; ++i) assert(pcm[i] == 0);
            assert(device->set_mic_mute(device, false) == 0);
            int64_t frames, time;
            assert(in->get_capture_position(in, &frames, &time) == 0 && frames > 0 && time > 0);
            fake_ns += INT64_C(100000000);
            assert(in->read(in, pcm, 640) == 640);
            assert(in->get_input_frames_lost(in) > 0 && in->get_input_frames_lost(in) == 0);
            assert(in->common.set_sample_rate(&in->common, rate == 16000 ? 48000 : 16000) == -ENOSYS);
            assert(in->common.standby(&in->common) == 0);
            assert(in->common.set_parameters(&in->common, "sampling_rate=16000;channels=12;input_source=7") == 0);
            assert(in->common.set_parameters(&in->common, "bottom=;input_source=1;routing=-2147483644") == 0);
            assert(in->common.get_sample_rate(&in->common) == 16000 && in->common.get_channels(&in->common) == 12);
            device->close_input_stream(device, in);
        }
    }
    audio_stream_in_t *in = open_input(device, 48000, AUDIO_CHANNEL_IN_STEREO);
    assert(in->read(in, pcm, 80) == 80);
    int16_t pattern[] = {1000, -1000, 2000, -2000, 3000, -3000};
    int source = open(RAVEN_AUDIO_MIC_PATH, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(source >= 0 && write(source, pattern, sizeof(pattern)) == sizeof(pattern)); close(source);
    for (unsigned int i = 0; i < 200; ++i) assert(in->read(in, pcm, 960) == 960);
    pread_limit = 1;
    assert(in->read(in, pcm, 80) == 80);
    for (unsigned int i = 0; i < 40; ++i) assert(pcm[i] == pattern[i % 6]);
    assert(in->read(in, pcm, 80) == 80);
    for (unsigned int i = 0; i < 40; ++i) assert(pcm[i] == pattern[(i + 40) % 6]);
    pread_limit = 0;
    assert(in->common.standby(&in->common) == 0);
    assert(((struct raven_stream *)in)->source_fd == -1);
    source = open(RAVEN_AUDIO_MIC_PATH, O_WRONLY | O_TRUNC);
    assert(source >= 0 && write(source, pattern, 4) == 4); close(source);
    assert(in->read(in, pcm, sizeof(pcm)) == (ssize_t)sizeof(pcm));
    for (size_t i = 0; i < sizeof(pcm) / 2; ++i) assert(pcm[i] == pattern[i % 2]);
    assert(in->common.standby(&in->common) == 0);
    source = open(RAVEN_AUDIO_MIC_PATH, O_WRONLY | O_TRUNC);
    assert(source >= 0 && write(source, pattern, 2) == 2); close(source);
    assert(in->read(in, pcm, 80) == -EINVAL);
    assert(unlink(RAVEN_AUDIO_MIC_PATH) == 0);
    assert(in->read(in, pcm, sizeof(pcm)) == (ssize_t)sizeof(pcm));
    noise_bounds(pcm, sizeof(pcm) / 2);
    assert(in->common.standby(&in->common) == 0);
    assert(symlink("missing", RAVEN_AUDIO_MIC_PATH) == 0);
    assert(in->read(in, pcm, 80) == -ELOOP);
    assert(unlink(RAVEN_AUDIO_MIC_PATH) == 0);
    assert(mkfifo(RAVEN_AUDIO_MIC_PATH, 0600) == 0);
    assert(in->read(in, pcm, 80) == 80); /* no writer: nonzero paced room noise */
    int writer = open(RAVEN_AUDIO_MIC_PATH, O_WRONLY | O_NONBLOCK);
    assert(writer >= 0);
    unsigned char partial[] = {1, 2, 3, 4, 5, 6, 7, 8};
    read_limit = 1;
    assert(write(writer, partial, 5) == 5);
    assert(in->read(in, pcm, 20) == 20 && !memcmp(pcm, partial, 4));
    assert(((struct raven_stream *)in)->carry_bytes == 1);
    assert(write(writer, partial + 5, 3) == 3);
    assert(in->read(in, pcm, 20) == 20 && !memcmp(pcm, partial + 4, 4));
    assert(((struct raven_stream *)in)->carry_bytes == 0);
    read_limit = 0;
    read_fault = 1;
    assert(in->read(in, pcm, 20) == -EIO && ((struct raven_stream *)in)->source_fd == -1);
    read_fault = 0;
    close(writer);
    assert(in->read(in, pcm, 80) == 80);
    device->close_input_stream(device, in);
    assert(unlink(RAVEN_AUDIO_MIC_PATH) == 0);
}
static void negotiation(audio_hw_device_t *device) {
    audio_config_t config = {.sample_rate = 44100, .channel_mask = 1, .format = 5};
    audio_stream_out_t *out = (void *)1;
    assert(device->open_output_stream(device, 7, 2, 0, &config, &out, "") == -EINVAL && out == NULL);
    assert(config.sample_rate == 48000 && config.channel_mask == 3 && config.format == 1);
    assert(device->open_output_stream(device, 7, 2, 1, &config, &out, "") == -ENOSYS);
    out = open_output(device);
    audio_stream_out_t *other;
    assert(device->open_output_stream(device, 7, 2, 0, &config, &other, "") == -EBUSY);
    assert(device->common.close(&device->common) == -EBUSY);
    device->close_output_stream(device, out);
    config = (audio_config_t){.sample_rate = 8000, .channel_mask = 3, .format = 5};
    audio_stream_in_t *in = (void *)1;
    assert(device->open_input_stream(device, 7, AUDIO_DEVICE_IN_BUILTIN_MIC, &config, &in, 0, "", 1) == -EINVAL && in == NULL);
    assert(config.sample_rate == 48000 && config.channel_mask == 16 && config.format == 1);
    audio_stream_in_t *inputs[4];
    for (unsigned int i = 0; i < 4; ++i) inputs[i] = open_input(device, 16000, 16);
    assert(device->open_input_stream(device, 7, AUDIO_DEVICE_IN_BUILTIN_MIC, &config, &in, 0, "", 1) == -EBUSY);
    for (unsigned int i = 0; i < 4; ++i) device->close_input_stream(device, inputs[i]);
    assert(device->get_input_buffer_size(device, &config) == 480);
    config.format = 5;
    assert(device->get_input_buffer_size(device, &config) == 0);
}
static void real_pacing(audio_hw_device_t *device) {
    real_clock = 1;
    audio_stream_out_t *out = open_output(device);
    int16_t pcm[480] = {0};
    int64_t start = actual_ns();
    for (unsigned int i = 0; i < 10; ++i) assert(out->write(out, pcm, sizeof(pcm)) == (ssize_t)sizeof(pcm));
    int64_t elapsed = actual_ns() - start;
    assert(elapsed >= INT64_C(48000000) && elapsed < INT64_C(250000000));
    device->close_output_stream(device, out);
    audio_stream_in_t *in = open_input(device, 16000, 16);
    start = actual_ns();
    for (unsigned int i = 0; i < 10; ++i) assert(in->read(in, pcm, 160) == 160);
    elapsed = actual_ns() - start;
    assert(elapsed >= INT64_C(48000000) && elapsed < INT64_C(250000000));
    device->close_input_stream(device, in);
    real_clock = 0;
}
int main(void) {
    int before = fd_count();
    hw_device_t *common = (void *)1;
    unsetenv("ANDROID_SOCKET__xenoid_audio_tap");
    assert(HMI.methods->open(&HMI, AUDIO_HARDWARE_INTERFACE, &common) == -ENODEV && common == NULL);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, RAVEN_AUDIO_TAP_PATH);
    assert(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0);
    assert(chmod(RAVEN_AUDIO_TAP_PATH, 0660) == 0);
    char fd_value[32]; snprintf(fd_value, sizeof(fd_value), "%d", listener);
    assert(setenv("ANDROID_SOCKET__xenoid_audio_tap", fd_value, 1) == 0);
    assert(chmod(RAVEN_AUDIO_TAP_PATH, 0666) == 0);
    assert(HMI.methods->open(&HMI, AUDIO_HARDWARE_INTERFACE, &common) == -ENODEV && common == NULL);
    assert(chmod(RAVEN_AUDIO_TAP_PATH, 0660) == 0);
    assert(HMI.methods->open(&HMI, AUDIO_HARDWARE_INTERFACE, &common) == 0);
    audio_hw_device_t *device = (audio_hw_device_t *)common;
    assert(device->init_check(device) == 0);
    negotiation(device);
    pacing(device);
    tap_clients(device);
    mic_sources(device);
    real_pacing(device);
    int adopted = ((struct raven_device *)device)->listener;
    assert(common->close(common) == 0 && fcntl(adopted, F_GETFD) == -1);
    assert(fcntl(listener, F_GETFD) >= 0); /* init's original fd is not owned by the HAL */
    close(listener);
    assert(unlink(RAVEN_AUDIO_TAP_PATH) == 0);
    assert(fd_count() == before);
    puts("{\"ok\":true,\"checks\":[\"pacing-drift\",\"multi-client-backpressure\",\"partial-io\",\"mic-loop-fifo-noise\",\"negotiation\",\"lifecycle\",\"monotonic-pacing\"]}");
    return 0;
}
