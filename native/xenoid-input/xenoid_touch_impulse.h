#ifndef XENOID_TOUCH_IMPULSE_H
#define XENOID_TOUCH_IMPULSE_H

#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef XENOID_PROFILE_DIR
#define XENOID_PROFILE_DIR "/data/local/tmp/xenoid-profile"
#endif
#define XENOID_TOUCH_IMPULSE_FILE "touch_impulse.bin"
#define XENOID_TAP_IMPULSE 0.14f
#define XENOID_SWIPE_IMPULSE 0.09f
#define XENOID_TOUCH_WINDOW_NS INT64_C(350000000)

struct xenoid_touch_impulse {
    uint64_t seq;
    int64_t boot_ns;
    float x_norm;
    float y_norm;
    float amplitude;
    uint8_t reserved[36];
};

#if defined(__cplusplus)
static_assert(sizeof(xenoid_touch_impulse) == 64 && sizeof(float) == 4);
static_assert(__atomic_always_lock_free(8, nullptr) && __atomic_always_lock_free(4, nullptr));
#else
_Static_assert(sizeof(struct xenoid_touch_impulse) == 64 && sizeof(float) == 4, "touch ABI");
_Static_assert(__atomic_always_lock_free(8, 0) && __atomic_always_lock_free(4, 0), "touch atomics");
#endif

struct xenoid_touch_sample {
    int64_t boot_ns;
    float x_norm;
    float y_norm;
    float amplitude;
};

/* Open only the owned, fixed-size file. Never truncate or replace the inode
 * after the HAL has mapped it; gestures update only the mapped cache line. */
static inline int xenoid_touch_open(const char *directory, int flags)
{
    int parent = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parent < 0) return -1;
    struct stat st;
    int fd = -1;
    if (!fstat(parent, &st) && st.st_uid == 0 && !(st.st_mode & 0022)) {
        fd = openat(parent, XENOID_TOUCH_IMPULSE_FILE,
                    flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    }
    close(parent);
    if (fd < 0) return -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_nlink == 1) {
        if (flags & O_CREAT) {
            if ((st.st_size == sizeof(struct xenoid_touch_impulse) ||
                 (st.st_size == 0 && !ftruncate(fd, sizeof(struct xenoid_touch_impulse)))) &&
                !fchmod(fd, 0644)) return fd;
        } else if (st.st_size == sizeof(struct xenoid_touch_impulse) &&
                   (st.st_mode & 0777) == 0644) {
            return fd;
        }
    }
    close(fd);
    return -1;
}

/* The input service is the sole writer. Sequentially consistent operations
 * on every field keep the snapshot race-free on weakly ordered CPUs too. */
static inline void xenoid_touch_publish(struct xenoid_touch_impulse *state,
                                        struct xenoid_touch_sample sample)
{
    uint64_t seq = __atomic_load_n(&state->seq, __ATOMIC_SEQ_CST) & ~UINT64_C(1);
    __atomic_store_n(&state->seq, seq + 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&state->boot_ns, sample.boot_ns, __ATOMIC_SEQ_CST);
    __atomic_store(&state->x_norm, &sample.x_norm, __ATOMIC_SEQ_CST);
    __atomic_store(&state->y_norm, &sample.y_norm, __ATOMIC_SEQ_CST);
    __atomic_store(&state->amplitude, &sample.amplitude, __ATOMIC_SEQ_CST);
    __atomic_store_n(&state->seq, seq + 2, __ATOMIC_SEQ_CST);
}

static inline int xenoid_touch_read(const struct xenoid_touch_impulse *state,
                                    int64_t now_ns, struct xenoid_touch_sample *out)
{
    if (!state) return 0;
    uint64_t before = __atomic_load_n(&state->seq, __ATOMIC_SEQ_CST);
    if (!before || (before & 1)) return 0;
    struct xenoid_touch_sample sample;
    sample.boot_ns = __atomic_load_n(&state->boot_ns, __ATOMIC_SEQ_CST);
    __atomic_load(&state->x_norm, &sample.x_norm, __ATOMIC_SEQ_CST);
    __atomic_load(&state->y_norm, &sample.y_norm, __ATOMIC_SEQ_CST);
    __atomic_load(&state->amplitude, &sample.amplitude, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&state->seq, __ATOMIC_SEQ_CST) != before ||
        sample.boot_ns <= 0 || now_ns < sample.boot_ns ||
        now_ns - sample.boot_ns > XENOID_TOUCH_WINDOW_NS) return 0;
    if (!(sample.x_norm >= -0.5f && sample.x_norm <= 0.5f &&
          sample.y_norm >= -0.5f && sample.y_norm <= 0.5f &&
          sample.amplitude > 0.f && sample.amplitude <= XENOID_TAP_IMPULSE)) return 0;
    *out = sample;
    return 1;
}

#endif
