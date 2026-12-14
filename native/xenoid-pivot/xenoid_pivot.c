/* xenoid_pivot: static helper — make-rprivate /, loop-mount rootfs image, pivot_root, move essential mounts, detach old root, wait for runtime scope registration barrier, exec real init.
 * Usage: xenoid_pivot <image> <data.img|-> [--test|init args...]
 * Test mode: if init-path == "--test", print mountinfo diagnostics instead of exec.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <linux/loop.h>
#include <sys/random.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef MS_REC
#define MS_REC 16384
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif

#define PIVOT_STAGING_DIR "/mnt/vendor/persist_staging"
#define PIVOT_WAIT_TMP PIVOT_STAGING_DIR "/.pivot_waiting.tmp"
#define PIVOT_WAIT_MARKER PIVOT_STAGING_DIR "/.pivot_waiting"
#define SCOPE_READY_MARKER PIVOT_STAGING_DIR "/.scope_registered"
#define SCOPE_NONCE_HEX_LEN 32
static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, ": %s\n", strerror(errno));
    _exit(1);
}

static void xmkdir(const char *p) {
    if (mkdir(p, 0755) && errno != EEXIST) die("mkdir %s", p);
}

static void xmkdir_p(const char *p) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", p);
    for (char *s = buf + 1; *s; s++) {
        if (*s == '/') { *s = 0; xmkdir(buf); *s = '/'; }
    }
    xmkdir(buf);
}

static void make_block_alias(const char *alias, int fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) die("fstat block device");
    xmkdir_p("/dev/block");
    if (unlink(alias) < 0 && errno != ENOENT) die("unlink %s", alias);
    if (mknod(alias, S_IFBLK | 0600, st.st_rdev) < 0) die("mknod %s", alias);
}

static int valid_userdata_mount_source(const char *s, size_t len) {
    static const char prefix[] = "/dev/block/platform/";
    static const char suffix[] = "/by-name/userdata";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;

    if (!s || len >= 96 || len <= prefix_len + suffix_len)
        return 0;
    if (strncmp(s, prefix, prefix_len) != 0)
        return 0;
    if (strncmp(s + len - suffix_len, suffix, suffix_len) != 0)
        return 0;
    if (s[prefix_len] == '/' || s[prefix_len] == '.' ||
        s[len - suffix_len - 1] == '/')
        return 0;
    for (size_t i = prefix_len; i < len - suffix_len; i++) {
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

static int read_userdata_mount_source(char out[96]) {
    static const char *const candidates[] = {
        "/data/local/tmp/xenoid-profile/storage_mount_source",
        "/data/local/tmp/xenoid-profile/storage_mountSource",
        NULL,
    };
    for (int i = 0; candidates[i]; i++) {
        int fd = open(candidates[i], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        char buf[128];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        buf[strcspn(buf, "\r\n")] = '\0';
        size_t len = strlen(buf);
        if (valid_userdata_mount_source(buf, len)) {
            memcpy(out, buf, len + 1);
            return 0;
        }
    }
    return -1;
}

static void make_userdata_alias(void) {
    char alias[96];
    char directory[96];
    char rel_target[256];
    if (read_userdata_mount_source(alias) != 0) {
        snprintf(alias, sizeof(alias), "%s",
                 "/dev/block/platform/14700000.ufs/by-name/userdata");
    }
    const char *last_slash = strrchr(alias, '/');
    if (!last_slash || (size_t)(last_slash - alias) >= sizeof(directory))
        die("invalid userdata alias %s", alias);
    memcpy(directory, alias, (size_t)(last_slash - alias));
    directory[last_slash - alias] = '\0';

    /* Compute exact relative path back to /dev/block/sda:
     * each '/' after "/dev/block/" corresponds to one directory level. */
    size_t depth = 0;
    const char *after_block = alias + strlen("/dev/block/");
    for (const char *p = after_block; *p; p++) {
        if (*p == '/') depth++;
    }
    size_t off = 0;
    for (size_t i = 0; i < depth; i++) {
        if (off + 3 + 4 >= sizeof(rel_target))
            die("userdata symlink target overflow");
        memcpy(rel_target + off, "../", 3);
        off += 3;
    }
    memcpy(rel_target + off, "sda", 4);

    xmkdir_p(directory);
    if (unlink(alias) < 0 && errno != ENOENT) die("unlink %s", alias);
    if (symlink(rel_target, alias) < 0) die("symlink %s", alias);
}

/* minimal loop setup without lib: find free loop, attach image */
static int loop_attach_rw(const char *img, char *loopdev, size_t n, int rw) {
    int ctl = open("/dev/loop-control", O_RDWR);
    if (ctl < 0) die("open loop-control");
    int idx = ioctl(ctl, 0x4C82 /*LOOP_CTL_GET_FREE*/);
    close(ctl);
    if (idx < 0) die("LOOP_CTL_GET_FREE");
    snprintf(loopdev, n, "/dev/loop%d", idx);
    int imgfd = open(img, rw ? O_RDWR : O_RDONLY);
    if (imgfd < 0) die("open image %s", img);
    int lfd = open(loopdev, rw ? O_RDWR : O_RDONLY);
    if (lfd < 0) {
        /* node may not exist in container /dev; mknod it */
        mknod(loopdev, S_IFBLK | 0600, makedev(7, idx));
        lfd = open(loopdev, rw ? O_RDWR : O_RDONLY);
    }
    if (lfd < 0) die("open %s", loopdev);
    if (ioctl(lfd, LOOP_SET_FD, imgfd) < 0) die("LOOP_SET_FD");
    struct loop_info64 info = {0};
    info.lo_flags = LO_FLAGS_AUTOCLEAR;
    if (ioctl(lfd, LOOP_SET_STATUS64, &info) < 0) {
        int saved = errno;
        ioctl(lfd, LOOP_CLR_FD, 0);
        errno = saved;
        die("LOOP_SET_STATUS64");
    }
    close(imgfd);
    return lfd;
}
static int loop_attach(const char *img, char *loopdev, size_t n) {
    return loop_attach_rw(img, loopdev, n, 0);
}

static int valid_scope_nonce(const char *s) {
    if (!s) return 0;
    size_t len = strlen(s);
    if (len != SCOPE_NONCE_HEX_LEN) return 0;
    for (size_t i = 0; i < len; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int parse_scope_nonce(int argc, char **argv, char out[SCOPE_NONCE_HEX_LEN + 1]) {
    const char key[] = "xenoid.scope_nonce=";
    const size_t key_len = sizeof(key) - 1;
    const char *from_argv = NULL;
    const char *from_env = getenv("XENOID_SCOPE_NONCE");

    for (int i = 1; i < argc; i++) {
        if (!argv[i]) continue;
        if (strncmp(argv[i], key, key_len) == 0) {
            if (from_argv) {
                errno = EINVAL;
                return -1;
            }
            from_argv = argv[i] + key_len;
        }
    }

    const char *chosen = NULL;
    if (from_argv) {
        if (!valid_scope_nonce(from_argv)) {
            errno = EINVAL;
            return -1;
        }
        if (from_env && *from_env && strcmp(from_argv, from_env) != 0) {
            errno = EINVAL;
            return -1;
        }
        chosen = from_argv;
    } else if (from_env && *from_env) {
        if (!valid_scope_nonce(from_env)) {
            errno = EINVAL;
            return -1;
        }
        chosen = from_env;
    } else {
        errno = ENOENT;
        return -1;
    }

    memcpy(out, chosen, SCOPE_NONCE_HEX_LEN);
    out[SCOPE_NONCE_HEX_LEN] = '\0';
    return 0;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int run_runtime_scope_barrier(const char *staging_dir, const char *nonce,
                                     long timeout_ms, int require_root_owner) {
    char tmp_path[512];
    char wait_path[512];
    char ready_path[512];
    char waiting[SCOPE_NONCE_HEX_LEN + 2];
    int tmp_len = snprintf(tmp_path, sizeof(tmp_path), "%s/.pivot_waiting.tmp", staging_dir);
    int wait_len = snprintf(wait_path, sizeof(wait_path), "%s/.pivot_waiting", staging_dir);
    int ready_len = snprintf(ready_path, sizeof(ready_path), "%s/.scope_registered", staging_dir);
    if (tmp_len <= 0 || tmp_len >= (int)sizeof(tmp_path) ||
        wait_len <= 0 || wait_len >= (int)sizeof(wait_path) ||
        ready_len <= 0 || ready_len >= (int)sizeof(ready_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int waiting_len = snprintf(waiting, sizeof(waiting), "%s\n", nonce);
    if (waiting_len != SCOPE_NONCE_HEX_LEN + 1) {
        errno = EINVAL;
        return -1;
    }

    unlink(ready_path);
    unlink(wait_path);
    unlink(tmp_path);

    int wfd = open(tmp_path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (wfd < 0) return -1;
    if (write_all(wfd, waiting, (size_t)waiting_len) < 0) {
        int saved = errno;
        close(wfd);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (close(wfd) < 0) {
        int saved = errno;
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (rename(tmp_path, wait_path) < 0) {
        int saved = errno;
        unlink(tmp_path);
        errno = saved;
        return -1;
    }

    struct timespec start = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0) {
        int saved = errno;
        unlink(wait_path);
        errno = saved;
        return -1;
    }
    const long long deadline_ns = (long long)start.tv_sec * 1000000000LL +
                                  (long long)start.tv_nsec +
                                  (long long)timeout_ms * 1000000LL;
    struct timespec sleep_ts = {.tv_sec = 0, .tv_nsec = 20000000L}; /* 20ms */

    for (;;) {
        int fd = open(ready_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                (!require_root_owner || (st.st_uid == 0 && st.st_gid == 0)) &&
                (st.st_mode & 0777) == 0600 &&
                st.st_nlink == 1 && st.st_size == waiting_len) {
                char proof[SCOPE_NONCE_HEX_LEN + 8];
                ssize_t got = read(fd, proof, sizeof(proof));
                if (got == waiting_len && memcmp(proof, waiting, (size_t)got) == 0) {
                    close(fd);
                    unlink(ready_path);
                    unlink(wait_path);
                    return 0;
                }
            }
            close(fd);
        }
        struct timespec now = {0};
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            long long now_ns = (long long)now.tv_sec * 1000000000LL +
                               (long long)now.tv_nsec;
            if (now_ns >= deadline_ns) break;
        }
        nanosleep(&sleep_ts, NULL);
    }
    unlink(wait_path);
    unlink(tmp_path);
    errno = ETIMEDOUT;
    return -1;
}

static void await_runtime_scope_barrier(int argc, char **argv) {
    if (getpid() != 1) return;
    char nonce[SCOPE_NONCE_HEX_LEN + 1];
    if (parse_scope_nonce(argc, argv, nonce) < 0)
        die("invalid or missing xenoid.scope_nonce");
    if (run_runtime_scope_barrier(PIVOT_STAGING_DIR, nonce, 30000L, 1) < 0)
        die("runtime scope registration barrier failed");
}
int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <rootfs.img> <data.img|-> [--test|init args...]\n", argv[0]);
        return 2;
    }
    const char *image = argv[1];
    const char *data_img = strcmp(argv[2], "-") ? argv[2] : NULL;
    int next = 3;

    /* 1. kill shared propagation inherited from container runtime */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
        die("make-rprivate /");

    /* 2. attach + mount the ext4 rootfs image read-only at /tmp/.newroot */
    xmkdir_p("/tmp/.newroot");
    char loopdev[64];
    int lfd = loop_attach(image, loopdev, sizeof(loopdev));
    const char *rootdev = "/dev/block/dm-0";
    make_block_alias(rootdev, lfd);
    if (mount(rootdev, "/tmp/.newroot", "ext4", MS_RDONLY, NULL) < 0)
        die("mount %s", rootdev);
    close(lfd);

    /* 3. pivot into it */
    xmkdir("/tmp/.newroot/oldroot");
    if (chdir("/tmp/.newroot")) die("chdir newroot");
    if (syscall(SYS_pivot_root, ".", "oldroot") < 0) die("pivot_root");

    /* 4. move container-provided mounts into the new tree (child mounts follow).
     *    /proc is deliberately NOT moved: Android init mounts a fresh single
     *    procfs, keeping mountinfo to exactly one /proc line (device-id checks
     *    compare /proc file st_dev against the mountinfo entry). */
    static const char *mv[][2] = {
        {"/oldroot/dev", "/dev"},
        {"/oldroot/sys", "/sys"},
        {NULL, NULL},
    };
    for (int i = 0; mv[i][0]; i++) {
        xmkdir(mv[i][1]);
        if (mount(mv[i][0], mv[i][1], NULL, MS_MOVE, NULL) < 0)
            fprintf(stderr, "warn: move %s -> %s: %s\n", mv[i][0], mv[i][1], strerror(errno));
    }

    /* 5. /data: real loop-mounted ext4 image when provided (no volume path leaks);
     *    otherwise fall back to moving the runtime volume mount. */
    xmkdir("/data");
    if (data_img) {
        char dloop[64];
        char dpath[512];
        snprintf(dpath, sizeof(dpath), "/oldroot%s", data_img);
        int dlfd = loop_attach_rw(dpath, dloop, sizeof(dloop), 1);
        const char *datadev = "/dev/block/sda";
        make_block_alias(datadev, dlfd);
        if (mount(datadev, "/data", "ext4", MS_NOSUID | MS_NODEV | MS_NOATIME, NULL) < 0)
            die("mount data %s", datadev);
        close(dlfd);
        make_userdata_alias();
    } else {
        if (mount("/oldroot/data", "/data", NULL, MS_MOVE, NULL) < 0)
            fprintf(stderr, "warn: move data: %s\n", strerror(errno));
        /* self-bind so mountinfo at least shows fsroot "/" */
        if (mount("/data", "/data", NULL, MS_BIND, NULL) < 0)
            fprintf(stderr, "warn: data self-bind: %s\n", strerror(errno));
    }

    /* 6. tmpfs staging for the proc overlay helper (keeps host paths out of mountinfo) */
    xmkdir_p("/mnt/vendor/persist_staging");
    if (mount("tmpfs", "/mnt/vendor/persist_staging", "tmpfs", 0, "mode=0700,uid=0,gid=0") < 0)
        die("tmpfs /mnt/vendor/persist_staging");

    /* 7. detach the old overlay root entirely (volume mounts under it disappear) */
    umount2("/oldroot", MNT_DETACH);

    if (argc > next && !strcmp(argv[next], "--test")) {
        /* diagnostics: dump mountinfo + statfs */
        char buf[4096];
        int fd = open("/proc/self/mountinfo", O_RDONLY);
        ssize_t r;
        if (fd >= 0) {
            while ((r = read(fd, buf, sizeof(buf))) > 0) {
                if (write(1, buf, (size_t)r) < 0) break;
            }
            close(fd);
        }
        struct statfs sf;
        const char *paths[] = {"/", "/system", "/vendor", "/apex", "/data", NULL};
        for (int i = 0; paths[i]; i++) {
            if (statfs(paths[i], &sf) == 0)
                printf("STATFS %s 0x%lx\n", paths[i], (unsigned long)sf.f_type);
        }
        umount2("/", MNT_DETACH);
        _exit(0);
    }

    /* 8. fail-closed barrier: wait until host registers BPF LSM + kmod scope */
    await_runtime_scope_barrier(argc, argv);

    /* 9. exec the real init as PID 1 replacement */
    if (argc > next) {
        execv(argv[next], argv + next);
        die("execv %s", argv[next]);
    } else {
        char *default_argv[] = {"/init", NULL};
        execv("/init", default_argv);
        die("execv /init");
    }
    return 1;
}
