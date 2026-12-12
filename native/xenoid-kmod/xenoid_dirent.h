/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XENOID_DIRENT_H
#define XENOID_DIRENT_H

/* This wrapper lives in one iterate_dir kretprobe instance until its return.
 * The original actor retains its real enclosing getdents callback and user
 * buffer. Skipped names never enter that actor, including on all-hidden pages.
 */
struct xenoid_dir_context {
    struct dir_context filtered;
    struct dir_context *original;
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define XENOID_DIRENT_RESULT bool
#define XENOID_DIRENT_CONTINUE true
#else
#define XENOID_DIRENT_RESULT int
#define XENOID_DIRENT_CONTINUE 0
#endif

static bool xenoid_dirent_hidden(const char *name, int length)
{
    int offset;

    if (!name || length <= 0 || length > 255)
        return false;
    if ((length == 2 && name[0] == 's' && name[1] == 'u') ||
        (length == 4 && !memcmp(name, "adbd", 4)))
        return true;
    if (length < 3)
        return false;
    if (name[0] == 'v' && name[1] == 'd' &&
        (name[2] == 'a' || name[2] == 'b' || name[2] == 'c'))
        return true;

    /* Single-pass character-indexed scan semantically identical to the full
     * substring marker set (note "virtio" covers virtio_* and "xen" covers
     * xen_blkfront/xen_netfront/xenoid). */
    for (offset = 0; offset <= length - 3; offset++) {
        const char *p = name + offset;
        int rem = length - offset;

        switch (p[0]) {
        case '.':
            if ((rem >= 5 && !memcmp(p, ".fs64", 5)) ||
                (rem >= 7 && !memcmp(p, ".inputd", 7)))
                return true;
            break;
        case 'X':
            if (rem >= 6 && !memcmp(p, "Xenoid", 6))
                return true;
            break;
        case 'd':
            if (p[1] == 'm' && p[2] == 'i')
                return true;
            break;
        case 'f':
            if (rem >= 5 && !memcmp(p, "frida", 5))
                return true;
            break;
        case 'g':
            if ((rem >= 5 && (!memcmp(p, "gmain", 5) || !memcmp(p, "gdbus", 5))) ||
                (rem >= 11 && !memcmp(p, "gum-js-loop", 11)))
                return true;
            break;
        case 'l':
            if (rem >= 7 && !memcmp(p, "lsposed", 7))
                return true;
            break;
        case 'm':
            if (rem >= 6 && !memcmp(p, "magisk", 6))
                return true;
            break;
        case 'p':
            if (rem >= 15 && !memcmp(p, "persist_staging", 15))
                return true;
            break;
        case 'r':
            if ((rem >= 4 && !memcmp(p, "riru", 4)) ||
                (rem >= 7 && !memcmp(p, "redroid", 7)))
                return true;
            break;
        case 'v':
            if ((p[1] == 'm' && p[2] == 'w') ||
                (rem >= 4 && !memcmp(p, "vbox", 4)) ||
                (rem >= 6 && !memcmp(p, "virtio", 6)))
                return true;
            break;
        case 'x':
            if ((p[1] == 'e' && p[2] == 'n') ||
                (rem >= 6 && !memcmp(p, "xposed", 6)))
                return true;
            break;
        case 'z':
            if (rem >= 6 && !memcmp(p, "zygisk", 6))
                return true;
            break;
        default:
            break;
        }
    }
    return false;
}

static XENOID_DIRENT_RESULT xenoid_filtered_actor(struct dir_context *context,
        const char *name, int length, loff_t offset, u64 inode, unsigned int type)
{
    struct xenoid_dir_context *wrapper =
        container_of(context, struct xenoid_dir_context, filtered);
    struct dir_context *original = wrapper->original;
    filldir_t actor = original->actor;
    XENOID_DIRENT_RESULT result;

    if (xenoid_dirent_hidden(name, length))
        return XENOID_DIRENT_CONTINUE;
    *original = *context;
    original->actor = actor;
    result = actor(original, name, length, offset, inode, type);
    *context = *original;
    context->actor = xenoid_filtered_actor;
    return result;
}

static void xenoid_dir_context_init(struct xenoid_dir_context *wrapper,
                                    struct dir_context *original)
{
    wrapper->original = original;
    wrapper->filtered = *original;
    wrapper->filtered.actor = xenoid_filtered_actor;
}

static void xenoid_dir_context_finish(struct xenoid_dir_context *wrapper)
{
    wrapper->filtered.actor = wrapper->original->actor;
    *wrapper->original = wrapper->filtered;
}

#endif
