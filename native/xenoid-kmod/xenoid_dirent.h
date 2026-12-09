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
    static const char *const markers[] = {
        "magisk", "zygisk", "frida", "xposed", "lsposed", "riru", "gum-js-loop",
        "gmain", "gdbus", "vbox", "vmw", "xen",
        "virtio", "virtio_blk", "virtio_pci", "virtio_net", "virtio_scsi", "virtio_mmio",
        "xen_blkfront", "xen_netfront", "dmi",
        "xenoid", "Xenoid", "redroid", ".fs64", ".inputd", "persist_staging",
    };
    static const char *const block_prefixes[] = { "vda", "vdb", "vdc" };
    unsigned int i;
    int offset;

    if (!name || length <= 0 || length > 255)
        return false;
    if ((length == 2 && !memcmp(name, "su", 2)) ||
        (length == 4 && !memcmp(name, "adbd", 4)))
        return true;
    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        size_t size = strlen(markers[i]);

        for (offset = 0; offset + size <= (size_t)length; offset++)
            if (!memcmp(name + offset, markers[i], size))
                return true;
    }
    for (i = 0; i < sizeof(block_prefixes) / sizeof(block_prefixes[0]); i++)
        if (length >= 3 && !memcmp(name, block_prefixes[i], 3))
            return true;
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
