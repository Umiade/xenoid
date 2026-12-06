#ifndef XENOID_POLICY_H
#define XENOID_POLICY_H

#include <stddef.h>

#define XENOID_POLICY_PATH "/data/local/tmp/xenoid-hide/policy.json"
#define XENOID_POLICY_MAX_BYTES 65536
#define XENOID_POLICY_MAX_ENTRIES 64

struct xenoid_property_override {
    char name[128];
    char value[92];
};

struct xenoid_hide_policy {
    int hide_root;
    int hide_frida;
    int hide_hooks;
    int hide_adb;
    unsigned int property_count;
    unsigned int package_count;
    unsigned int process_count;
    unsigned int port_count;
    struct xenoid_property_override properties[XENOID_POLICY_MAX_ENTRIES];
    char packages[XENOID_POLICY_MAX_ENTRIES][256];
    char processes[XENOID_POLICY_MAX_ENTRIES][128];
    unsigned short ports[XENOID_POLICY_MAX_ENTRIES];
};

void xenoid_policy_defaults(struct xenoid_hide_policy *policy);
int xenoid_policy_parse(const char *text, size_t length, struct xenoid_hide_policy *policy);
int xenoid_policy_load(const char *path, struct xenoid_hide_policy *policy);
const char *xenoid_policy_property(const struct xenoid_hide_policy *policy, const char *name);
int xenoid_policy_line_hidden(const struct xenoid_hide_policy *policy, const char *line);
int xenoid_policy_adb_property(const char *name);
const struct xenoid_hide_policy *xenoid_policy_current(void);

#endif
