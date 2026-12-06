#define _GNU_SOURCE
#include "xenoid_policy.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct policy_reader {
    const unsigned char *cursor;
    const unsigned char *end;
};

static void whitespace(struct policy_reader *reader) {
    while (reader->cursor < reader->end && (*reader->cursor == ' ' || *reader->cursor == '\t'
            || *reader->cursor == '\r' || *reader->cursor == '\n')) reader->cursor++;
}

static int take(struct policy_reader *reader, unsigned char value) {
    whitespace(reader);
    if (reader->cursor == reader->end || *reader->cursor != value) return 0;
    reader->cursor++;
    return 1;
}

static int literal(struct policy_reader *reader, const char *value) {
    size_t length = strlen(value);
    whitespace(reader);
    if ((size_t)(reader->end - reader->cursor) < length || memcmp(reader->cursor, value, length)) return 0;
    reader->cursor += length;
    return 1;
}

static int hex4(struct policy_reader *reader, uint32_t *value) {
    if (reader->end - reader->cursor < 4) return -1;
    *value = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char item = *reader->cursor++;
        int digit = item >= '0' && item <= '9' ? item - '0'
                : item >= 'a' && item <= 'f' ? item - 'a' + 10
                : item >= 'A' && item <= 'F' ? item - 'A' + 10 : -1;
        if (digit < 0) return -1;
        *value = (*value << 4) | (unsigned)digit;
    }
    return 0;
}

static int append_utf8(char *output, size_t capacity, size_t *length, uint32_t codepoint) {
    if (!codepoint || codepoint > 0x10ffff || (codepoint >= 0xd800 && codepoint <= 0xdfff)) return -1;
    size_t bytes = codepoint < 0x80 ? 1 : codepoint < 0x800 ? 2 : codepoint < 0x10000 ? 3 : 4;
    if (*length + bytes >= capacity) return -1;
    if (bytes == 1) output[(*length)++] = (char)codepoint;
    else {
        output[(*length)++] = (char)((bytes == 2 ? 0xc0 : bytes == 3 ? 0xe0 : 0xf0)
                | (codepoint >> (6 * (bytes - 1))));
        for (size_t i = bytes - 1; i > 0; i--) {
            output[(*length)++] = (char)(0x80 | ((codepoint >> (6 * (i - 1))) & 0x3f));
        }
    }
    return 0;
}

static int string(struct policy_reader *reader, char *output, size_t capacity) {
    if (!take(reader, '"')) return -1;
    size_t length = 0;
    while (reader->cursor < reader->end) {
        uint32_t value = *reader->cursor++;
        if (value == '"') {
            output[length] = 0;
            return 0;
        }
        if (value < 0x20) return -1;
        if (value == '\\') {
            if (reader->cursor == reader->end) return -1;
            value = *reader->cursor++;
            switch (value) {
                case '"': case '\\': case '/': break;
                case 'b': value = '\b'; break;
                case 'f': value = '\f'; break;
                case 'n': value = '\n'; break;
                case 'r': value = '\r'; break;
                case 't': value = '\t'; break;
                case 'u': {
                    if (hex4(reader, &value)) return -1;
                    if (value >= 0xd800 && value <= 0xdbff) {
                        uint32_t low;
                        if (reader->end - reader->cursor < 6 || reader->cursor[0] != '\\'
                                || reader->cursor[1] != 'u') return -1;
                        reader->cursor += 2;
                        if (hex4(reader, &low) || low < 0xdc00 || low > 0xdfff) return -1;
                        value = 0x10000 + ((value - 0xd800) << 10) + low - 0xdc00;
                    }
                    break;
                }
                default: return -1;
            }
        } else if (value >= 0x80) {
            unsigned count;
            uint32_t minimum;
            if (value >= 0xc2 && value <= 0xdf) { count = 1; minimum = 0x80; value &= 0x1f; }
            else if (value >= 0xe0 && value <= 0xef) { count = 2; minimum = 0x800; value &= 0x0f; }
            else if (value >= 0xf0 && value <= 0xf4) { count = 3; minimum = 0x10000; value &= 0x07; }
            else return -1;
            if ((size_t)(reader->end - reader->cursor) < count) return -1;
            for (unsigned i = 0; i < count; i++) {
                unsigned char next = *reader->cursor++;
                if ((next & 0xc0) != 0x80) return -1;
                value = (value << 6) | (next & 0x3f);
            }
            if (value < minimum) return -1;
        }
        if (append_utf8(output, capacity, &length, value)) return -1;
    }
    return -1;
}

static int boolean(struct policy_reader *reader, int *value) {
    if (literal(reader, "true")) { *value = 1; return 0; }
    if (literal(reader, "false")) { *value = 0; return 0; }
    return -1;
}

static int property_name(const char *name) {
    if (!name[0] || !strncmp(name, "ctl.", 4)) return 0;
    for (size_t i = 0; name[i]; i++) {
        unsigned char value = (unsigned char)name[i];
        int alphanumeric = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
                || (value >= '0' && value <= '9');
        if (!alphanumeric && value != '_' && (!i || (value != '.' && value != '-'))) return 0;
    }
    return 1;
}

static int overrides(struct policy_reader *reader, struct xenoid_hide_policy *policy) {
    if (!take(reader, '{')) return -1;
    if (take(reader, '}')) return 0;
    do {
        unsigned index = policy->property_count;
        if (index == XENOID_POLICY_MAX_ENTRIES) return -1;
        struct xenoid_property_override *entry = &policy->properties[index];
        if (string(reader, entry->name, sizeof(entry->name)) || !property_name(entry->name)
                || !take(reader, ':') || string(reader, entry->value, sizeof(entry->value))) return -1;
        for (unsigned i = 0; i < index; i++) if (!strcmp(entry->name, policy->properties[i].name)) return -1;
        policy->property_count++;
        if (take(reader, '}')) return 0;
    } while (take(reader, ','));
    return -1;
}

static int package_name(const char *name) {
    int segment_start = 1, dots = 0;
    for (const char *p = name; *p; p++) {
        int alpha = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z');
        if (*p == '.' && !segment_start) { dots++; segment_start = 1; continue; }
        if (!alpha && (segment_start || (*p != '_' && !(*p >= '0' && *p <= '9')))) return 0;
        segment_start = 0;
    }
    return dots && !segment_start;
}

static int strings(struct policy_reader *reader, struct xenoid_hide_policy *policy, int packages) {
    if (!take(reader, '[')) return -1;
    if (take(reader, ']')) return 0;
    do {
        unsigned *count = packages ? &policy->package_count : &policy->process_count;
        size_t capacity = packages ? sizeof(policy->packages[0]) : sizeof(policy->processes[0]);
        if (*count == XENOID_POLICY_MAX_ENTRIES) return -1;
        char *entry = packages ? policy->packages[*count] : policy->processes[*count];
        if (string(reader, entry, capacity) || !entry[0]) return -1;
        int nonblank = 0;
        for (const unsigned char *p = (const unsigned char *)entry; *p; p++) {
            if (*p < 0x20 || *p == 0x7f) return -1;
            if (*p != ' ') nonblank = 1;
        }
        if (!nonblank || (packages && !package_name(entry))) return -1;
        for (unsigned i = 0; i < *count; i++) {
            if (!strcmp(entry, packages ? policy->packages[i] : policy->processes[i])) return -1;
        }
        (*count)++;
        if (take(reader, ']')) return 0;
    } while (take(reader, ','));
    return -1;
}

static int ports(struct policy_reader *reader, struct xenoid_hide_policy *policy) {
    if (!take(reader, '[')) return -1;
    if (take(reader, ']')) return 0;
    do {
        if (policy->port_count == XENOID_POLICY_MAX_ENTRIES) return -1;
        whitespace(reader);
        unsigned port = 0, digits = 0;
        int quoted = reader->cursor < reader->end && *reader->cursor == '"';
        if (quoted) reader->cursor++;
        if (reader->cursor == reader->end || *reader->cursor < '1' || *reader->cursor > '9') return -1;
        while (reader->cursor < reader->end && *reader->cursor >= '0' && *reader->cursor <= '9') {
            if (++digits > 5) return -1;
            port = port * 10 + *reader->cursor++ - '0';
        }
        if (!port || port > 65535) return -1;
        if (quoted && (reader->cursor == reader->end || *reader->cursor++ != '"')) return -1;
        for (unsigned i = 0; i < policy->port_count; i++) if (port == policy->ports[i]) return -1;
        policy->ports[policy->port_count++] = (unsigned short)port;
        if (take(reader, ']')) return 0;
    } while (take(reader, ','));
    return -1;
}

void xenoid_policy_defaults(struct xenoid_hide_policy *policy) {
    memset(policy, 0, sizeof(*policy));
    policy->hide_root = policy->hide_frida = policy->hide_hooks = policy->hide_adb = 1;
}

int xenoid_policy_parse(const char *text, size_t length, struct xenoid_hide_policy *policy) {
    if (!text || !length || length > XENOID_POLICY_MAX_BYTES) { errno = EINVAL; return -1; }
    struct policy_reader reader = {(const unsigned char *)text, (const unsigned char *)text + length};
    unsigned seen = 0;
    static const char *fields[] = {"schema", "hideRoot", "hideFrida", "hideHookFrameworks", "hideAdb",
            "propertyOverrides", "packageDenylist", "processNameDenylist", "tcpPortDenylist"};
    xenoid_policy_defaults(policy);
    if (!take(&reader, '{')) goto invalid;
    do {
        char key[32];
        if (string(&reader, key, sizeof(key)) || !take(&reader, ':')) goto invalid;
        unsigned field;
        for (field = 0; field < sizeof(fields) / sizeof(fields[0]); field++) if (!strcmp(key, fields[field])) break;
        if (field == sizeof(fields) / sizeof(fields[0]) || (seen & (1u << field))) goto invalid;
        seen |= 1u << field;
        int result = -1;
        switch (field) {
            case 0: {
                char schema[32];
                result = string(&reader, schema, sizeof(schema));
                if (!result && strcmp(schema, "dev.xenoid.hide/v1")) result = -1;
                break;
            }
            case 1: result = boolean(&reader, &policy->hide_root); break;
            case 2: result = boolean(&reader, &policy->hide_frida); break;
            case 3: result = boolean(&reader, &policy->hide_hooks); break;
            case 4: result = boolean(&reader, &policy->hide_adb); break;
            case 5: result = overrides(&reader, policy); break;
            case 6: result = strings(&reader, policy, 1); break;
            case 7: result = strings(&reader, policy, 0); break;
            case 8: result = ports(&reader, policy); break;
        }
        if (result) goto invalid;
        if (take(&reader, '}')) {
            whitespace(&reader);
            if (reader.cursor == reader.end && seen == (1u << 9) - 1) return 0;
            goto invalid;
        }
    } while (take(&reader, ','));
invalid:
    errno = EINVAL;
    return -1;
}

int xenoid_policy_load(const char *path, struct xenoid_hide_policy *policy) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1
            || (st.st_mode & 022) || st.st_size <= 0 || st.st_size > XENOID_POLICY_MAX_BYTES) {
        close(fd); errno = EINVAL; return -1;
    }
#ifndef XENOID_HOST_TEST
    if (st.st_uid != 0) { close(fd); errno = EACCES; return -1; }
#endif
    size_t size = (size_t)st.st_size;
    char *text = malloc(size);
    if (!text) { close(fd); return -1; }
    size_t used = 0;
    while (used < size) {
        ssize_t bytes = read(fd, text + used, size - used);
        if (bytes < 0 && errno == EINTR) continue;
        if (bytes <= 0) break;
        used += (size_t)bytes;
    }
    struct stat after;
    int stable = !fstat(fd, &after) && after.st_size == st.st_size && after.st_mtime == st.st_mtime;
    close(fd);
    int result = used == size && stable ? xenoid_policy_parse(text, size, policy) : -1;
    free(text);
    if (result) errno = EINVAL;
    return result;
}

const char *xenoid_policy_property(const struct xenoid_hide_policy *policy, const char *name) {
    if (!name) return NULL;
    for (unsigned i = 0; i < policy->property_count; i++) {
        if (!strcmp(name, policy->properties[i].name)) return policy->properties[i].value;
    }
    return NULL;
}

int xenoid_policy_adb_property(const char *name) {
    return !strcmp(name, "service.adb.tcp.port") || !strcmp(name, "service.adb.tls.port")
            || !strcmp(name, "init.svc.adbd") || !strcmp(name, "sys.usb.config")
            || !strcmp(name, "sys.usb.state") || !strcmp(name, "persist.sys.usb.config");
}

static int contains_any(const char *line, const char *const *markers) {
    for (unsigned i = 0; markers[i]; i++) if (strstr(line, markers[i])) return 1;
    return 0;
}

static int contains_port(const char *line, unsigned port) {
    char pattern[6];
    snprintf(pattern, sizeof(pattern), ":%04X", port);
    for (const char *p = line; (p = strchr(p, ':')) != NULL; p++) {
        if (!strncasecmp(p, pattern, 5) && (p[5] == 0 || isspace((unsigned char)p[5]))) return 1;
    }
    return 0;
}

int xenoid_policy_line_hidden(const struct xenoid_hide_policy *policy, const char *line) {
    if (!line) return 0;
    static const char *const root[] = {"magisk", "/su", "/system/xbin/su", NULL};
    static const char *const frida[] = {".fs64", "frida", "gum-js-loop", "gmain", "gdbus", NULL};
    static const char *const hooks[] = {"zygisk", "xposed", "lsposed", "substrate", "riru", NULL};
    static const char *const adb[] = {"adbd", "jdwp", "libadbconnection", "@jdwp", NULL};
    if ((policy->hide_root && contains_any(line, root))
            || (policy->hide_frida && (contains_any(line, frida) || contains_port(line, 27042) || contains_port(line, 27043)))
            || (policy->hide_hooks && contains_any(line, hooks))
            || (policy->hide_adb && (contains_any(line, adb) || contains_port(line, 5555)))) return 1;
    for (unsigned i = 0; i < policy->process_count; i++) if (strstr(line, policy->processes[i])) return 1;
    for (unsigned i = 0; i < policy->port_count; i++) if (contains_port(line, policy->ports[i])) return 1;
    return 0;
}

static pthread_once_t policy_once = PTHREAD_ONCE_INIT;
static struct xenoid_hide_policy process_policy;

static void initialize_policy(void) {
    const char *path = XENOID_POLICY_PATH;
#ifdef XENOID_HOST_TEST
    const char *test_path = getenv("XENOID_TEST_POLICY_PATH");
    if (test_path && test_path[0]) path = test_path;
#endif
    if (xenoid_policy_load(path, &process_policy)) xenoid_policy_defaults(&process_policy);
}

const struct xenoid_hide_policy *xenoid_policy_current(void) {
    pthread_once(&policy_once, initialize_policy);
    return &process_policy;
}
