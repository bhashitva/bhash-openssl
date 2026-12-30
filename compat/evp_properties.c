#include "internal.h"
#include <openssl/provider.h>
#include <errno.h>
#include <stdio.h>

// The built-in methods have one implementation, with provider=default.
// A missing property compares as "no". Optional clauses cannot exclude the
// only candidate, but still override a default clause with the same name.
struct compat_property {
    struct compat_property *next;
    char name[100];
    char value[1000];
    int optional, unequal, remove;
};

static const char *skip_space(const char *s) {
    while (*s == ' ' || (*s >= '\t' && *s <= '\r')) ++s;
    return s;
}

static int letter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int parse_name(const char **input, struct compat_property *p) {
    const char *s = *input;
    size_t n = 0;
    do {
        if (!letter(*s)) return 0;
        do {
            if (n + 1 >= sizeof(p->name)) return 0;
            p->name[n++] = lower(*s++);
        } while (letter(*s) || (*s >= '0' && *s <= '9') || *s == '_');
        if (*s != '.') break;
        if (n + 1 >= sizeof(p->name)) return 0;
        p->name[n++] = *s++;
    } while (1);
    *input = skip_space(s);
    return 1;
}

static int parse_value(const char **input, struct compat_property *p) {
    const char *s = *input;
    if (*s == '"' || *s == '\'') {
        char quote = *s++;
        const char *end = strchr(s, quote);
        if (!end || (size_t)(end - s) >= sizeof(p->value)) return 0;
        memcpy(p->value, s, (size_t)(end - s));
        s = end + 1;
    } else if (letter(*s)) {
        size_t n = 0;
        while (*s > ' ' && *s <= '~' && *s != ',') {
            if (n + 1 >= sizeof(p->value)) return 0;
            p->value[n++] = lower(*s++);
        }
    } else {
        char *end;
        errno = 0;
        long long number = strtoll(s, &end, 0);
        if (s == end || errno == ERANGE) return 0;
        snprintf(p->value, sizeof(p->value), "%lld", number);
        s = end;
    }
    *input = skip_space(s);
    return 1;
}

static int parse_clause(const char **input, struct compat_property *p) {
    const char *s = *input;
    p->optional = *s == '?';
    p->remove = *s == '-';
    if (p->optional || p->remove) s = skip_space(s + 1);
    if (!parse_name(&s, p)) return 0;
    if (!p->remove) {
        if (*s == '=' || (s[0] == '!' && s[1] == '=')) {
            p->unequal = *s == '!';
            s = skip_space(s + 1 + p->unequal);
            if (!parse_value(&s, p)) return 0;
        } else {
            memcpy(p->value, "yes", sizeof("yes"));
        }
    }
    *input = s;
    return *s == ',' || !*s;
}

static const struct compat_property *find_property(const struct compat_property *list, const char *name) {
    for (; list; list = list->next)
        if (!strcmp(list->name, name)) return list;
    return NULL;
}

static void free_properties(struct compat_property *list) {
    while (list) {
        struct compat_property *next = list->next;
        free(list);
        list = next;
    }
}

static int parse_query(const char *query, struct compat_property **result) {
    *result = NULL;
    const char *s = skip_space(query ? query : "");
    if (!*s) return 1;
    struct compat_property **tail = result;
    for (;;) {
        struct compat_property *p = calloc(1, sizeof(*p));
        if (!p) {
            free_properties(*result);
            return compat_error(NO_MEMORY);
        }
        if (!parse_clause(&s, p) || find_property(*result, p->name)) {
            free(p);
            free_properties(*result);
            return compat_error(BAD_ARGUMENT);
        }
        *tail = p;
        tail = &p->next;
        if (!*s) return 1;
        s = skip_space(s + 1);
    }
}

static int matches(const struct compat_property *p) {
    if (p->optional || p->remove) return 1;
    const char *value = !strcmp(p->name, "provider") ? "default" : "no";
    return (!strcmp(p->value, value)) != p->unequal;
}

int compat_properties_match(OSSL_LIB_CTX *libctx, const char *query) {
    if (!OSSL_PROVIDER_available(libctx, "default")) return 0;
    const struct compat_property *defaults = *compat_default_properties(libctx);
    struct compat_property *local;
    if (!parse_query(query, &local)) return 0;
    int ok = 1;
    for (const struct compat_property *p = local; p && ok; p = p->next)
        ok = matches(p);
    for (const struct compat_property *p = defaults; p && ok; p = p->next)
        if (!find_property(local, p->name)) ok = matches(p);
    free_properties(local);
    return ok;
}

char *compat_property_param(const OSSL_PARAM *param) {
    if (param->data_type != OSSL_PARAM_UTF8_STRING || !param->data) return NULL;
    const char *data = param->data;
    size_t size = param->data_size;
    const char *end = size ? memchr(data, '\0', size) : NULL;
    if (end) size = (size_t)(end - data);
    else if (!size) size = strlen(data);
    if (size == SIZE_MAX) return NULL;
    char *query = malloc(size + 1);
    if (!query) return NULL;
    memcpy(query, data, size);
    query[size] = '\0';
    return query;
}

int EVP_set_default_properties(OSSL_LIB_CTX *libctx, const char *propq) {
    struct compat_property *next;
    if (!parse_query(propq, &next)) return 0;
    struct compat_property **slot = compat_default_properties(libctx);
    free_properties(*slot);
    *slot = next;
    return 1;
}

char *EVP_get1_default_properties(OSSL_LIB_CTX *libctx) {
    const struct compat_property *list = *compat_default_properties(libctx);
    size_t size = 1;
    for (const struct compat_property *p = list; p; p = p->next)
        size += strlen(p->name) + strlen(p->value) + 4;
    char *text = OPENSSL_malloc(size);
    if (!text) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    char *out = text;
    for (const struct compat_property *p = list; p; p = p->next) {
        if (out != text) *out++ = ',';
        if (p->remove) *out++ = '-';
        else if (p->optional) *out++ = '?';
        size_t length = strlen(p->name);
        memcpy(out, p->name, length);
        out += length;
        if (!p->remove) {
            if (p->unequal) *out++ = '!';
            *out++ = '=';
            length = strlen(p->value);
            memcpy(out, p->value, length);
            out += length;
        }
    }
    *out = '\0';
    return text;
}

int EVP_default_properties_enable_fips(OSSL_LIB_CTX *libctx, int enable) {
    struct compat_property **slot = compat_default_properties(libctx);
    while (*slot && strcmp((*slot)->name, "fips")) slot = &(*slot)->next;
    if (!enable) {
        if (*slot) {
            struct compat_property *old = *slot;
            *slot = old->next;
            free(old);
        }
        return 1;
    }
    if (!*slot) {
        *slot = calloc(1, sizeof(**slot));
        if (!*slot) return compat_error(NO_MEMORY);
        memcpy((*slot)->name, "fips", sizeof("fips"));
    }
    (*slot)->optional = (*slot)->unequal = (*slot)->remove = 0;
    memcpy((*slot)->value, "yes", sizeof("yes"));
    return 1;
}

int EVP_default_properties_is_fips_enabled(OSSL_LIB_CTX *libctx) {
    const struct compat_property *p = find_property(*compat_default_properties(libctx), "fips");
    return p && !p->unequal && !p->remove && !strcmp(p->value, "yes");
}
